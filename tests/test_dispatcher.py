"""Durable agent job claim, bounded output, retry and completion tests."""
import json
import sqlite3
import sys
import tempfile
import unittest
import threading
import time
from unittest.mock import patch
from pathlib import Path

from controller.dispatcher import Dispatcher, LOG_LIMIT, stop_process_tree
from controller.server import atomic_json, digest, publish
from tests.release_fixture import prepare_release


class DispatcherTests(unittest.TestCase):
    def make_case(self, root):
        folder = root / "incidents" / "case-1"
        atomic_json(folder / "metadata.json", {"incident_id": "case-1",
                                              "sample_id": "sample", "source_sha256": "a" * 64})
        (folder / "crash.dmp").write_bytes(b"dump")
        return folder

    def test_agent_receives_incident_and_output_is_bounded(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            folder = self.make_case(root)
            script = root / "agent.py"
            script.write_text("import json,os,sys,pathlib\n"
                              "folder=pathlib.Path(os.environ['MENDER_CONTROLLER_ROOT'])/'incidents'/os.environ['MENDER_INCIDENT_ID']\n"
                              "json.dump({'incident_id':'case-1','source_sha256':'a'*64,'hypothesis':'fault','proposed_fix':'fix','uncertainty':'test'},open(folder/'analysis.json','w'))\n"
                              "sys.stdout.write('x'*100000)\n")
            config = root / "agent.json"
            config.write_text(json.dumps({"command": [sys.executable, str(script)],
                                          "working_directory": str(root), "timeout_seconds": 30}))
            worker = Dispatcher(root, config)
            self.assertEqual(worker.run_once(), "retry")
            self.assertLessEqual((root / "agent-jobs/case-1/stdout.txt").stat().st_size, LOG_LIMIT)
            self.assertTrue((folder / "analysis.json").is_file())
            self.assertFalse(worker.result_valid("case-1"))
            self.assertIsNone(worker.run_once())

    def test_unlimited_job_renews_its_lease_and_cannot_be_claimed_twice(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);folder=self.make_case(root);config=root/'agent.json'
            atomic_json(folder/'deferred.json',{'source_sha256':'a'*64,'reason':'independent_acceptance_required'})
            atomic_json(config,{'command':[sys.executable,'-c','import time;time.sleep(1.2)']})
            worker=Dispatcher(root,config);other=Dispatcher(root,config)
            self.assertIsNone(worker.timeout)
            started=threading.Event();outcomes=[]
            original=worker.renew_claim
            def renew(*args):
                result=original(*args);started.set();return result
            with patch('controller.dispatcher.LEASE_SECONDS',0.3), patch('controller.dispatcher.HEARTBEAT_SECONDS',0.05), patch.object(worker,'renew_claim',side_effect=renew):
                worker.scan();claim=worker.claim()
                thread=threading.Thread(target=lambda:outcomes.append(worker.run_claimed(*claim)))
                thread.start()
                try:
                    self.assertTrue(started.wait(2));time.sleep(0.6)
                    self.assertTrue(thread.is_alive())
                    self.assertIsNone(other.claim())
                finally:thread.join(5)
            self.assertEqual(outcomes,['deferred'])

    def test_interrupting_an_unlimited_job_stops_its_child_process(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);self.make_case(root);config=root/'agent.json'
            atomic_json(config,{'command':[sys.executable,'-c','import time;time.sleep(30)']})
            worker=Dispatcher(root,config)
            with patch.object(worker,'renew_claim',side_effect=KeyboardInterrupt), patch(
                    'controller.dispatcher.stop_process_tree',wraps=stop_process_tree) as stop:
                with self.assertRaises(KeyboardInterrupt):worker.run_once()
            stop.assert_called_once()
            self.assertIsNotNone(stop.call_args.args[0].poll())

    def test_an_operator_can_still_set_a_job_timeout(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);self.make_case(root);config=root/'agent.json'
            atomic_json(config,{'command':[sys.executable,'-c','import time;time.sleep(30)'],
                                'timeout_seconds':1,'max_attempts':1})
            worker=Dispatcher(root,config)
            self.assertEqual(worker.run_once(),'failed')
            result=json.loads((root/'agent-jobs/case-1/result.json').read_text())
            self.assertTrue(result['timed_out'])
            self.assertEqual(result['error'],'timeout')

    def test_failed_agent_retries_and_stops(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            self.make_case(root)
            config = root / "agent.json"
            config.write_text(json.dumps({"command": [sys.executable, "-c", "raise SystemExit(3)"],
                                          "working_directory": str(root), "timeout_seconds": 30,
                                          "max_attempts": 2}))
            worker = Dispatcher(root, config)
            self.assertEqual(worker.run_once(), "retry")

            with sqlite3.connect(worker.database) as db:
                db.execute("UPDATE jobs SET next_at=0")
            self.assertEqual(worker.run_once(), "failed")
            self.assertIsNone(worker.run_once())
            self.assertEqual(worker.retry("case-1"), "case-1")
            self.assertEqual(worker.run_once(), "retry")

    def test_published_result_uses_saved_provenance_and_checks_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            folder = self.make_case(root)
            atomic_json(folder / "analysis.json", {"incident_id": "case-1", "source_sha256": "a" * 64,
                "hypothesis": "fault", "proposed_fix": "fix", "uncertainty": "fixture only"})
            shim = root / "shim.dll"; shim.write_bytes(b"candidate")
            prepare_release(root, "case-1", shim, {"sample_id": "sample", "source_sha256": "a" * 64,
                "patch_id": digest(shim), "exit_code": 0, "healthy": True, "detached": True})
            manifest = root / "manifest.json"
            atomic_json(manifest, {"sample_id": "sample", "source_sha256": "a" * 64,
                "image_name": "repair.dll", "handoff_routine": "Unused", "health_line": "suite"})
            patch_id = publish(root, "test-token", "sample", manifest, shim, "case-1")
            config = root / "agent.json"
            atomic_json(config, {"command": [sys.executable, "-c", "pass"]})
            worker = Dispatcher(root, config)
            # A later diagnosis must not replace the published candidate's provenance.
            atomic_json(folder / "analysis.json", {"hypothesis": "different candidate"})
            self.assertEqual(worker.run_once(), "succeeded")
            (root / "patches" / "sample" / patch_id / "repair.dll").write_bytes(b"changed")
            self.assertFalse(worker.result_valid("case-1"))

    def test_deferred_job_is_distinct_and_can_be_explicitly_retried(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            folder = self.make_case(root)
            atomic_json(folder / "deferred.json", {"source_sha256": "a" * 64, "reason": "repair_complexity"})
            config = root / "agent.json"
            atomic_json(config, {"command": [sys.executable, "-c", "pass"]})
            worker = Dispatcher(root, config)
            self.assertEqual(worker.run_once(), "deferred")
            self.assertIsNone(worker.run_once())
            self.assertEqual(worker.retry("case-1"), "case-1")
            self.assertEqual(worker.run_once(), "deferred")


if __name__ == "__main__":
    unittest.main()
