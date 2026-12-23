"""Controller agent workflow without sending raw binary evidence through MCP."""
import hashlib
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from tests.release_fixture import prepare_release
from controller.mcp import IncidentWork
from controller.server import atomic_json, export_incident


class IncidentWorkTests(unittest.TestCase):
    def test_dependency_discovery_is_paged_and_not_raw_binary(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); folder = root / "incidents" / "case-1"
            entries = [{"name": f"module-{n}.dll", "sha256": f"{n:064x}"} for n in range(7)]
            atomic_json(folder / "metadata.json", {"incident_id": "case-1", "module_artifacts": entries})
            (folder / "modules").mkdir()
            (folder / "modules" / (entries[0]["sha256"] + ".dll")).write_bytes(b"evidence")
            worker = IncidentWork(root, None, "unused")
            page = worker.list_modules("case-1")
            self.assertEqual(len(page["rows"]), 5)
            self.assertTrue(page["rows"][0]["stored"])
            self.assertFalse(page["rows"][1]["stored"])
            self.assertEqual(len(worker.list_modules("case-1", page["next_cursor"])["rows"]), 2)
            with self.assertRaises(ValueError): worker.list_modules("case-1", limit=6)

    def test_analysis_build_validation_and_publish(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            case = root / "incidents" / "case-1"
            binary = b"test application"
            source_sha = hashlib.sha256(binary).hexdigest()
            atomic_json(case / "metadata.json", {
                "incident_id": "case-1", "sample_id": "sample", "source_sha256": source_sha,
                "dump_sha256": "a" * 64})
            (case / "source.exe").write_bytes(binary)
            compiler = root / "fake-compiler"
            compiler.write_text("#!/usr/bin/env python3\nimport pathlib,sys\n"
                                "pathlib.Path(next(a[5:] for a in sys.argv if a.startswith('/out:'))).write_bytes(b'patch')\n")
            compiler.chmod(0o755)
            work = IncidentWork(root, "secret", str(compiler), build_backend="linux")
            self.assertEqual(work.list_incidents()["rows"][0]["binary_stored"], True)
            self.assertTrue(work.get_incident("case-1")["binary_path"].endswith("source.exe"))
            self.assertEqual(work.get_agent_job("case-1")["status"], "not_queued")
            work.record_analysis("case-1", "zero divisor", "return defined value", "fixture only",
                                 shim_source="int fix(void) { return 0; }")
            build = work.build_shim("case-1")
            self.assertEqual(build["shim_sha256"], hashlib.sha256(b"patch").hexdigest())
            manifest = root / "manifest.json"
            manifest.write_text(json.dumps({"sample_id": "sample", "source_sha256": source_sha,
                                            "image_name": "shim.dll", "handoff_routine": "Ready",
                                            "health_line": "healthy"}))
            with self.assertRaises(FileNotFoundError):
                work.publish_patch("case-1", str(manifest), build["shim_path"])
            validation = root / "result.json"
            validation.write_text(json.dumps({"sample_id": "sample", "source_sha256": source_sha,
                                              "patch_id": build["shim_sha256"], "exit_code": 0,
                                              "healthy": True, "detached": True}))
            work.record_validation("case-1", str(validation))
            self.assertEqual(work.get_candidate("case-1", build["shim_sha256"])["validation_count"], 1)
            work.record_analysis("case-1", "later hypothesis", "different fix", "not validated",
                                 shim_source="int fix(void) { return 1; }")
            prepare_release(root, "case-1", Path(build["shim_path"]))
            published = work.publish_patch("case-1", str(manifest), build["shim_path"])
            self.assertEqual(published["patch_id"], build["shim_sha256"])
            provenance = root / "patches" / "sample" / build["shim_sha256"] / "provenance" / "case-1" / "analysis.json"
            self.assertEqual(json.loads(provenance.read_text())["hypothesis"], "zero divisor")
            bundle = export_incident(root, "case-1", root / "vendor.zip")
            with zipfile.ZipFile(bundle) as archive:
                self.assertEqual(json.loads(archive.read("analysis.json"))["hypothesis"], "zero divisor")
                self.assertIn("patch-source.c", archive.namelist())
                self.assertIn("signed-patch-manifest.json", archive.namelist())
            production = IncidentWork(root, None, str(compiler), signing_key="unused.key")
            with self.assertRaisesRegex(ValueError, "enrolled host"):
                production.record_validation("case-1", str(validation))


if __name__ == "__main__":
    unittest.main()
