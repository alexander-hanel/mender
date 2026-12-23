"""Controller intake and patch delivery tests with a local HTTP client."""
import hashlib
import json
import os
import tempfile
import threading
import time
import unittest
import zipfile
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from tests.release_fixture import prepare_release
from controller.server import Controller, activate, export_incident, prune_evidence, publish, unblock_patch


class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Controller)
        self.server.root = self.root
        self.server.token = "test-secret"
        self.server.max_dump = 1024
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def request(self, path, method="GET", data=None, token="test-secret", host=None):
        headers = {"Authorization": f"Bearer {token}"}
        if host:
            headers["X-Mender-Host"] = host
        if isinstance(data, dict):
            data = json.dumps(data).encode()
            headers["Content-Type"] = "application/json"
        try:
            with urlopen(Request(self.url + path, data=data, method=method, headers=headers)) as response:
                content = response.read()
                return response.status, json.loads(content) if response.headers["Content-Type"] == "application/json" else content
        except HTTPError as error:
            try:
                return error.code, json.loads(error.read())
            finally:
                error.close()

    def test_incident_deduplication_and_patch_integrity(self):
        dump = b"test crash dump"
        binary = b"enrolled program"
        info = {"incident_id": "case-1", "sample_id": "division",
                "source_sha256": hashlib.sha256(binary).hexdigest(),
                "dump_sha256": hashlib.sha256(dump).hexdigest()}
        self.assertEqual(self.request("/v1/incidents", "POST", info)[0], 200)
        self.assertEqual(self.request("/v1/incidents", "POST", info)[0], 200)
        self.assertEqual(self.request("/v1/incidents/case-1/dump", "PUT", b"wrong")[0], 409)
        self.assertEqual(self.request("/v1/incidents/case-1/dump", "PUT", dump)[0], 200)
        self.assertEqual((self.root / "incidents/case-1/crash.dmp").read_bytes(), dump)
        self.assertEqual(self.request("/v1/incidents/case-1/binary", "PUT", b"wrong")[0], 409)
        self.assertEqual(self.request("/v1/incidents/case-1/binary", "PUT", binary)[0], 200)
        self.assertEqual((self.root / "incidents/case-1/source.exe").read_bytes(), binary)
        self.assertTrue(self.request("/v1/incidents")[1]["incidents"][0]["binary_stored"])
        self.assertEqual(self.request("/v1/incidents", token="wrong")[0], 401)

        shim = self.root / "repair.dll"
        shim.write_bytes(b"example shim")
        manifest = self.root / "manifest.json"
        manifest.write_text(json.dumps({
            "sample_id": "division", "source_sha256": info["source_sha256"],
            "image_name": "repair.dll", "handoff_routine": "MenderShimReady",
            "health_line": "healthy"}))
        with self.assertRaises(FileNotFoundError):
            publish(self.root, "test-secret", "division", manifest, shim, "case-1")
        case = self.root / "incidents/case-1"
        (case / "analysis.json").write_text(json.dumps({
            "source_sha256": info["source_sha256"], "hypothesis": "test fault",
            "proposed_fix": "test correction", "uncertainty": "fixture only"}))
        (case / "validation.json").write_text(json.dumps({
            "sample_id": "division", "source_sha256": info["source_sha256"],
            "patch_id": hashlib.sha256(shim.read_bytes()).hexdigest(),
            "exit_code": 0, "healthy": True, "detached": True}))
        prepare_release(self.root, "case-1", shim)
        patch_id = publish(self.root, "test-secret", "division", manifest, shim, "case-1")
        status, result = self.request("/v1/patches/division/manifest")
        self.assertEqual(status, 200)
        self.assertEqual(result["manifest"]["patch_id"], patch_id)
        self.assertEqual(self.request("/v1/patches/division/shim")[1], shim.read_bytes())
        self.assertEqual(self.request(f"/v1/patches/division/{patch_id}/shim")[1], shim.read_bytes())
        activation = {"activation_id": "run-1", "sample_id": "division", "patch_id": patch_id,
                      "source_sha256": info["source_sha256"], "exit_code": 0,
                      "healthy": True, "detached": True}
        self.assertEqual(self.request("/v1/activations", "POST", activation)[0], 200)
        self.assertEqual(self.request("/v1/activations", "POST", activation)[0], 200)
        self.assertEqual(self.request("/v1/activations")[1]["activations"], [activation])
        bundle = export_incident(self.root, "case-1", self.root / "vendor.zip")
        with zipfile.ZipFile(bundle) as archive:
            self.assertIn("analysis.json", archive.namelist())
            self.assertIn("activation-receipts.json", archive.namelist())
            self.assertEqual(json.loads(archive.read("patch-manifest.json"))["patch_id"], patch_id)
            self.assertNotIn("crash.dmp", archive.namelist())
            self.assertNotIn("source.exe", archive.namelist())
        bundle = export_incident(self.root, "case-1", self.root / "vendor-with-dump.zip", include_dump=True)
        with zipfile.ZipFile(bundle) as archive:
            self.assertEqual(archive.read("crash.dmp"), dump)
        shim.write_bytes(b"second correction")
        second_id = hashlib.sha256(shim.read_bytes()).hexdigest()
        (case / "validation.json").write_text(json.dumps({
            "sample_id": "division", "source_sha256": info["source_sha256"],
            "patch_id": second_id, "exit_code": 0, "healthy": True, "detached": True}))
        prepare_release(self.root, "case-1", shim)
        publish(self.root, "test-secret", "division", manifest, shim, "case-1")
        self.server.hosts = {"host-a": {"token": "h" * 32, "samples": ["division"]}}
        failed = {"activation_id": "failed-host-a", "host_id": "host-a", "sample_id": "division",
                  "patch_id": second_id, "source_sha256": info["source_sha256"],
                  "exit_code": 127, "healthy": False, "detached": False}
        self.assertEqual(self.request("/v1/activations", "POST", failed, "h" * 32, "host-a")[0], 200)
        self.assertEqual(self.request("/v1/patches/division/manifest", token="h" * 32,
                                      host="host-a")[1]["manifest"]["patch_id"], patch_id)
        unblock_patch(self.root, "host-a", second_id)
        self.assertEqual(self.request("/v1/patches/division/manifest", token="h" * 32,
                                      host="host-a")[1]["manifest"]["patch_id"], second_id)
        with self.assertRaises(ValueError):
            activate(self.root, "wrong-secret", "division", patch_id)
        activate(self.root, "test-secret", "division", patch_id)
        self.assertEqual(self.request("/v1/patches/division/manifest", token="h" * 32,
                                      host="host-a")[1]["manifest"]["patch_id"], patch_id)

    def test_host_isolation(self):
        self.server.hosts = {
            "host-a": {"token": "a" * 32, "samples": ["division"]},
            "host-b": {"token": "b" * 32, "samples": ["other"]},
        }
        info = {"incident_id": "case-host-a", "host_id": "host-a", "sample_id": "division",
                "source_sha256": "a" * 64, "dump_sha256": hashlib.sha256(b"dump").hexdigest()}
        self.assertEqual(self.request("/v1/incidents", "POST", info, "a" * 32, "host-a")[0], 200)
        self.assertEqual(self.request("/v1/incidents", "POST", info, "b" * 32, "host-b")[0], 403)
        self.assertEqual(self.request("/v1/incidents/case-host-a/dump", "PUT", b"dump",
                                      "b" * 32, "host-b")[0], 403)
        self.assertEqual(self.request("/v1/incidents", token="b" * 32, host="host-b")[1]["incidents"], [])
        self.assertEqual(self.request("/v1/incidents", token="a" * 32, host="host-a")[1]["incidents"][0]["incident_id"],
                         "case-host-a")
        self.assertEqual(self.request("/v1/patches/division/manifest", token="b" * 32, host="host-b")[0], 403)
        self.assertEqual(self.request("/v1/incidents", token="a" * 32, host="host-b")[0], 401)

    def test_streaming_upload_respects_quota(self):
        dump = b"four"
        info = {"incident_id": "quota-case", "sample_id": "division",
                "source_sha256": "a" * 64, "dump_sha256": hashlib.sha256(dump).hexdigest()}
        self.assertEqual(self.request("/v1/incidents", "POST", info)[0], 200)
        self.server.max_storage_bytes = 3
        self.assertEqual(self.request("/v1/incidents/quota-case/dump", "PUT", dump)[0], 507)
        self.assertFalse((self.root / "incidents/quota-case/crash.dmp").exists())
        self.assertEqual(self.request("/v1/incidents/quota-case/dump", "PUT", b"x" * 1025)[0], 413)
        self.assertEqual(len(list((self.root / "incidents/quota-case").iterdir())), 1)

    def test_dependency_upload_requires_listed_hash_and_counts_toward_quota(self):
        data = b"dependency image"
        checksum = hashlib.sha256(data).hexdigest()
        info = {"incident_id": "modules", "sample_id": "sample", "source_sha256": "a" * 64,
                "dump_sha256": "b" * 64, "module_artifacts": [{"name": "library.dll", "sha256": checksum}]}
        self.assertEqual(self.request("/v1/incidents", "POST", info)[0], 200)
        endpoint = "/v1/incidents/modules/module-" + checksum
        self.assertEqual(self.request("/v1/incidents/modules/module-" + "c" * 64, "PUT", data)[0], 403)
        self.assertEqual(self.request(endpoint, "PUT", b"wrong")[0], 409)
        self.server.max_storage_bytes = len(data) - 1
        self.assertEqual(self.request(endpoint, "PUT", data)[0], 507)
        self.server.max_storage_bytes = len(data)
        self.assertEqual(self.request(endpoint, "PUT", data)[0], 200)
        self.assertEqual(self.request(endpoint, "PUT", data)[0], 200)
        self.assertEqual((self.root / "incidents/modules/modules" / (checksum + ".dll")).read_bytes(), data)

    def test_evidence_retention_keeps_case_record(self):
        folder = self.root / "incidents" / "old-case"
        folder.mkdir(parents=True)
        (folder / "metadata.json").write_text('{"incident_id":"old-case"}')
        dump = folder / "crash.dmp"
        dump.write_bytes(b"raw dump")
        old = time.time() - 100 * 86400
        os.utime(dump, (old, old))
        self.assertEqual(prune_evidence(self.root, 90), 1)
        self.assertFalse(dump.exists())
        self.assertTrue((folder / "metadata.json").exists())

    def test_enrolled_host_requires_validation_receipt(self):
        self.server.hosts = {"host-a": {"token": "h" * 32, "samples": ["division"]}}
        info = {"incident_id": "host-case", "host_id": "host-a", "sample_id": "division",
                "source_sha256": "a" * 64, "dump_sha256": hashlib.sha256(b"dump").hexdigest()}
        self.assertEqual(self.request("/v1/incidents", "POST", info, "h" * 32, "host-a")[0], 200)
        folder = self.root / "incidents/host-case"
        (folder / "analysis.json").write_text(json.dumps({
            "source_sha256": info["source_sha256"], "hypothesis": "fault",
            "proposed_fix": "fix", "uncertainty": "test"}))
        shim = self.root / "fix.dll"
        shim.write_bytes(b"shim")
        patch_id = hashlib.sha256(b"shim").hexdigest()
        manifest = self.root / "manifest.json"
        manifest.write_text(json.dumps({"sample_id": "division", "source_sha256": "a" * 64,
                                        "image_name": "fix.dll", "handoff_routine": "Ready",
                                        "health_line": "healthy"}))
        (folder / "validation.json").write_text(json.dumps({
            "sample_id": "division", "source_sha256": "a" * 64, "patch_id": patch_id,
            "exit_code": 0, "healthy": True, "detached": True}))
        with self.assertRaises(ValueError):
            publish(self.root, "test-secret", "division", manifest, shim, "host-case")
        receipt = {"validation_id": "host-validation", "incident_id": "host-case",
                   "host_id": "host-a", "sample_id": "division", "source_sha256": "a" * 64,
                   "patch_id": patch_id, "runner_sha256": "b" * 64, "startup_launcher_sha256": "c" * 64,
                   "exit_code": 0, "healthy": True, "detached": True}
        receipt = prepare_release(self.root, "host-case", shim, receipt)
        self.assertEqual(self.request("/v1/validations", "POST", receipt, "h" * 32, "host-a")[0], 200)
        self.assertEqual(publish(self.root, "test-secret", "division", manifest, shim, "host-case"), patch_id)

        self.server.hosts["validator"] = {"token": "v" * 32, "samples": ["division"]}
        independent = {**receipt, "validation_id": "independent", "host_id": "validator",
                       "_validated_for_host": "host-a"}
        self.assertEqual(self.request("/v1/validations", "POST", independent, "v" * 32, "validator")[0], 403)
        self.server.hosts["host-a"]["validators"] = ["validator"]
        self.assertEqual(self.request("/v1/validations", "POST", independent, "v" * 32, "validator")[0], 200)
        (folder / "validations/host-validation.json").unlink()
        self.assertEqual(publish(self.root, "test-secret", "division", manifest, shim, "host-case"), patch_id)


if __name__ == "__main__":
    unittest.main()
