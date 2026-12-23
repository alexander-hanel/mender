"""Small controller for enrolled-host incident intake and validated patch delivery."""
import argparse
import hashlib
import hmac
import json
import os
import re
import shutil
import ssl
import sys
import tempfile
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
if __package__:
    from .security import load_hosts, manifest_body, sign_manifest
    from .policy import release_gate
else:  # The isolated Windows lab runtime invokes this file directly.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from security import load_hosts, manifest_body, sign_manifest
    from policy import release_gate

IDENTIFIER = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")
SHA256 = re.compile(r"[a-f0-9]{64}\Z")


def digest(path):
    value = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(65536), b""):
            value.update(block)
    return value.hexdigest()


def atomic_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                     delete=False) as output:
        json.dump(value, output, sort_keys=True, separators=(",", ":"))
        temp = Path(output.name)
    os.replace(temp, path)

def patch_signature(token, value):
    return hmac.new(token.encode(), manifest_body(value), hashlib.sha256).hexdigest()


def set_current_patch(root, sample, patch_id):
    current = root / "patches" / sample / "current.json"
    prior = json.loads(current.read_text(encoding="utf-8")) if current.is_file() else {}
    candidates = [prior.get("patch_id"), *prior.get("fallbacks", [])]
    fallbacks = list(dict.fromkeys(item for item in candidates if item and item != patch_id))[:20]
    atomic_json(current, {"patch_id": patch_id, "fallbacks": fallbacks})


def publish(root, token, sample, manifest, shim, incident, signing_key=None):
    if not IDENTIFIER.fullmatch(sample):
        raise ValueError("Invalid sample")
    value = json.loads(Path(manifest).read_text(encoding="utf-8"))
    if value.get("sample_id") != sample or not SHA256.fullmatch(value.get("source_sha256", "")):
        raise ValueError("Invalid patch binding")
    if not all(value.get(key) for key in ("image_name", "handoff_routine", "health_line")):
        raise ValueError("Incomplete patch activation")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,96}\.dll", value["image_name"]) or not re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_]{0,95}", value["handoff_routine"]):
        raise ValueError("Invalid patch entry points")
    patch_id = digest(shim)
    if not IDENTIFIER.fullmatch(incident):
        raise ValueError("Invalid incident")
    incident_folder = root / "incidents" / incident
    info = json.loads((incident_folder / "metadata.json").read_text(encoding="utf-8"))
    candidate_analysis = incident_folder / "candidates" / patch_id / "analysis.json"
    analysis_path = candidate_analysis if candidate_analysis.is_file() else incident_folder / "analysis.json"
    analysis = json.loads(analysis_path.read_text(encoding="utf-8"))
    if info.get("host_id"):
        validations = [json.loads(file.read_text(encoding="utf-8")) for file in
                       (incident_folder / "validations").glob("*.json")]
        validation = next((item for item in validations if item.get("patch_id") == patch_id and
                           (item.get("host_id") == info["host_id"] or
                            item.get("_validated_for_host") == info["host_id"])), None)
        if validation is None:
            raise ValueError("No host validation receipt for this patch")
    else:
        validation = json.loads((incident_folder / "validation.json").read_text(encoding="utf-8"))
    if (info["sample_id"] != sample or info["source_sha256"] != value["source_sha256"] or
            analysis["source_sha256"] != value["source_sha256"] or not analysis.get("hypothesis") or
            not analysis.get("proposed_fix") or not analysis.get("uncertainty") or
            validation.get("sample_id") != sample or validation.get("source_sha256") != value["source_sha256"] or
            validation.get("patch_id") != patch_id or validation.get("exit_code") != 0 or
            validation.get("healthy") is not True or validation.get("detached") is not True):
        raise ValueError("Missing or mismatched diagnosis and validation")
    source_file = incident_folder / "candidates" / patch_id / "shim.c"
    if not source_file.is_file():
        raise ValueError("Publication requires a saved generated candidate")
    if digest(source_file) != analysis.get("shim_source_sha256"):
        raise ValueError("Candidate source changed after compilation")
    release_gate(root, sample, value["source_sha256"], analysis,
                 source_file.read_text(encoding="utf-8"), validation)
    value.update(patch_id=patch_id, shim_sha256=patch_id)
    path = root / "patches" / sample / patch_id
    path.mkdir(parents=True, exist_ok=True)
    destination = path / value["image_name"]
    if destination.exists() and digest(destination) != patch_id:
        raise ValueError("Existing patch changed")
    shutil.copyfile(shim, destination)
    provenance = path / "provenance" / incident
    atomic_json(provenance / "analysis.json", analysis)
    atomic_json(provenance / "validation.json", validation)
    wrapper = {"manifest": value}
    if signing_key:
        wrapper.update(sign_manifest(signing_key, value))
    elif token:
        wrapper["hmac_sha256"] = patch_signature(token, value)
    else:
        raise ValueError("Patch signer is required")
    atomic_json(path / "manifest.json", wrapper)
    atomic_json(incident_folder / "publication.json", {"patch_id": patch_id,
                                                       "analysis_sha256": digest(analysis_path)})
    set_current_patch(root, sample, patch_id)
    return patch_id


def activate(root, token, sample, patch_id, signing_key=None):
    """Select an already published patch, including a prior known-good version."""
    if not IDENTIFIER.fullmatch(sample) or not SHA256.fullmatch(patch_id):
        raise ValueError("Invalid patch selector")
    folder = root / "patches" / sample / patch_id
    wrapped = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    manifest = wrapped["manifest"]
    if (manifest["sample_id"] != sample or manifest["patch_id"] != patch_id or
            manifest["shim_sha256"] != patch_id or digest(folder / manifest["image_name"]) != patch_id):
        raise ValueError("Stored patch failed integrity check")
    if signing_key:
        expected = sign_manifest(signing_key, manifest)
        if not hmac.compare_digest(wrapped.get("signature_base64", ""),
                                   expected["signature_base64"]):
            raise ValueError("Stored patch authentication failed")
    elif not token or not hmac.compare_digest(wrapped.get("hmac_sha256", ""),
                                              patch_signature(token, manifest)):
        raise ValueError("Stored patch authentication failed")
    validations = [json.loads(file.read_text(encoding="utf-8")) for file in
                   (folder / "provenance").glob("*/validation.json")]
    if not any(row.get("healthy") is True and row.get("detached") is True and
               row.get("patch_id") == patch_id for row in validations):
        raise ValueError("Stored patch has no passing validation")
    set_current_patch(root, sample, patch_id)
    return patch_id


def unblock_patch(root, host_id, patch_id):
    if not IDENTIFIER.fullmatch(host_id) or not SHA256.fullmatch(patch_id):
        raise ValueError("Invalid host or patch ID")
    marker = root / "hosts" / host_id / "blocked" / (patch_id + ".json")
    marker.unlink(missing_ok=True)
    return patch_id


def export_incident(root, incident, output, include_dump=False, include_binary=False):
    """Create a vendor review bundle without raw evidence unless requested."""
    if not IDENTIFIER.fullmatch(incident):
        raise ValueError("Invalid incident ID")
    folder = root / "incidents" / incident
    info = json.loads((folder / "metadata.json").read_text(encoding="utf-8"))
    files = ["metadata.json", "publication.json", "events.jsonl", "crash-summary.json",
             "crash-debugger.json", "crash-debugger.txt"]
    if include_dump:
        files.append("crash.dmp")
    if include_binary:
        files.append("source.exe")
        files.extend(str(path.relative_to(folder)) for path in (folder / "modules").glob("*.dll"))
    publication = folder / "publication.json"
    patch_id = json.loads(publication.read_text())["patch_id"] if publication.is_file() else None
    patch_manifest = None
    provenance = None
    candidate = None
    if patch_id:
        path = root / "patches" / info["sample_id"] / patch_id / "manifest.json"
        if path.is_file():
            patch_manifest = json.loads(path.read_text(encoding="utf-8"))
        provenance = root / "patches" / info["sample_id"] / patch_id / "provenance" / incident
        candidate = folder / "candidates" / patch_id
    receipts = []
    for path in (root / "activations").glob("*.json"):
        event = json.loads(path.read_text(encoding="utf-8"))
        if (event.get("patch_id") == patch_id and event.get("sample_id") == info["sample_id"] and
                event.get("source_sha256") == info["source_sha256"]):
            receipts.append(event)
    receipts.sort(key=lambda row: row["activation_id"])
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=output.parent, delete=False) as temporary:
        temporary_path = Path(temporary.name)
    try:
        with zipfile.ZipFile(temporary_path, "w", zipfile.ZIP_DEFLATED) as archive:
            for name in files:
                path = folder / name
                if path.is_file():
                    archive.write(path, name)
            for name in ("analysis.json", "validation.json"):
                saved = provenance / name if provenance else None
                path = saved if saved and saved.is_file() else folder / name
                if path.is_file():
                    archive.write(path, name)
            if candidate:
                for source_name, archive_name in (("shim.c", "patch-source.c"),
                                                  ("patch_abi.h", "patch-abi.h"),
                                                  ("build-receipt.json", "build-receipt.json")):
                    path = candidate / source_name
                    if path.is_file():
                        archive.write(path, archive_name)
            archive.writestr("activation-receipts.json", json.dumps(receipts, sort_keys=True))
            if patch_manifest:
                archive.writestr("patch-manifest.json", json.dumps(patch_manifest["manifest"], sort_keys=True))
                archive.writestr("signed-patch-manifest.json", json.dumps(patch_manifest, sort_keys=True))
            archive.writestr("bundle-manifest.json", json.dumps({
                "incident_id": incident, "sample_id": info["sample_id"],
                "source_sha256": info["source_sha256"], "patch_id": patch_id,
                "patch_source_sha256": digest(candidate / "shim.c") if candidate and
                                       (candidate / "shim.c").is_file() else None,
                "includes_dump": include_dump and (folder / "crash.dmp").is_file(),
                "includes_binary": include_binary and (folder / "source.exe").is_file(),
            }, sort_keys=True))
        os.replace(temporary_path, output)
    finally:
        temporary_path.unlink(missing_ok=True)
    return output


def prune_evidence(root, older_than_days):
    """Expire raw evidence while retaining incident, analysis and patch records."""
    if not 1 <= older_than_days <= 3650:
        raise ValueError("Invalid evidence retention period")
    cutoff = time.time() - older_than_days * 86400
    removed = 0
    for name in ("crash.dmp", "source.exe", "modules/*.dll"):
        for path in (Path(root) / "incidents").glob("*/" + name):
            if path.stat().st_mtime < cutoff:
                path.unlink()
                removed += 1
    return removed


class Controller(BaseHTTPRequestHandler):
    server_version = "MenderController/0.2"
    storage_lock = threading.Lock()

    def send(self, code, value):
        data = json.dumps(value, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def authorized(self):
        hosts = getattr(self.server, "hosts", None)
        if hosts:
            host_id = self.headers.get("X-Mender-Host", "")
            policy = hosts.get(host_id)
            if not policy:
                return False
            self.host_id = host_id
            self.allowed_samples = set(policy["samples"])
            expected = "Bearer " + policy["token"]
        else:
            self.host_id = "legacy"
            self.allowed_samples = None
            expected = "Bearer " + self.server.token
        return hmac.compare_digest(self.headers.get("Authorization", ""), expected)

    def path_parts(self):
        return urlsplit(self.path).path.strip("/").split("/")

    def payload(self, limit):
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 < length <= limit:
            raise ValueError("Invalid payload length")
        data = self.rfile.read(length)
        if len(data) != length:
            raise ValueError("Incomplete payload")
        return data

    def do_POST(self):
        if not self.authorized():
            return self.send(401, {"error": "unauthorized"})
        path = self.path_parts()
        if path not in (["v1", "incidents"], ["v1", "activations"], ["v1", "validations"]):
            return self.send(404, {"error": "unknown path"})
        try:
            item = json.loads(self.payload(65536))
            if path == ["v1", "validations"]:
                validation_id = item["validation_id"]
                incident_id = item["incident_id"]
                if (not IDENTIFIER.fullmatch(validation_id) or not IDENTIFIER.fullmatch(incident_id) or
                        not IDENTIFIER.fullmatch(item["sample_id"]) or
                        not all(SHA256.fullmatch(item.get(key, "")) for key in
                                ("source_sha256", "patch_id", "runner_sha256", "startup_launcher_sha256")) or
                        not isinstance(item.get("healthy"), bool) or
                        not isinstance(item.get("detached"), bool) or
                        not isinstance(item.get("exit_code"), int)):
                    raise ValueError("Invalid validation")
                folder = self.server.root / "incidents" / incident_id
                metadata = folder / "metadata.json"
                if not metadata.is_file():
                    return self.send(404, {"error": "unknown incident"})
                info = json.loads(metadata.read_text(encoding="utf-8"))
                item.pop("_validated_for_host", None)
                if self.allowed_samples is not None:
                    owner = info.get("host_id")
                    validators = self.server.hosts.get(owner, {}).get("validators", [])
                    if (item.get("host_id") != self.host_id or item["sample_id"] not in self.allowed_samples or
                            owner != self.host_id and self.host_id not in validators):
                        return self.send(403, {"error": "host or validation worker not enrolled"})
                    # This field is assigned only after controller authorization.
                    item["_validated_for_host"] = owner
                if (info["sample_id"] != item["sample_id"] or
                        info["source_sha256"] != item["source_sha256"]):
                    return self.send(409, {"error": "validation target mismatch"})
                target = folder / "validations" / (validation_id + ".json")
                if target.exists() and json.loads(target.read_text()) != item:
                    return self.send(409, {"error": "Validation identity collision"})
                atomic_json(target, item)
                return self.send(200, {"validation_id": validation_id, "status": "accepted"})
            if path == ["v1", "activations"]:
                activation = item["activation_id"]
                if self.allowed_samples is not None and (item.get("host_id") != self.host_id or
                                                          item.get("sample_id") not in self.allowed_samples):
                    return self.send(403, {"error": "host or sample not enrolled"})
                if not IDENTIFIER.fullmatch(activation) or not IDENTIFIER.fullmatch(item["sample_id"]) or not all(
                        SHA256.fullmatch(item.get(key, "")) for key in ("patch_id", "source_sha256")) or not isinstance(
                        item.get("healthy"), bool) or not isinstance(item.get("detached"), bool) or not isinstance(
                        item.get("exit_code"), int):
                    raise ValueError("Invalid activation")
                target = self.server.root / "activations" / (activation + ".json")
                if target.exists() and json.loads(target.read_text()) != item:
                    return self.send(409, {"error": "Activation identity collision"})
                atomic_json(target, item)
                if self.allowed_samples is not None and item["healthy"] is False:
                    atomic_json(self.server.root / "hosts" / self.host_id / "blocked" /
                                (item["patch_id"] + ".json"), item)
                return self.send(200, {"activation_id": activation, "status": "accepted"})
            incident = item["incident_id"]
            sample = item["sample_id"]
            if self.allowed_samples is not None and (item.get("host_id") != self.host_id or
                                                      sample not in self.allowed_samples):
                return self.send(403, {"error": "host or sample not enrolled"})
            if not IDENTIFIER.fullmatch(incident) or not IDENTIFIER.fullmatch(sample):
                raise ValueError("Invalid incident identifier")
            if not all(SHA256.fullmatch(item.get(key, "")) for key in
                       ("source_sha256", "dump_sha256")):
                raise ValueError("Invalid incident hashes")
            modules = item.get("module_artifacts", [])
            if not isinstance(modules, list) or len(modules) > 32 or any(
                    not isinstance(m, dict) or not SHA256.fullmatch(m.get("sha256", "")) or
                    not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}\.dll", m.get("name", ""), re.I)
                    for m in modules):
                raise ValueError("Invalid dependency evidence")
            target = self.server.root / "incidents" / incident / "metadata.json"
            if target.exists():
                if json.loads(target.read_text()) != item:
                    return self.send(409, {"error": "Incident identity collision"})
            else:
                atomic_json(target, item)
            return self.send(200, {"incident_id": incident, "status": "accepted"})
        except (ValueError, KeyError, TypeError):
            return self.send(400, {"error": "invalid incident"})

    def do_PUT(self):
        if not self.authorized():
            return self.send(401, {"error": "unauthorized"})
        parts = self.path_parts()
        if (len(parts) != 4 or parts[:2] != ["v1", "incidents"] or
                (parts[3] not in ("dump", "binary") and not re.fullmatch(r"module-[a-f0-9]{64}", parts[3]))):
            return self.send(404, {"error": "unknown path"})
        incident = parts[2]
        if not IDENTIFIER.fullmatch(incident):
            return self.send(400, {"error": "invalid incident"})
        folder = self.server.root / "incidents" / incident
        info = folder / "metadata.json"
        if not info.is_file():
            return self.send(404, {"error": "unknown incident"})
        if self.allowed_samples is not None and json.loads(info.read_text()).get("host_id") != self.host_id:
            return self.send(403, {"error": "incident belongs to another host"})
        temporary = None
        try:
            resource = parts[3]
            module_hash = resource[7:] if resource.startswith("module-") else None
            if module_hash and module_hash not in [m.get("sha256") for m in json.loads(info.read_text()).get("module_artifacts", [])]:
                return self.send(403, {"error": "module is not listed in incident evidence"})
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= self.server.max_dump:
                return self.send(413, {"error": "attachment too large"})
            key = "dump_sha256" if resource == "dump" else "source_sha256"
            checksum = hashlib.sha256()
            remaining = length
            with tempfile.NamedTemporaryFile(dir=folder, delete=False) as output:
                temporary = Path(output.name)
                while remaining:
                    block = self.rfile.read(min(65536, remaining))
                    if not block:
                        raise ValueError("Incomplete attachment")
                    output.write(block)
                    checksum.update(block)
                    remaining -= len(block)
            if checksum.hexdigest() != (module_hash or json.loads(info.read_text())[key]):
                return self.send(409, {"error": "attachment hash mismatch"})
            target = folder / "modules" / (module_hash + ".dll") if module_hash else folder / ("crash.dmp" if resource == "dump" else "source.exe")
            target.parent.mkdir(parents=True, exist_ok=True)
            with self.storage_lock:
                quota = getattr(self.server, "max_storage_bytes", None)
                if quota is not None:
                    used = sum(path.stat().st_size for name in ("crash.dmp", "source.exe")
                               for path in self.server.root.glob("incidents/*/" + name))
                    used += sum(path.stat().st_size for path in self.server.root.glob("incidents/*/modules/*.dll"))
                    previous = target.stat().st_size if target.is_file() else 0
                    if used - previous + length > quota:
                        return self.send(507, {"error": "evidence storage quota reached"})
                os.replace(temporary, target)
                temporary = None
            return self.send(200, {"incident_id": incident, "status": "stored"})
        except (ValueError, KeyError, TypeError):
            return self.send(400, {"error": "invalid dump"})
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    def do_GET(self):
        if not self.authorized():
            return self.send(401, {"error": "unauthorized"})
        parts = self.path_parts()
        if parts == ["v1", "incidents"]:
            root = self.server.root / "incidents"
            rows = []
            for file in sorted(root.glob("*/metadata.json"))[-20:]:
                item = json.loads(file.read_text())
                if self.allowed_samples is not None and item.get("host_id") != self.host_id:
                    continue
                item["dump_stored"] = (file.parent / "crash.dmp").is_file()
                item["binary_stored"] = (file.parent / "source.exe").is_file()
                rows.append(item)
            return self.send(200, {"incidents": rows})
        if parts == ["v1", "activations"]:
            rows = [json.loads(file.read_text()) for file in
                    sorted((self.server.root / "activations").glob("*.json"))[-20:]]
            if self.allowed_samples is not None:
                rows = [row for row in rows if row.get("host_id") == self.host_id]
            return self.send(200, {"activations": rows})
        if len(parts) == 5 and parts[:2] == ["v1", "patches"] and parts[4] == "shim":
            sample, patch_id = parts[2:4]
            if not IDENTIFIER.fullmatch(sample) or not SHA256.fullmatch(patch_id):
                return self.send(400, {"error": "invalid patch"})
            if self.allowed_samples is not None and sample not in self.allowed_samples:
                return self.send(403, {"error": "sample not enrolled"})
            patch = self.server.root / "patches" / sample / patch_id
            manifest_file = patch / "manifest.json"
            if not manifest_file.is_file():
                return self.send(404, {"error": "unknown patch"})
            manifest = json.loads(manifest_file.read_text())["manifest"]
            data = (patch / manifest["image_name"]).read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if len(parts) == 4 and parts[:2] == ["v1", "patches"]:
            sample, resource = parts[2:]
            if not IDENTIFIER.fullmatch(sample):
                return self.send(400, {"error": "invalid sample"})
            if self.allowed_samples is not None and sample not in self.allowed_samples:
                return self.send(403, {"error": "sample not enrolled"})
            folder = self.server.root / "patches" / sample
            current = folder / "current.json"
            if not current.is_file():
                return self.send(404, {"error": "no patch"})
            selection = json.loads(current.read_text())
            patch_id = selection["patch_id"]
            if self.allowed_samples is not None:
                candidates = [patch_id, *selection.get("fallbacks", [])]
                source = json.loads((folder / patch_id / "manifest.json").read_text())["manifest"]["source_sha256"]
                patch_id = None
                for candidate in candidates:
                    blocked = self.server.root / "hosts" / self.host_id / "blocked" / (candidate + ".json")
                    manifest_file = folder / candidate / "manifest.json"
                    if blocked.is_file() or not manifest_file.is_file():
                        continue
                    if json.loads(manifest_file.read_text())["manifest"]["source_sha256"] == source:
                        patch_id = candidate
                        break
                if patch_id is None:
                    return self.send(409, {"error": "no validated patch available for this host"})
            patch = folder / patch_id
            if resource == "manifest":
                return self.send(200, json.loads((patch / "manifest.json").read_text()))
            if resource == "shim":
                manifest = json.loads((patch / "manifest.json").read_text())["manifest"]
                data = (patch / manifest["image_name"]).read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
        return self.send(404, {"error": "unknown path"})

    def log_message(self, format, *args):
        pass


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve")
    serve.add_argument("--root", type=Path, required=True)
    serve.add_argument("--token")
    serve.add_argument("--hosts", type=Path)
    serve.add_argument("--tls-cert", type=Path)
    serve.add_argument("--tls-key", type=Path)
    serve.add_argument("--max-evidence-gb", type=int, default=20)
    serve.add_argument("--max-attachment-mb", type=int, default=2048)
    serve.add_argument("--evidence-retention-days", type=int, default=90)
    serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--host", default="127.0.0.1")
    patch = sub.add_parser("publish")
    patch.add_argument("--root", type=Path, required=True)
    patch.add_argument("--token")
    patch.add_argument("--signing-key", type=Path)
    patch.add_argument("--sample", required=True)
    patch.add_argument("--manifest", type=Path, required=True)
    patch.add_argument("--shim", type=Path, required=True)
    patch.add_argument("--incident", required=True)
    select = sub.add_parser("activate")
    select.add_argument("--root", type=Path, required=True)
    select.add_argument("--token")
    select.add_argument("--signing-key", type=Path)
    select.add_argument("--sample", required=True)
    select.add_argument("--patch-id", required=True)
    unblock = sub.add_parser("unblock")
    unblock.add_argument("--root", type=Path, required=True)
    unblock.add_argument("--host-id", required=True)
    unblock.add_argument("--patch-id", required=True)
    report = sub.add_parser("export-incident")
    report.add_argument("--root", type=Path, required=True)
    report.add_argument("--incident", required=True)
    report.add_argument("--out", type=Path, required=True)
    report.add_argument("--include-dump", action="store_true")
    report.add_argument("--include-binary", action="store_true")
    prune = sub.add_parser("prune-evidence")
    prune.add_argument("--root", type=Path, required=True)
    prune.add_argument("--older-than-days", type=int, required=True)
    args = parser.parse_args()
    if args.command == "publish":
        print(publish(args.root, args.token, args.sample, args.manifest, args.shim,
                      args.incident, args.signing_key))
        return
    if args.command == "activate":
        print(activate(args.root, args.token, args.sample, args.patch_id, args.signing_key))
        return
    if args.command == "unblock":
        print(unblock_patch(args.root, args.host_id, args.patch_id))
        return
    if args.command == "export-incident":
        print(export_incident(args.root, args.incident, args.out,
                              args.include_dump, args.include_binary))
        return
    if args.command == "prune-evidence":
        print(prune_evidence(args.root, args.older_than_days))
        return
    if not args.hosts and not args.token:
        raise ValueError("Provide a development token or a host policy file")
    if bool(args.tls_cert) != bool(args.tls_key):
        raise ValueError("TLS certificate and key must be provided together")
    if args.host not in ("127.0.0.1", "::1") and not (args.hosts and args.tls_cert):
        raise ValueError("Non-loopback controller requires host policies and TLS")
    httpd = ThreadingHTTPServer((args.host, args.port), Controller)
    httpd.root = args.root
    httpd.token = args.token
    httpd.hosts = load_hosts(args.hosts) if args.hosts else None
    if not 16 <= args.max_attachment_mb <= 16384:
        raise ValueError("Attachment limit must be 16-16384 MiB")
    httpd.max_dump = args.max_attachment_mb * 1024 * 1024
    if not 1 <= args.max_evidence_gb <= 10000:
        raise ValueError("Evidence quota must be 1-10000 GiB")
    if not 1 <= args.evidence_retention_days <= 3650:
        raise ValueError("Evidence retention must be 1-3650 days")
    httpd.max_storage_bytes = args.max_evidence_gb * 1024 * 1024 * 1024
    if args.tls_cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(args.tls_cert, args.tls_key)
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    args.root.mkdir(parents=True, exist_ok=True)
    def retention_worker():
        while True:
            with Controller.storage_lock:
                try:
                    prune_evidence(args.root, args.evidence_retention_days)
                except OSError:
                    pass
            time.sleep(3600)
    threading.Thread(target=retention_worker, daemon=True).start()
    httpd.serve_forever()


if __name__ == "__main__":
    main()
