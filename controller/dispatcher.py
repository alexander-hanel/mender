"""Persisted incident-to-agent jobs for a controller-side model runner."""
import argparse
import json
import os
import signal
import sqlite3
import subprocess
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from .server import IDENTIFIER, SHA256, atomic_json, digest
from .policy import release_gate

LOG_LIMIT = 65536
# These maintain queue ownership while work runs; they do not end the analysis.
LEASE_SECONDS = 120
HEARTBEAT_SECONDS = 20


def drain(stream, destination):
    stored = 0
    with stream, open(destination, "wb") as output:
        while block := stream.read(8192):
            if stored < LOG_LIMIT:
                part = block[:LOG_LIMIT - stored]
                output.write(part)
                stored += len(part)


def stop_process_tree(process):
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


class Dispatcher:
    def __init__(self, root, config):
        self.root = Path(root).resolve()
        settings = json.loads(Path(config).read_text(encoding="utf-8"))
        self.command = settings.get("command")
        self.timeout = settings.get("timeout_seconds")
        self.max_attempts = settings.get("max_attempts", 3)
        self.working_directory = Path(settings.get("working_directory", self.root)).resolve()
        if (not isinstance(self.command, list) or not self.command or
                any(not isinstance(arg, str) or not arg for arg in self.command) or
                (self.timeout is not None and (type(self.timeout) is not int or self.timeout < 1)) or
                not isinstance(self.max_attempts, int) or not 1 <= self.max_attempts <= 5 or
                not self.working_directory.is_dir()):
            raise ValueError("Invalid agent runner configuration")
        self.root.mkdir(parents=True, exist_ok=True)
        self.database = self.root / "agent-jobs.sqlite"
        with self.connection() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS jobs (
                incident_id TEXT PRIMARY KEY, status TEXT NOT NULL, attempts INTEGER NOT NULL,
                next_at REAL NOT NULL, lease_until REAL NOT NULL, updated_at REAL NOT NULL,
                exit_code INTEGER, error TEXT)""")

    @contextmanager
    def connection(self):
        db = sqlite3.connect(self.database, timeout=30)
        db.execute("PRAGMA busy_timeout=30000")
        try:
            with db:
                yield db
        finally:
            db.close()

    def scan(self):
        with self.connection() as db:
            for metadata in (self.root / "incidents").glob("*/metadata.json"):
                incident_id = metadata.parent.name
                if not IDENTIFIER.fullmatch(incident_id) or not (metadata.parent / "crash.dmp").is_file():
                    continue
                db.execute("INSERT OR IGNORE INTO jobs VALUES (?, 'queued', 0, 0, 0, ?, NULL, NULL)",
                           (incident_id, time.time()))

    def claim(self):
        now = time.time()
        with self.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT incident_id, attempts FROM jobs
                WHERE (status IN ('queued','retry') AND next_at <= ?)
                   OR (status = 'running' AND lease_until <= ?)
                ORDER BY updated_at, incident_id LIMIT 1""", (now, now)).fetchone()
            if not row:
                return None
            incident_id, attempts = row
            attempts += 1
            db.execute("""UPDATE jobs SET status='running', attempts=?, lease_until=?,
                updated_at=?, error=NULL WHERE incident_id=?""",
                       (attempts, now + LEASE_SECONDS, now, incident_id))
            return incident_id, attempts

    def renew_claim(self, incident_id, attempts):
        now = time.time()
        with self.connection() as db:
            changed = db.execute("""UPDATE jobs SET lease_until=?, updated_at=?
                WHERE incident_id=? AND status='running' AND attempts=?""",
                (now + LEASE_SECONDS, now, incident_id, attempts))
            return changed.rowcount == 1

    def result_valid(self, incident_id):
        folder = self.root / "incidents" / incident_id
        try:
            info = json.loads((folder / "metadata.json").read_text(encoding="utf-8"))
            publication = json.loads((folder / "publication.json").read_text(encoding="utf-8"))
            if not IDENTIFIER.fullmatch(info["sample_id"]) or not SHA256.fullmatch(publication["patch_id"]):
                return False
            patch = self.root / "patches" / info["sample_id"] / publication["patch_id"]
            manifest = json.loads((patch / "manifest.json").read_text(encoding="utf-8"))["manifest"]
            provenance = patch / "provenance" / incident_id
            analysis_path = provenance / "analysis.json"
            analysis = json.loads(analysis_path.read_text())
            receipt = json.loads((provenance / "validation.json").read_text())
            source = folder / "candidates" / publication["patch_id"] / "shim.c"
            if (Path(manifest["image_name"]).name != manifest["image_name"] or
                    digest(patch / manifest["image_name"]) != publication["patch_id"] or
                    digest(analysis_path) != publication.get("analysis_sha256") or
                    digest(source) != analysis.get("shim_source_sha256") or
                    receipt.get("patch_id") != publication["patch_id"] or
                    receipt.get("source_sha256") != info["source_sha256"] or
                    receipt.get("healthy") is not True or receipt.get("detached") is not True):
                return False
            release_gate(self.root, info["sample_id"], info["source_sha256"], analysis,
                         source.read_text(), receipt)
            return (manifest.get("source_sha256") == info["source_sha256"] and
                    manifest.get("patch_id") == publication["patch_id"] and
                    analysis.get("incident_id") == incident_id and
                    analysis.get("source_sha256") == info["source_sha256"] and
                    bool(analysis.get("hypothesis")) and bool(analysis.get("proposed_fix")) and
                    bool(analysis.get("uncertainty")))
        except (OSError, ValueError, KeyError, TypeError):
            return False

    def run_claimed(self, incident_id, attempts):
        folder = self.root / "incidents" / incident_id
        command = [part.replace("{incident_id}", incident_id).replace("{root}", str(self.root))
                   for part in self.command]
        env = os.environ.copy()
        env.update(MENDER_INCIDENT_ID=incident_id,
                   MENDER_CONTROLLER_ROOT=str(self.root),
                   MENDER_DUMP_PATH=str(folder / "crash.dmp"))
        if (folder / "source.exe").is_file():
            env["MENDER_BINARY_PATH"] = str(folder / "source.exe")
        job_folder = self.root / "agent-jobs" / incident_id
        job_folder.mkdir(parents=True, exist_ok=True)
        timed_out = False
        code = None
        error = None
        process = None
        stdout = stderr = None
        try:
            flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
            process = subprocess.Popen(command, cwd=self.working_directory, env=env,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       creationflags=flags, start_new_session=os.name != "nt")
            stdout = threading.Thread(target=drain, args=(process.stdout, job_folder / "stdout.txt"), daemon=True)
            stderr = threading.Thread(target=drain, args=(process.stderr, job_folder / "stderr.txt"), daemon=True)
            stdout.start(); stderr.start()
            deadline = time.monotonic() + self.timeout if self.timeout is not None else None
            while True:
                remaining = deadline-time.monotonic() if deadline is not None else None
                if remaining is not None and remaining <= 0:
                    timed_out = True
                    stop_process_tree(process)
                    code = process.wait(timeout=10)
                    break
                if not self.renew_claim(incident_id, attempts):
                    error = 'agent lease lost'
                    stop_process_tree(process)
                    code = process.wait(timeout=10)
                    break
                try:
                    code = process.wait(timeout=min(HEARTBEAT_SECONDS, remaining)
                                        if remaining is not None else HEARTBEAT_SECONDS)
                    break
                except subprocess.TimeoutExpired:
                    # A heartbeat interval elapsed, not an analysis deadline.
                    continue
            stdout.join(timeout=2); stderr.join(timeout=2)
            if stdout.is_alive() or stderr.is_alive():
                stop_process_tree(process)
                stdout.join(timeout=2); stderr.join(timeout=2)
                error = "agent left output streams open"
        except (OSError, subprocess.SubprocessError) as exc:
            error = type(exc).__name__
        except BaseException:
            if process is not None and process.poll() is None:
                stop_process_tree(process)
                process.wait(timeout=10)
            for reader in (stdout, stderr):
                if reader is not None and reader.ident is not None:
                    reader.join(timeout=2)
            raise
        valid = code == 0 and not timed_out and error is None and self.result_valid(incident_id)
        now = time.time()
        status = "succeeded" if valid else ("failed" if attempts >= self.max_attempts else "retry")
        if not valid and code == 0 and not timed_out and (folder / "deferred.json").is_file():
            try:
                decision = json.loads((folder / "deferred.json").read_text())
                info = json.loads((folder / "metadata.json").read_text())
                if decision.get("source_sha256") == info["source_sha256"] and decision.get("reason"):
                    status = "deferred"
                    error = str(decision["reason"])[:1000]
            except (ValueError, OSError, TypeError):
                error = "invalid deferral record"
        next_at = 0 if status != "retry" else now + min(300, 5 * 2 ** attempts)
        if not valid and error is None:
            error = "timeout" if timed_out else "repair not published" if code == 0 else "agent exit"
        with self.connection() as db:
            changed = db.execute("""UPDATE jobs SET status=?, next_at=?, lease_until=0,
                updated_at=?, exit_code=?, error=? WHERE incident_id=? AND status='running' AND attempts=?""",
                       (status, next_at, now, code, error, incident_id, attempts))
            if changed.rowcount != 1:
                return 'superseded'
        atomic_json(job_folder / "result.json", {"incident_id": incident_id, "status": status,
                                                  "attempts": attempts, "exit_code": code,
                                                  "timed_out": timed_out, "error": error})
        return status

    def run_once(self):
        self.scan()
        claim = self.claim()
        if not claim:
            return None
        return self.run_claimed(*claim)

    def retry(self, incident_id):
        if not IDENTIFIER.fullmatch(incident_id):
            raise ValueError("Invalid incident ID")
        with self.connection() as db:
            row = db.execute("SELECT status FROM jobs WHERE incident_id=?", (incident_id,)).fetchone()
            if not row or row[0] not in ("failed", "deferred"):
                raise ValueError("Only failed or deferred jobs can be retried")
            db.execute("""UPDATE jobs SET status='queued', attempts=0, next_at=0,
                lease_until=0, updated_at=?, error=NULL WHERE incident_id=?""",
                       (time.time(), incident_id))
        return incident_id


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--retry")
    args = parser.parse_args()
    dispatcher = Dispatcher(args.root, args.config)
    if args.retry:
        print(dispatcher.retry(args.retry))
        return
    if args.once:
        print(dispatcher.run_once() or "idle")
        return
    while True:
        dispatcher.run_once()
        time.sleep(5)


if __name__ == "__main__":
    main()
