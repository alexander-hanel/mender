"""Bounded MCP interface for an agent working on controller incidents."""
import argparse
import asyncio
import hashlib
import json
import re
import shutil
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

from jsonschema import Draft202012Validator
from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from mender.storage import encode, fits
from .abi import abi_header, validate_abi
from .pe import inspect_entry
from .crash import incident_crash
from .policy import assess_source, load_policy
from .build_worker import compile_source, compile_on_windows, support_identity
from .server import IDENTIFIER, atomic_json, digest, publish
from . import events


class IncidentWork:
    def __init__(self, root, token, compiler, signing_key=None, minhook_root=None,
                 mingw_x64="x86_64-w64-mingw32-gcc", mingw_x86="i686-w64-mingw32-gcc",
                 build_backend="windows", build_config=None):
        self.root = Path(root).resolve()
        self.token = token
        self.compiler = compiler
        self.signing_key = signing_key
        source_support = Path(__file__).resolve().parents[1] / "vendor" / "minhook-1.3.4"
        installed_support = Path(sys.prefix) / "share" / "mender" / "minhook-1.3.4"
        self.minhook_root = Path(minhook_root).resolve() if minhook_root else (
            source_support if source_support.is_dir() else installed_support)
        self.mingw_compilers = {"intel64": mingw_x64, "ia32": mingw_x86}
        if build_backend not in ("windows", "linux"):
            raise ValueError("Unknown build backend")
        self.build_backend = build_backend
        self.build_config = build_config

    def folder(self, incident_id):
        if not IDENTIFIER.fullmatch(incident_id):
            raise ValueError("Invalid incident ID")
        folder = self.root / "incidents" / incident_id
        if not (folder / "metadata.json").is_file():
            raise ValueError("Unknown incident")
        return folder

    def list_incidents(self, cursor=0, limit=10):
        if not 0 <= cursor <= 100000 or not 1 <= limit <= 10:
            raise ValueError("Invalid page")
        files = sorted((self.root / "incidents").glob("*/metadata.json"),
                       key=lambda f: f.stat().st_mtime_ns, reverse=True)
        rows = []
        for file in files[cursor:cursor + limit]:
            item = json.loads(file.read_text(encoding="utf-8"))
            rows.append({"incident_id": item["incident_id"], "sample_id": item["sample_id"],
                         "source_sha256": item["source_sha256"],
                         "dump_stored": (file.parent / "crash.dmp").is_file(),
                         "binary_stored": (file.parent / "source.exe").is_file(),
                         "analysis_recorded": (file.parent / "analysis.json").is_file()})
        next_cursor = cursor + len(rows) if cursor + len(rows) < len(files) else None
        return {"rows": rows, "next_cursor": next_cursor}

    def get_incident(self, incident_id):
        folder = self.folder(incident_id)
        item = json.loads((folder / "metadata.json").read_text(encoding="utf-8"))
        item = {key: item[key] for key in ("incident_id", "sample_id", "source_sha256",
                                         "dump_sha256", "executable", "dump_size", "observed_utc") if key in item}
        for kind, name in (("dump", "crash.dmp"), ("binary", "source.exe"),
                           ("analysis", "analysis.json"), ("investigation", "investigation.json")):
            item[kind + "_path"] = str(folder / name) if (folder / name).is_file() else None
        try:
            item['crash'] = incident_crash(folder)
            stack = item['crash'].get('stack', {})
            if len(stack.get('frames', [])) > 4:
                stack['additional_frames'] = stack.get('additional_frames',0)+len(stack['frames'])-4
                stack['frames'] = stack['frames'][:4]
            item['events_path'] = str(folder/'events.jsonl') if (folder/'events.jsonl').is_file() else None
            item['crash_summary_path'] = str(folder/'crash-summary.json') if (folder/'crash-summary.json').is_file() else None
        except (OSError, ValueError, KeyError, TypeError) as error:
            item['crash'] = {'status': 'invalid', 'error': str(error)[:512]}
        return item

    def get_events(self, incident_id, offset=0, limit=10):
        return events.page(self.folder(incident_id), offset, limit, max_bytes=3000)

    def _investigation(self, incident_id, run_id=''):
        folder = self.folder(incident_id)
        if not isinstance(run_id, str) or run_id and not re.fullmatch(r'[a-f0-9]{32}', run_id):
            raise ValueError('Invalid investigation run ID')
        path = folder/'model-runs'/run_id/'investigation.json' if run_id else folder/'investigation.json'
        if not path.is_file(): raise ValueError('No investigation is stored for this incident')
        if not path.resolve().is_relative_to(folder.resolve()) or path.stat().st_size > 1024*1024:
            raise ValueError('Invalid investigation report')
        report = json.loads(path.read_text())
        info = json.loads((folder/'metadata.json').read_text())
        if (not isinstance(report, dict) or report.get('source_sha256') != info['source_sha256'] or
                report.get('dump_sha256') != info.get('dump_sha256') or
                not isinstance(report.get('run_id'), str) or
                not re.fullmatch(r'[a-f0-9]{32}', report['run_id']) or
                run_id and report['run_id'] != run_id):
            raise ValueError('Investigation identity differs from the incident')
        return folder, path, report

    def get_investigation(self, incident_id, run_id=''):
        folder, path, report = self._investigation(incident_id, run_id)
        proposal = report.get('proposal', {})
        result = {**{key: report.get(key) for key in ('run_id', 'status', 'reason', 'elapsed_seconds',
                    'analysis_seconds', 'source_sha256', 'dump_sha256', 'publication_eligible')},
                'incident_id': incident_id, 'report_path': str(path), 'report_sha256': digest(path),
                'hypothesis': proposal.get('hypothesis', '')[:400], 'confidence': proposal.get('confidence'),
                'abi': proposal.get('abi'), 'build_eligible': proposal.get('build_eligible'),
                'candidate': report.get('candidate'), 'evidence': proposal.get('evidence'),
                'artifact_index_id': 'index' if (folder/'model-runs'/report['run_id']/
                    'discovery/zword/artifacts/index.json').is_file() else None}
        # Rich or unsupported signatures still belong in the report. A summary
        # must remain usable when those details exceed one MCP response.
        for key in ('evidence', 'abi', 'candidate'):
            if fits(result): break
            result.pop(key, None)
            result.setdefault('paged_fields', []).append(key)
        if not fits(result): raise ValueError('Investigation summary exceeds reply budget')
        return result

    def read_investigation_artifact(self, incident_id, artifact_id='report', offset=0, run_id=''):
        folder, _, report = self._investigation(incident_id, run_id)
        run = folder/'model-runs'/report['run_id']
        entry = None
        if artifact_id == 'report':
            path = run/'investigation.json'
        elif artifact_id == 'index':
            path = run/'discovery/zword/artifacts/index.json'
        else:
            if not isinstance(artifact_id, str) or not re.fullmatch(r'evidence-[0-9]{4,}', artifact_id):
                raise ValueError('Invalid investigation artifact ID')
            root = run/'discovery/zword/artifacts'
            index = root/'index.json'
            if not index.resolve().is_relative_to(folder.resolve()) or index.stat().st_size > 1024*1024:
                raise ValueError('Invalid artifact index')
            entry = next((item for item in json.loads(index.read_text()) if item['artifact_id'] == artifact_id), None)
            path = root/(artifact_id+'.json')
            if not entry: raise ValueError('Unknown investigation artifact')
        if not path.resolve().is_relative_to(folder.resolve()) or path.stat().st_size > 1024*1024:
            raise ValueError('Invalid investigation artifact')
        data = path.read_bytes()
        checksum = hashlib.sha256(data).hexdigest()
        if entry and (len(data) != entry['bytes'] or checksum != entry['sha256']):
            raise ValueError('Changed investigation artifact')
        if (type(offset) is not int or not 0 <= offset <= len(data) or
                offset < len(data) and 0x80 <= data[offset] <= 0xbf):
            raise ValueError('Invalid artifact byte offset')
        length = min(4096, len(data)-offset)
        while True:
            text = data[offset:offset+length].decode('utf-8', errors='ignore')
            end = offset + len(text.encode('utf-8'))
            result = {'run_id': report['run_id'], 'artifact_id': artifact_id, 'offset': offset,
                      'next_offset': end if end < len(data) else None, 'total_bytes': len(data),
                      'sha256': checksum, 'text': text}
            if fits(result): return result
            length //= 2
            if not length: raise ValueError('Artifact metadata exceeds reply budget')

    def list_modules(self, incident_id, cursor=0, limit=5):
        folder = self.folder(incident_id)
        if type(cursor) is not int or type(limit) is not int or not 0 <= cursor <= 128 or not 1 <= limit <= 5:
            raise ValueError("Invalid module page")
        info = json.loads((folder / "metadata.json").read_text(encoding="utf-8"))
        modules = info.get("module_artifacts", [])
        rows = [{"name": entry["name"], "sha256": entry["sha256"],
                 "stored": (folder / "modules" / (entry["sha256"] + ".dll")).is_file()}
                for entry in modules[cursor:cursor + limit]]
        return {"incident_id": incident_id, "rows": rows,
                "next_cursor": cursor + len(rows) if cursor + len(rows) < len(modules) else None}

    def inspect_target(self, incident_id, symbol="", rva=None, prefix_length=16, module_sha256=""):
        folder = self.folder(incident_id)
        binary = folder / "source.exe"
        info = json.loads((folder / "metadata.json").read_text(encoding="utf-8"))
        expected_hash = info["source_sha256"]
        module_name = info["executable"]
        if module_sha256:
            if not re.fullmatch(r"[a-f0-9]{64}", module_sha256): raise ValueError("Invalid module hash")
            entry = next((m for m in info.get("module_artifacts", []) if m.get("sha256") == module_sha256), None)
            if not entry: raise ValueError("Module is not part of this incident")
            binary = folder / "modules" / (module_sha256 + ".dll")
            expected_hash, module_name = module_sha256, entry["name"]
        if not binary.is_file() or digest(binary) != expected_hash:
            raise ValueError("Exact incident executable is unavailable")
        if symbol and rva is not None or not symbol and rva is None:
            raise ValueError("Provide one symbol or RVA")
        result = inspect_entry(binary, symbol=symbol or None, rva=rva,
                               prefix_length=prefix_length)
        result["target_module"] = module_name
        return result

    def get_agent_job(self, incident_id):
        self.folder(incident_id)
        database = self.root / "agent-jobs.sqlite"
        if not database.is_file():
            return {"incident_id": incident_id, "status": "not_queued"}
        with closing(sqlite3.connect(database)) as connection:
            row = connection.execute("""SELECT status, attempts, updated_at, exit_code, error
                FROM jobs WHERE incident_id=?""", (incident_id,)).fetchone()
        if not row:
            return {"incident_id": incident_id, "status": "not_queued"}
        return {"incident_id": incident_id, "status": row[0], "attempts": row[1],
                "updated_at": row[2], "exit_code": row[3], "error": row[4]}

    def list_candidates(self, incident_id, cursor=0, limit=10):
        folder = self.folder(incident_id)
        if not 0 <= cursor <= 100000 or not 1 <= limit <= 10:
            raise ValueError("Invalid page")
        files = sorted((folder / "candidates").glob("*/analysis.json"),
                       key=lambda path: path.stat().st_mtime_ns, reverse=True)
        published = folder / "publication.json"
        selected = json.loads(published.read_text())["patch_id"] if published.is_file() else None
        rows = []
        for path in files[cursor:cursor + limit]:
            patch_id = path.parent.name
            if not re.fullmatch(r"[a-f0-9]{64}", patch_id):
                continue
            analysis = json.loads(path.read_text(encoding="utf-8"))
            rows.append({"patch_id": patch_id, "proposed_fix": analysis.get("proposed_fix", "")[:200],
                         "abi": analysis.get("abi"), "published": patch_id == selected})
        next_cursor = cursor + len(files[cursor:cursor + limit]) if cursor + limit < len(files) else None
        return {"incident_id": incident_id, "rows": rows, "next_cursor": next_cursor}

    def get_candidate(self, incident_id, patch_id):
        folder = self.folder(incident_id)
        if not re.fullmatch(r"[a-f0-9]{64}", patch_id):
            raise ValueError("Invalid patch ID")
        candidate = folder / "candidates" / patch_id
        binary = candidate / "shim.dll"
        analysis_file = candidate / "analysis.json"
        if not binary.is_file() or not analysis_file.is_file() or digest(binary) != patch_id:
            raise ValueError("Unknown or changed candidate")
        analysis = json.loads(analysis_file.read_text(encoding="utf-8"))
        receipts = []
        for path in (folder / "validations").glob("*.json"):
            item = json.loads(path.read_text(encoding="utf-8"))
            if item.get("patch_id") == patch_id:
                receipts.append({key: item.get(key) for key in
                                 ("validation_id", "host_id", "healthy", "detached", "exit_code")})
        legacy = folder / "validation.json"
        if legacy.is_file():
            item = json.loads(legacy.read_text(encoding="utf-8"))
            if item.get("patch_id") == patch_id:
                receipts.append({key: item.get(key) for key in
                                 ("validation_id", "host_id", "healthy", "detached", "exit_code")})
        published = folder / "publication.json"
        selected = json.loads(published.read_text())["patch_id"] if published.is_file() else None
        return {"incident_id": incident_id, "patch_id": patch_id,
                "shim_path": str(binary), "source_path": str(candidate / "shim.c"),
                "build_receipt_path": str(candidate / "build-receipt.json") if (candidate / "build-receipt.json").is_file() else None,
                "analysis_path": str(analysis_file), "abi": analysis.get("abi"),
                "hypothesis": analysis.get("hypothesis", ""),
                "proposed_fix": analysis.get("proposed_fix", ""),
                "uncertainty": analysis.get("uncertainty", ""),
                "validation_count": len(receipts), "recent_validations": receipts[-5:],
                "published": selected == patch_id}

    def record_analysis(self, incident_id, hypothesis, proposed_fix, uncertainty,
                        function="", pseudocode_excerpt="", shim_source="", abi=None):
        folder = self.folder(incident_id)
        values = {"hypothesis": hypothesis, "proposed_fix": proposed_fix,
                  "uncertainty": uncertainty, "function": function,
                  "pseudocode_excerpt": pseudocode_excerpt}
        limits = {"hypothesis": 2000, "proposed_fix": 2000, "uncertainty": 1000,
                  "function": 128, "pseudocode_excerpt": 2400}
        if any(not isinstance(v, str) or len(v) > limits[k] for k, v in values.items()) or (
                not hypothesis.strip() or not proposed_fix.strip() or not uncertainty.strip()):
            raise ValueError("Invalid analysis fields")
        if not isinstance(shim_source, str) or len(shim_source) > 32768:
            raise ValueError("Shim source too large")
        if abi is not None:
            validate_abi(abi)
        source = folder / "shim.c"
        if shim_source:
            source.write_text(shim_source, encoding="utf-8")
        item = json.loads((folder / "metadata.json").read_text(encoding="utf-8"))
        record = {**values, "incident_id": incident_id,
                  "source_sha256": item["source_sha256"],
                  "shim_source_sha256": digest(source) if shim_source else None,
                  "abi": abi,
                  "complexity": assess_source(shim_source, abi, load_policy(self.root))}
        atomic_json(folder / "analysis.json", record)
        with events.session(folder):
            events.emit('analysis.recorded', analysis_path=str(folder/'analysis.json'))
            if shim_source:
                events.emit('patch.source.recorded', source_sha256=record['shim_source_sha256'],
                            source_path=str(source), origin='submitted')
        return {"incident_id": incident_id, "analysis_path": str(folder / "analysis.json"),
                "shim_source_path": str(source) if shim_source else None,
                "complexity": record["complexity"]}

    def build_shim(self, incident_id, architecture="intel64", mode="freestanding"):
        folder = self.folder(incident_id)
        with events.session(folder):
            events.emit('patch.compile.started', architecture=architecture, mode=mode,
                        backend=self.build_backend)
            try:
                result = self._build_shim(incident_id, architecture, mode)
            except BaseException as error:
                events.emit('patch.compile.failed', error_type=type(error).__name__)
                raise
            events.emit('patch.compile.completed', patch_id=result['shim_sha256'],
                        shim_path=result['shim_path'], backend=self.build_backend,
                        source_sha256=result.get('shim_source_sha256'))
            return result

    def _build_shim(self, incident_id, architecture="intel64", mode="freestanding"):
        folder = self.folder(incident_id)
        source = folder / "shim.c"
        analysis = folder / "analysis.json"
        if not source.is_file() or not analysis.is_file():
            raise ValueError("Record an analysis and shim source first")
        if digest(source) != json.loads(analysis.read_text())["shim_source_sha256"]:
            raise ValueError("Shim source changed after analysis")
        record = json.loads(analysis.read_text())
        assessment = assess_source(source.read_text(), record.get("abi"), load_policy(self.root))
        if any(reason in assessment["defer_reasons"] for reason in ("complexity_limit", "token_limit")):
            atomic_json(folder / "deferred.json", {"source_sha256": record["source_sha256"],
                        "reason": "repair_complexity", "assessment": assessment})
            raise ValueError("Repair exceeds configured complexity limit")
        if architecture not in ("intel64", "ia32") or mode not in ("freestanding", "standard", "inline"):
            raise ValueError("Invalid build options")
        target = "x86_64" if architecture == "intel64" else "i686"
        output = folder / "shim.dll"
        obj = folder / "shim.obj"
        if mode == "inline":
            contract = json.loads(analysis.read_text(encoding="utf-8")).get("abi")
            if not contract or validate_abi(contract)["architecture"] != architecture:
                raise ValueError("Inline patch ABI must match the build architecture")
            header = folder / "patch_abi.h"
            header.write_text(abi_header(contract), encoding="utf-8")
            wrapper = folder / "patch_source.c"
            wrapper.write_text('#include "patch_abi.h"\n#include "shim.c"\n', encoding="utf-8")
            support = self.minhook_root
            runtime = Path(__file__).resolve().parent / "inline_runtime.c"
            hde = "hde64" if architecture == "intel64" else "hde32"
            members = [support / "include" / "MinHook.h", support / "src" / "buffer.c",
                       support / "src" / "hook.c", support / "src" / "trampoline.c",
                       support / "src" / "hde" / (hde + ".c")]
            if not runtime.is_file() or not all(member.is_file() for member in members):
                raise ValueError("MinHook 1.3.4 source is unavailable; configure --minhook-root")
            command = [self.mingw_compilers[architecture], "-std=c11", "-O2", "-Wall",
                       "-Wextra", "-Werror", "-fno-strict-aliasing", "-D_WIN32_WINNT=0x0601",
                       "-I" + str(support / "include"), "-I" + str(folder),
                       "-shared", "-static-libgcc",
                       "-Wl,--dynamicbase,--nxcompat", "-o", str(output), str(runtime),
                       str(wrapper),
                       *(str(member) for member in members[1:]), "-lkernel32", "-lbcrypt"]
        else:
            command = [self.compiler, f"--target={target}-pc-windows-msvc", "/O2", "/LD",
                       "-fuse-ld=lld", f"/Fo{obj}", str(source), "/link", "/noimplib",
                       f"/out:{output}"]
            if mode == "freestanding":
                command += ["/nodefaultlib", "/noentry"]
        output.unlink(missing_ok=True)
        (folder / "build-receipt.json").unlink(missing_ok=True)
        try:
            if self.build_backend == "windows":
                receipt = compile_on_windows({"version": 1, "architecture": architecture, "mode": mode,
                    "source": source.read_text(encoding="utf-8"), "abi": record.get("abi"),
                    "support": support_identity(support, runtime) if mode == "inline" else None,
                    "abi_header_sha256": digest(header) if mode == "inline" else None}, folder, self.build_config)
                code, diagnostic = 0, receipt.get("diagnostic", "")
            else:
                code, diagnostic = compile_source(command, folder,
                    (support, runtime) if mode == "inline" else ())
        except OSError as error:
            raise ValueError(f"Compiler unavailable: {type(error).__name__}") from None
        if code or not output.is_file():
            raise ValueError("Shim build failed: " + diagnostic)
        patch_id = digest(output)
        candidate = folder / "candidates" / patch_id
        candidate.mkdir(parents=True, exist_ok=True)
        immutable = candidate / "shim.dll"
        if immutable.is_file() and digest(immutable) != patch_id:
            raise ValueError("Saved candidate changed")
        if not immutable.is_file():
            shutil.copyfile(output, immutable)
            shutil.copyfile(source, candidate / "shim.c")
            shutil.copyfile(analysis, candidate / "analysis.json")
            if (folder / "build-receipt.json").is_file():
                shutil.copyfile(folder / "build-receipt.json", candidate / "build-receipt.json")
            if mode == "inline":
                shutil.copyfile(folder / "patch_abi.h", candidate / "patch_abi.h")
                shutil.copyfile(runtime, candidate / "inline_runtime.c")
                shutil.copyfile(wrapper, candidate / "patch_source.c")
        return {"incident_id": incident_id, "shim_path": str(immutable),
                "shim_sha256": patch_id, "diagnostic": diagnostic, "complexity": assessment,
                "shim_source_sha256": record['shim_source_sha256'],
                "build_backend": self.build_backend,
                "build_receipt_path": str(candidate / "build-receipt.json") if (candidate / "build-receipt.json").is_file() else None}

    def record_validation(self, incident_id, result_path):
        if self.signing_key:
            raise ValueError("Production validation must be posted by the enrolled host")
        folder = self.folder(incident_id)
        info = json.loads((folder / "metadata.json").read_text(encoding="utf-8"))
        result = json.loads(Path(result_path).read_text(encoding="utf-8"))
        if (result.get("sample_id") != info["sample_id"] or
                result.get("source_sha256") != info["source_sha256"] or
                result.get("exit_code") != 0 or result.get("healthy") is not True or
                result.get("detached") is not True or
                not re.fullmatch(r"[a-f0-9]{64}", result.get("patch_id", ""))):
            raise ValueError("Validation did not pass for this incident build")
        atomic_json(folder / "validation.json", result)
        return {"incident_id": incident_id, "patch_id": result["patch_id"], "validated": True}

    def publish_patch(self, incident_id, manifest_path, shim_path):
        folder = self.folder(incident_id)
        if not (folder / "analysis.json").is_file():
            raise ValueError("Record an analysis first")
        info = json.loads((folder / "metadata.json").read_text(encoding="utf-8"))
        manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
        if manifest.get("source_sha256") != info["source_sha256"] or manifest.get("sample_id") != info["sample_id"]:
            raise ValueError("Patch does not match incident target")
        patch_id = publish(self.root, self.token, info["sample_id"], manifest_path, shim_path,
                           incident_id, self.signing_key)
        return {"incident_id": incident_id, "patch_id": patch_id, "status": "published"}


def schema(name, description, properties, required):
    return types.Tool(name=name, description=description, inputSchema={
        "type": "object", "properties": properties, "required": required,
        "additionalProperties": False})


async def serve(root, token, compiler, signing_key=None, minhook_root=None,
                mingw_x64="x86_64-w64-mingw32-gcc", mingw_x86="i686-w64-mingw32-gcc",
                build_backend="windows", build_config=None):
    worker = IncidentWork(root, token, compiler, signing_key, minhook_root, mingw_x64, mingw_x86,
                          build_backend, build_config)
    app = Server("mender-controller")
    ident = {"type": "string", "pattern": IDENTIFIER.pattern, "maxLength": 64}
    string = lambda limit: {"type": "string", "maxLength": limit}
    tools = [
        schema("list_incidents", "List bounded incident summaries; raw dumps stay in controller storage.",
               {"cursor": {"type": "integer", "minimum": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": 10}}, []),
        schema("get_incident", "Get incident identity and local paths for dump and binary analysis.",
               {"incident_id": ident}, ["incident_id"]),
        schema("get_events", "Read timestamped lifecycle events without loading the full log. Continue with next_offset.",
               {"incident_id": ident, "offset": {"type": "integer", "minimum": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": 25}}, ["incident_id"]),
        schema("get_investigation", "Get the inferred target/signature, confidence and experimental candidate status.",
               {"incident_id": ident, "run_id": {"type": "string", "pattern": "^[a-f0-9]{32}$"}}, ["incident_id"]),
        schema("read_investigation_artifact", "Page through the investigation report, evidence index, or discovery evidence. "
               "Use run_id to keep pages tied to one run; report is the default artifact; index lists saved tool results.",
               {"incident_id": ident, "artifact_id": {"type": "string", "pattern": "^(report|index|evidence-[0-9]{4,})$"},
                "run_id": {"type": "string", "pattern": "^[a-f0-9]{32}$"},
                "offset": {"type": "integer", "minimum": 0}}, ["incident_id"]),
        schema("list_modules", "Page through dependency DLL evidence available for target inspection.",
               {"incident_id": ident, "cursor": {"type": "integer", "minimum": 0, "maximum": 128},
                "limit": {"type": "integer", "minimum": 1, "maximum": 5}}, ["incident_id"]),
        schema("inspect_target", "Inspect the exact PE build for a target RVA and original entry bytes.",
               {"incident_id": ident, "symbol": string(128),
                "module_sha256": {"type": "string", "pattern": "^[a-f0-9]{64}$"},
                "rva": {"type": "integer", "minimum": 0, "maximum": 4294967295},
                "prefix_length": {"type": "integer", "minimum": 5, "maximum": 32}},
               ["incident_id"]),
        schema("get_agent_job", "Get the persisted model-runner status for one incident.",
               {"incident_id": ident}, ["incident_id"]),
        schema("list_candidates", "List bounded compiled repair candidates for an incident.",
               {"incident_id": ident, "cursor": {"type": "integer", "minimum": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": 10}}, ["incident_id"]),
        schema("get_candidate", "Get one candidate's source path, ABI and validation summary.",
               {"incident_id": ident, "patch_id": {"type": "string", "pattern": "^[a-f0-9]{64}$"}},
               ["incident_id", "patch_id"]),
        schema("record_analysis", "Store the agent's diagnosis, uncertainty and optional C shim source.",
               {"incident_id": ident, "hypothesis": string(2000), "proposed_fix": string(2000),
                "uncertainty": string(1000), "function": string(128),
                "pseudocode_excerpt": string(2400), "shim_source": string(32768),
                "abi": {"type": "object", "properties": {
                    "architecture": {"enum": ["intel64", "ia32"]},
                    "calling_convention": {"enum": ["win64", "cdecl", "stdcall", "fastcall", "thiscall"]},
                    "return_type": {"enum": ["void", "i8", "u8", "i16", "u16", "i32", "u32",
                                             "i64", "u64", "pointer", "float", "double"]},
                    "argument_types": {"type": "array", "items": {"type": "string"}, "maxItems": 16},
                    "target_module": string(128), "target_symbol": string(128),
                    "target_rva": {"type": "integer", "minimum": 0, "maximum": 4294967295},
                    "target_module_sha256": {"type": "string", "pattern": "^[a-f0-9]{64}$"},
                    "entry_prefix_hex": {"type": "string", "pattern": "^(?:[a-f0-9]{2}){5,32}$"},
                    "variadic": {"type": "boolean"}},
                    "required": ["architecture", "calling_convention", "return_type", "argument_types",
                                 "target_module", "target_module_sha256", "entry_prefix_hex",
                                 "variadic"], "additionalProperties": False}},
               ["incident_id", "hypothesis", "proposed_fix", "uncertainty"]),
        schema("build_shim", "Compile incident-specific C source; inline mode links the trampoline engine.",
               {"incident_id": ident, "architecture": {"enum": ["intel64", "ia32"]},
                "mode": {"enum": ["freestanding", "standard", "inline"]}}, ["incident_id"]),
        schema("record_validation", "Record a local lab validation result; production hosts submit their own receipts.",
               {"incident_id": ident, "result_path": string(512)},
               ["incident_id", "result_path"]),
        schema("publish_patch", "Publish a shim after matching diagnosis and host validation.",
               {"incident_id": ident, "manifest_path": string(512), "shim_path": string(512)},
               ["incident_id", "manifest_path", "shim_path"]),
    ]
    validators = {item.name: Draft202012Validator(item.inputSchema) for item in tools}

    @app.list_tools()
    async def list_tools():
        return tools

    @app.call_tool(validate_input=False)
    async def call_tool(name, arguments):
        if name not in validators or not validators[name].is_valid(arguments):
            raise ValueError("Invalid tool or arguments")
        result = await asyncio.to_thread(getattr(worker, name), **arguments)
        if not fits(result):
            raise ValueError("Result exceeds MCP budget")
        return [types.TextContent(type="text", text=encode(result))]

    async with stdio_server() as (read, write):
        await app.run(read, write, app.create_initialization_options())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--token")
    parser.add_argument("--signing-key")
    parser.add_argument("--compiler", default="clang-cl")
    parser.add_argument("--minhook-root")
    parser.add_argument("--mingw-x64", default="x86_64-w64-mingw32-gcc")
    parser.add_argument("--mingw-x86", default="i686-w64-mingw32-gcc")
    parser.add_argument("--build-backend", choices=("windows", "linux"), default="windows")
    parser.add_argument("--build-config")
    args = parser.parse_args()
    if not args.token and not args.signing_key:
        parser.error("Provide --token for the loopback lab or --signing-key for production")
    asyncio.run(serve(args.root, args.token, args.compiler, args.signing_key,
                      args.minhook_root, args.mingw_x64, args.mingw_x86,
                      args.build_backend, args.build_config))


if __name__ == "__main__":
    main()
