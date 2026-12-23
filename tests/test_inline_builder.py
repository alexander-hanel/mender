"""Compile two incident-specific inline repairs from agent-supplied source."""
import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from controller.mcp import IncidentWork
from controller.pe import inspect_entry
from controller.server import atomic_json


class InlineBuilderTests(unittest.TestCase):
    def test_replacement_logic_changes_compiled_patch(self):
        compiler = (os.environ.get("MENDER_MINGW_X64") or
                    shutil.which("x86_64-w64-mingw32-gcc") or "")
        if not compiler or not Path(compiler).is_file():
            self.skipTest("MinGW x64 compiler is unavailable")
        source = (Path(__file__).resolve().parents[1] / "src" / "division_inline_hook.c").read_text()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            executable = root / "division-inline-demo.exe"
            subprocess.run([compiler, "-O0", "-DSHIM_HOST", "-DINLINE_HOOK_HOST", "-nostdlib",
                            "-Wl,-e,mainCRTStartup", "-Wl,--subsystem,console", "-o", str(executable),
                            str(Path(__file__).resolve().parents[1] / "tests" / "incident_fixture.c"),
                            "-lkernel32"], check=True, capture_output=True)
            entry = inspect_entry(executable, symbol="calculate")
            self.assertEqual(inspect_entry(executable, rva=entry["target_rva"]), entry)
            abi = {"architecture": "intel64", "calling_convention": "win64",
                   "return_type": "i32", "argument_types": ["i32"],
                   "target_module": executable.name, "target_rva": entry["target_rva"],
                   "target_module_sha256": entry["target_module_sha256"],
                   "entry_prefix_hex": entry["entry_prefix_hex"], "variadic": False}
            case = root / "incidents" / "case-inline"
            atomic_json(case / "metadata.json", {"incident_id": "case-inline",
                        "sample_id": "division", "executable": executable.name,
                        "source_sha256": entry["target_module_sha256"]})
            shutil.copyfile(executable, case / "source.exe")
            work = IncidentWork(root, None, "clang-cl", mingw_x64=compiler, build_backend="linux")
            self.assertEqual(work.inspect_target("case-inline", symbol="calculate")["target_rva"],
                             entry["target_rva"])
            (case / "source.exe").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "Exact incident executable"):
                work.inspect_target("case-inline", symbol="calculate")
            shutil.copyfile(executable, case / "source.exe")
            work.record_analysis("case-inline", "zero divisor", "return zero", "fixture only",
                                 shim_source=source, abi=abi)
            first = work.build_shim("case-inline", mode="inline")
            first_path = Path(first["shim_path"])
            self.assertEqual(first_path.read_bytes()[:2], b"MZ")
            self.assertEqual(first["shim_sha256"], hashlib.sha256(first_path.read_bytes()).hexdigest())
            changed = source.replace("if (*active_divisor == 0) return 0;",
                                     "if (*active_divisor == 0) return 5;")
            self.assertNotEqual(changed, source)
            work.record_analysis("case-inline", "zero divisor", "return five", "test variant",
                                 shim_source=changed, abi=abi)
            second = work.build_shim("case-inline", mode="inline")
            self.assertNotEqual(first["shim_sha256"], second["shim_sha256"])
            self.assertEqual(hashlib.sha256(first_path.read_bytes()).hexdigest(), first["shim_sha256"])
            self.assertEqual((first_path.parent / "analysis.json").read_text().count("return zero"), 1)
            listed = work.list_candidates("case-inline", limit=1)
            self.assertEqual(len(listed["rows"]), 1)
            self.assertIsNotNone(listed["next_cursor"])
            self.assertEqual(len(work.list_candidates("case-inline", cursor=listed["next_cursor"])["rows"]), 1)
            candidate = work.get_candidate("case-inline", first["shim_sha256"])
            self.assertEqual(candidate["abi"]["target_rva"], entry["target_rva"])
            self.assertEqual(candidate["validation_count"], 0)
            with self.assertRaisesRegex(ValueError, "architecture"):
                work.build_shim("case-inline", architecture="ia32", mode="inline")
            wrong_signature = source.replace(
                "int MENDER_TARGET_CALL MenderRepair(int value)",
                "long long MENDER_TARGET_CALL MenderRepair(int value)")
            self.assertNotEqual(wrong_signature, source)
            work.record_analysis("case-inline", "zero divisor", "wrong return ABI",
                                 "must fail compilation", shim_source=wrong_signature, abi=abi)
            with self.assertRaisesRegex(ValueError, "Shim build failed"):
                work.build_shim("case-inline", mode="inline")


if __name__ == "__main__":
    unittest.main()
