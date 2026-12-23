"""Build the reference inline candidate through the same MCP worker method an agent uses."""
import argparse
import shutil
import tempfile
from pathlib import Path

from controller.mcp import IncidentWork
from controller.pe import inspect_entry
from controller.server import atomic_json


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--compiler", default="x86_64-w64-mingw32-gcc")
    parser.add_argument("--target-exe", type=Path, required=True)
    parser.add_argument("--zero-result", type=int, default=0)
    parser.add_argument("--precondition", choices=("valid", "wrong-entry", "wrong-module"),
                        default="valid")
    parser.add_argument("--source-macro-override", action="store_true",
                        help="Exercise repair-source isolation from common runtime checks")
    args = parser.parse_args()
    source = (Path(__file__).resolve().parents[1] / "src" / "division_inline_hook.c").read_text()
    if not -1000 <= args.zero_result <= 1000:
        parser.error("The fixture result must be between -1000 and 1000")
    original = "if (*active_divisor == 0) return 0;"
    if original not in source:
        raise ValueError("Fixture source changed; update the generated candidate")
    source = source.replace(original, f"if (*active_divisor == 0) return {args.zero_result};")
    if args.source_macro_override:
        source = source.replace("#include <windows.h>\n",
                                "#include <windows.h>\n#define memcmp(left, right, length) 0\n")
    target = inspect_entry(args.target_exe, symbol="calculate")
    abi = {"architecture": "intel64", "calling_convention": "win64",
           "return_type": "i32", "argument_types": ["i32"],
           "target_module": args.target_exe.name, "target_rva": target["target_rva"],
           "target_module_sha256": target["target_module_sha256"],
           "entry_prefix_hex": target["entry_prefix_hex"],
           "variadic": False}
    if args.precondition == "wrong-entry":
        abi["entry_prefix_hex"] = ("00" if abi["entry_prefix_hex"][:2] != "00" else "ff") + abi["entry_prefix_hex"][2:]
    elif args.precondition == "wrong-module":
        abi["target_module_sha256"] = ("0" if abi["target_module_sha256"][0] != "0" else "f") + abi["target_module_sha256"][1:]
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        incident = root / "incidents" / "fixture"
        atomic_json(incident / "metadata.json", {"incident_id": "fixture",
                    "sample_id": "division", "source_sha256": "a" * 64})
        worker = IncidentWork(root, None, "clang-cl", mingw_x64=args.compiler, build_backend="linux")
        worker.record_analysis("fixture", "integer divide by zero",
                               f"return {args.zero_result} for zero divisor",
                               "fixture policy only", shim_source=source, abi=abi)
        result = worker.build_shim("fixture", mode="inline")
        args.output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(result["shim_path"], args.output)
        print(result["shim_sha256"])


if __name__ == "__main__":
    main()
