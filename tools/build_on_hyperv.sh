#!/usr/bin/env bash
# Source-only transport for the existing dedicated lab worker.
set -euo pipefail
project=$(cd "$(dirname "$0")/.." && pwd)
source "$project/tools/hyperv_common.sh"
request_file="$1"
output_dir="$2"
work=$(mktemp -d "${TMPDIR:-/tmp}/mender-windows-build.XXXXXX")
remote=$(basename "$work")
cp "$project/tools/windows_build_hyperv.ps1" "$work/check.ps1"
python3 - "$request_file" "$work/input.zip" <<'PY'
import sys,zipfile
with zipfile.ZipFile(sys.argv[2],'w',zipfile.ZIP_DEFLATED) as archive:
 archive.write(sys.argv[1],'request.json')
PY
mender_lab submit "$work"
mkdir -p "$output_dir"
mender_lab fetch "$work" result.json "$output_dir/result.json"
if python3 - "$output_dir/result.json" <<'PY'
import json,sys
sys.exit(0 if json.load(open(sys.argv[1],encoding='utf-8-sig'))['status']=='built' else 1)
PY
then
 mender_lab fetch "$work" shim.dll "$output_dir/shim.dll"
fi
