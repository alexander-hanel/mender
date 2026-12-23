#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source "tools/hyperv_common.sh"
work=$(mktemp -d "${TMPDIR:-/tmp}/mender-windows-build-test.XXXXXX")
remote=$(basename "$work")
cp tests/windows_build_hyperv.ps1 "$work/check.ps1"
"${MENDER_TEST_PYTHON:-python3}" - "$work" <<'PY'
import hashlib,json,sys,zipfile
from pathlib import Path
from controller.abi import abi_header
from controller.build_worker import support_identity
work=Path(sys.argv[1]);abi=json.loads(Path('build/noncooperating-contract.json').read_text())['abi']
source='int MenderPatchPrepare(void){return 1;} int MENDER_TARGET_CALL MenderRepair(int x,int y){if(!y)return 0;if(x==(-2147483647-1)&&y==-1)return 2147483647;return x/y;}'
request={'version':1,'architecture':'intel64','mode':'inline','source':source,'abi':abi,
 'abi_header_sha256':hashlib.sha256(abi_header(abi).encode()).hexdigest(),
 'support':support_identity('vendor/minhook-1.3.4','controller/inline_runtime.c')}
with zipfile.ZipFile(work/'input.zip','w',zipfile.ZIP_DEFLATED) as out:
 out.writestr('request.json',json.dumps(request))
 for name in ('controller/__init__.py','controller/windows_build.py','controller/events.py','controller/build_worker.py','controller/abi.py','controller/inline_runtime.c',
   'host/runner.cpp','host/postmortem.cpp','host/startup.cpp','host/lifecycle.h','host/build_sandbox.h','tools/windows_build_entry.py','tools/provision_windows_builder.ps1',
   'tests/compiler_sandbox_probe.cpp','build/mender-startup.exe','build/noncooperating.exe'):
  out.write(name,name)
 for name in Path('vendor/minhook-1.3.4').rglob('*'):
  if name.is_file():out.write(name,name.as_posix())
PY
mender_lab submit "$work"
mender_lab fetch "$work" build-result.json "$work/"
printf '%s\n' "Test evidence: $work"
