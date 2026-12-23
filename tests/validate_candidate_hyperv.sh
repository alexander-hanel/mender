#!/usr/bin/env bash
set -euo pipefail
project=$(cd "$(dirname "$0")/.." && pwd)
source "$project/tools/hyperv_common.sh"
work=$(mktemp -d "${TMPDIR:-/tmp}/mender-model-test.XXXXXX")
remote=$(basename "$work")
cp "$project/tests/model_validation_hyperv.ps1" "$work/check.ps1"
python3 - "$project" "$work" "$1" "$2" "$3" <<'PY'
import json,sys,zipfile
from pathlib import Path
project,work,root=map(Path,sys.argv[1:4]);incident=sys.argv[4];shim=Path(sys.argv[5])
folder=root/'incidents'/incident
info=json.loads((folder/'metadata.json').read_text())
contract=root/'contracts'/(info['sample_id']+'.json')
abi=json.loads(contract.read_text())['abi']
with zipfile.ZipFile(work/'input.zip','w',zipfile.ZIP_DEFLATED) as archive:
 for name in ('mender-startup.exe','mender-runner.exe'):archive.write(project/'build'/name,name)
 for name in ('agent.ps1','acceptance.ps1','evidence.ps1','lifecycle.ps1','service-job.ps1'):archive.write(project/'host'/name,'host/'+name)
 archive.write(contract,'contract.json');archive.write(folder/'metadata.json','metadata.json')
 archive.write(folder/'source.exe',abi['target_module']);archive.write(shim,'repair.dll')
PY
mender_lab submit "$work"
mender_lab fetch "$work" validation-result.json "$4"
