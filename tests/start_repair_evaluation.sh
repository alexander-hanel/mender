#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source "tools/hyperv_common.sh"
evaluation=$(realpath -m "$1")
"${MENDER_TEST_PYTHON:-python3}" - "$evaluation" <<'PY'
import datetime,json,sys
from pathlib import Path
root=Path(sys.argv[1]);root.mkdir(parents=True,exist_ok=True)
if (root/'initial').exists():raise ValueError('Use a new run directory; initial evidence already exists')
timing=root/'timing.json'
if not timing.exists():
 timing.write_text(json.dumps({'started_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'events':[]},indent=2))
PY
work=$(mktemp -d "${TMPDIR:-/tmp}/mender-repair-evaluation.XXXXXX")
remote=$(basename "$work")
cp tests/repair_evaluation_hyperv.ps1 "$work/check.ps1"
"${MENDER_TEST_PYTHON:-python3}" - "$work" <<'PY'
import json,sys,zipfile
from pathlib import Path
from tests.crash_corpus import CATALOG
package=Path('build/crash-corpus-host')
with zipfile.ZipFile(Path(sys.argv[1])/'input.zip','w',zipfile.ZIP_DEFLATED) as archive:
 archive.writestr('catalog.json',json.dumps({'version':1,'bugs':CATALOG}))
 for file in package.rglob('*'):
  if file.is_file():archive.write(file,'package/'+file.relative_to(package).as_posix())
 for arch in ('intel64','ia32'):
  archive.write(package/'apps'/(arch+'-allocation')/('mender-corpus-'+arch+'-allocation.exe'),
                'originals/'+arch+'/mender-crash-corpus.exe')
 for name in ('host/startup.cpp','host/lifecycle.h','tests/observe_windows_corpus.py','tests/repair_evaluation_mcp.py'):
  archive.write(name,name)
PY
mender_lab submit "$work"
mender_lab fetch "$work" results.zip "$work/results.zip"
"${MENDER_TEST_PYTHON:-python3}" - "$work/results.zip" "$evaluation/initial" <<'PY'
import sys,zipfile
from pathlib import Path
root=Path(sys.argv[2]);root.mkdir(parents=True,exist_ok=True)
with zipfile.ZipFile(sys.argv[1]) as archive:
 for member in archive.infolist():
  name=member.filename.replace('\\','/');relative=Path(name)
  if relative.is_absolute() or '..' in relative.parts or ':' in name:raise ValueError('Unsafe result path')
  path=root/relative
  if name.endswith('/'):path.mkdir(parents=True,exist_ok=True)
  else:path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(archive.read(member))
print('Initial evidence:',root)
PY
