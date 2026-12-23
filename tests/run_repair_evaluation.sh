#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source "tools/hyperv_common.sh"
evaluation=$(realpath "$1")
work=$(mktemp -d "${TMPDIR:-/tmp}/mender-repair-trials.XXXXXX")
remote=$(basename "$work")
cp tests/repair_evaluation_run_hyperv.ps1 "$work/check.ps1"
"${MENDER_TEST_PYTHON:-python3}" - "$work" "$evaluation" <<'PY'
import os,sys,zipfile
from pathlib import Path
work,run=map(Path,sys.argv[1:]);package=Path('build/crash-corpus-host')
selected=set(filter(None,os.environ.get('MENDER_EVAL_SAMPLES','').split(',')))
known={file.stem for file in (run/'requests').glob('*.json')}
if not selected<=known:raise ValueError('Unknown evaluation sample')
with zipfile.ZipFile(work/'input.zip','w',zipfile.ZIP_DEFLATED) as archive:
 for source,prefix in ((package,'package'),(run/'requests','requests')):
  for file in source.rglob('*'):
   if file.is_file() and (prefix!='requests' or not selected or file.stem in selected):
    archive.write(file,prefix+'/'+file.relative_to(source).as_posix())
 for arch in ('intel64','ia32'):
  archive.write(run/'initial'/arch/'mender-startup.exe','launchers/'+arch+'/mender-startup.exe')
 for name in ('controller/__init__.py','controller/abi.py','controller/windows_build.py','controller/events.py','controller/build_worker.py','controller/inline_runtime.c',
              'tests/repair_evaluation_build.py','tests/repair_evaluation_validate.ps1','tests/repair_semantics_probe.cpp',
              'tests/repair_thread_observer.cpp','tests/entry_identity.c','host/startup.cpp','host/lifecycle.h','host/acceptance.ps1'):
  archive.write(name,name)
PY
mender_lab submit "$work"
mender_lab fetch "$work" results.zip "$work/results.zip"
"${MENDER_TEST_PYTHON:-python3}" - "$work/results.zip" "$evaluation/trials/$remote" <<'PY'
import sys,zipfile
from pathlib import Path
root=Path(sys.argv[2]);root.mkdir(parents=True,exist_ok=False)
with zipfile.ZipFile(sys.argv[1]) as archive:
 for member in archive.infolist():
  name=member.filename.replace('\\','/');relative=Path(name)
  if relative.is_absolute() or '..' in relative.parts or ':' in name:raise ValueError('Unsafe result path')
  path=root/relative
  if name.endswith('/'):path.mkdir(parents=True,exist_ok=True)
  else:path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(archive.read(member))
print('Trial evidence:',root)
PY
cp "$work/input.zip" "$evaluation/trials/$remote/submission.zip"
"${MENDER_TEST_PYTHON:-python3}" - "$evaluation/trials/$remote" <<'PY'
import json,sys,zipfile
from pathlib import Path
root=Path(sys.argv[1])
with zipfile.ZipFile(root/'submission.zip') as archive:
 expected={Path(n).stem for n in archive.namelist() if n.startswith('requests/') and n.endswith('.json')}
builds=json.loads((root/'builds.json').read_text(encoding='utf-8-sig'))
summary=root/'validation-summary.json'
rows=json.loads(summary.read_text(encoding='utf-8-sig')) if summary.exists() else []
if isinstance(rows,dict):rows=[rows]
okay=({r['sample_id'] for r in builds}==expected and all(r['status']=='built' for r in builds)
      and {r['sample_id'] for r in rows}==expected
      and all(r['acceptance_passed'] and r['supplemental_passed'] for r in rows))
raise SystemExit(0 if okay else 1)
PY
