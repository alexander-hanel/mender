#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source "tools/hyperv_common.sh"
work=$(mktemp -d "${TMPDIR:-/tmp}/mender-crash-corpus.XXXXXX")
remote=$(basename "$work")
cp tests/corpus_hyperv.ps1 "$work/check.ps1"
"${MENDER_TEST_PYTHON:-python3}" - "$work" <<'PY'
import json,sys,zipfile
from pathlib import Path
from tests.crash_corpus import CATALOG
with zipfile.ZipFile(Path(sys.argv[1])/'input.zip','w',zipfile.ZIP_DEFLATED) as archive:
 archive.writestr('catalog.json',json.dumps({'version':1,'bugs':CATALOG}))
 for name in ('windows_crash_corpus.cpp','observe_windows_corpus.py','decompile_corpus.py'):
  archive.write('tests/'+name,'tests/'+name)
PY
mender_lab submit "$work"
mender_lab fetch "$work" results.zip "$work/results.zip"
"${MENDER_TEST_PYTHON:-python3}" - "$work" <<'PY'
import json,os,shutil,sys,zipfile
from pathlib import Path
root=Path(sys.argv[1])
with zipfile.ZipFile(root/'results.zip') as archive:
 for member in archive.infolist():
  # Windows Compress-Archive uses backslashes even in ZIP entry names.
  name=member.filename.replace('\\','/')
  relative=Path(name)
  if relative.is_absolute() or '..' in relative.parts or ':' in name:raise ValueError('Invalid result archive path')
  target=root/'results'/relative
  if name.endswith('/'):target.mkdir(parents=True,exist_ok=True)
  else:
   target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(archive.read(member))
summary={'version':1,'architectures':{},'patches_generated':False}
failed=False
for arch in ('intel64','ia32'):
 result=json.loads((root/'results'/arch/'baseline/results.json').read_text())
 confirmed=sum(b['baseline_confirmed'] for b in result['bugs'])
 summary['architectures'][arch]={'confirmed':confirmed,'total':len(result['bugs']),
   'executions':sum(len(b['observations']) for b in result['bugs'])}
 print(arch, 'confirmed',confirmed,'/',len(result['bugs']))
 for bug in result['bugs']:
  if not bug['baseline_confirmed']:
   failed=True
   print('NOT REPRODUCED',arch,bug['id'],[v for v in bug['observations'] if not v['passed']])
(root/'results/summary.json').write_text(json.dumps(summary,indent=2))
destination=Path(os.environ.get('MENDER_CORPUS_OUTPUT',str(Path('build/crash-corpus')/root.name)))
shutil.copytree(root/'results',destination)
print('Corpus evidence:',destination.resolve())
sys.exit(1 if failed else 0)
PY
