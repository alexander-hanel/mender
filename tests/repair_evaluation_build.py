import datetime
import json
import sys
import time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from controller.windows_build import build_request


def main():
    root=Path(sys.argv[1]);settings=json.loads(Path(sys.argv[2]).read_text(encoding='utf-8-sig'))
    rows=[]
    for path in sorted((root/'requests').glob('*.json')):
        started=datetime.datetime.now(datetime.timezone.utc).isoformat();timer=time.monotonic()
        output=root/'results'/path.stem/'build';output.mkdir(parents=True,exist_ok=True)
        receipt=build_request(path,output,settings)
        elapsed=round(time.monotonic()-timer,6)
        timing={'sample_id':path.stem,'started_utc':started,'seconds':elapsed,'status':receipt['status']}
        (output/'timing.json').write_text(json.dumps(timing,indent=2))
        rows.append(timing);print(json.dumps(timing),flush=True)
        if receipt['status']!='built':print(receipt.get('diagnostic','')[-1500:],flush=True)
        (root/'results/builds.json').write_text(json.dumps(rows,indent=2))


if __name__=='__main__':main()
