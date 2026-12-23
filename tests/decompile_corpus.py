"""Bounded binary-only evidence, including explicit gaps and helper functions."""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path


def main():
    parser=argparse.ArgumentParser()
    for name in ('zword','exe','catalog','output'): parser.add_argument('--'+name,required=True)
    args=parser.parse_args();root=Path(args.output);root.mkdir(parents=True,exist_ok=True)
    identity=hashlib.sha256(Path(args.exe).read_bytes()).hexdigest()
    for bug in json.loads(Path(args.catalog).read_text())['bugs']:
        entries=[]
        for function in bug['evidence_functions']:
            try:
                completed=subprocess.run([args.zword,'decompile',args.exe,function,'--max-bytes','5000','--offset','0'],
                    capture_output=True,timeout=45)
                raw=completed.stdout.decode('utf-8',errors='replace')
                entry=json.loads(raw) if len(raw.encode())<=8000 else {'status':'evidence_too_large'}
                if completed.returncode:entry={'status':'decompiler_failed','exit_code':completed.returncode}
            except (OSError,ValueError,subprocess.TimeoutExpired) as error:
                entry={'status':'unavailable','reason':type(error).__name__}
            entries.append({'function':function,'result':entry})
        evidence={'source_sha256':identity,'decompiler':entries,
                  'abi_note':'Use the independently supplied ABI. Decompiled types and prototypes may be incomplete.'}
        # Preserve the full bounded artifacts for an agent to page later; model input remains small.
        (root/(bug['id']+'-full.json')).write_text(json.dumps(evidence,indent=2))
        for entry in entries:
            value=entry['result']
            entry['result']={key:value[key] for key in ('status','analysis_status','pseudocode','next_offset','complete_text','reason') if key in value}
        encoded=json.dumps(evidence)
        if len(encoded.encode())>12000:
            for entry in entries:
                if 'pseudocode' in entry['result']:
                    entry['result']['pseudocode']=entry['result']['pseudocode'][:3500]
                    entry['result']['evidence_truncated']=True
        (root/(bug['id']+'.json')).write_text(json.dumps(evidence),encoding='utf-8')
        print(json.dumps({'id':bug['id'],'evidence_status':[e['result'].get('analysis_status',e['result'].get('status')) for e in entries]}),flush=True)


if __name__=='__main__':main()
