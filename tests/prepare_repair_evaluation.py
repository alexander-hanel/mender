"""Bind newly authored repairs to this run's observed binaries and MCP artifacts."""
import argparse
import datetime
import hashlib
import json
import shutil
from pathlib import Path
from controller.abi import abi_header
from controller.build_worker import support_identity
from controller.policy import assess_source
from controller.server import atomic_json,digest


def main():
    p=argparse.ArgumentParser();p.add_argument('root');args=p.parse_args();root=Path(args.root).resolve()
    package=Path('build/crash-corpus-host').resolve();records=[]
    for contract_path in sorted((package/'contracts').glob('*.json')):
        sample=contract_path.stem;arch,bug=sample.split('-',1)
        contract=json.loads(contract_path.read_text());source=(root/'authored'/(bug+'.c')).read_text()
        evidence=root/'mcp'/(sample+'.json');observed=json.loads(evidence.read_text())
        if observed['source_sha256']!=contract['source_sha256']:raise ValueError('MCP evidence identity differs')
        baseline=json.loads((root/'initial'/arch/'baseline/results.json').read_text())
        if baseline['source_sha256']!=contract['source_sha256'] or not next(b for b in baseline['bugs'] if b['id']==bug)['baseline_confirmed']:
            raise ValueError('Fresh baseline was not confirmed')
        request={'version':1,'architecture':arch,'mode':'inline','source':source,'abi':contract['abi'],
                 'abi_header_sha256':hashlib.sha256(abi_header(contract['abi']).encode()).hexdigest(),
                 'support':support_identity('vendor/minhook-1.3.4','controller/inline_runtime.c')}
        atomic_json(root/'requests'/(sample+'.json'),request)
        row={'sample_id':sample,'architecture':arch,'bug_class':bug,'source_sha256':contract['source_sha256'],
             'repair_source_sha256':hashlib.sha256(source.encode()).hexdigest(),'mcp_evidence_sha256':digest(evidence),
             'decompile_seconds':observed['seconds'],'assessment':assess_source(source,contract['abi']),
             'scope':'operator-requested lab evaluation; no automatic publication'}
        atomic_json(root/'analyses'/(sample+'.json'),row);records.append(row)
    atomic_json(root/'evaluation-plan.json',{'created_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'samples':records})
    print(json.dumps({'prepared':len(records),'run':str(root)}))


if __name__=='__main__':main()
