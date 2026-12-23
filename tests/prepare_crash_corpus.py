"""Export buggy applications and independent acceptance contracts, never patches.

The package can be enrolled in the normal host crash workflow. Preparing it does
not create controller incidents, invoke a model, compile a repair or publish one.
"""
import argparse
import json
import shutil
from pathlib import Path
from controller.abi import validate_abi
from controller.pe import inspect_entry
from controller.policy import contract_for
from controller.server import atomic_json, digest


def prepare(results, output, windows_root):
    results=Path(results).resolve();output=Path(output).resolve()
    if output.exists():raise ValueError('Use a new package directory; existing executions must be preserved')
    output.mkdir(parents=True)
    catalog=json.loads((results/'catalog.json').read_text())
    rows=[];samples={}
    for arch in ('intel64','ia32'):
        executable=results/arch/'mender-crash-corpus.exe'
        baseline=json.loads((results/arch/'baseline/results.json').read_text())
        if digest(executable)!=baseline['source_sha256']:raise ValueError('Corpus executable differs from observed baseline')
        indexed={row['id']:row for row in baseline['bugs']}
        for bug in catalog['bugs']:
            name=arch+'-'+bug['id'];observed=indexed.get(bug['id'])
            if not observed or not observed['baseline_confirmed']:
                rows.append({'sample_id':name,'status':'baseline_not_confirmed'});continue
            appname='mender-corpus-'+name+'.exe'
            entry=inspect_entry(executable,symbol=bug['symbol'])
            abi={**entry,'calling_convention':'win64' if arch=='intel64' else 'cdecl',
                 'return_type':bug['return_type'],'argument_types':bug['argument_types'],
                 'target_module':appname,'variadic':False}
            validate_abi(abi)
            cases=[]
            for case in bug['cases']:
                trials=[row for row in observed['observations'] if row['case']==case['id']]
                if (len(trials)!=2 or any(not row['passed'] for row in trials) or
                        len({row['exit_code'] for row in trials})!=1):
                    raise ValueError('Baseline is incomplete or unstable: '+name+'/'+case['id'])
                expectation={key:value for key,value in case.items() if key!='fault_codes'}
                if case['role']!='regression':expectation['baseline_exit']=trials[0]['exit_code']
                cases.append(expectation)
            contract={'version':1,'source_sha256':baseline['source_sha256'],'abi':abi,
                      'required_behavior':bug['required_behavior'],'cases':cases}
            atomic_json(output/'contracts'/(name+'.json'),contract)
            contract_for(output,name,baseline['source_sha256'])
            appdir=output/'apps'/name;appdir.mkdir(parents=True)
            shutil.copyfile(executable,appdir/appname)
            remote=windows_root.rstrip('/\\')
            trigger=next(case for case in cases if case['role']!='regression')
            samples[name]={'executable':remote+'/apps/'+name+'/'+appname,
                'working_directory':remote+'/apps/'+name,'args':trigger['args'],
                'acceptance_contract':remote+'/contracts/'+name+'.json',
                'dump_dir':remote+'/dumps/'+name,'upload_binary':True,
                'activation_mode':'startup','lifecycle':'finite','max_run_seconds':8}
            rows.append({'sample_id':name,'category':bug['category'],'status':'ready_to_execute',
                         'architecture':arch,'patch_status':'not_generated'})
    atomic_json(output/'samples.json',{'samples':samples})
    atomic_json(output/'catalog.json',{'version':1,'samples':rows,'patches_generated':False})
    return rows


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--results',required=True);parser.add_argument('--output',required=True)
    parser.add_argument('--windows-root',required=True,
                        help='Full destination path for the exported package in the Windows guest')
    args=parser.parse_args();rows=prepare(args.results,args.output,args.windows_root)
    print(json.dumps({'samples':len(rows),'ready':sum(r['status']=='ready_to_execute' for r in rows),
                      'patches_generated':False,'output':str(Path(args.output).resolve())}))


if __name__=='__main__':main()
