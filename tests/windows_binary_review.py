"""Run native boundary regressions inside a disposable Windows VM.

Usage: python -m tests.windows_binary_review --config worker.json --output results
The worker and launchers must be freshly built from this checkout. These are
mechanical hook/ABI checks; generated test replacements are not crash diagnoses.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

if not __package__:
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from controller.abi import abi_header
from controller.build_worker import support_identity
from controller.crash import summarize_dump
from controller.pe import inspect_entry
from controller.policy import validate_suite
from controller.server import atomic_json, digest
from controller.windows_build import build_request


def run(settings, output, selected=None):
    root=Path(__file__).resolve().parents[1]
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=True)
    records=[]
    def check(name, action):
        if selected and name not in selected:return
        start=time.monotonic()
        try:
            action();row={'test':name,'passed':True}
        except Exception as error:
            row={'test':name,'passed':False,'error':str(error)[-2000:]}
        row['seconds']=round(time.monotonic()-start,3);records.append(row)
        atomic_json(output/'results.json',records);print(json.dumps(row),flush=True)

    runner=root/'build/mender-runner.exe'
    for arch in ['intel64','ia32']:
        if selected and not any(name.startswith(arch+'-') for name in selected):continue
        tool=settings['toolchains'][arch]
        env={**os.environ,'PATH':str(Path(tool['compiler']).parent)+';'+os.environ['SystemRoot']+'\\System32',
             'INCLUDE':';'.join(tool['include']),'LIB':';'.join(tool['libraries'])}
        directory=output/arch;directory.mkdir(exist_ok=True)
        def compile_file(path, definitions=(), dll=False, convention='cdecl'):
            command=[tool['compiler'],'/nologo','/O2','/MT','/utf-8',
                     '/Fo'+str(path.with_suffix('.obj')),'/Fe'+str(path),
                     *('/D'+d for d in definitions),str(root/'tests/windows_boundary_fixture.cpp')]
            if dll:command += ['/LD']
            export='Probe'
            if arch=='ia32' and convention!='cdecl':export+='='+({'stdcall':'_Probe@4','fastcall':'@Probe@4'}[convention])
            command+=['/link','/INCREMENTAL:NO','/EXPORT:'+export,'dbghelp.lib']
            result=subprocess.run(command,env=env,capture_output=True,text=True,timeout=60)
            if result.returncode:raise ValueError(result.stdout+result.stderr)

        def candidate(target, convention='cdecl'):
            abi={**inspect_entry(target,symbol='Probe'),'calling_convention':'win64' if arch=='intel64' else convention,
                 'return_type':'i32','argument_types':['i32'],'target_module':target.name,'variadic':False}
            source='int MenderPatchPrepare(void){return 1;} int MENDER_TARGET_CALL MenderRepair(int value){return value+20;}'
            if convention=='thiscall':
                abi['argument_types']=['pointer','i32']
                source='int MenderPatchPrepare(void){return 1;} int MENDER_TARGET_CALL MenderRepair(void *self,int value){return value+*(int*)self;}'
            # Compile fresh source during the test; no candidate DLL is shipped.
            request={'version':1,'architecture':arch,'mode':'inline','abi':abi,
                     'source':source,
                     'abi_header_sha256':hashlib.sha256(abi_header(abi).encode()).hexdigest(),
                     'support':support_identity(Path(settings['minhook_root']),root/'controller/inline_runtime.c')}
            job=directory/('build-'+str(len(list(directory.glob('build-*')))));job.mkdir()
            atomic_json(job/'request.json',request)
            receipt=build_request(job/'request.json',job/'output',settings)
            if receipt['status']!='built':raise ValueError(receipt['diagnostic'])
            return job/'output/shim.dll'

        exe=directory/'測試 App.exe'
        compile_file(exe)
        def execute(args, environment=None):
            result=subprocess.run([str(exe),*map(str,args)],capture_output=True,env=environment,timeout=30)
            if result.returncode:raise ValueError(f'exit={result.returncode}: {result.stdout!r} {result.stderr!r}')
            return result

        def dump_check():
            path=directory/'real.dmp';execute(['dump',path]);result=summarize_dump(path)
            assert result['context']['architecture']==arch,result
            assert result['memory_access']=={'operation':'write','address':'0x20'},result
            atomic_json(directory/'dump-summary.json',result)
        check(arch+'-real-minidump',dump_check)

        def capture_check():
            console=directory/'console.txt';marker=directory/'timeout.txt'
            marker.write_text('stale')
            argv=[str(runner),'10000',str(console),str(marker),str(directory),str(exe)]
            result=subprocess.run(argv+['capture'],capture_output=True,timeout=20)
            assert result.returncode==0,(result.returncode,result.stderr)
            receipt=json.loads(Path(str(console)+'.capture.json').read_text())
            assert receipt['truncated'] and receipt['stdout_bytes']==70000,receipt
            assert not marker.exists()
            result=subprocess.run(argv+['exit124'],capture_output=True,timeout=20)
            assert result.returncode==124 and not marker.exists()
            receipt=json.loads(Path(str(console)+'.capture.json').read_text())
            assert not receipt['truncated'] and receipt['stdout_bytes']==0
        check(arch+'-capture-and-stale-timeout',capture_check)

        def startup_check():
            shim=candidate(exe)
            launcher=root/'build'/('mender-startup.exe' if arch=='intel64' else 'mender-startup-ia32.exe')
            receipt=directory/'startup.json'
            result=subprocess.run([str(launcher),str(receipt),digest(exe),digest(shim),str(shim),str(exe),'startup'],
                                  env={**os.environ,'MENDER_TEST_TLS':'1'},capture_output=True,timeout=40)
            assert result.returncode==0,(result.returncode,result.stdout,result.stderr,receipt.read_text() if receipt.exists() else '')
            assert result.stdout.strip()==b'27',result.stdout
            status=json.loads(receipt.read_text());assert status['installed'] and status['detached'],status
        check(arch+'-unicode-startup-and-TLS-breakpoint',startup_check)

        if arch=='intel64':
            def acceptance_check():
                # Exercise the host/controller receipt protocol. The baseline
                # intentionally returns 4 for the unrepaired Probe result; this
                # is a protocol check, not an autonomous crash-repair evaluation.
                shim=candidate(exe)
                contract={'version':1,'source_sha256':digest(exe),'cases':[
                    {'id':'failure','role':'crash','repetitions':2,'args':['startup'],'baseline_exit':4,'expected_exit':0,'expected_stdout':'27'},
                    {'id':'quiet','role':'regression','repetitions':2,'args':['quiet'],'expected_exit':0,'expected_stdout':'complete'},
                    {'id':'exit124','role':'regression','repetitions':2,'args':['exit124'],'expected_exit':124,'expected_stdout':''}]}
                controller=directory/'controller';contract_path=controller/'contracts/probe.json'
                atomic_json(contract_path,contract)
                config={'root':str(root),'runner':str(runner),'launcher':str(root/'build/mender-startup.exe'),
                        'exe':str(exe),'shim':str(shim),'contract':str(contract_path),'run':str(directory/'acceptance')}
                atomic_json(directory/'acceptance-config.json',config)
                script=directory/'acceptance.ps1'
                script.write_text(r'''param([string]$Config)
$ErrorActionPreference='Stop'
$c=Get-Content $Config -Raw|ConvertFrom-Json
function Get-Sha256([string]$Path){(Get-FileHash $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
function Get-TextSha256([string]$Text){
 $h=[Security.Cryptography.SHA256]::Create()
 try{([BitConverter]::ToString($h.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)))).Replace('-','').ToLowerInvariant()}finally{$h.Dispose()}
}
. "$($c.root)\host\acceptance.ps1"
$configuration=@{validation_host=$true;runner=$c.runner;startup_launcher=$c.launcher}
$app=@{executable=$c.exe;acceptance_contract=$c.contract;max_run_seconds=10}
$patch=@{shim=$c.shim;manifest=@{patch_id=(Get-Sha256 $c.shim)}}
$suite=Invoke-RepairSuite $app $patch $c.run
[IO.File]::WriteAllText(($Config+'.result.json'),($suite|ConvertTo-Json -Depth 12),[Text.UTF8Encoding]::new($false))
if(@($suite.cases|Where-Object {!$_.passed -or !$_.baseline_passed}).Count){throw 'Host acceptance did not pass'}
''',encoding='utf-8')
                powershell=Path(os.environ['SystemRoot'])/'System32/WindowsPowerShell/v1.0/powershell.exe'
                result=subprocess.run([str(powershell),'-NoProfile','-ExecutionPolicy','Bypass','-File',str(script),
                                       '-Config',str(directory/'acceptance-config.json')],capture_output=True,timeout=120)
                if result.returncode:raise ValueError(result.stdout.decode(errors='replace')+result.stderr.decode(errors='replace'))
                suite=json.loads((directory/'acceptance-config.json.result.json').read_text())
                validate_suite(controller,'probe',digest(exe),{'suite':suite})
            check('intel64-host-controller-acceptance',acceptance_check)

        for convention in (['cdecl'] if arch=='intel64' else ['cdecl','stdcall','fastcall']):
            def modules_check(convention=convention):
                mode=[] if convention=='cdecl' else ['PROBE_'+convention.upper()]
                compile_file(exe,mode,convention=convention)
                a=directory/(convention+'-a');b=directory/(convention+'-b')
                a.mkdir(exist_ok=True);b.mkdir(exist_ok=True)
                first=a/'共通 Module.dll';second=b/first.name
                compile_file(first,['PROBE_DLL','PROBE_ADD=1',*mode],True,convention)
                compile_file(second,['PROBE_DLL','PROBE_ADD=2',*mode],True,convention)
                shim=candidate(second,convention)
                execute(['modules',first,second,shim,'9'])
                # Same bytes at two bases are ambiguous, even with an exact hash.
                shutil.copyfile(first,second);shim=candidate(second,convention)
                execute(['modules',first,second,shim,'8'])
            check(arch+'-'+convention+'-duplicate-module-identity',modules_check)
        if arch=='ia32':
            def thiscall_check():
                # Test the generated entry's ECX/stack contract without installing
                # it over the unrelated one-argument Probe fixture.
                execute(['thiscall',candidate(exe,'thiscall')])
            check('ia32-thiscall-generated-entry',thiscall_check)
    return records


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--config',required=True);parser.add_argument('--output',required=True)
    parser.add_argument('--only',action='append',help='Run only the named native check (repeatable)')
    args=parser.parse_args()
    rows=run(json.loads(Path(args.config).read_text(encoding='utf-8-sig')),args.output,args.only)
    raise SystemExit(0 if rows and all(row['passed'] for row in rows) else 1)
