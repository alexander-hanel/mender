"""Prepare source-withheld Windows incidents, then independently test candidates.

Run as administrator in a disposable VM. The model sees only each incident's
source.exe, crash.dmp and metadata.json. private.json and .map files stay with
the evaluator. No repair bytes or replacement C are supplied by this harness.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from controller.server import atomic_json, digest
from controller.pe import PeImage

PS = str(Path(os.environ['SystemRoot'])/'System32/WindowsPowerShell/v1.0/powershell.exe')


def powershell(script, directory):
    path = directory/'command.ps1';path.write_text("$ErrorActionPreference='Stop'\n"+script, encoding='utf-8-sig')
    result = subprocess.run([PS, '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', str(path)], capture_output=True, timeout=90)
    if result.returncode:raise ValueError((result.stdout+result.stderr).decode(errors='replace'))
    return result.stdout.decode(errors='replace')


def prepare(worker, output):
    started = time.monotonic();output.mkdir(parents=True)
    tool = worker['toolchains']['intel64']
    env = {**os.environ, 'PATH':str(Path(tool['compiler']).parent)+';'+os.environ['SystemRoot']+'\\System32',
           'INCLUDE':';'.join(tool['include']), 'LIB':';'.join(tool['libraries'])}
    settings = {'samples': {}, 'max_dump_mb': 256}
    expectations = {}
    for number, symbol, arguments, cases in [
        (1, 'ReadFirstByte', ['missing.bin'], [('missing.bin','unavailable'),('first.bin','65'),('second.bin','90'),('empty.bin','unavailable')]),
        (2, 'LastByte', ['0'], [('0','unavailable'),('1','65'),('2','90')]),
        (3, 'SettingLength', ['missing'], [('missing','unavailable'),('abc','3'),('xy','2')])]:
        name = f'case-{number}';folder=output/name;folder.mkdir();(folder/'dumps').mkdir()
        binary=folder/(name+'.exe');mapping=folder/'private.map'
        result=subprocess.run([tool['compiler'],'/nologo','/O2','/MT','/Gy','/EHsc',f'/DDISCOVERY_CASE={number}',
            '/Fo'+str(folder/'original.obj'),'/Fe'+str(binary),str(ROOT/'tests/discovery_fixture.cpp'),
            '/link','/OPT:REF','/INCREMENTAL:NO','/MAP:'+str(mapping)],env=env,capture_output=True,timeout=60)
        (folder/'build.log').write_bytes(result.stdout+result.stderr)
        if result.returncode:raise ValueError(result.stdout.decode(errors='replace'))
        matched=re.search(r'\s'+symbol+r'\s+([0-9a-fA-F]{8,16})\s',mapping.read_text())
        if not matched:raise ValueError('Independent function map is missing')
        (folder/'first.bin').write_bytes(b'A');(folder/'second.bin').write_bytes(b'Z');(folder/'empty.bin').write_bytes(b'')
        expectations[name]={'symbol':symbol,'target_address':hex(int(matched[1],16)),
                            'arguments':arguments,'cases':cases,'executable':str(binary),'source_sha256':digest(binary)}
        settings['samples'][name]={'executable':str(binary),'dump_dir':str(folder/'dumps')}
    atomic_json(output/'private.json',expectations)
    atomic_json(output/'host.json',settings)
    try:
        powershell(f"""
. '{ROOT / 'host/postmortem.ps1'}'
$config=Get-Content '{output / 'host.json'}' -Raw|ConvertFrom-Json
Install-MenderPostmortem $config '{output}' '{ROOT / 'build/mender-postmortem.exe'}' '{ROOT / 'build/mender-postmortem-ia32.exe'}'
""",output)
        for name, expected in expectations.items():
            folder=output/name;start=time.monotonic()
            result=subprocess.run([expected['executable'],*expected['arguments']],cwd=folder,capture_output=True,timeout=45)
            if result.returncode == 0:raise ValueError('Original fixture did not crash')
            dumps=list((folder/'dumps').glob('*.mender-*.dmp'))
            if len(dumps)!=1:raise ValueError('Original crash capture is missing or duplicated')
            incident=output/'incidents'/name;incident.mkdir(parents=True)
            (incident/'source.exe').write_bytes(Path(expected['executable']).read_bytes())
            (incident/'crash.dmp').write_bytes(dumps[0].read_bytes())
            atomic_json(incident/'metadata.json',{'incident_id':name,'sample_id':name,'executable':Path(expected['executable']).name,
                'source_sha256':expected['source_sha256'],'dump_sha256':digest(incident/'crash.dmp')})
            expected['baseline_exit']=result.returncode;expected['capture_seconds']=round(time.monotonic()-start,3)
        atomic_json(output/'private.json',expectations)
        atomic_json(output/'preparation.json',{'seconds':round(time.monotonic()-started,3),'cases':len(expectations)})
    finally:
        powershell(f". '{ROOT / 'host/postmortem.ps1'}'\nUninstall-MenderPostmortem '{output}'",output)


def validate(output, candidates):
    expected=json.loads((output/'private.json').read_text());rows=[]
    for name, candidate in json.loads(candidates.read_text()).items():
        start=time.monotonic();spec=expected[name];directory=output/name
        dll=Path(candidate['dll']);abi=candidate['abi']
        if digest(spec['executable']) != spec['source_sha256']:
            raise ValueError('Fixture binary changed after original capture')
        target=int(abi['target_rva'])+PeImage(spec['executable']).image_base
        row={'case':name,'candidate_sha256':digest(dll),'target_matches_private_map':target==int(spec['target_address'],16),
             'inferred_abi':abi,'healthy_baselines':[],'observations':[]}
        # These expectations live with the evaluator. Confirm ordinary inputs
        # on the unmodified program as well as on the repaired process.
        for argument,wanted in spec['cases']:
            if wanted == 'unavailable': continue
            original=subprocess.run([spec['executable'],argument],cwd=directory,capture_output=True,timeout=15)
            text=original.stdout.decode(errors='replace').strip()
            row['healthy_baselines'].append({'argument':argument,'exit_code':original.returncode,
                'actual_stdout':text,'expected_stdout':wanted,'passed':original.returncode==0 and text==wanted})
        for index,(argument,wanted) in enumerate(spec['cases']):
            for repetition in range(2):
                label=f'validation-{index}-{repetition}'
                receipt=directory/(label+'.json');console=directory/(label+'.txt');timeout=directory/(label+'.timeout')
                command=[str(ROOT/'build/mender-runner.exe'),'15000',str(console),str(timeout),str(directory),
                         str(ROOT/'build/mender-startup.exe'),str(receipt),spec['source_sha256'],digest(dll),str(dll),
                         spec['executable'],argument]
                result=subprocess.run(command,capture_output=True,timeout=25)
                status=json.loads(receipt.read_text()) if receipt.is_file() else {}
                capture=json.loads(Path(str(console)+'.capture.json').read_text()) if Path(str(console)+'.capture.json').is_file() else {}
                text=console.read_text(errors='replace').strip() if console.is_file() else ''
                row['observations'].append({'argument':argument,'repetition':repetition,'exit_code':result.returncode,
                    'expected_stdout':wanted,'actual_stdout':text,'detached':status.get('detached'),
                    'passed':result.returncode==0 and text==wanted and status.get('installed') is True and
                             status.get('detached') is True and capture.get('truncated') is False and not timeout.exists()})
        row['passed']=all(item['passed'] for item in row['observations']+row['healthy_baselines'])
        row['seconds']=round(time.monotonic()-start,3);rows.append(row)
        atomic_json(output/'validation.json',rows)
    return rows


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--worker',type=Path);parser.add_argument('--candidates',type=Path)
    args=parser.parse_args()
    if args.candidates:
        result=validate(args.output,args.candidates)
        print(json.dumps(result));raise SystemExit(0 if result and all(r['passed'] for r in result) else 1)
    prepare(json.loads(args.worker.read_text(encoding='utf-8-sig')),args.output)
