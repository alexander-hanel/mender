"""Run in a disposable Windows VM as administrator. Exercises real AeDebug/WER.

The suite installs into its output directory, restores registry state in finally,
and records elapsed time and WER events. Capture tests generate no repair patch.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import winreg

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from controller.crash import summarize_dump

ROOT = Path(__file__).resolve().parents[1]
POWERSHELL = str(Path(os.environ['SystemRoot']) / 'System32/WindowsPowerShell/v1.0/powershell.exe')


def run(worker, output):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    rows = []

    def check(name, action):
        start = time.monotonic()
        try:
            action()
            row = {'test': name, 'passed': True}
        except Exception as error:
            row = {'test': name, 'passed': False, 'error': str(error)[-6000:]}
        row['seconds'] = round(time.monotonic() - start, 3)
        rows.append(row)
        (output / 'results.json').write_text(json.dumps(rows, indent=2))
        print(json.dumps(row), flush=True)

    def ps(text, timeout=90):
        script = output / 'command.ps1'
        script.write_text("$ErrorActionPreference='Stop'\n" + text, encoding='utf-8-sig')
        result = subprocess.run([POWERSHELL, '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', str(script)],
                                capture_output=True, timeout=timeout)
        if result.returncode:
            raise RuntimeError(result.stdout.decode(errors='replace') + result.stderr.decode(errors='replace'))
        return result.stdout.decode(errors='replace')

    fixtures = {}
    for arch in ['intel64', 'ia32']:
        tool = worker['toolchains'][arch]
        env = {**os.environ, 'PATH': str(Path(tool['compiler']).parent) + ';' + os.environ['SystemRoot'] + '\\System32',
               'INCLUDE': ';'.join(tool['include']), 'LIB': ';'.join(tool['libraries'])}
        directory = output / arch
        directory.mkdir(exist_ok=True)
        fixture = directory / ('mender-crash-' + arch + '.exe')
        capture = ROOT / 'build' / ('mender-postmortem.exe' if arch == 'intel64' else 'mender-postmortem-ia32.exe')
        for source, target in [(ROOT / 'host/postmortem.cpp', capture), (ROOT / 'tests/postmortem_fixture.cpp', fixture)]:
            result = subprocess.run([tool['compiler'], '/nologo', '/std:c++17', '/EHsc', '/O2', '/MT',
                                     '/Fo' + str(target.with_suffix('.obj')), '/Fe' + str(target), str(source),
                                     '/link', 'dbghelp.lib'], env=env, capture_output=True, timeout=60)
            (directory / (target.stem + '-build.log')).write_bytes(result.stdout + result.stderr)
            if result.returncode:
                raise RuntimeError(result.stdout.decode(errors='replace') + result.stderr.decode(errors='replace'))
        fixtures[arch] = (fixture, capture)

    def capture_case(arch, mode, expected_stage, max_mb=256, enrolled=True, other_arch=False):
        fixture, capture = fixtures[arch]
        if other_arch:
            capture = fixtures['ia32' if arch == 'intel64' else 'intel64'][1]
        directory = output / arch / mode
        directory.mkdir(exist_ok=True)
        config = directory / 'capture.ini'
        config.write_text('[capture]\ntargets=' + ('1' if enrolled else '0') +
                          f'\ntimeout_seconds=15\nmax_dump_mb={max_mb}\n[target0]\nimage={fixture}\ndump_dir={directory}\n',
                          encoding='utf-16')
        result = subprocess.run([str(fixture), 'handoff', str(capture), str(config), mode],
                                capture_output=True, timeout=50)
        assert result.returncode == 0, (result.returncode, result.stdout, result.stderr)
        handoff = json.loads(result.stdout)
        (directory / 'handoff.json').write_text(json.dumps(handoff, indent=2))
        assert handoff['event_signaled'] is False and handoff['still_debugged'] is False and handoff['child_finished'], handoff
        receipts = list(directory.glob('*.capture.json'))
        if not enrolled:
            assert not receipts and not list(directory.glob('*.dmp'))
            return
        assert len(receipts) == 1, receipts
        receipt = json.loads(receipts[0].read_text())
        assert receipt['stage'] == expected_stage, receipt
        assert receipt['wer_event_signaled'] is False, receipt
        if expected_stage == 'returned_to_wer':
            assert handoff['child_exit'] == 0 and receipt['attached'] and receipt['detached'] and receipt['dump_written'], receipt
            dumps = list(directory.glob('*.dmp'))
            assert len(dumps) == 1
            summary = summarize_dump(dumps[0])
            (directory / 'dump-summary.json').write_text(json.dumps(summary, indent=2))
            assert summary['context']['architecture'] == arch, summary
            assert summary['memory_access'] == {'operation': 'write', 'address': '0x20'}, summary
            assert receipt['exception_code'] == 0xc0000005, receipt
        else:
            assert handoff['child_exit'] != 0 and not receipt['dump_written'], receipt
            assert not list(directory.glob('*.dmp')) and not list(directory.glob('*.partial'))

    for arch in fixtures:
        check(arch + '-capture-original-exception-and-detach', lambda arch=arch: capture_case(arch, 'valid', 'returned_to_wer'))
        check(arch + '-invalid-context-handoff', lambda arch=arch: capture_case(arch, 'invalid', 'exception_context'))
        check(arch + '-dump-cap-handoff', lambda arch=arch: capture_case(arch, 'large', 'write_dump', max_mb=1))
        check(arch + '-unenrolled-handoff', lambda arch=arch: capture_case(arch, 'unenrolled', '', enrolled=False))

    def registry_conflict():
        # Supply a real, inert debugger value and ensure registration refuses it.
        text = ps(f"""
. '{ROOT / 'host/postmortem.ps1'}'
$before=Get-MenderAeDebugState Registry64
try {{
 $occupied=Get-MenderAeDebugState Registry64
 $occupied.values.Debugger=@{{present=$true;kind='String';data='C:\\ExistingDebugger.exe %ld'}}
 Set-MenderAeDebugState $occupied
 $refused=$false
 try {{Install-MenderPostmortem ([pscustomobject]@{{}}) '{output / 'conflict'}' '{fixtures['intel64'][1]}' '{fixtures['ia32'][1]}'}}
 catch {{if($_.Exception.Message -notlike '*already has a debugger*'){{throw}};$refused=$true}}
 if(!$refused -or !(Test-MenderAeDebugValues (Get-MenderAeDebugState Registry64) $occupied)){{throw 'Existing debugger was changed'}}
}} finally {{Set-MenderAeDebugState $before}}
""")
    check('existing-debugger-preserved', registry_conflict)

    # Exercise the packaged installer, then allow Windows itself to invoke the
    # registered x64 and x86 frontends. This also observes LocalDumps behavior.
    state = output / 'installed'
    package = output / 'package'
    config = output / 'host.json'
    samples = {}
    for arch, (fixture, _) in fixtures.items():
        samples[arch] = {'executable': str(fixture), 'dump_dir': str(output / arch / 'wer'), 'upload_binary': True}
    config.write_text(json.dumps({'state_dir': str(state), 'max_dump_mb': 256,
                                  'controller': {'url': 'http://127.0.0.1:1', 'token': 'test-only'},
                                  'samples': samples}))
    registry_before = ps(f". '{ROOT / 'host/postmortem.ps1'}'\n@(Get-MenderAeDebugState Registry64;Get-MenderAeDebugState Registry32)|ConvertTo-Json -Depth 10")
    (output / 'aedebug-before.json').write_text(registry_before)
    wer_path = r'SOFTWARE\Microsoft\Windows\Windows Error Reporting'
    with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, wer_path) as key:
        try:
            old_ui = winreg.QueryValueEx(key, 'DontShowUI')
        except FileNotFoundError:
            old_ui = None
        winreg.SetValueEx(key, 'DontShowUI', 0, winreg.REG_DWORD, 1)
    installed = False
    try:
        def installation():
            nonlocal installed
            ps(f"""
& '{ROOT / 'host/package.ps1'}' -Runner '{ROOT / 'build/mender-runner.exe'}' -StartupLauncher '{ROOT / 'build/mender-startup.exe'}' -PostmortemX64 '{fixtures['intel64'][1]}' -PostmortemX86 '{fixtures['ia32'][1]}' -Output '{output / 'package.zip'}'
Expand-Archive '{output / 'package.zip'}' '{package}'
& '{package / 'install.ps1'}' -Config '{config}' -Destination '{state}' -EnablePostmortem
Stop-ScheduledTask -TaskName MenderCollector
""")
            installed = True
            # Installed callback config must not expose controller credentials.
            assert 'test-only' not in (state / 'postmortem/capture.ini').read_text(encoding='utf-16')
        check('package-and-install', installation)
        if installed:
            for arch, (fixture, _) in fixtures.items():
                def real_crash(arch=arch, fixture=fixture):
                    started = time.time()
                    process = subprocess.Popen([str(fixture), 'crash'])
                    try:
                        code = process.wait(timeout=60)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
                        raise AssertionError('WER did not release the crashed process within 60 seconds')
                    assert code != 0
                    directory = Path(samples[arch]['dump_dir'])
                    receipts = list(directory.glob('*.capture.json'))
                    assert len(receipts) == 1, receipts
                    receipt = json.loads(receipts[0].read_text())
                    assert receipt['stage'] == 'returned_to_wer' and receipt['detached'], receipt
                    summary = summarize_dump(next(directory.glob('*.mender-*.dmp')))
                    assert summary['context']['architecture'] == arch, summary
                    assert summary['memory_access'] == {'operation': 'write', 'address': '0x20'}, summary
                    # Event 1001 is evidence that WER continued after capture.
                    events = ''
                    for attempt in range(10):
                        events = ps(f"""$events=@(Get-WinEvent -FilterHashtable @{{LogName='Application';ProviderName='Windows Error Reporting';Id=1001;StartTime=[DateTimeOffset]::FromUnixTimeSeconds({int(started)-1}).LocalDateTime}} -ErrorAction SilentlyContinue|Where-Object {{$_.Message -like '*{fixture.name}*'}})
if($events.Count){{$events|Select-Object TimeCreated,Id,Message|ConvertTo-Json -Depth 5}}
""")
                        if events.strip():
                            break
                        time.sleep(1)
                    (directory / 'wer-events.json').write_text(events)
                    assert events.strip(), 'Capture finished but no subsequent WER Event 1001 was observed'
                    observation = {'exit_code': code, 'seconds': round(time.time()-started, 3),
                                   'localdumps_files': [p.name for p in directory.glob('*.dmp') if '.mender-' not in p.name],
                                   'mender_dump': True, 'wer_event_1001': True}
                    (directory / 'observation.json').write_text(json.dumps(observation, indent=2))
                check(arch + '-actual-aedebug-and-wer-reporting', real_crash)

            def collector():
                time.sleep(5.1)  # Production collector waits for stable dump files.
                ps(f"& '{state / 'agent.ps1'}' -Config '{state / 'host.json'}' -Action scan", timeout=90)
                metadata = [json.loads(p.read_text(encoding='utf-8-sig')) for p in (state/'queue').glob('*/metadata.json')]
                assert len(metadata) == 2, metadata
                assert all(item['capture']['capture_source'] == 'aedebug' for item in metadata), metadata
            check('collector-queues-capture-provenance', collector)
            def upgrade():
                settings=json.loads(config.read_text());settings['max_dump_mb']=128
                config.write_text(json.dumps(settings))
                ps(f"& '{package / 'install.ps1'}' -Config '{config}' -Destination '{state}' -Upgrade\nStop-ScheduledTask -TaskName MenderCollector")
                assert json.loads((state / 'host.json').read_text(encoding='utf-8-sig'))['postmortem_capture']
                assert 'max_dump_mb=128' in (state / 'postmortem/capture.ini').read_text(encoding='utf-16')
                assert len(list((state / 'queue').glob('*/metadata.json'))) == 2
            check('upgrade-preserves-registration-and-incidents', upgrade)

            def uninstall_conflict():
                ps(f"""
. '{ROOT / 'host/postmortem.ps1'}'
$before=Get-MenderAeDebugState Registry64
try {{
 $changed=Get-MenderAeDebugState Registry64
 $changed.values.Debugger=@{{present=$true;kind='String';data='C:\\LaterDebugger.exe %ld'}}
 Set-MenderAeDebugState $changed
 $refused=$false
 try {{Uninstall-MenderPostmortem '{state}'}}
 catch {{if($_.Exception.Message -notlike '*changed since Mender registration*'){{throw}};$refused=$true}}
 if(!$refused -or !(Test-MenderAeDebugValues (Get-MenderAeDebugState Registry64) $changed)){{throw 'Uninstall overwrote a later debugger'}}
}} finally {{Set-MenderAeDebugState $before}}
""")
            check('uninstall-preserves-later-debugger', uninstall_conflict)
            def partial_registration():
                ps(f"""
. '{ROOT / 'host/postmortem.ps1'}'
$saved=Get-Content '{state / 'postmortem/registration-backup.json'}' -Raw|ConvertFrom-Json
$entry=@($saved.entries|Where-Object {{$_.before.view -eq 'Registry64'}})[0]
$partial=Get-MenderAeDebugState Registry64
$partial.values.Auto=$entry.before.values.Auto
Set-MenderAeDebugState $partial
if(!(Test-MenderAeDebugOwned (Get-MenderAeDebugState Registry64) $entry)){{throw 'Partial registration is not recoverable'}}
""")
            check('interrupted-registration-is-recoverable', partial_registration)
    finally:
        if (state / 'install-backup.json').exists():
            check('uninstall-and-restore', lambda: ps(f"& '{package / 'install.ps1'}' -Config '{config}' -Destination '{state}' -Uninstall"))
        with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, wer_path) as key:
            if old_ui is None:
                winreg.DeleteValue(key, 'DontShowUI')
            else:
                winreg.SetValueEx(key, 'DontShowUI', 0, old_ui[1], old_ui[0])
        def verify_restored():
            after = ps(f". '{ROOT / 'host/postmortem.ps1'}'\n@(Get-MenderAeDebugState Registry64;Get-MenderAeDebugState Registry32)|ConvertTo-Json -Depth 10")
            (output / 'aedebug-after.json').write_text(after)
            assert json.loads(registry_before) == json.loads(after), (registry_before, after)
        check('registry-exactly-restored', verify_restored)
    return rows


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', required=True)
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    results = run(json.loads(Path(args.config).read_text(encoding='utf-8-sig')), args.output)
    raise SystemExit(0 if results and all(row['passed'] for row in results) else 1)
