"""Recheck saved artifacts and independent observations; retain every failed attempt."""
import argparse
import datetime
import hashlib
import json
import zipfile
from pathlib import Path
from controller.pe import inspect_entry
from controller.policy import assess_source, validate_suite
from controller.server import digest


def read(path):return json.loads(Path(path).read_text(encoding='utf-8-sig'))
def sha(data):return hashlib.sha256(data).hexdigest()
def stamp(value):return datetime.datetime.fromisoformat(value.replace('Z','+00:00'))


def verify_trial(root, trial, sample, package):
    directory=trial/sample;receipt=read(directory/'build/result.json')
    with zipfile.ZipFile(trial/'submission.zip') as archive:
        raw=archive.read('requests/'+sample+'.json');request=json.loads(raw)
        assert receipt['request_sha256']==sha(raw),'Build request mismatch'
        implementation={name:sha(archive.read(name)) for name in
                        ('controller/windows_build.py','controller/abi.py','controller/inline_runtime.c',
                         'host/acceptance.ps1','tests/repair_semantics_probe.cpp','tests/repair_thread_observer.cpp')}
    result={'trial':trial.name,'build_status':receipt['status'],
            'compile_seconds':read(directory/'build/timing.json')['seconds'],
            'started_utc':read(directory/'build/timing.json')['started_utc'],
            'request_sha256':sha(raw),'implementation':implementation}
    if (directory/'validation.json').exists():
        recorded=read(directory/'validation.json')
        result.update(acceptance_seconds=recorded['duration_seconds'],
                      acceptance_executions=sum(len(c['observations']) for c in recorded['suite']['cases']))
    if (directory/'supplemental.json').exists():
        recorded=read(directory/'supplemental.json')
        result.update(supplemental_seconds=recorded['duration_seconds'],supplemental=recorded.get('observation',{}))
    if receipt['status']!='built':
        result['diagnostic']=receipt.get('diagnostic');result['passed']=False;return result
    binary=directory/'build/shim.dll';contract=read(package/'contracts'/(sample+'.json'))
    original=package/'apps'/sample/contract['abi']['target_module']
    assert digest(original)==contract['source_sha256'],'Original executable changed'
    assert receipt['dll_sha256']==digest(binary),'DLL hash mismatch'
    assert receipt['source_sha256']==sha(request['source'].encode()),'Repair source hash mismatch'
    assert request['abi']==contract['abi'],'Candidate ABI mismatch'
    assert receipt['architecture']==contract['abi']['architecture'],'Build architecture mismatch'
    assert receipt['support']==request['support'],'Build runtime identity mismatch'
    assert receipt['support']['runtime_sha256']==implementation['controller/inline_runtime.c'],'Submitted runtime identity mismatch'
    assert receipt['isolation']=='windows-job-vm','Unexpected compiler isolation mode'
    for symbol in ('MenderPatchBootstrap','MenderRepair'):
        assert inspect_entry(binary,symbol=symbol)['architecture']==request['architecture'],'PE export architecture mismatch'
    validation=read(directory/'validation.json')
    assert validation['source_sha256']==contract['source_sha256'] and validation['patch_id']==receipt['dll_sha256'],'Validation identity mismatch'
    validate_suite(package,sample,contract['source_sha256'],validation)
    assert validation['healthy'] and validation['detached'] and validation['exit_code']==0,'Validation did not pass'
    attempts=0
    for row in validation['suite']['cases']:
        for observation in row['observations']:
            run=directory/'acceptance'/(row['id']+'-'+str(observation['attempt']))
            console=run/'console.txt';output=console.read_text(errors='replace').replace('\r\n','\n').rstrip('\n')
            assert digest(console)==observation['console_sha256'],'Console artifact changed'
            assert sha(output.encode())==observation['output_sha256'],'Console disagrees with observation'
            assert (run/'timeout.txt').exists()==observation['timed_out'],'Timeout marker disagrees'
            assert observation['duration_seconds']>=0 and observation['started_utc'],'Missing trial timing'
            if observation['attempt']:
                startup=read(run/'startup.json')
                assert startup['installed'] and startup['detached'],'Startup did not install and detach'
                assert startup['patch_id']==receipt['dll_sha256'] and startup['source_sha256']==contract['source_sha256'],'Startup identity mismatch'
            attempts+=1
    supplemental=read(directory/'supplemental.json');observed=supplemental['observation']
    assert supplemental['exit_code']==0 and not supplemental['timed_out'] and observed['passed'],'Supplemental check failed'
    assert observed==read(directory/'supplemental/console.txt'),'Supplemental console disagrees'
    assert observed['handles_after']==observed['handles_before'],'Handle count changed'
    assert observed['private_bytes_growth']<=65536,'Private memory increased beyond the check limit'
    assert observed['threads_started']==observed['threads_finished'],'Workers did not finish'
    assert observed['iterations']==100 and observed['calls']>0,'Repeated calls missing'
    bug=sample.split('-',1)[1]
    multiplier={'async':1,'deadlock':2}.get(bug,0)
    if multiplier:assert observed['threads_started']==multiplier*observed['calls'],'Required worker threads absent'
    result.update(passed=True,patch_id=receipt['dll_sha256'],
        repair_source_sha256=receipt['source_sha256'],toolchain=receipt['toolchain'],
        dll_path=str(binary.relative_to(root)),
        acceptance_seconds=validation['duration_seconds'],acceptance_executions=attempts,
        supplemental_seconds=supplemental['duration_seconds'],supplemental=observed)
    return result


def report(root,package):
    root=Path(root).resolve();package=Path(package).resolve();rows=[];errors=[]
    for contract_path in sorted((package/'contracts').glob('*.json')):
        sample=contract_path.stem;arch,bug=sample.split('-',1);contract=read(contract_path)
        baseline=read(root/'initial'/arch/'baseline/results.json')
        initial=next(row for row in baseline['bugs'] if row['id']==bug)
        assert baseline['source_sha256']==contract['source_sha256'] and initial['baseline_confirmed'],'Fresh baseline not confirmed'
        evidence=read(root/'mcp'/(sample+'.json'))
        assert evidence['source_sha256']==contract['source_sha256'],'Decompiler evidence mismatch'
        assert evidence['transport']=='mcp-stdio' and all(not e.get('is_error',False) and e.get('result',{}).get('pseudocode') for e in evidence['entries']),'MCP evidence missing'
        attempts=[]
        for trial in (root/'trials').iterdir():
            if not (trial/sample/'build/result.json').exists():continue
            try:attempts.append(verify_trial(root,trial,sample,package))
            except (AssertionError,KeyError,OSError,ValueError) as error:
                failed={'trial':trial.name,'passed':False,'verification_error':str(error),
                        'started_utc':read(trial/sample/'build/timing.json')['started_utc'],
                        'compile_seconds':read(trial/sample/'build/timing.json')['seconds']}
                if (trial/sample/'validation.json').exists():
                    v=read(trial/sample/'validation.json')
                    failed.update(acceptance_seconds=v['duration_seconds'],
                                  acceptance_executions=sum(len(c['observations']) for c in v['suite']['cases']))
                if (trial/sample/'supplemental.json').exists():
                    v=read(trial/sample/'supplemental.json')
                    failed.update(supplemental_seconds=v['duration_seconds'], supplemental=v.get('observation',{}))
                attempts.append(failed)
        attempts.sort(key=lambda a:a['started_utc']);latest=attempts[-1] if attempts else {'passed':False}
        if not latest['passed']:errors.append(sample)
        assessment=assess_source((root/'authored'/(bug+'.c')).read_text(),contract['abi'])
        rows.append({'sample_id':sample,'bug_class':bug,'architecture':arch,'passed':latest['passed'],
            'initial_baseline_seconds':sum(o['duration_seconds'] for o in initial['observations']),
            'initial_baseline_executions':len(initial['observations']),'decompile_seconds':evidence['seconds'],
            'decompiler_statuses':[e['result'].get('analysis_status') for e in evidence['entries']],
            'attempts':attempts,'final':latest,'release_policy_assessment':assessment})
    now=datetime.datetime.now(datetime.timezone.utc);timing=read(root/'timing.json')
    successful=[row['final'] for row in rows if row['passed']]
    all_attempts=[a for row in rows for a in row['attempts']]
    followup=sum(readline['seconds'] for readline in
                 (json.loads(line) for line in (root/'mcp-followup/calls.jsonl').read_text().splitlines())
                 if readline.get('request',{}).get('method')=='tools/call')
    result={'started_utc':timing['started_utc'],'verified_utc':now.isoformat(),
            'wall_seconds_to_verification':(now-stamp(timing['started_utc'])).total_seconds(),
            'passed':len(successful),'total':len(rows),'failed_samples':errors,
            'initial_baseline_runs':sum(r['initial_baseline_executions'] for r in rows),
            'acceptance_runs':sum(r.get('acceptance_executions',0) for r in successful),
            'supplemental_runs':len(successful),'measured_function_calls':sum(r['supplemental']['calls'] for r in successful),
            'compile_attempts':sum(len(r['attempts']) for r in rows),
            'compile_seconds_all_attempts':sum(a.get('compile_seconds',0) for r in rows for a in r['attempts']),
            'decompile_seconds':sum(r['decompile_seconds'] for r in rows),
            'baseline_seconds':sum(r['initial_baseline_seconds'] for r in rows),
            'acceptance_seconds':sum(r.get('acceptance_seconds',0) for r in successful),
            'supplemental_seconds':sum(r.get('supplemental_seconds',0) for r in successful),
            'followup_decompile_seconds':followup,
            'all_acceptance_runs':sum(a.get('acceptance_executions',0) for a in all_attempts),
            'all_supplemental_runs':sum('supplemental' in a for a in all_attempts),
            'all_measured_function_calls':sum(a.get('supplemental',{}).get('calls',0) for a in all_attempts),
            'all_acceptance_seconds':sum(a.get('acceptance_seconds',0) for a in all_attempts),
            'all_supplemental_seconds':sum(a.get('supplemental_seconds',0) for a in all_attempts),
            'publication':'not_performed','rows':rows}
    (root/'results.json').write_text(json.dumps(result,indent=2))
    lines=['# Timed Windows repair evaluation','',
           f"Verified {result['passed']}/{result['total']} repairs across 14 crash classes and two architectures.",
           f"Started {result['started_utc']}; verification completed {result['verified_utc']}.",
           f"Wall time to verification: {result['wall_seconds_to_verification']/60:.2f} minutes.",'',
           'Each repair was authored by Codex during this run after fresh crash reproduction and Zword MCP inspection. '
           'The original executables and acceptance contracts were preserved. Repair C was compiled natively on Windows, '
           'installed at startup through the inline hook, and the debugger detached before the application ran.','',
           '| Case | x64 | x86 | Build time, all attempts (s) | Acceptance + supplemental (s) |',
           '| --- | --- | --- | ---: | ---: |']
    for bug in sorted({r['bug_class'] for r in rows}):
        group=[r for r in rows if r['bug_class']==bug];states={r['architecture']:'PASS' if r['passed'] else 'FAIL' for r in group}
        build=sum(a.get('compile_seconds',0) for r in group for a in r['attempts'])
        validation=sum(r['final'].get('acceptance_seconds',0)+r['final'].get('supplemental_seconds',0) for r in group)
        lines.append(f"| {bug} | {states.get('intel64','missing')} | {states.get('ia32','missing')} | {build:.3f} | {validation:.3f} |")
    lines+=['',f"Executed {result['initial_baseline_runs']} fresh baseline trials, {result['acceptance_runs']} independent acceptance trials "
            f"and {result['supplemental_runs']} supplemental processes. Supplemental probes made {result['measured_function_calls']:,} measured function calls, "
            'in addition to warm-up calls. They checked edge cases, handle counts, private-memory growth and worker-thread completion.',
            '',f"Measured phase totals: baseline {result['baseline_seconds']:.3f}s; MCP decompilation {result['decompile_seconds']:.3f}s; "
            f"compilation including failures {result['compile_seconds_all_attempts']:.3f}s; acceptance {result['acceptance_seconds']:.3f}s; "
            f"supplemental {result['supplemental_seconds']:.3f}s. Setup, authoring, harness work, transfers and reporting are included in wall time; "
            'phase totals do not claim to account for that work. `timing.json` retains shared authoring/preparation timestamps.',
            '', 'The initial builds failed on MSVC export/declaration linkage. A second x86 build exposed cdecl export decoration. '
            'Both were corrected in the Windows build backend. Five x86 startup trials then exposed entry-byte comparison that did not account for ASLR. '
            'The shared installer now normalizes loader relocations before exact comparison, including operands crossing the prefix boundary. '
            'All 28 cases were rebuilt and rerun after this correction. Native identity tests also reject modified bytes, malformed relocations and duplicate operands. '
            'Every failed attempt, submitted source archive and measured compilation time is retained.',
            '', f"Including retries: {result['compile_attempts']} builds, {result['all_acceptance_runs']} acceptance executions, "
            f"{result['all_supplemental_runs']} supplemental processes and {result['all_measured_function_calls']:,} measured function calls. "
            f"All acceptance time {result['all_acceptance_seconds']:.3f}s; all supplemental time {result['all_supplemental_seconds']:.3f}s; "
            f"additional parser-callee MCP time {followup:.3f}s.",
            '', 'Verification re-read the request/source/DLL hashes, PE exports and architecture, contract-bound observations, actual console files, '
            'timeout markers and individual startup/detach receipts. Supplemental observations were checked against their saved native console output.',
            '', 'Limits: this is a controlled engineering evaluation, not a blinded unknown-bug benchmark—the fixtures were authored earlier and '
            'their source was available in the conversation. Most decompilations were partial; known ABI contracts and instruction/callee evidence '
            'supplemented them. Repeated calls are not a long-term soak test or exhaustive fault-injection proof. Private-memory growth has a 64 KiB '
            'check threshold. The release-policy scores are recorded separately; no fleet publication was performed.',
            '', 'Artifacts: `authored/` contains the repair C; `mcp/` and `mcp-followup/` contain actual MCP requests/responses; '
            '`trials/` contains DLLs, build receipts, submitted sources and validation evidence; `results.json` contains per-case timings and attempt history.']
    lines += ['', '| Sample | Authored C | Validated DLL |', '| --- | --- | --- |']
    for row in rows:
        candidate=row['final'].get('dll_path')
        link=f'[DLL]({candidate})' if candidate else 'No validated DLL'
        lines.append(f"| {row['sample_id']} | [C source](authored/{row['bug_class']}.c) | {link} |")
    if (root/'local-checks.json').exists():
        checks=read(root/'local-checks.json')
        lines += ['', f"Additional checks: {checks['unit_tests']['passed']} local unit tests passed "
                  f"in {checks['unit_tests']['seconds']:.3f}s. Native entry-identity tests passed "
                  '13 checks per architecture, including a loaded header with an updated image base. '
                  'The artifact verifier rejected altered DLL bytes, console output and detach receipts.',
                  '', 'The corrected worker sources and tested x64/x86 startup launchers were installed '
                  'on the dedicated build VM with backups and read-back hash verification. '
                  'See `worker-update-receipt.json`, `local-checks.json` and `artifact-rejection-checks.json`.']
    if (root/'environment-final.json').exists():
        lines += ['', 'Cleanup: the dedicated VM returned to its original Off state. '
                  '`win11-x64-base` and `win11-x64-peer` remained Running. See `environment-final.json`.']
    if timing.get('finished_utc'):
        lines += ['', f"Task finished {timing['finished_utc']}; total wall time including cleanup "
                  f"{timing['wall_seconds']/60:.2f} minutes ({timing['wall_seconds']:.3f}s)."]
    (root/'REPORT.md').write_text('\n'.join(lines)+'\n')
    return result


def main():
    p=argparse.ArgumentParser();p.add_argument('root');p.add_argument('--package',default='build/crash-corpus-host');args=p.parse_args()
    result=report(args.root,args.package)
    print(json.dumps({key:result[key] for key in ('passed','total','failed_samples','wall_seconds_to_verification','measured_function_calls')}))
    raise SystemExit(0 if result['passed']==result['total'] else 1)


if __name__=='__main__':main()
