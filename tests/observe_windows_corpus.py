"""Run every catalog reproducer; report failures instead of excluding hard cases."""
import argparse
import hashlib
import json
import subprocess
import time
from pathlib import Path


def checksum(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def observe(executable, runner, catalog, root):
    rows = []
    for bug in catalog['bugs']:
        trials = []
        for case in bug['cases']:
            for repetition in range(2):
                trial = root / bug['id'] / (case['id'] + '-' + str(repetition))
                trial.mkdir(parents=True, exist_ok=True)
                console = trial / 'console.txt'; marker = trial / 'timeout.txt'
                console.unlink(missing_ok=True); marker.unlink(missing_ok=True)
                started = time.monotonic()
                command = [str(runner), str(case['timeout_seconds'] * 1000), str(console),
                           str(marker), str(trial), str(executable), *case['args']]
                infrastructure_error = None
                try:
                    result = subprocess.run(command, capture_output=True, timeout=case['timeout_seconds'] + 15)
                    code = result.returncode & 0xffffffff
                except (OSError, subprocess.TimeoutExpired) as error:
                    code = None; infrastructure_error = type(error).__name__
                output = console.read_text(errors='replace').replace('\r\n', '\n').rstrip('\n') if console.exists() else ''
                timed_out = marker.exists()
                if case['role'] == 'crash': passed = code in case['fault_codes'] and not timed_out
                elif case['role'] == 'hang': passed = code == 124 and timed_out
                else: passed = code == case['expected_exit'] and not timed_out and output == case['expected_stdout']
                trials.append({'case': case['id'], 'repetition': repetition, 'role': case['role'],
                    'passed': bool(passed and not infrastructure_error), 'exit_code': code if code is None or code < 2**31 else code - 2**32,
                    'exit_hex': None if code is None else f'0x{code:08x}', 'timed_out': timed_out,
                    'stdout': output[:512], 'duration_seconds': round(time.monotonic() - started, 3),
                    'infrastructure_error': infrastructure_error})
        row = {'id': bug['id'], 'category': bug['category'], 'baseline_confirmed': all(t['passed'] for t in trials),
               'observations': trials, 'repair_status': 'not_attempted'}
        rows.append(row)
        (root / 'results.json').write_text(json.dumps({'version': 1, 'source_sha256': checksum(executable), 'bugs': rows}, indent=2))
        print(json.dumps({k: row[k] for k in ('id', 'baseline_confirmed', 'repair_status')}), flush=True)
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--exe', required=True); parser.add_argument('--runner', required=True)
    parser.add_argument('--catalog', required=True); parser.add_argument('--output', required=True)
    args = parser.parse_args(); root = Path(args.output).resolve(); root.mkdir(parents=True, exist_ok=True)
    observe(Path(args.exe).resolve(), Path(args.runner).resolve(), json.loads(Path(args.catalog).read_text()), root)


if __name__ == '__main__': main()
