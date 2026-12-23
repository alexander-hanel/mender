"""Explicit Linux fallback and transport to a native Windows build worker."""
import hashlib
import json
import os
import shutil
import signal
import subprocess
import tempfile
from pathlib import Path


def file_digest(path):
    value = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(65536), b''): value.update(block)
    return value.hexdigest()


def support_identity(root, runtime):
    root = Path(root)
    files = sorted([*(root / 'include').glob('*.h'), *(root / 'src').rglob('*.h'), *(root / 'src').rglob('*.c')])
    return {'runtime_sha256': file_digest(runtime), 'minhook_files': {
        path.relative_to(root).as_posix(): file_digest(path) for path in files}}


def compile_on_windows(request, folder, configuration):
    """Only source/ABI/support identities cross the worker boundary, never the incident tree."""
    if not configuration:
        raise ValueError('Configure --build-config for the Windows worker, or explicitly select --build-backend linux')
    settings = json.loads(Path(configuration).read_text(encoding='utf-8-sig'))
    with tempfile.TemporaryDirectory(prefix='mender-build-') as temporary:
        job = Path(temporary)
        request_path = job / 'request.json'
        request_path.write_text(json.dumps(request, sort_keys=True, separators=(',', ':')), encoding='utf-8')
        output = job / 'result'; output.mkdir()
        if settings.get('command'):
            command = settings['command']
            if not isinstance(command, list) or any(not isinstance(arg, str) or not arg or '\0' in arg for arg in command):
                raise ValueError('Windows build transport must be an argument array')
            if not any('{request}' in arg for arg in command) or not any('{output}' in arg for arg in command):
                raise ValueError('Build transport needs {request} and {output} placeholders')
            argv = [arg.replace('{request}', str(request_path)).replace('{output}', str(output)) for arg in command]
            seconds = settings.get('timeout_seconds', 300)
            if type(seconds) is not int or not 30 <= seconds <= 900: raise ValueError('Invalid build transport timeout')
            with tempfile.TemporaryFile() as log:
                process = subprocess.Popen(argv, stdout=log, stderr=log, start_new_session=os.name != 'nt')
                try:
                    code = process.wait(timeout=seconds)
                except subprocess.TimeoutExpired:
                    if os.name == 'nt':
                        subprocess.run(['taskkill', '/PID', str(process.pid), '/T', '/F'],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
                    else: os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
                    raise ValueError('Windows build transport timed out; remote job status must be reconciled') from None
                if code:
                    log.seek(0, 2); log.seek(max(0, log.tell() - 2000))
                    raise ValueError('Windows build transport failed: ' + log.read().decode(errors='replace'))
        else:
            from .windows_build import build_request
            build_request(request_path, output, settings)
        receipt_path = output / 'result.json'
        if not receipt_path.is_file() or receipt_path.stat().st_size > 16384:
            raise ValueError('Windows worker returned no bounded build receipt')
        receipt = json.loads(receipt_path.read_text(encoding='utf-8-sig'))
        if receipt.get('request_sha256') != file_digest(request_path):
            raise ValueError('Windows build receipt does not match this request')
        if receipt.get('status') != 'built':
            raise ValueError('Shim build failed: ' + str(receipt.get('diagnostic', 'worker failure'))[-3000:])
        binary = output / 'shim.dll'
        if (not binary.is_file() or not 256 <= binary.stat().st_size <= 16 * 1024 * 1024 or
                file_digest(binary) != receipt.get('dll_sha256') or
                receipt.get('source_sha256') != hashlib.sha256(request['source'].encode()).hexdigest() or
                receipt.get('architecture') != request['architecture'] or
                receipt.get('isolation') != settings.get('isolation', 'windows-job-vm')):
            raise ValueError('Windows build artifact identity differs')
        # Reject a response containing a different architecture or a non-PE file.
        data = binary.read_bytes()
        offset = int.from_bytes(data[60:64], 'little')
        machine = 0x8664 if request['architecture'] == 'intel64' else 0x14c
        if (data[:2] != b'MZ' or offset < 64 or offset + 24 > len(data) or
                data[offset:offset+4] != b'PE\0\0' or int.from_bytes(data[offset+4:offset+6], 'little') != machine or
                not int.from_bytes(data[offset+22:offset+24], 'little') & 0x2000):
            raise ValueError('Windows worker produced an invalid target PE')
        shutil.copyfile(binary, Path(folder) / 'shim.dll')
        (Path(folder) / 'build-receipt.json').write_text(json.dumps(receipt, sort_keys=True), encoding='utf-8')
        return receipt


def compile_source(command, folder, support=(), timeout=60):
    if os.name != 'posix' or not shutil.which('bwrap'):
        raise ValueError('Isolated compiler requires Linux bubblewrap; use a dedicated Linux build worker')
    executable = shutil.which(command[0]) or command[0]
    executable = Path(executable).resolve()
    if not executable.is_file(): raise ValueError('Compiler is unavailable')
    sandbox = ['bwrap', '--unshare-all', '--die-with-parent', '--new-session', '--clearenv',
               '--ro-bind', '/usr', '/usr', '--symlink', 'usr/bin', '/bin',
               '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64',
               '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp',
               '--setenv', 'PATH', str(executable.parent) + ':/usr/bin:/bin',
               '--setenv', 'LC_ALL', 'C', '--setenv', 'TMPDIR', '/tmp']
    # A relocatable MinGW installation needs its libexec, headers and libraries.
    if str(executable).startswith('/usr/'):
        pass
    elif (executable.parent.parent / 'lib' / 'gcc').is_dir():
        prefix = executable.parent.parent
        sandbox += ['--ro-bind', str(prefix), str(prefix)]
    else:
        sandbox += ['--ro-bind', str(executable), str(executable)]
    for path in support:
        path = Path(path).resolve()
        sandbox += ['--ro-bind', str(path), str(path)]
    sandbox += ['--bind', str(folder), str(folder), '--chdir', str(folder),
                '/usr/bin/prlimit', '--as=2147483648', '--cpu=60', '--fsize=16777216',
                '--', str(executable), *command[1:]]
    with tempfile.TemporaryFile() as log:
        process = subprocess.Popen(sandbox, stdout=log, stderr=log, start_new_session=True)
        try:
            code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise ValueError('Compiler time limit exceeded') from None
        log.seek(0, 2)
        size = log.tell()
        log.seek(max(0, size - 3000))
        diagnostic = log.read().decode('utf-8', errors='replace')
    return code, diagnostic
