"""Native Windows compiler worker. Source is data; compiler options are operator-owned.

Run only in the dedicated Windows worker, with a provisioned job-limited runner.
No signing keys, model credentials, dump files or controller state are required.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from .abi import abi_header, validate_abi, repair_export
from .build_worker import file_digest, support_identity
from . import events

MAX_DLL = 16 * 1024 * 1024


def save_json(path, value):
    path = Path(path)
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(value, sort_keys=True), encoding='utf-8')
    temporary.replace(path)


def read_request(path):
    if Path(path).stat().st_size > 131072: raise ValueError('Build request too large')
    raw = Path(path).read_bytes()
    if len(raw) > 131072: raise ValueError('Build request too large')
    request = json.loads(raw)
    if (not isinstance(request, dict) or request.get('version') != 1 or
            request.get('architecture') not in ('intel64', 'ia32') or
            request.get('mode') not in ('inline', 'standard', 'freestanding') or
            not isinstance(request.get('source'), str) or not 1 <= len(request['source'].encode()) <= 32768):
        raise ValueError('Invalid Windows build request')
    if request['mode'] == 'inline':
        abi = validate_abi(request.get('abi'))
        if abi['architecture'] != request['architecture']: raise ValueError('Build ABI architecture differs')
        header = abi_header(abi).encode()
        if hashlib.sha256(header).hexdigest() != request.get('abi_header_sha256'):
            raise ValueError('Worker ABI header differs from controller')
    return request, hashlib.sha256(raw).hexdigest()


def run_compiler(runner, command, workspace, environment, label, deadline, isolation):
    remaining = min(60, deadline - time.monotonic())
    if remaining <= 0: raise ValueError('Windows build time budget exhausted')
    console = workspace / (label + '.log')
    marker = workspace / (label + '.timeout')
    argv = [str(runner)] + (['--vm-build'] if isolation == 'windows-job-vm' else [])
    argv += [str(int(remaining * 1000)), str(console), str(marker), str(workspace), *map(str, command)]
    with tempfile.TemporaryFile() as errors:
        process = subprocess.Popen(argv, env=environment, stdout=errors, stderr=errors)
        try:
            while process.poll() is None:
                if time.monotonic() > deadline + 5:
                    raise ValueError('Windows build exceeded its deadline')
                if sum(p.stat().st_size for p in workspace.rglob('*') if p.is_file()) > 64 * 1024 * 1024:
                    raise ValueError('Windows compiler workspace limit exceeded')
                time.sleep(.1)
        finally:
            if process.poll() is None:
                process.kill()  # Closing the native runner's job handle kills its compiler descendants.
                process.wait(timeout=10)
        diagnostic = console.read_text(errors='replace')[-2500:] if console.is_file() else ''
        if process.returncode:
            errors.seek(0, 2); errors.seek(max(0, errors.tell() - 500))
            diagnostic += errors.read().decode(errors='replace')
            raise ValueError('Compiler step ' + label + ' failed (exit ' + str(process.returncode) +
                             ', timeout=' + str(marker.is_file()) + '): ' + diagnostic[-2800:])
    return diagnostic


def build_request(request_path, output, settings):
    if os.name != 'nt': raise ValueError('Native Windows build worker must run on Windows')
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=True)
    with events.session(output):
        events.emit('patch.compile.started', component='windows-build', request_sha256=file_digest(request_path))
        try:
            result = _build_request(request_path, output, settings)
        except BaseException as error:
            events.emit('patch.compile.failed', component='windows-build', error_type=type(error).__name__)
            raise
        events.emit('patch.compile.completed' if result['status']=='built' else 'patch.compile.failed',
                    component='windows-build', request_sha256=result['request_sha256'],
                    patch_id=result.get('dll_sha256'), source_sha256=result.get('source_sha256'),
                    receipt_path=str(output/'result.json'))
        return result


def _build_request(request_path, output, settings):
    if os.name != 'nt': raise ValueError('Native Windows build worker must run on Windows')
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=True)
    (output / 'shim.dll').unlink(missing_ok=True)
    receipt = {'status': 'failed', 'request_sha256': file_digest(request_path)}
    try:
        request, checksum = read_request(request_path)
        isolation = settings.get('isolation', 'windows-job-vm')
        if isolation not in ('windows-job-vm', 'windows-appcontainer-job'): raise ValueError('Invalid build isolation')
        arch = request['architecture']; mode = request['mode']
        tool = settings['toolchains'][arch]
        if tool.get('family') not in ('msvc', 'clang-cl'): raise ValueError('Unsupported Windows compiler family')
        runner = Path(settings['runner']).resolve()
        compiler = Path(tool['compiler']).resolve(); linker = Path(tool['linker']).resolve()
        includes = [Path(p).resolve() for p in tool['include']]
        libraries = [Path(p).resolve() for p in tool['libraries']]
        if not all(p.is_file() for p in (runner, compiler, linker)) or not all(p.is_dir() for p in includes + libraries):
            raise ValueError('Provisioned Windows toolchain is incomplete')
        runtime = Path(__file__).with_name('inline_runtime.c')
        minhook = Path(settings['minhook_root']).resolve()
        if mode == 'inline' and support_identity(minhook, runtime) != request.get('support'):
            raise ValueError('Worker native runtime or MinHook differs from controller')
        root = Path(settings['workspace_root']).resolve(); root.mkdir(parents=True, exist_ok=True)
        # Single tenant worker: serialize builds and remove the source workspace before the next one.
        import msvcrt
        with (root / 'build.lock').open('a+b') as lock:
            lock.seek(0)
            if not lock.read(1): lock.write(b'0'); lock.flush()
            lock.seek(0)
            try: msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError: raise ValueError('Windows compiler worker is busy') from None
            try:
                with tempfile.TemporaryDirectory(prefix='job-', dir=root) as temporary:
                    workspace = Path(temporary)
                    source = workspace / 'shim.c'; source.write_text(request['source'], encoding='utf-8')
                    # AppContainer creation needs the standard profile directory variables.
                    # Keep only these OS paths; never inherit CL/_CL_/LINK or credential variables.
                    environment = {name: os.environ[name] for name in (
                        'USERPROFILE', 'LOCALAPPDATA', 'APPDATA', 'SystemDrive', 'ProgramData',
                        'ALLUSERSPROFILE', 'ComSpec', 'ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432', 'PUBLIC')
                        if name in os.environ}
                    environment.update({'SystemRoot': os.environ['SystemRoot'], 'WINDIR': os.environ['SystemRoot'],
                        'PATH': os.pathsep.join([str(compiler.parent), str(linker.parent), os.environ['SystemRoot'] + r'\System32']),
                        'TEMP': str(workspace), 'TMP': str(workspace),
                        'INCLUDE': ';'.join(map(str, includes)), 'LIB': ';'.join(map(str, libraries))})
                    units = [source]
                    if mode == 'inline':
                        (workspace / 'patch_abi.h').write_text(abi_header(request['abi']), encoding='utf-8')
                        wrapper = workspace / 'patch_source.c'
                        wrapper.write_text('#include "patch_abi.h"\n#include "shim.c"\n', encoding='utf-8')
                        units = [wrapper, runtime, minhook / 'src/buffer.c', minhook / 'src/hook.c',
                                 minhook / 'src/trampoline.c', minhook / ('src/hde/hde64.c' if arch == 'intel64' else 'src/hde/hde32.c')]
                    objects = []; deadline = time.monotonic() + 120
                    diagnostic = ''
                    for index, unit in enumerate(units):
                        obj = workspace / (str(index) + '.obj'); objects.append(obj)
                        command = [compiler, '/nologo', '/TC', '/c', '/std:c11', '/utf-8', '/O2', '/MT', '/Z7',
                                   '/D_WIN32_WINNT=0x0601', '/DWIN32_LEAN_AND_MEAN', '/Fo' + str(obj),
                                   '/I' + str(workspace), '/I' + str(minhook / 'include'), '/W3']
                        if index == 0: command.append('/WX')
                        if tool['family'] == 'clang-cl':
                            command.append('--target=' + ('x86_64' if arch == 'intel64' else 'i686') + '-pc-windows-msvc')
                        command.append(unit)
                        diagnostic = run_compiler(runner, command, workspace, environment, 'compile-' + str(index), deadline, isolation)
                    dll = workspace / 'shim.dll'
                    command = [linker, '/NOLOGO', '/DLL', '/OUT:' + str(dll), '/DYNAMICBASE', '/NXCOMPAT',
                               '/INCREMENTAL:NO', '/Brepro', '/MACHINE:' + ('X64' if arch == 'intel64' else 'X86'), *objects]
                    if arch == 'ia32' and mode == 'inline':
                        # The startup launcher resolves the ABI name; WINAPI decorates it on x86.
                        command.append('/EXPORT:MenderPatchBootstrap=_MenderPatchBootstrap@4')
                    if mode == 'inline':
                        # Export the typed entry for independent repeated-call validation without
                        # changing the generated C declaration's linkage at its definition.
                        # link.exe resolves the cdecl underscore itself on x86.
                        command.append(repair_export(request['abi']))
                    if mode == 'freestanding': command += ['/NODEFAULTLIB', '/NOENTRY']
                    else: command += ['kernel32.lib', 'bcrypt.lib']
                    diagnostic = run_compiler(runner, command, workspace, environment, 'link', deadline, isolation)
                    if not dll.is_file() or not 256 <= dll.stat().st_size <= MAX_DLL:
                        raise ValueError('Windows compiler output is missing or too large')
                    shutil.copyfile(dll, output / 'shim.dll')
            finally:
                lock.seek(0); msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
        receipt.update(status='built', architecture=arch, mode=mode, isolation=isolation,
            source_sha256=hashlib.sha256(request['source'].encode()).hexdigest(), dll_sha256=file_digest(output / 'shim.dll'),
            diagnostic=diagnostic[-1500:], support=request.get('support'),
            toolchain={'family':tool['family'], 'compiler':str(compiler), 'compiler_sha256':file_digest(compiler),
                       'linker':str(linker), 'linker_sha256':file_digest(linker),
                       'sdk_version':tool.get('sdk_version'), 'msvc_version':tool.get('msvc_version'),
                       'runner_sha256':file_digest(runner), 'runtime_library':'static-multithreaded'})
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        receipt['diagnostic'] = str(error)[-3000:]
        (output / 'shim.dll').unlink(missing_ok=True)
    save_json(output / 'result.json', receipt)
    return receipt


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--config', required=True); parser.add_argument('--request', required=True)
    parser.add_argument('--output', required=True)
    args=parser.parse_args()
    settings=json.loads(Path(args.config).read_text(encoding='utf-8-sig'))
    result=build_request(args.request, args.output, settings)
    print(json.dumps({'status':result['status'],'request_sha256':result['request_sha256']}))

if __name__ == '__main__': main()
