"""Optional SSH/PowerShell Direct transport; all machine settings are explicit."""
import argparse
import base64
import json
import os
from pathlib import Path, PureWindowsPath
import re
import subprocess

PROJECT = Path(__file__).resolve().parents[1]


def configuration(environment=None):
    env = os.environ if environment is None else environment
    required = ('MENDER_HYPERV_HOST', 'MENDER_HYPERV_VM', 'MENDER_GUEST_CREDENTIAL')
    missing = [name for name in required if not env.get(name)]
    if missing:
        raise ValueError('Configure ' + ', '.join(missing) + '; see docs/lab-vm.md')
    host = env['MENDER_HYPERV_HOST']
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.@-]*', host):
        raise ValueError('MENDER_HYPERV_HOST must be an SSH host alias or hostname')
    root = env.get('MENDER_GUEST_ROOT', 'C:/ProgramData/MenderLab')
    worker = env.get('MENDER_GUEST_WORKER', root + '/worker')
    settings = {
        'vm_name': env['MENDER_HYPERV_VM'],
        'credential_file': env['MENDER_GUEST_CREDENTIAL'],
        'bootstrap_root': env.get('MENDER_HYPERV_BOOTSTRAP', 'C:/ProgramData/MenderLab'),
        'guest_root': root,
        'worker_root': worker,
        'worker_config': env.get('MENDER_GUEST_WORKER_CONFIG', worker + '/worker.json'),
        'python': env.get('MENDER_GUEST_PYTHON', 'python.exe'),
        'zword': env.get('MENDER_GUEST_ZWORD', ''),
        'zword_mcp': env.get('MENDER_GUEST_ZWORD_MCP', ''),
    }
    for name in ('credential_file', 'bootstrap_root', 'guest_root', 'worker_root', 'worker_config'):
        path = PureWindowsPath(settings[name])
        if not path.is_absolute() or not path.drive.endswith(':') or '..' in path.parts:
            raise ValueError(name + ' must be an absolute Windows drive path')
    if any('\0' in value or '\n' in value or '\r' in value for value in settings.values()):
        raise ValueError('Lab configuration contains a control character')
    return host, settings, env.get('MENDER_SSH_CONFIG')


def commands(ssh_config):
    options = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10']
    if ssh_config:
        options += ['-F', ssh_config]
    return ['ssh', *options], ['scp', '-q', *options]


def powershell(ssh, host, script):
    encoded = base64.b64encode(script.encode('utf-16le')).decode('ascii')
    subprocess.run([*ssh, host, 'powershell -NoProfile -EncodedCommand ' + encoded], check=True)


def job_name(work):
    name = Path(work).resolve().name
    if not re.fullmatch(r'mender-[A-Za-z0-9_.-]+', name):
        raise ValueError('The work directory must have a unique mender- prefix')
    return name


def submit(work):
    host, settings, ssh_config = configuration()
    ssh, scp = commands(ssh_config)
    work = Path(work).resolve()
    job = job_name(work)
    payloads = [work / name for name in ('check.ps1', 'input.zip')]
    if not all(path.is_file() for path in payloads):
        raise ValueError('Submission needs check.ps1 and input.zip')
    config = work / 'lab.json'
    config.write_text(json.dumps(settings), encoding='utf-8')
    powershell(ssh, host, "$ErrorActionPreference='Stop';New-Item -ItemType Directory "
               "-Path (Join-Path $env:USERPROFILE '" + job + "') | Out-Null")
    for path, name in [*((p, p.name) for p in payloads), (config, 'lab.json'),
                       (PROJECT / 'tools/hyperv_session.ps1', 'hyperv_session.ps1'),
                       (PROJECT / 'tests/host_hyperv_launcher.ps1', 'verify.ps1')]:
        subprocess.run([*scp, str(path), host + ':' + job + '/' + name], check=True)
    powershell(ssh, host, "& (Join-Path $env:USERPROFILE '" + job + "/verify.ps1')")


def fetch(work, name, destination):
    host, settings, ssh_config = configuration()
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', name) or name in ('.', '..'):
        raise ValueError('Result must be a filename within this job')
    _, scp = commands(ssh_config)
    directory = str(PureWindowsPath(settings['bootstrap_root']) / job_name(work)).replace('\\', '/')
    subprocess.run([*scp, host + ':' + directory + '/' + name, str(destination)], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    sub.add_parser('check', help='Validate local configuration without contacting the host')
    run = sub.add_parser('submit'); run.add_argument('work')
    get = sub.add_parser('fetch'); get.add_argument('work'); get.add_argument('name'); get.add_argument('destination')
    args = parser.parse_args()
    try:
        if args.action == 'check': configuration()
        elif args.action == 'submit': submit(args.work)
        else: fetch(args.work, args.name, args.destination)
    except ValueError as error:
        parser.error(str(error))


if __name__ == '__main__':
    main()
