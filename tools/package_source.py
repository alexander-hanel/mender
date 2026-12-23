"""Create a source archive without build output or private machine state."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import zipfile

ROOT_FILES = {'README.md', 'NOTICE.md', 'LICENSE', 'MANIFEST.in', 'pyproject.toml',
              'CMakeLists.txt', 'Makefile', '.gitignore', '.gitattributes'}
SOURCE_DIRS = {'agents', 'controller', 'docs', 'host', 'mender', 'src', 'tests', 'tools', 'vendor', '.github'}
EXCLUDED_DIRS = {'__pycache__', '.git', '.venv', 'venv', 'node_modules', 'build', 'dist',
                 'state', 'runs', 'archives', 'results', 'evidence'}
SOURCE_SUFFIXES = {'.py', '.c', '.cpp', '.h', '.ps1', '.sh', '.md', '.html', '.txt', '.yml', '.yaml',
                   '.rc', '.def', '.in', '.bat', '.sln', '.vcproj', '.vcxproj', '.filters'}


def excluded(relative):
    # MinHook's upstream "build" folder contains source project files.
    parts = relative.parts
    if parts[:3] == ('vendor', 'minhook-1.3.4', 'build'):
        parts = parts[3:]
    return any(part in EXCLUDED_DIRS or part.endswith('.egg-info') for part in parts)


def public_files(root):
    """An allowlist prevents new dumps, keys or local config from becoming a release."""
    root = Path(root).resolve()
    result = []
    candidates = []
    for directory, dirs, names in os.walk(root):
        dirs[:] = sorted(name for name in dirs
                         if not excluded((Path(directory) / name).relative_to(root)))
        candidates.extend(Path(directory) / name for name in names)
    for path in sorted(candidates):
        relative = path.relative_to(root)
        if excluded(relative):
            continue
        if not path.is_file() and not path.is_symlink():
            continue
        if len(relative.parts) == 1:
            include = path.name in ROOT_FILES
        elif relative.parts[0] in SOURCE_DIRS:
            include = (path.suffix in SOURCE_SUFFIXES or path.name.endswith('.example.json')
                       or path.name in ('.gitignore', '.editorconfig', 'Makefile'))
            if relative.parts[:2] == ('docs', 'media'):
                include = path.name in ('mender-demo.mp4', 'mender-demo-poster.png')
        else:
            include = False
        if include:
            result.append(path)
    return result


def package(root, output):
    try:
        from .check_source import check
    except ImportError:
        from check_source import check
    root, output = Path(root).resolve(), Path(output).resolve()
    errors = check(root)
    if errors:
        raise ValueError('Source checks failed:\n' + '\n'.join(errors))
    output.parent.mkdir(parents=True, exist_ok=True)
    manifest = []
    with zipfile.ZipFile(output, 'w', zipfile.ZIP_DEFLATED) as archive:
        for path in public_files(root):
            relative = path.relative_to(root).as_posix()
            data = path.read_bytes()
            info = zipfile.ZipInfo('mender/' + relative, date_time=(2026, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = ((0o100755 if path.stat().st_mode & 0o111 else 0o100644) << 16)
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, data)
            manifest.append({'path': relative, 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
        info = zipfile.ZipInfo('mender/SOURCE-MANIFEST.json', date_time=(2026, 1, 1, 0, 0, 0))
        info.create_system = 3
        info.external_attr = 0o100644 << 16
        info.compress_type = zipfile.ZIP_DEFLATED
        archive.writestr(info, json.dumps(manifest, indent=2) + '\n')
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    output = args.output or args.root / 'dist/mender-source.zip'
    manifest = package(args.root, output)
    print(f'Packaged {len(manifest)} public files: {output}')


if __name__ == '__main__':
    main()
