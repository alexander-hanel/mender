"""Check publication files for local dependencies, secrets and broken links."""
import argparse
from html.parser import HTMLParser
from ipaddress import IPv4Address
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

try:
    from .package_source import public_files
except ImportError:
    from package_source import public_files


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.targets = []

    def handle_starttag(self, tag, attrs):
        self.targets.extend(value for key, value in attrs if key in ('href', 'src') and value)


def check(root):
    root = Path(root).resolve()
    files = public_files(root)
    published = {p.relative_to(root).as_posix() for p in files}
    errors = []
    patterns = {
        'developer home path': r'/(?:home|Users)/[A-Za-z0-9_.-]+/',
        'Windows user path': r'[A-Za-z]:[\\/]+Users[\\/]+[^\s\\/]+[\\/]',
        'private archive reference': 'project' + '-archives',
        'local file URL': 'file' + '://',
        'private LAN address': r'\b(?:192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)\b',
        'private key material': r'-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----',
    }
    for path in files:
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            errors.append(relative + ': symlinks are not self-contained source files')
            continue
        if path.stat().st_size > 95 * 1024 * 1024:
            errors.append(relative + ': file exceeds the source publication size budget')
        if path.suffix in ('.png', '.mp4'):
            continue
        text = path.read_text(encoding='utf-8')
        for label, pattern in patterns.items():
            for match in re.finditer(pattern, text):
                if label == 'private LAN address':
                    try:
                        IPv4Address(match.group())
                    except ValueError:
                        # Windows build versions can look like IPv4 addresses.
                        continue
                line = text.count('\n', 0, match.start()) + 1
                errors.append(f'{relative}:{line}: {label}')
        if path.suffix not in ('.md', '.html'):
            continue
        # Examples inside fenced code blocks are not rendered documentation links.
        visible = re.sub(r'^\s*(`{3,}|~{3,})[^\n]*\n.*?^\s*\1\s*$', '', text,
                         flags=re.MULTILINE | re.DOTALL) if path.suffix == '.md' else text
        targets = re.findall(r'!?\[[^\]\n]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)', visible)
        html = Links(); html.feed(visible); targets += html.targets
        for target in targets:
            target = target.strip('<>')
            parsed = urlsplit(target)
            if parsed.scheme or target.startswith('#'):
                continue
            if target.startswith('/'):
                errors.append(relative + ': absolute documentation link: ' + target)
                continue
            destination = (path.parent / unquote(parsed.path)).resolve()
            try:
                name = destination.relative_to(root).as_posix()
            except ValueError:
                errors.append(relative + ': link leaves the source archive: ' + target)
                continue
            if name not in published and not any(p.startswith(name.rstrip('/') + '/') for p in published):
                errors.append(relative + ': link is absent from the source archive: ' + target)
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    errors = check(args.root)
    if errors:
        for error in errors:
            print(error)
        raise SystemExit(1)
    print(f'Publication checks passed for {len(public_files(args.root))} public files.')


if __name__ == '__main__':
    main()
