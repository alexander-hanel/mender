"""Exercise release contents independently of a developer's working directory."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from tools.check_source import check
from tools.package_source import package, public_files


class DistributionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='mender source ')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def write(self, name, content='example\n'):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding='utf-8')
        return path

    def test_archive_is_self_contained_and_excludes_machine_state(self):
        self.write('README.md', '[Demo](docs/media/mender-demo.mp4)\n[Guide](docs/guide.md)\n')
        self.write('docs/guide.md', '[Back](../README.md)\nWindows build 10.0.26100.8521\n')
        self.write('docs/media/mender-demo.mp4', 'test media')
        self.write('controller/inline_runtime.c')
        self.write('controller/model.example.json', '{}')
        self.write('vendor/minhook-1.3.4/LICENSE.txt')
        self.write('vendor/minhook-1.3.4/build/VC17/MinHook.vcxproj')
        for name in ('worker.json', 'controller/model.json', '.env', 'host/credential.xml',
                     'docs/media/private.png', 'state/signing.key', 'build/source.c',
                     'build/evidence.md', 'mender.egg-info/SOURCES.txt', 'tests/__pycache__/test.pyc'):
            self.write(name, 'private material')
        self.assertEqual(check(self.root), [])
        output = self.root / 'dist/source.zip'
        manifest = package(self.root, output)
        with zipfile.ZipFile(output) as archive:
            names = set(archive.namelist())
            self.assertEqual(names, {'mender/' + item['path'] for item in manifest} |
                             {'mender/SOURCE-MANIFEST.json'})
            self.assertEqual(len(manifest), 7)
            for item in manifest:
                data = archive.read('mender/' + item['path'])
                self.assertEqual(item['sha256'], hashlib.sha256(data).hexdigest())
                self.assertEqual(item['bytes'], len(data))
            self.assertEqual(json.loads(archive.read('mender/SOURCE-MANIFEST.json')), manifest)
            archive.extractall(self.root / 'unpacked')
        self.assertEqual(check(self.root / 'unpacked/mender'), [])
        first = output.read_bytes()
        package(self.root, output)
        self.assertEqual(first, output.read_bytes())

    def test_broken_links_and_private_paths_block_publication(self):
        private_path = '/' + '/'.join(('home', 'developer', 'private', 'report.md'))
        private_address = '192' + '.168.42.10'
        self.write('README.md', f'[Evidence](build/result.json)\n{private_path}\n{private_address}\n')
        self.write('build/result.json', '{}')
        errors = check(self.root)
        self.assertTrue(any('absent from the source archive' in error for error in errors))
        self.assertTrue(any('developer home path' in error for error in errors))
        self.assertTrue(any('private LAN address' in error for error in errors))
        with self.assertRaisesRegex(ValueError, 'Source checks failed'):
            package(self.root, self.root / 'output.zip')
        self.assertFalse((self.root / 'output.zip').exists())

    def test_links_cannot_escape_archive_but_code_examples_are_ignored(self):
        self.write('README.md', '[Outside](../outside.md)\n[Absolute](/outside.md)\n'
                   '```markdown\n[Example](not-a-real-file.md)\n```\n')
        errors = check(self.root)
        self.assertEqual(len(errors), 2)
        self.assertTrue(any('leaves the source archive' in error for error in errors))
        self.assertTrue(any('absolute documentation link' in error for error in errors))

    def test_checkout_publication_check(self):
        root = Path(__file__).resolve().parents[1]
        self.assertEqual(check(root), [])
        names = {path.relative_to(root).as_posix() for path in public_files(root)}
        self.assertTrue({'README.md', 'docs/media/mender-demo.mp4',
                         'vendor/minhook-1.3.4/LICENSE.txt', 'host/startup.cpp',
                         'controller/inline_runtime.c'} <= names)


if __name__ == '__main__':
    unittest.main()
