"""Reject ambiguous and truncated PE mappings before generating a repair."""
import struct
import tempfile
import unittest
from pathlib import Path

from controller.pe import inspect_entry, PeImage
from tests.test_zword import incident


class PeTests(unittest.TestCase):
    def test_export_aliases_and_forwarders(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder,_=incident(Path(tmp));path=folder/'source.exe'
            data=bytearray(path.read_bytes())
            struct.pack_into('<II',data,0x98+112,0x1100,0x80)
            struct.pack_into('<IIIII',data,768+20,1,2,0x1140,0x1144,0x114c)
            struct.pack_into('<IIIHH',data,832,0x1000,0x1160,0x1170,0,0)
            data[864:870]=b'First\0';data[880:886]=b'Alias\0';path.write_bytes(data)
            self.assertEqual(inspect_entry(path,symbol='First'),inspect_entry(path,symbol='Alias'))
            struct.pack_into('<I',data,832,0x1160);path.write_bytes(data)
            with self.assertRaisesRegex(ValueError,'Forwarded'):inspect_entry(path,symbol='Alias')

    def test_no_exports_are_needed_for_an_rva_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder, _ = incident(Path(tmp)); path = folder/'source.exe'
            data = bytearray(path.read_bytes()); struct.pack_into('<I', data, 0x98+108, 0); path.write_bytes(data)
            self.assertEqual(inspect_entry(path, rva=0x1000)['target_rva'], 0x1000)
            with self.assertRaisesRegex(ValueError, 'No PE export'): inspect_entry(path, symbol='missing')
            with self.assertRaises(ValueError): inspect_entry(path, rva=True)

    def test_sections_headers_and_directories_must_fit(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder, _ = incident(Path(tmp)); path = folder/'source.exe'; original = path.read_bytes()
            for offset, value in [(0x98+108, 17), (0x98+56, 0), (0x98+60, 100),
                                  (0x98+240+20, 1000), (0x98+240+12, 0x1ff0)]:
                data = bytearray(original); struct.pack_into('<I', data, offset, value); path.write_bytes(data)
                with self.subTest(offset=offset), self.assertRaises(ValueError): PeImage(path)
            data = bytearray(original); struct.pack_into('<H', data, 0x86, 2)
            data[0x98+280:0x98+320] = data[0x98+240:0x98+280]; path.write_bytes(data)
            with self.assertRaisesRegex(ValueError, 'Overlapping'): PeImage(path)

    def test_virtual_zero_fill_and_nonexecutable_bytes_are_not_patch_sites(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder, _ = incident(Path(tmp)); path = folder/'source.exe'
            data = bytearray(path.read_bytes()); section = 0x98+240
            struct.pack_into('<I', data, section+8, 768); path.write_bytes(data)
            with self.assertRaisesRegex(ValueError, 'file-backed'): inspect_entry(path, rva=0x1200)
            struct.pack_into('<I', data, section+36, 0x40000040); path.write_bytes(data)
            with self.assertRaisesRegex(ValueError, 'not executable'): inspect_entry(path, rva=0x1000)
