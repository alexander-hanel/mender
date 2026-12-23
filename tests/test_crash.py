"""Crash observations must be bounded, architecture-correct and tied to a dump."""
import json
import struct
import tempfile
import unittest
from pathlib import Path

from controller.crash import incident_crash, summarize_dump, debugger_stack
from controller.server import atomic_json, digest
from tests.test_zword import incident


def dump_bytes(arch='intel64', code=0xc0000005):
    data = bytearray(4096)
    struct.pack_into('<IIII', data, 0, 0x504d444d, 0xa793, 3, 32)
    for i, entry in enumerate([(6, 168, 128), (4, 112, 512), (7, 56, 704)]):
        struct.pack_into('<III', data, 32+12*i, *entry)
    base = 0x7ff600000000 if arch == 'intel64' else 0x500000
    struct.pack_into('<I', data, 128, 17)
    struct.pack_into('<IIQQII', data, 136, code, 0, 0, base+0x1005, 2, 0)
    struct.pack_into('<QQ', data, 168, 1, 0x20)
    struct.pack_into('<II', data, 288, 1232 if arch == 'intel64' else 716, 1024)
    struct.pack_into('<I', data, 512, 1)
    struct.pack_into('<QIIII', data, 516, base, 0x2000, 0, 0, 3072)
    name = 'C:\\Apps\\sample.exe'.encode('utf-16-le')
    struct.pack_into('<I', data, 3072, len(name)); data[3076:3076+len(name)] = name
    struct.pack_into('<H', data, 704, 9)  # WOW64 dump can still describe an AMD64 OS.
    if arch == 'intel64':
        struct.pack_into('<I', data, 1072, 0x100003)
        struct.pack_into('<Q', data, 1024+128, 0x1122334455667788)
        struct.pack_into('<Q', data, 1024+248, base+0x1005)
    else:
        struct.pack_into('<I', data, 1024, 0x10003)
        struct.pack_into('<I', data, 1024+172, 0x11223344)
        struct.pack_into('<I', data, 1024+184, base+0x1005)
    return data


class CrashTests(unittest.TestCase):
    def test_runtime_address_is_rebased_for_decompilation(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder, _ = incident(Path(tmp))
            dump = folder/'crash.dmp'; dump.write_bytes(dump_bytes())
            info = json.loads((folder/'metadata.json').read_text()); info['dump_sha256'] = digest(dump)
            atomic_json(folder/'metadata.json', info)
            result = incident_crash(folder)
            self.assertEqual(result['memory_access'], {'operation': 'write', 'address': '0x20'})
            self.assertEqual(result['exception_name'],'EXCEPTION_ACCESS_VIOLATION')
            self.assertEqual(result['fault_location'],'sample.exe+0x1005')
            self.assertEqual(result['stack']['status'],'unavailable')
            self.assertEqual(result['context']['registers']['rcx'], '0x1122334455667788')
            self.assertEqual(result['fault_module']['rva'], 0x1005)
            self.assertEqual(result['fault_module']['file_candidates'][0]['decompiler_address'], '0x140001005')
            self.assertNotIn('path', result['fault_module'])
            self.assertLess(len(json.dumps(result).encode()), 4096)
            dump.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'identity'): incident_crash(folder)

    def test_wow64_uses_context_flags_not_system_architecture(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'crash.dmp'; path.write_bytes(dump_bytes('ia32'))
            result = summarize_dump(path)
            self.assertEqual(result['system_processor_architecture'], 9)
            self.assertEqual(result['context']['architecture'], 'ia32')
            self.assertEqual(result['context']['registers']['ecx'], '0x11223344')
            self.assertEqual(result['context']['registers']['eip'], '0x501005')
            data = dump_bytes('ia32'); struct.pack_into('<I', data, 1024, 0x10001)
            path.write_bytes(data)
            self.assertNotIn('ecx', summarize_dump(path)['context']['registers'])

    def test_malformed_streams_and_missing_exception_are_explicit(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'crash.dmp'
            for offset, value in [(8, 257), (36, 0xffffffff), (160, 16), (288, 0xffffffff), (512, 2049), (3072, 32769)]:
                data = dump_bytes(); struct.pack_into('<I', data, offset, value); path.write_bytes(data)
                with self.subTest(offset=offset), self.assertRaises(ValueError): summarize_dump(path)
            data = dump_bytes(); struct.pack_into('<I', data, 32, 99); path.write_bytes(data)
            self.assertEqual(summarize_dump(path)['status'], 'no_exception')

    def test_debugger_stack_keeps_return_addresses_distinct_and_binds_to_dump(self):
        text='''RetAddr               : Args to Child : Call Site
00007ffd`e08b07bb     : 00000000`00000000 : ucrtbase!memcpy+0x17d
00007ffd`e08a59b0     : 00000000`00000200 : wkssvc!WkstDecryptPasswordWithSessionKeyAES+0x29b
quit:
'''
        stack=debugger_stack(text)
        self.assertEqual(stack['frames'][0]['return_address'],'0x7ffde08b07bb')
        self.assertNotIn('instruction_address',stack['frames'][0])
        with tempfile.TemporaryDirectory() as tmp:
            folder,_=incident(Path(tmp));dump=folder/'crash.dmp';dump.write_bytes(dump_bytes())
            info=json.loads((folder/'metadata.json').read_text());info['dump_sha256']=digest(dump)
            atomic_json(folder/'metadata.json',info)
            log=folder/'crash-debugger.txt';log.write_text(text)
            atomic_json(folder/'crash-debugger.json',{'dump_sha256':digest(dump),'output_sha256':digest(log)})
            self.assertEqual(len(incident_crash(folder)['stack']['frames']),2)
            log.write_text(text+'changed')
            with self.assertRaisesRegex(ValueError,'Debugger evidence identity'):incident_crash(folder)
