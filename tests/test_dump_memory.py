"""Runtime addresses map to captured bytes, never guessed live memory."""
import struct
from pathlib import Path
import tempfile
import unittest

from controller.dump_memory import DumpMemory
from controller.server import digest


def memory_dump(kind=9):
    data = bytearray(512)
    struct.pack_into('<IIII', data, 0, 0x504d444d, 0xa793, 1, 32)
    if kind == 9:
        struct.pack_into('<III', data, 32, 9, 48, 64)
        struct.pack_into('<QQQQQQ', data, 64, 2, 256, 0x7ff600001000, 16, 0x7ff600001010, 16)
    elif kind == 5:
        struct.pack_into('<III', data, 32, 5, 36, 64)
        struct.pack_into('<I', data, 64, 2)
        struct.pack_into('<QIIQII', data, 68, 0x7ff600001000, 16, 256, 0x7ff600001010, 16, 272)
    else:
        struct.pack_into('<III', data, 32, 3, 52, 64)
        struct.pack_into('<I', data, 64, 1)
        struct.pack_into('<QII', data, 68+24, 0x7ff600001000, 32, 256)
    data[256:288] = bytes(range(32))
    return data


class DumpMemoryTests(unittest.TestCase):
    def test_memory_lists_and_thread_stack_descriptors_return_the_same_bytes(self):
        for kind in (9, 5, 3):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)/'dump'; path.write_bytes(memory_dump(kind))
                memory = DumpMemory(path, digest(path))
                try:
                    result = memory.read('0x7ff600001008', 24)
                    self.assertEqual(result['status'], 'captured')
                    self.assertEqual(bytes.fromhex(result['hex']), bytes(range(8, 32)))
                    self.assertEqual(memory.read('0x7ff600001018', 16)['captured_bytes'], 8)
                    self.assertEqual(memory.read('0x20')['status'], 'unavailable')
                    for address, size in [(True, 1), (0, 4097), (2**64-1, 2), (-1, 1)]:
                        with self.assertRaises(ValueError): memory.read(address, size)
                finally: memory.close()

    def test_unknown_overlap_truncation_and_changed_dump_are_not_silent(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'dump'
            for offset, fmt, value in [(64, '<Q', 65537), (72, '<Q', 0xffffffffffffffff),
                                       (96, '<Q', 0x7ff600001008), (104, '<Q', 1000)]:
                data = memory_dump();struct.pack_into(fmt, data, offset, value);path.write_bytes(data)
                with self.subTest(offset=offset), self.assertRaises(ValueError): DumpMemory(path, digest(path))
            path.write_bytes(memory_dump())
            with self.assertRaisesRegex(ValueError, 'identity'):DumpMemory(path, 'a'*64)
            memory = DumpMemory(path, digest(path))
            try:
                with path.open('r+b') as stream:stream.seek(260);stream.write(b'changed')
                with self.assertRaisesRegex(ValueError, 'changed'):memory.read('0x7ff600001000')
            finally:memory.close()


if __name__ == '__main__': unittest.main()
