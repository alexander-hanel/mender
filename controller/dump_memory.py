"""Bounded reads of captured runtime memory; this is not a stack unwinder.

Layouts follow SDK minidumpapiset.h: MemoryListStream (5), Memory64ListStream
(9), and MINIDUMP_THREAD.Stack in ThreadListStream (3).
"""
import hashlib
import os
from pathlib import Path
import struct


class DumpMemory:
    def __init__(self, path, expected_sha256):
        self.file = Path(path).open('rb')
        try:
            self.identity = self._identity()
            self.size = self.identity[2]
            checksum = hashlib.sha256()
            while block := self.file.read(1024 * 1024): checksum.update(block)
            if checksum.hexdigest() != expected_sha256 or self._identity() != self.identity:
                raise ValueError('Crash dump identity differs')
            self.sha256 = expected_sha256
            signature, version, count, directory = struct.unpack_from('<IIII', self._read(0, 32))
            if signature != 0x504d444d or version & 0xffff != 0xa793 or count > 256:
                raise ValueError('Invalid minidump header')
            streams = {}
            for kind, length, offset in struct.iter_unpack('<III', self._read(directory, count * 12)):
                if offset + length > self.size: raise ValueError('Invalid dump stream bounds')
                if kind in (3, 5, 9):
                    if kind in streams: raise ValueError('Duplicate dump memory stream')
                    streams[kind] = (offset, length)
            self.regions = []
            # A full-memory stream takes precedence over the redundant small
            # memory list. Thread stack descriptors are a fallback for minidumps.
            if 9 in streams:
                offset, length = streams[9]
                if length < 16: raise ValueError('Truncated memory64 header')
                count, data = struct.unpack('<QQ', self._read(offset, 16))
                if count > 65536 or 16+16*count > length: raise ValueError('Invalid memory64 count')
                for index in range(count):
                    address, size = struct.unpack('<QQ', self._read(offset+16+index*16, 16))
                    self._region(address, size, data)
                    data += size
            elif 5 in streams:
                offset, length = streams[5]
                if length < 4: raise ValueError('Truncated memory list')
                count, = struct.unpack('<I', self._read(offset, 4))
                if count > 65536 or 4+16*count > length: raise ValueError('Invalid memory count')
                for index in range(count):
                    address, size, data = struct.unpack('<QII', self._read(offset+4+index*16, 16))
                    self._region(address, size, data)
            elif 3 in streams:
                offset, length = streams[3]
                if length < 4: raise ValueError('Truncated thread list')
                count, = struct.unpack('<I', self._read(offset, 4))
                if count > 4096 or 4+48*count > length: raise ValueError('Invalid thread count')
                for index in range(count):
                    address, size, data = struct.unpack('<QII', self._read(offset+4+index*48+24, 16))
                    self._region(address, size, data)
            self.regions.sort()
            for previous, current in zip(self.regions, self.regions[1:]):
                if previous[0]+previous[1] > current[0]:
                    raise ValueError('Ambiguous overlapping dump memory ranges')
        except BaseException:
            self.close()
            raise

    def _identity(self):
        stat = os.fstat(self.file.fileno())
        return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns

    def _read(self, offset, length):
        if offset < 0 or length < 0 or length > 4096 or offset + length > self.size:
            raise ValueError('Dump read is outside the file or byte budget')
        self.file.seek(offset)
        result = self.file.read(length)
        if len(result) != length: raise ValueError('Truncated dump memory')
        return result

    def _region(self, address, size, data):
        if address+size > 2**64 or data+size > self.size:
            raise ValueError('Dump memory descriptor is outside its bounds')
        if size: self.regions.append((address, size, data))

    def read(self, address, length=128):
        if isinstance(address, str):
            if len(address) > 18: raise ValueError('Invalid runtime address')
            address = int(address, 0)
        if (type(address) is not int or not 0 <= address < 2**64 or type(length) is not int or
                not 1 <= length <= 4096 or address+length > 2**64):
            raise ValueError('Invalid runtime memory read')
        if self._identity() != self.identity: raise ValueError('Crash dump changed during analysis')
        position, data = address, bytearray()
        for base, size, offset in self.regions:
            if base <= position < base+size:
                count = min(address+length-position, base+size-position)
                data.extend(self._read(offset+position-base, count))
                position += count
                if position == address+length: break
        if self._identity() != self.identity: raise ValueError('Crash dump changed during analysis')
        return {'status': 'captured' if len(data) == length else 'partial' if data else 'unavailable',
                'dump_sha256': self.sha256, 'runtime_address': hex(address), 'requested_bytes': length,
                'captured_bytes': len(data), 'hex': data.hex(),
                'next_address': hex(position) if len(data) < length else None,
                'note': 'Raw bytes from the dump; stack words are not an unwound call stack.'}

    def close(self):
        self.file.close()
