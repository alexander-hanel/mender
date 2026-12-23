"""Bounded inspection of native Windows PE files, without loading them."""
import hashlib
import struct
from pathlib import Path


class PeImage:
    def __init__(self, path):
        path = Path(path)
        if path.stat().st_size > 128 * 1024 * 1024:
            raise ValueError("PE image exceeds inspection limit")
        self.data = path.read_bytes()
        if len(self.data) > 128 * 1024 * 1024:
            raise ValueError("PE image exceeds inspection limit")
        if self.data[:2] != b"MZ": raise ValueError("Missing DOS signature")
        nt = self.value("<I", 0x3c)
        if nt < 64 or self.data[nt:nt + 4] != b"PE\x00\x00":
            raise ValueError("Missing PE signature")
        self.machine = self.value("<H", nt + 4)
        count = self.value("<H", nt + 6)
        self.timestamp = self.value("<I", nt + 8)
        optional_size = self.value("<H", nt + 20)
        if self.machine not in (0x14c, 0x8664) or not 1 <= count <= 96:
            raise ValueError("Unsupported PE architecture or section count")
        optional = nt + 24
        magic = self.value("<H", optional)
        if (self.machine, magic) not in ((0x14c, 0x10b), (0x8664, 0x20b)):
            raise ValueError("PE architecture mismatch")
        self.architecture = "intel64" if self.machine == 0x8664 else "ia32"
        fixed = 112 if magic == 0x20b else 96
        if optional_size < fixed or optional + optional_size > len(self.data):
            raise ValueError("Truncated PE optional header")
        self.image_base = self.value("<Q" if magic == 0x20b else "<I", optional + (24 if magic == 0x20b else 28))
        self.image_size = self.value("<I", optional + 56)
        self.header_size = self.value("<I", optional + 60)
        self.checksum = self.value("<I", optional + 64)
        self.entry_rva = self.value("<I", optional + 16)
        directories = self.value("<I", optional + fixed - 4)
        if directories > (optional_size - fixed) // 8:
            raise ValueError("PE data directories exceed optional header")
        self.directories = [struct.unpack_from("<II", self.data, optional + fixed + 8*i)
                            for i in range(directories)]
        table = optional + optional_size
        if (not self.image_size or self.header_size < table + 40*count or
                self.header_size > len(self.data) or self.header_size > self.image_size):
            raise ValueError("Invalid PE image or header size")
        self.sections = []
        for index in range(count):
            offset = table + index * 40
            virtual_size, virtual, raw_size, raw = struct.unpack_from("<IIII", self.data, offset + 8)
            flags = self.value("<I", offset + 36)
            extent = max(virtual_size, raw_size)
            if (extent and (virtual < self.header_size or virtual >= self.image_size or
                            extent > self.image_size - virtual) or
                    raw_size and (raw < self.header_size or raw + raw_size > len(self.data))):
                raise ValueError("PE section exceeds image or file bounds")
            for other, size, _, _, _ in self.sections:
                if extent and size and virtual < other + size and other < virtual + extent:
                    raise ValueError("Overlapping PE virtual sections")
            self.sections.append((virtual, extent, raw_size, raw, flags))

    def value(self, fmt, offset):
        if offset < 0 or offset + struct.calcsize(fmt) > len(self.data):
            raise ValueError("Truncated PE image")
        return struct.unpack_from(fmt, self.data, offset)[0]

    def directory(self, index):
        return self.directories[index] if index < len(self.directories) else (0, 0)

    def file_offset(self, rva, length=1, executable=False):
        if type(rva) is not int or rva < 0 or length < 0:
            raise ValueError("Invalid PE RVA")
        for virtual, extent, raw_size, raw, flags in self.sections:
            delta = rva - virtual
            if 0 <= delta and delta + length <= extent:
                if executable and not flags & 0x20000000:
                    raise ValueError("Target section is not executable")
                if delta + length > raw_size:
                    raise ValueError("RVA has no file-backed bytes")
                return raw + delta
        raise ValueError("RVA is outside PE sections")

    def export(self, symbol):
        if not isinstance(symbol, str) or not 1 <= len(symbol) <= 128:
            raise ValueError("Invalid export name")
        export_rva, export_size = self.directory(0)
        if not export_rva or export_size < 40:
            raise ValueError("No PE export directory")
        if export_rva + export_size > self.image_size:
            raise ValueError("Export directory exceeds image")
        exported = self.file_offset(export_rva, 40)
        functions, names, func_table, name_table, ordinal_table = struct.unpack_from("<IIIII", self.data, exported + 20)
        # Several names may legitimately alias one export ordinal.
        if functions > 65536 or names > 65536:
            raise ValueError("Export table exceeds inspection limit")
        self.file_offset(func_table, functions * 4)
        self.file_offset(name_table, names * 4)
        self.file_offset(ordinal_table, names * 2)
        for index in range(names):
            name = self.value("<I", self.file_offset(name_table + index * 4, 4))
            text = bytearray()
            for byte in range(129):
                character = self.data[self.file_offset(name + byte)]
                if not character: break
                text.append(character)
            else:
                raise ValueError("Unterminated or oversized export name")
            if text.decode("ascii") == symbol:
                ordinal = self.value("<H", self.file_offset(ordinal_table + index * 2, 2))
                if ordinal >= functions: raise ValueError("Invalid export ordinal")
                rva = self.value("<I", self.file_offset(func_table + ordinal * 4, 4))
                if export_rva <= rva < export_rva + export_size:
                    raise ValueError("Forwarded export is not an inline target; inspect the destination module")
                return rva
        raise ValueError("Export not found")

    def identity(self):
        return {"architecture": self.architecture, "image_base": self.image_base,
                "image_size": self.image_size, "timestamp": self.timestamp, "checksum": self.checksum,
                "entry_rva": self.entry_rva, "has_tls": bool(self.directory(9)[1]),
                "has_clr": bool(self.directory(14)[1]),
                "sha256": hashlib.sha256(self.data).hexdigest()}


def inspect_entry(path, *, symbol=None, rva=None, prefix_length=16):
    if ((symbol is None) == (rva is None) or type(prefix_length) is not int or
            not 5 <= prefix_length <= 32):
        raise ValueError("Provide one target and a 5-32 byte entry prefix")
    image = PeImage(path)
    if symbol is not None: rva = image.export(symbol)
    offset = image.file_offset(rva, prefix_length, executable=True)
    return {"architecture": image.architecture, "target_rva": rva,
            "entry_prefix_hex": image.data[offset:offset + prefix_length].hex(),
            "target_module_sha256": hashlib.sha256(image.data).hexdigest()}
