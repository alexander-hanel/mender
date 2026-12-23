"""Read a small exception summary from a minidump without loading its memory streams.

Layouts: Windows SDK minidumpapiset.h (MINIDUMP_EXCEPTION_STREAM and
MINIDUMP_MODULE), winnt.h (x86 and AMD64 CONTEXT). Dump addresses are runtime
addresses, not file RVAs or preferred-image virtual addresses.
"""
import json
import argparse
from datetime import datetime, timezone
import re
import shutil
import struct
from pathlib import Path, PureWindowsPath

from .pe import PeImage
from .server import digest

EXCEPTION_NAMES = {
    0xc0000005: 'EXCEPTION_ACCESS_VIOLATION', 0xc0000006: 'EXCEPTION_IN_PAGE_ERROR',
    0xc000001d: 'EXCEPTION_ILLEGAL_INSTRUCTION', 0xc0000094: 'EXCEPTION_INT_DIVIDE_BY_ZERO',
    0xc0000095: 'EXCEPTION_INT_OVERFLOW', 0xc00000fd: 'EXCEPTION_STACK_OVERFLOW',
    0xc0000374: 'STATUS_HEAP_CORRUPTION', 0xc0000409: 'STATUS_STACK_BUFFER_OVERRUN',
    0xc0000602: 'STATUS_FAIL_FAST_EXCEPTION', 0x80000003: 'EXCEPTION_BREAKPOINT',
    0xe06d7363: 'MSVC_CPP_EXCEPTION',
}


def debugger_stack(text):
    """Read CDB's kb table; return addresses are not instruction addresses.

    This imports a debugger's unwind result, never guesses frames from stack
    words. Keep the original output as the authority for symbols and warnings.
    """
    frames, active = [], False
    for line in text.splitlines():
        if 'Call Site' in line and 'RetAddr' in line:
            active = True
            continue
        if not active: continue
        match = re.match(r'^\s*([0-9a-fA-F`]{8,17})\s+:.*?\s:\s(.+?)\s*$', line)
        if match:
            frames.append({'frame': len(frames), 'return_address': hex(int(match[1].replace('`',''),16)),
                           'call_site': match[2][:240]})
        else:
            # Indexed k/kb output may include Child-SP and RetAddr columns.
            match = re.match(r'^\s*(?:[0-9a-fA-F]{1,3}\s+)?([0-9a-fA-F`]{8,17})\s+([0-9a-fA-F`]{8,17})\s+(?:.*?\s:\s)?([^:\r\n]+)$', line)
            if match:
                frames.append({'frame': len(frames), 'stack_pointer': hex(int(match[1].replace('`',''),16)),
                               'return_address': hex(int(match[2].replace('`',''),16)), 'call_site': match[3].strip()[:240]})
            elif frames: break
        if len(frames) == 64: break
    return {'status': 'debugger_reported' if frames else 'unavailable', 'frames': frames,
            'provenance': 'CDB output; symbol names and unwind quality depend on the debugger',
            'gap': None if frames else 'No supported debugger stack table was found.'}


def summarize_dump(path):
    with Path(path).open('rb') as stream:
        size = stream.seek(0, 2)

        def read(offset, length):
            if offset < 0 or length < 0 or length > 262144 or offset + length > size:
                raise ValueError('Minidump range is outside the file or read budget')
            stream.seek(offset)
            data = stream.read(length)
            if len(data) != length: raise ValueError('Truncated minidump')
            return data

        signature, version, count, directory = struct.unpack_from('<IIII', read(0, 32))
        if signature != 0x504d444d or version & 0xffff != 0xa793 or count > 256:
            raise ValueError('Invalid minidump header')
        streams = {}
        for kind, length, offset in struct.iter_unpack('<III', read(directory, count * 12)):
            if offset + length > size: raise ValueError('Invalid minidump stream range')
            if kind in (4, 6, 7, 15):
                if kind in streams: raise ValueError('Duplicate minidump analysis stream')
                streams[kind] = (offset, length)
        if 6 not in streams:
            return {'status': 'no_exception', 'gap': 'The dump has no exception stream; debugger analysis is required.'}
        offset, length = streams[6]
        if length < 168: raise ValueError('Truncated minidump exception stream')
        data = read(offset, 168)
        thread, = struct.unpack_from('<I', data)
        code, flags, _, address, number = struct.unpack_from('<IIQQI', data, 8)
        if number > 15: raise ValueError('Invalid exception parameter count')
        parameters = struct.unpack_from('<' + 'Q' * number, data, 40)
        result = {'status': 'exception', 'thread_id': thread, 'code': hex(code),
                  'flags': flags, 'address': hex(address), 'parameters': [hex(x) for x in parameters]}
        result['exception_name'] = EXCEPTION_NAMES.get(code, 'UNKNOWN_EXCEPTION')
        stamp = struct.unpack('<I', read(20, 4))[0]
        result['dump_timestamp_utc'] = datetime.fromtimestamp(stamp, timezone.utc).isoformat() if stamp else None
        result['stack'] = {'status': 'unavailable', 'frames': [],
                           'gap': 'A dump exception context does not include an unwound stack. Supply debugger output.'}
        if 15 in streams:
            misc, length = streams[15]
            if length >= 24:
                declared, valid, pid, created = struct.unpack('<IIII', read(misc,16))
                if 24 <= declared <= length:
                    if valid & 1: result['process_id'] = pid
                    if valid & 2 and created:
                        result['process_created_utc'] = datetime.fromtimestamp(created, timezone.utc).isoformat()
        if code in (0xc0000005, 0xc0000006) and number >= 2:
            result['memory_access'] = {'operation': {0: 'read', 1: 'write', 8: 'execute'}.get(parameters[0], 'unknown'),
                                       'address': hex(parameters[1])}
            if code == 0xc0000006 and number >= 3:
                result['memory_access']['underlying_status'] = hex(parameters[2] & 0xffffffff)
        context_size, context_rva = struct.unpack_from('<II', data, 160)
        if context_rva + context_size > size: raise ValueError('Truncated minidump context')
        # Read only the fixed register portion, never XSTATE or the stack/memory.
        context = read(context_rva, min(context_size, 256)) if context_size else b''
        result['context'] = context_registers(context)
        if 7 in streams:
            system, length = streams[7]
            if length < 2: raise ValueError('Truncated minidump system info')
            result['system_processor_architecture'] = struct.unpack('<H', read(system, 2))[0]
        matches = []
        if 4 in streams:
            offset, length = streams[4]
            if length < 4: raise ValueError('Truncated minidump module stream')
            count, = struct.unpack('<I', read(offset, 4))
            if count > 2048 or 4 + count * 108 > length: raise ValueError('Invalid minidump module count')
            for index in range(count):
                base, image_size, checksum, timestamp, name_rva = struct.unpack('<QIIII', read(offset + 4 + index*108, 24))
                if base <= address < base + image_size:
                    name_size, = struct.unpack('<I', read(name_rva, 4))
                    if name_size > 32768 or name_size % 2: raise ValueError('Invalid minidump module name')
                    name = read(name_rva + 4, name_size).decode('utf-16-le')
                    matches.append({'name': PureWindowsPath(name).name[:256], 'path': name,
                                    'base': hex(base), 'rva': address-base, 'image_size': image_size,
                                    'timestamp': timestamp, 'checksum': checksum})
        if len(matches) > 1: raise ValueError('Ambiguous fault address in overlapping dump modules')
        if matches:
            result['fault_module'] = matches[0]
            result['fault_location'] = matches[0]['name']+'+'+hex(matches[0]['rva'])
        else:
            result['fault_module_gap'] = 'Fault address is outside the recorded modules; it may be JIT code or a corrupt pointer.'
        return result


def context_registers(data):
    def value(fmt, offset): return struct.unpack_from(fmt, data, offset)[0]
    if len(data) >= 204 and value('<I', 0) & 0x00ff0000 == 0x10000:
        architecture, flags, fmt = 'ia32', value('<I', 0), '<I'
        integer = {'edi': 156, 'esi': 160, 'ebx': 164, 'edx': 168, 'ecx': 172, 'eax': 176}
        control = {'ebp': 180, 'eip': 184, 'eflags': 192, 'esp': 196}
    elif len(data) >= 256 and value('<I', 48) & 0x00ff0000 == 0x100000:
        architecture, flags, fmt = 'intel64', value('<I', 48), '<Q'
        integer = {name: 120+8*i for i, name in enumerate(
            ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15']) if name != 'rsp'}
        control = {'rsp': 152, 'rip': 248}
    else:
        return {'status': 'unavailable', 'gap': 'Missing, truncated or unsupported CPU context'}
    fields = {**(integer if flags & 2 else {}), **(control if flags & 1 else {})}
    registers = {name: hex(value(fmt, offset)) for name, offset in fields.items()}
    if architecture == 'intel64' and flags & 1: registers['eflags'] = hex(value('<I', 68))
    return {'status': 'captured', 'architecture': architecture, 'flags': hex(flags), 'registers': registers}


def incident_crash(folder, info=None):
    folder = Path(folder)
    info = info or json.loads((folder/'metadata.json').read_text())
    path = folder/'crash.dmp'
    if not path.is_file():
        return {'status': 'unavailable', 'gap': 'No crash dump is stored; runtime fault details are unknown.'}
    expected = info.get('dump_sha256')
    if not expected or digest(path) != expected: raise ValueError('Crash dump identity differs')
    result = summarize_dump(path)
    result['dump_sha256'] = expected
    debugger_receipt = folder/'crash-debugger.json'
    if debugger_receipt.is_file():
        receipt = json.loads(debugger_receipt.read_text())
        output = folder/'crash-debugger.txt'
        if receipt.get('dump_sha256') != expected or not output.is_file() or digest(output) != receipt.get('output_sha256'):
            raise ValueError('Debugger evidence identity differs')
        stack = debugger_stack(output.read_text(encoding='utf-8-sig', errors='replace'))
        result['stack'] = {**stack, 'frames': stack['frames'][:16],
                           'additional_frames': max(0,len(stack['frames'])-16),
                           'output_path': str(output), 'output_sha256': receipt['output_sha256']}
    module = result.get('fault_module')
    if module:
        # Matching PE metadata is evidence of a candidate file, not proof that
        # every byte in memory was identical (packing and runtime writes matter).
        candidates = [(folder/'source.exe', info.get('executable', ''), info['source_sha256'])]
        candidates += [(folder/'modules'/(m['sha256']+'.dll'), m['name'], m['sha256'])
                       for m in info.get('module_artifacts', [])]
        matches = []
        for binary, name, checksum in candidates:
            if PureWindowsPath(name).name.casefold() != module['name'].casefold() or not binary.is_file(): continue
            image = PeImage(binary).identity()
            if (image['sha256'] == checksum and image['timestamp'] == module['timestamp'] and
                    image['image_size'] == module['image_size'] and
                    (not module['checksum'] or image['checksum'] == module['checksum'])):
                matches.append({'sha256': checksum, 'decompiler_address': hex(image['image_base']+module['rva'])})
        module.pop('path')  # Avoid flooding model requests with long dump paths.
        module['file_candidates'] = matches[:4]
        module['identity_note'] = 'PE metadata match only; loaded memory may differ from the file.'
    return result


def main():
    parser = argparse.ArgumentParser(description='Create a crash report from a dump and optional existing CDB output')
    parser.add_argument('--dump')
    parser.add_argument('--incident', help='Bind debugger output to an existing incident and expose its stack to the agent')
    parser.add_argument('--debugger-log')
    parser.add_argument('--output')
    args = parser.parse_args()
    folder = Path(args.incident).resolve() if args.incident else None
    if not args.dump:
        if not folder: parser.error('Provide --dump or --incident')
        args.dump = str(folder/'crash.dmp')
    if not args.output:
        if not folder: parser.error('Provide --output or --incident')
        args.output = str(folder/'crash-summary.json')
    if folder:
        info = json.loads((folder/'metadata.json').read_text())
        if Path(args.dump).resolve() != folder/'crash.dmp' or digest(args.dump) != info.get('dump_sha256'):
            raise ValueError('Debugger import must match the incident dump')
    report = summarize_dump(args.dump)
    report.update(dump_sha256=digest(args.dump), dump_path=str(Path(args.dump).resolve()),
                  observation_note='Fault observations; the root-cause diagnosis is a separate analysis artifact.')
    if args.debugger_log:
        log=Path(args.debugger_log)
        report['stack']={**debugger_stack(log.read_text(encoding='utf-8-sig', errors='replace')),
                         'output_path':str(log.resolve()), 'output_sha256':digest(log),
                         'association':'Operator-supplied output for this dump'}
    from .server import atomic_json
    if folder and args.debugger_log:
        destination = folder/'crash-debugger.txt'
        if log.resolve() != destination: shutil.copyfile(log,destination)
        atomic_json(folder/'crash-debugger.json', {'dump_sha256':report['dump_sha256'],
                    'output_sha256':digest(destination), 'association':'operator_supplied',
                    'recorded_utc':datetime.now(timezone.utc).isoformat()})
    atomic_json(Path(args.output), report)
    print(json.dumps({'report':args.output, 'exception':report.get('exception_name'),
                      'fault_location':report.get('fault_location')}))


if __name__ == '__main__': main()
