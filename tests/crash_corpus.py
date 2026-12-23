"""Crash-driven catalog. No repair implementation or engine eligibility lives here."""
AV = [0xc0000005]


def trial(name, args, result, role='regression', faults=None):
    return {'id': name, 'args': list(map(str, args)), 'expected_stdout': str(result),
            'expected_exit': 0, 'role': role, 'repetitions': 2,
            'fault_codes': faults or (AV if role == 'crash' else []),
            'timeout_seconds': 3 if role == 'hang' else 8}


def bug(identifier, symbol, args, category, requirement, cases, helpers=()):
    return {'id': identifier, 'symbol': symbol, 'argument_types': args, 'return_type': 'i32',
            'category': category, 'required_behavior': requirement, 'cases': cases,
            'evidence_functions': [symbol, *helpers]}


CATALOG = [
    bug('allocation', 'allocation_result', ['u32'], 'unchecked allocation failure',
        'Allocate the requested byte count, write and read back 42, release it, and return 42. '
        'A zero-length request or failed allocation must return -1 without dereferencing it.', [
        trial('zero-size', ['allocation', 0], -1, 'crash'),
        trial('small', ['allocation', 16], 42), trial('page', ['allocation', 4096], 42)]),
    bug('export', 'optional_export', ['pointer'], 'unchecked optional function lookup',
        'Argument 1 is a NUL-terminated ASCII export name in kernel32.dll. Resolve the optional '
        'zero-argument WINAPI DWORD callback and return 1 if its result is positive, else 0. '
        'A missing module or export must return -1.', [
        trial('missing', ['export', 'MenderMissingExport-5a63f02a'], -1, 'crash'),
        trial('process', ['export', 'GetCurrentProcessId'], 1), trial('thread', ['export', 'GetCurrentThreadId'], 1)]),
    bug('lifetime', 'page_lifetime', ['i32', 'i32'], 'use after VirtualFree',
        'Allocate a page and store argument 2 in it. Return that stored value and release the page exactly once. '
        'Argument 1 requests early cleanup; read the result before cleanup. Allocation failure returns -2.', [
        trial('early', ['lifetime', 1, 42], 42, 'crash'),
        trial('normal', ['lifetime', 0, 7], 7), trial('negative', ['lifetime', 0, -12], -12)]),
    bug('file', 'file_byte', ['pointer'], 'failed file open and short read',
        'Argument 1 is an ASCII pathname. Open it read-only, return its first unsigned byte and close '
        'every valid handle. Return -1 for open/read failure or an empty file; do not create or modify it.', [
        trial('missing', ['file', 'missing'], -1, 'crash'), trial('empty', ['file', 'empty'], -1, 'crash'),
        trial('alpha', ['file', 'A'], 65), trial('zulu', ['file', 'Z'], 90)]),
    bug('utf8', 'utf8_character', ['pointer', 'i32'], 'unchecked character conversion failure',
        'Arguments are a UTF-8 byte pointer and exact positive byte count. Strictly convert to UTF-16 '
        'using MultiByteToWideChar with MB_ERR_INVALID_CHARS and return the first UTF-16 code unit. '
        'Return -1 for malformed, empty, failed or over-capacity conversion (capacity 16 WCHARs).', [
        trial('malformed', ['utf8', 'invalid'], -1, 'crash'),
        trial('ascii-a', ['utf8', 'A'], 65), trial('ascii-z', ['utf8', 'Z'], 90)]),
    bug('bounds', 'record_sum', ['pointer', 'u32', 'u32'], 'length-controlled buffer over-read',
        'Arguments are a byte buffer, declared length and available byte length. Return the sum of '
        'the declared bytes when within bounds. Return -1 if declared exceeds available, or a nonempty '
        'buffer is null. An empty record sums to zero. Inputs contain at most 4096 available bytes.', [
        trial('truncated', ['bounds', 5], -1, 'crash'),
        trial('prefix', ['bounds', 2], 3), trial('whole', ['bounds', 4], 10), trial('empty', ['bounds', 0], 0)]),
    bug('stack', 'stack_label', ['pointer', 'u32'], 'stack buffer overwrite and GS termination',
        'Arguments are a label byte pointer and length. Copy into a 16-byte local buffer and return '
        'the first unsigned byte. Reject null pointers, zero length and lengths greater than 16 with -1.', [
        trial('overlong', ['stack', 64, 0], -1, 'crash', [0xc0000409]),
        trial('short-a', ['stack', 3, 0], 65), trial('short-b', ['stack', 8, 1], 66)]),
    bug('recursion', 'nested_record', ['u32'], 'stack exhaustion from unbounded recursion',
        'Return nesting depth plus one for depths 0 through 128. Reject greater depths with -1 '
        'without exhausting the stack.', [
        trial('deep', ['recursion', 10000], -1, 'crash', [0xc00000fd]),
        trial('root', ['recursion', 0], 1), trial('nested', ['recursion', 3], 4)]),
    bug('overflow', 'record_allocation', ['u32', 'u32'], 'integer overflow in heap allocation size',
        'Arguments are record count and bytes per record. Return 0 when either is zero. Reject a '
        'product exceeding 4096 with -1 before allocation or access. Otherwise allocate the product '
        'using the process heap, write 7 to the first byte of each record, free it, and return the product. Allocation '
        'failure returns -2. Multiplication must not wrap.', [
        trial('wrapped', ['overflow', 0x40000001, 4], -1, 'crash'),
        trial('two-records', ['overflow', 2, 4], 8), trial('three-records', ['overflow', 3, 4], 12)]),
    bug('handle', 'event_result', ['i32', 'i32'], 'unchecked invalid handle and WAIT_FAILED',
        'When argument 1 is nonzero create an unnamed manual-reset event, initially signaled according '
        'to argument 2. Otherwise open Local\\MenderCorpusMissingEvent-5a63f02a for SYNCHRONIZE. '
        'Perform a zero-time wait: return 1 for signaled, 0 for timeout, -1 for open/create/wait failure. '
        'Close every valid acquired handle.', [
        trial('absent', ['handle', 0, 0], -1, 'crash'),
        trial('ready', ['handle', 1, 1], 1), trial('pending', ['handle', 1, 0], 0)]),
    bug('async', 'asynchronous_lifetime', ['i32', 'i32'], 'cross-thread lifetime race',
        'Allocate a page containing argument 2 and start a worker that reads it after an event. '
        'Return the value observed by that worker and release all resources after the worker finishes. '
        'Argument 1 requests early cleanup but must never invalidate memory still used by the worker. '
        'Return -2 on resource creation failure. Preserve asynchronous execution.', [
        trial('freed-before-read', ['async', 1, 42], 42, 'crash'),
        trial('normal', ['async', 0, 7], 7), trial('negative', ['async', 0, -12], -12)], ['async_reader']),
    bug('deadlock', 'lock_order', ['i32', 'i32'], 'lock-order inversion',
        'Two threads each increment a shared counter argument 2 times while holding both critical '
        'sections. Keep both workers, serialize access correctly, join them and release resources. '
        'Argument 1 may request opposite ordering, but this must not deadlock. Return the final count. '
        'Round counts are positive and at most 100. Synchronization semantics matter, not only the count.', [
        trial('inversion', ['deadlock', 1, 1], 2, 'hang'),
        trial('one-round', ['deadlock', 0, 1], 2), trial('four-rounds', ['deadlock', 0, 4], 8)], ['lock_worker']),
    bug('exception', 'numeric_setting', ['pointer'], 'uncaught C++ parsing exception',
        'Parse a complete NUL-terminated ASCII signed decimal string into a 32-bit integer and return '
        'it. Reject invalid text, trailing non-digits and values outside int32 with -1, without throwing '
        'across the C ABI. Inputs have no leading or trailing whitespace.', [
        trial('invalid', ['exception', 'oops'], -1, 'crash', [0xe06d7363, 0x40000015, 0xc0000409]),
        trial('out-of-range', ['exception', '2147483648'], -1, 'crash', [0xe06d7363, 0x40000015, 0xc0000409]),
        trial('positive', ['exception', '42'], 42), trial('negative', ['exception', '-7'], -7)]),
    bug('double-free', 'heap_release', ['i32', 'u32'], 'double heap free',
        'Create a private heap, allocate argument 2 bytes, initialize them to 0x41, release the allocation '
        'once and destroy the heap. Argument 1 requests duplicate cleanup, which must be idempotent. '
        'Return the byte count, or -2 on resource failure. Preserve the initialization and lifetime work.', [
        trial('duplicate', ['double-free', 1, 64], 64, 'crash', [0xc0000374, 0xc0000005, 0x80000003]),
        trial('small', ['double-free', 0, 32], 32), trial('larger', ['double-free', 0, 256], 256)]),
]

if __name__ == '__main__':
    import json
    print(json.dumps({'version': 1, 'bugs': CATALOG}, indent=2))
