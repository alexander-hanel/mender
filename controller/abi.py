"""Explicit function ABI contract for incident-specific inline patches."""
import re

TYPES = {
    "void": "void", "i8": "int8_t", "u8": "uint8_t", "i16": "int16_t",
    "u16": "uint16_t", "i32": "int32_t", "u32": "uint32_t",
    "i64": "int64_t", "u64": "uint64_t", "pointer": "void *",
    "float": "float", "double": "double",
}
CONVENTIONS = {
    "intel64": {"win64": "__cdecl"},
    "ia32": {"cdecl": "__cdecl", "stdcall": "__stdcall",
             "fastcall": "__fastcall", "thiscall": "__thiscall"},
}
SYMBOL = re.compile(r"[A-Za-z_?@$][A-Za-z0-9_?@$]{0,127}\Z")
MODULE = re.compile(r'[^\\/:*?"<>|\x00-\x1f]{1,128}\Z')


def validate_abi(value):
    required = {"architecture", "calling_convention", "return_type", "argument_types",
                "target_module", "target_module_sha256", "entry_prefix_hex", "variadic"}
    if (not isinstance(value, dict) or not required <= set(value) or
            not set(value) <= required | {"target_symbol", "target_rva"} or
            ("target_symbol" in value) == ("target_rva" in value)):
        raise ValueError("Inline patch needs an explicit ABI and target identity")
    arch = value["architecture"]
    convention = value["calling_convention"]
    args = value["argument_types"]
    if (not isinstance(arch, str) or arch not in CONVENTIONS or
            not isinstance(convention, str) or convention not in CONVENTIONS[arch] or
            not isinstance(value["return_type"], str) or value["return_type"] not in TYPES or
            not isinstance(args, list) or len(args) > 16 or
            any(not isinstance(arg, str) or arg not in TYPES or arg == "void" for arg in args) or
            not isinstance(value["variadic"], bool) or value["variadic"] or
            not isinstance(value["target_module"], str) or
            not MODULE.fullmatch(value["target_module"]) or
            value['target_module'].endswith((' ', '.')) or
            not isinstance(value["target_module_sha256"], str) or
            not re.fullmatch(r"[a-f0-9]{64}", value["target_module_sha256"]) or
            not isinstance(value["entry_prefix_hex"], str) or
            not re.fullmatch(r"(?:[a-f0-9]{2}){5,32}", value["entry_prefix_hex"])):
        raise ValueError("Unsupported or incomplete inline patch ABI")
    if ("target_symbol" in value and (not isinstance(value["target_symbol"], str) or
                                      not SYMBOL.fullmatch(value["target_symbol"]))) or (
            "target_rva" in value and (type(value["target_rva"]) is not int or
                                       not 0 <= value["target_rva"] < 2**32)):
        raise ValueError("Unsupported or incomplete inline patch ABI")
    if convention == "thiscall" and (not args or args[0] != "pointer"):
        raise ValueError("x86 thiscall requires a leading this pointer")
    return value


def abi_header(value):
    value = validate_abi(value)
    convention = CONVENTIONS[value["architecture"]][value["calling_convention"]]
    result = TYPES[value["return_type"]]
    arguments = ", ".join(TYPES[arg] for arg in value["argument_types"]) or "void"
    adapter = value['calling_convention'] == 'thiscall'
    if adapter:
        # MSVC C does not accept __thiscall declarations. A fastcall entry takes
        # this in ECX and reserves EDX, leaving all explicit arguments on the
        # stack. It calls the generated C body using an ordinary cdecl interface.
        convention = '__cdecl'
        parameters = ['void *self', 'void *unused_edx'] + [f'{TYPES[kind]} arg{i}'
                      for i, kind in enumerate(value['argument_types'][1:], 1)]
        forwarded = ['self'] + [f'arg{i}' for i in range(1, len(value['argument_types']))]
        prototype = f"{result} __fastcall MenderAbiEntry({', '.join(parameters)})"
        call = f"MenderRepair({', '.join(forwarded)});"
        if result != 'void': call = 'return ' + call
        adapter_text = (prototype + ';\n#define MENDER_HOOK_ENTRY MenderAbiEntry\n'
                        '#define MENDER_DEFINE_ABI_ADAPTER ' + prototype +
                        ' { (void)unused_edx; ' + call + ' }\n')
        # A thiscall trampoline needs its own invocation bridge; it is deliberately
        # opaque in C rather than pretending a cdecl pointer can call it.
        original_type = 'typedef void *MenderTargetFunction;\n'
    else:
        adapter_text = '#define MENDER_HOOK_ENTRY MenderRepair\n'
        original_type = f"typedef {result} ({convention} *MenderTargetFunction)({arguments});\n"
    target = (f'#define MENDER_TARGET_SYMBOL "{value["target_symbol"]}"\n'
              if "target_symbol" in value else
              f'#define MENDER_TARGET_RVA 0x{value["target_rva"]:x}ULL\n')
    image_hash = ",".join(f"0x{byte:02x}" for byte in bytes.fromhex(value["target_module_sha256"]))
    entry = ",".join(f"0x{byte:02x}" for byte in bytes.fromhex(value["entry_prefix_hex"]))
    # A universal character escape keeps the header ASCII and independent of
    # the compiler's source-code page. Resolve the module through Unicode APIs.
    module = ''.join(c if ord(c) < 128 else ('\\u%04x' % ord(c) if ord(c) <= 0xffff else '\\U%08x' % ord(c))
                     for c in value['target_module'])
    return ("#ifndef MENDER_PATCH_ABI_H\n#define MENDER_PATCH_ABI_H\n"
            "#include <stdint.h>\n#define MENDER_ABI_GENERATED 1\n"
            f"#define MENDER_TARGET_CALL {convention}\n"
            f'#define MENDER_TARGET_MODULE "{module}"\n'
            f'#define MENDER_TARGET_MODULE_W L"{module}"\n'
            + target +
            f"#define MENDER_TARGET_HASH_BYTES {{{image_hash}}}\n"
            f"#define MENDER_ENTRY_BYTES {{{entry}}}\n"
            f"#define MENDER_ENTRY_LENGTH {len(bytes.fromhex(value['entry_prefix_hex']))}\n"
            + original_type +
            f"extern MenderTargetFunction MenderOriginal;\n"
            f"{result} {convention} MenderRepair({arguments});\n"
            "int MenderPatchPrepare(void);\n" + adapter_text +
            "#endif\n")


def repair_export(value):
    """link.exe export alias for a C function with this exact x86 ABI."""
    value = validate_abi(value)
    if value['architecture'] == 'intel64': return '/EXPORT:MenderRepair'
    convention = value['calling_convention']
    # x86 decoration counts each stack argument rounded to a DWORD, including
    # fastcall arguments passed in registers. Pointers are four bytes on x86.
    count = sum(8 if kind in ('i64', 'u64', 'double') else 4 for kind in value['argument_types'])
    if convention == 'stdcall': return f'/EXPORT:MenderRepair=_MenderRepair@{count}'
    if convention == 'fastcall': return f'/EXPORT:MenderRepair=@MenderRepair@{count}'
    if convention == 'thiscall': return f'/EXPORT:MenderRepair=@MenderAbiEntry@{count + 4}'
    return '/EXPORT:MenderRepair'
