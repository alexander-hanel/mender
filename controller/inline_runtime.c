// Common installer linked with each incident-specific repair. The generated
// patch_abi.h supplies the exact target and preconditions. The repair source
// compiles separately so its preprocessor macros cannot change these checks.
#include <windows.h>
#include <bcrypt.h>
#include <tlhelp32.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#include <stdio.h>

// Compare file bytes with loaded bytes after undoing the loader's base relocations.
// Read complete operands even when the checked prefix ends inside an operand.
static int entry_matches(HMODULE module, const IMAGE_NT_HEADERS *nt,
                         uintptr_t preferred_base, uintptr_t address, const BYTE *expected, SIZE_T length) {
    BYTE actual[32], touched[32] = {0};
    uintptr_t base = (uintptr_t)module, size = nt->OptionalHeader.SizeOfImage;
    uintptr_t delta = base - preferred_base;
    SIZE_T copied = 0;
    if (!length || length > sizeof(actual) || address < base ||
        address - base > size || length > size - (address - base) ||
        !ReadProcessMemory(GetCurrentProcess(), (void *)address, actual, length, &copied) ||
        copied != length) return 0;
    if (!delta) return memcmp(actual, expected, length) == 0;
    if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_BASERELOC)
        return memcmp(actual, expected, length) == 0;
    IMAGE_DATA_DIRECTORY directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (!directory.Size) return memcmp(actual, expected, length) == 0;
    if (!directory.VirtualAddress || directory.VirtualAddress > size ||
        directory.Size > size - directory.VirtualAddress || directory.Size > 16 * 1024 * 1024)
        return 0;
    BYTE *relocations = (BYTE *)HeapAlloc(GetProcessHeap(), 0, directory.Size);
    if (!relocations) return 0;
    int okay = 0;
    if (!ReadProcessMemory(GetCurrentProcess(), (void *)(base + directory.VirtualAddress),
                           relocations, directory.Size, &copied) || copied != directory.Size)
        goto done;
    SIZE_T offset = 0;
    while (offset < directory.Size) {
        IMAGE_BASE_RELOCATION block;
        if (directory.Size - offset < sizeof(block)) goto done;
        memcpy(&block, relocations + offset, sizeof(block));
        if (block.SizeOfBlock < sizeof(block) || block.SizeOfBlock > directory.Size - offset ||
            (block.SizeOfBlock - sizeof(block)) % sizeof(WORD)) goto done;
        for (SIZE_T index = sizeof(block); index < block.SizeOfBlock; index += sizeof(WORD)) {
            WORD item; memcpy(&item, relocations + offset + index, sizeof(item));
            unsigned type = item >> 12;
            if (type == IMAGE_REL_BASED_ABSOLUTE) continue;
#ifdef _WIN64
            if (type != IMAGE_REL_BASED_DIR64) goto done;
            uint64_t operand;
#else
            if (type != IMAGE_REL_BASED_HIGHLOW) goto done;
            uint32_t operand;
#endif
            uintptr_t rva = (uintptr_t)block.VirtualAddress + (item & 0xfff);
            if (rva > size || sizeof(operand) > size - rva) goto done;
            uintptr_t location = base + rva;
            if (location >= address + length || location + sizeof(operand) <= address) continue;
            if (!ReadProcessMemory(GetCurrentProcess(), (void *)location, &operand,
                                   sizeof(operand), &copied) || copied != sizeof(operand)) goto done;
            operand -= delta;
            for (SIZE_T byte = 0; byte < sizeof(operand); ++byte) {
                uintptr_t current = location + byte;
                if (current < address || current >= address + length) continue;
                SIZE_T slot = current - address;
                if (touched[slot]) goto done;
                touched[slot] = 1;
                actual[slot] = ((BYTE *)&operand)[byte];
            }
        }
        offset += block.SizeOfBlock;
    }
    okay = memcmp(actual, expected, length) == 0;
done:
    HeapFree(GetProcessHeap(), 0, relocations);
    return okay;
}

#ifndef MENDER_ENTRY_IDENTITY_TEST
#include "MinHook.h"
#include "patch_abi.h"

MenderTargetFunction MenderOriginal;
#ifdef MENDER_DEFINE_ABI_ADAPTER
MENDER_DEFINE_ABI_ADAPTER
#endif

static void *hook_target;
static int installed;
static int process_lifetime;
static DWORD install_status;
static DWORD install_detail;
static HMODULE retained_target;
static HANDLE retained_file = INVALID_HANDLE_VALUE;
static const BYTE expected_hash[32] = MENDER_TARGET_HASH_BYTES;
static const BYTE expected_entry[MENDER_ENTRY_LENGTH] = MENDER_ENTRY_BYTES;

// Only installation emits debug strings: never the per-call repair hot path or
// DllMain. The debugger records these as target output, separately from its own
// verified bootstrap result. Preserve the thread's last-error value.
static void install_trace(const char *event, void *target, void *trampoline) {
    DWORD saved = GetLastError();
    char enabled[8];
    if (GetEnvironmentVariableA("MENDER_DEBUG_STRINGS", enabled, sizeof(enabled)) == 1 && enabled[0] == '0') {
        SetLastError(saved); return;
    }
    SYSTEMTIME now; GetSystemTime(&now);
    char text[640];
    snprintf(text, sizeof(text), "Mender {\"component\":\"shim\",\"event\":\"%s\","
        "\"timestamp_utc\":\"%04u-%02u-%02uT%02u:%02u:%02u.%03uZ\","
        "\"pid\":%lu,\"tid\":%lu,\"install_stage\":%lu,\"hook_status\":%lu,"
        "\"target\":\"%p\",\"trampoline\":\"%p\"}\n", event,
        now.wYear,now.wMonth,now.wDay,now.wHour,now.wMinute,now.wSecond,now.wMilliseconds,
        (unsigned long)GetCurrentProcessId(),(unsigned long)GetCurrentThreadId(),
        (unsigned long)install_status,(unsigned long)install_detail,target,trampoline);
    OutputDebugStringA(text);SetLastError(saved);
}

static int module_file_sha256(HMODULE module, BYTE result[32], uintptr_t *preferred_base, HANDLE *locked) {
    WCHAR path[32768];
    DWORD length = GetModuleFileNameW(module, path, 32768);
    if (!length || length >= 32768) return 0;
    HANDLE file = CreateFileW(path, GENERIC_READ,
        FILE_SHARE_READ, 0, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, 0);
    if (file == INVALID_HANDLE_VALUE) return 0;
    // The loader may update the mapped ImageBase. Recover the preferred base
    // from the same file handle used for full-image identity verification.
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS nt;
    DWORD read = 0;
    if (!ReadFile(file, &dos, sizeof(dos), &read, 0) || read != sizeof(dos) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < 64 || dos.e_lfanew >= 128*1024*1024 ||
        SetFilePointer(file, dos.e_lfanew, 0, FILE_BEGIN) == INVALID_SET_FILE_POINTER ||
        !ReadFile(file, &nt, sizeof(nt), &read, 0) || read != sizeof(nt) ||
        nt.Signature != IMAGE_NT_SIGNATURE || nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR_MAGIC ||
        SetFilePointer(file, 0, 0, FILE_BEGIN) == INVALID_SET_FILE_POINTER) {
        CloseHandle(file); return 0;
    }
    *preferred_base = (uintptr_t)nt.OptionalHeader.ImageBase;
    BCRYPT_ALG_HANDLE algorithm = 0;
    BCRYPT_HASH_HANDLE hash = 0;
    int okay = 0;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, 0, 0) < 0)
        goto done;
    if (BCryptCreateHash(algorithm, &hash, 0, 0, 0, 0, 0) < 0)
        goto done;
    BYTE buffer[65536];
    DWORD count;
    for (;;) {
        if (!ReadFile(file, buffer, sizeof(buffer), &count, 0)) goto done;
        if (!count) break;
        if (BCryptHashData(hash, buffer, count, 0) < 0) goto done;
    }
    if (BCryptFinishHash(hash, result, 32, 0) >= 0) okay = 1;
done:
    if (hash) BCryptDestroyHash(hash);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    if (okay) *locked = file;
    else CloseHandle(file);
    return okay;
}

// Basenames alone are ambiguous: Windows can map two DLLs with the same name.
// Take a reference before inspecting each candidate and choose by exact file hash.
// Hold the verified file open against writes/deletes until the hook is removed.
static HMODULE select_target(uintptr_t *preferred_base, HANDLE *locked) {
    HANDLE snapshot = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 8; ++attempt) {
        snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
        if (snapshot != INVALID_HANDLE_VALUE || GetLastError() != ERROR_BAD_LENGTH) break;
        Sleep(1);
    }
    if (snapshot == INVALID_HANDLE_VALUE) { install_status = 17; return 0; }
    HMODULE selected = 0;
    MODULEENTRY32W item; memset(&item, 0, sizeof(item)); item.dwSize = sizeof(item);
    if (Module32FirstW(snapshot, &item)) do {
        HMODULE reference = 0;
        if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                               (LPCWSTR)item.modBaseAddr, &reference)) continue;
        // Obtain the name from the Unicode loader API rather than the snapshot's
        // display name, which can be converted through the system ANSI code page.
        WCHAR path[32768];
        DWORD length = GetModuleFileNameW(reference, path, 32768);
        WCHAR *name = length && length < 32768 ? wcsrchr(path, L'\\') : 0;
        if (!length || length >= 32768 || lstrcmpiW(name ? name + 1 : path, MENDER_TARGET_MODULE_W)) {
            FreeLibrary(reference); continue;
        }
        install_status = 11;
        BYTE hash[32]; uintptr_t base = 0; HANDLE file = INVALID_HANDLE_VALUE;
        if (module_file_sha256(reference, hash, &base, &file) && !memcmp(hash, expected_hash, 32)) {
            if (selected) {
                install_status = 18;
                // Even identical bytes at two bases leave the intended instance ambiguous.
                CloseHandle(file); FreeLibrary(reference);
                CloseHandle(*locked); *locked = INVALID_HANDLE_VALUE;
                FreeLibrary(selected); selected = 0;
                break;
            }
            selected = reference; *preferred_base = base; *locked = file;
        } else {
            if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
            FreeLibrary(reference);
        }
    } while (Module32NextW(snapshot, &item));
    CloseHandle(snapshot);
    return selected;
}

static void *resolve_target(HMODULE module, uintptr_t preferred_base) {
    IMAGE_DOS_HEADER dos; IMAGE_NT_HEADERS headers; SIZE_T copied = 0;
    if (!ReadProcessMemory(GetCurrentProcess(), module, &dos, sizeof(dos), &copied) ||
        copied != sizeof(dos) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
        dos.e_lfanew < 64 || dos.e_lfanew >= 128*1024*1024 ||
        !ReadProcessMemory(GetCurrentProcess(), (BYTE *)module + dos.e_lfanew,
                           &headers, sizeof(headers), &copied) || copied != sizeof(headers)) return 0;
    const IMAGE_NT_HEADERS *nt = &headers;
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR_MAGIC ||
        nt->OptionalHeader.SizeOfImage == 0)
        return 0;
    uintptr_t base = (uintptr_t)module;
    uintptr_t size = (uintptr_t)nt->OptionalHeader.SizeOfImage;
#ifdef MENDER_TARGET_SYMBOL
    uintptr_t address = (uintptr_t)GetProcAddress(module, MENDER_TARGET_SYMBOL);
#else
    uintptr_t address = base + (uintptr_t)MENDER_TARGET_RVA;
#endif
    if (address < base || address - base > size ||
        MENDER_ENTRY_LENGTH > size - (address - base)) return 0;
    MEMORY_BASIC_INFORMATION region;
    if (!VirtualQuery((void *)address, &region, sizeof(region)) ||
        region.State != MEM_COMMIT || region.AllocationBase != module ||
        (region.Protect & (PAGE_GUARD | PAGE_NOACCESS)) ||
        !(region.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) ||
        address + MENDER_ENTRY_LENGTH > (uintptr_t)region.BaseAddress + region.RegionSize)
        return 0;
    if (!entry_matches(module, nt, preferred_base, address, expected_entry, MENDER_ENTRY_LENGTH))
        return 0;
    return (void *)address;
}

__declspec(dllexport) int __cdecl MenderPatchInstallV2(void) {
    install_status = 10;
    install_detail = 0;
    install_trace("patch.install.started", 0, 0);
    if (installed) {install_trace("patch.install.failed",hook_target,(void *)MenderOriginal);return 0;}
    uintptr_t preferred_base = 0;
    HMODULE module = select_target(&preferred_base, &retained_file);
    if (!module) {install_trace("patch.install.failed",0,0);return 0;}
    retained_target = module;
    install_status = 12;
    void *target = resolve_target(module, preferred_base);
    if (!target) goto failed;
    install_status = 13;
    if (!MenderPatchPrepare()) goto failed;
    install_status = 14;
    install_detail = (DWORD)MH_Initialize();
    if (install_detail != MH_OK) goto failed;
    install_status = 15;
    install_detail = (DWORD)MH_CreateHook(target, (void *)MENDER_HOOK_ENTRY, (void **)&MenderOriginal);
    if (install_detail != MH_OK) {
        MH_Uninitialize();
        goto failed;
    }
    install_trace("patch.trampoline.created",target,(void *)MenderOriginal);
    install_status = 16;
    install_detail = (DWORD)MH_EnableHook(target);
    if (install_detail != MH_OK) {
        MH_RemoveHook(target);
        MH_Uninitialize();
        MenderOriginal = 0;
        goto failed;
    }
    hook_target = target;
    installed = 1;
    install_trace("patch.hook.enabled",target,(void *)MenderOriginal);
    return 1;
failed:
    install_trace("patch.install.failed",0,0);
    CloseHandle(retained_file); retained_file = INVALID_HANDLE_VALUE;
    FreeLibrary(retained_target); retained_target = 0;
    return 0;
}

// Called by the startup debugger after DLL loading has returned. Installation
// never runs in DllMain. Startup repairs stay resident until process termination.
__declspec(dllexport) DWORD WINAPI MenderPatchBootstrap(void *unused) {
    (void)unused;
    install_trace("shim.bootstrap.started",0,0);
    HMODULE self = 0;
    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
        (LPCSTR)(uintptr_t)MenderPatchBootstrap, &self))
        {install_trace("shim.bootstrap.failed",0,0);return 0;}
    process_lifetime = 1;
    return MenderPatchInstallV2() ? 1 : (0x80000000UL | install_status | ((install_detail & 0xffff) << 8));
}

// Call only after all threads that could enter this function have quiesced.
__declspec(dllexport) int __cdecl MenderPatchRemoveV2(void) {
    if (process_lifetime || !installed || MH_DisableHook(hook_target) != MH_OK ||
        MH_RemoveHook(hook_target) != MH_OK || MH_Uninitialize() != MH_OK)
        return 0;
    installed = 0;
    hook_target = 0;
    MenderOriginal = 0;
    CloseHandle(retained_file); retained_file = INVALID_HANDLE_VALUE;
    FreeLibrary(retained_target); retained_target = 0;
    return 1;
}
#endif
