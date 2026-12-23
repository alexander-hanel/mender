// Buggy applications for source-withheld discovery evaluation. No patch logic,
// shim loader, exports, or dump handler is present in these executables.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#ifndef DISCOVERY_CASE
#define DISCOVERY_CASE 1
#endif

// Deliberately unchecked API failure: CreateFileMapping/MapViewOfFile can fail.
extern "C" __declspec(noinline) int ReadFirstByte(const char* path) {
    HANDLE file = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    HANDLE mapping = CreateFileMappingW(file, nullptr, PAGE_READONLY, 0, 0, nullptr);
    auto bytes = static_cast<const unsigned char*>(MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0));
    int value = bytes[0];
    UnmapViewOfFile(bytes); CloseHandle(mapping); CloseHandle(file);
    return value;
}

// Zero length underflows the index into a preceding PAGE_NOACCESS page.
extern "C" __declspec(noinline) int LastByte(const unsigned char* bytes, unsigned length) {
    return bytes[static_cast<int>(length)-1];
}

// An absent optional environment variable leaves the destination pointer null.
extern "C" __declspec(noinline) int SettingLength(const char* name) {
    DWORD count = GetEnvironmentVariableA(name, nullptr, 0);
    char* text = count ? static_cast<char*>(HeapAlloc(GetProcessHeap(), 0, count)) : nullptr;
    GetEnvironmentVariableA(name, text, count);
    int length = static_cast<int>(strlen(text));
    HeapFree(GetProcessHeap(), 0, text);
    return length;
}

int main(int argc, char** argv) {
    SetErrorMode(0);
    if (argc != 2) return 2;
    int value;
#if DISCOVERY_CASE == 1
    value = ReadFirstByte(argv[1]);
#elif DISCOVERY_CASE == 2
    auto memory = static_cast<unsigned char*>(VirtualAlloc(nullptr, 8192, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE));
    if (!memory) return 3;
    DWORD old; if (!VirtualProtect(memory, 4096, PAGE_NOACCESS, &old)) return 3;
    memory[4096] = 'A'; memory[4097] = 'Z';
    value = LastByte(memory+4096, static_cast<unsigned>(atoi(argv[1])));
    VirtualFree(memory, 0, MEM_RELEASE);
#else
    SetEnvironmentVariableA("MENDER_DISCOVERY_TEXT", strcmp(argv[1], "missing") == 0 ? nullptr : argv[1]);
    value = SettingLength("MENDER_DISCOVERY_TEXT");
#endif
    // The caller has a visible error path. The independent tests still decide
    // which invalid inputs should take it; the model receives no expected output.
    if (value < 0) puts("unavailable"); else printf("%d\n", value);
    return 0;
}
