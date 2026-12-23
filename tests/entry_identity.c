#define MENDER_ENTRY_IDENTITY_TEST
#include "../controller/inline_runtime.c"
#include <stdio.h>

#define CHECK(expression) do { ++checks; if (!(expression)) { fprintf(stderr, "Failed line %d\n", __LINE__); return 1; } } while (0)
int main(void) {
    int checks = 0;
    BYTE *image = (BYTE *)VirtualAlloc(0, 16384, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!image) return 2;
    IMAGE_NT_HEADERS nt = {0};
    nt.OptionalHeader.SizeOfImage = 16384;
    nt.OptionalHeader.ImageBase = (uintptr_t)image - 0x12345000;
    nt.OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    IMAGE_DATA_DIRECTORY *dir = &nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    dir->VirtualAddress = 8192; dir->Size = 12;
    IMAGE_BASE_RELOCATION *block = (IMAGE_BASE_RELOCATION *)(image + 8192);
    block->VirtualAddress = 4096; block->SizeOfBlock = 12;
    WORD *items = (WORD *)(block + 1);
#ifdef _WIN64
    const WORD type = IMAGE_REL_BASED_DIR64;
    uint64_t original = 0x140001234ULL, relocated = original + 0x12345000;
#else
    const WORD type = IMAGE_REL_BASED_HIGHLOW;
    uint32_t original = 0x401234, relocated = original + 0x12345000;
#endif
    items[0] = (type << 12) | 4; items[1] = 0;
    BYTE expected[16]; memset(expected, 0x90, sizeof(expected));
    memcpy(expected + 4, &original, sizeof(original));
    memcpy(image + 4096, expected, sizeof(expected));
    memcpy(image + 4100, &relocated, sizeof(relocated));
    CHECK(entry_matches((HMODULE)image, &nt, (uintptr_t)nt.OptionalHeader.ImageBase, (uintptr_t)image + 4096, expected, 16));
    // Loaded PE headers may contain the actual base; the file base stays authoritative.
    uintptr_t file_base = (uintptr_t)nt.OptionalHeader.ImageBase;
    nt.OptionalHeader.ImageBase = (uintptr_t)image;
    CHECK(entry_matches((HMODULE)image, &nt, file_base, (uintptr_t)image + 4096, expected, 16));
    nt.OptionalHeader.ImageBase = file_base;
    CHECK(entry_matches((HMODULE)image, &nt, (uintptr_t)nt.OptionalHeader.ImageBase, (uintptr_t)image + 4096, expected, 7));
    CHECK(entry_matches((HMODULE)image, &nt, (uintptr_t)nt.OptionalHeader.ImageBase, (uintptr_t)image + 4102, expected + 6, 10));
    image[4096] ^= 1;
    CHECK(!entry_matches((HMODULE)image, &nt, (uintptr_t)nt.OptionalHeader.ImageBase, (uintptr_t)image + 4096, expected, 16));
    image[4096] ^= 1; image[4100] ^= 1;
    CHECK(!entry_matches((HMODULE)image, &nt, (uintptr_t)nt.OptionalHeader.ImageBase, (uintptr_t)image + 4096, expected, 16));
    image[4100] ^= 1; items[1] = items[0];
    CHECK(!entry_matches((HMODULE)image, &nt, (uintptr_t)nt.OptionalHeader.ImageBase, (uintptr_t)image + 4096, expected, 16));
    items[1] = 0; items[0] = (5 << 12) | 4;
    CHECK(!entry_matches((HMODULE)image, &nt, (uintptr_t)nt.OptionalHeader.ImageBase, (uintptr_t)image + 4096, expected, 16));
    items[0] = (type << 12) | 4; block->SizeOfBlock = 7;
    CHECK(!entry_matches((HMODULE)image, &nt, (uintptr_t)nt.OptionalHeader.ImageBase, (uintptr_t)image + 4096, expected, 16));
    block->SizeOfBlock = 12; dir->VirtualAddress = 16380;
    CHECK(!entry_matches((HMODULE)image, &nt, (uintptr_t)nt.OptionalHeader.ImageBase, (uintptr_t)image + 4096, expected, 16));
    dir->VirtualAddress = 8192; dir->Size = 0;
    CHECK(!entry_matches((HMODULE)image, &nt, (uintptr_t)nt.OptionalHeader.ImageBase, (uintptr_t)image + 4096, expected, 16));
    memcpy(image + 4096, expected, 16); nt.OptionalHeader.ImageBase = (uintptr_t)image;
    CHECK(entry_matches((HMODULE)image, &nt, (uintptr_t)nt.OptionalHeader.ImageBase, (uintptr_t)image + 4096, expected, 16));
    CHECK(!entry_matches((HMODULE)image, &nt, (uintptr_t)nt.OptionalHeader.ImageBase, (uintptr_t)image + 16380, expected, 16));
    VirtualFree(image, 0, MEM_RELEASE);
    printf("{\"passed\":true,\"checks\":%d}\n", checks);
    return 0;
}
