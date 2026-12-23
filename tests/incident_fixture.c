// Build with clang-cl /Od and no CRT. SHIM_HOST enables an optional startup extension.
#ifdef SHIM_HOST
// This fixture uses Windows SDK imports and no C runtime startup.
// Declare only the kernel32 imports used by this freestanding test executable.
typedef unsigned short WCHAR;
typedef unsigned long DWORD;
typedef void* HMODULE;
typedef void (__stdcall *Proc)(void);
#define LOAD_LIBRARY_SEARCH_APPLICATION_DIR 0x200
#define LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR 0x100
#define LOAD_LIBRARY_SEARCH_DEFAULT_DIRS 0x1000
#define STD_OUTPUT_HANDLE ((DWORD)-11)
__declspec(dllimport) DWORD __stdcall GetEnvironmentVariableW(const WCHAR*, WCHAR*, DWORD);
__declspec(dllimport) HMODULE __stdcall LoadLibraryExW(const WCHAR*, void*, DWORD);
__declspec(dllimport) Proc __stdcall GetProcAddress(HMODULE, const char*);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) void* __stdcall GetStdHandle(DWORD);
__declspec(dllimport) int __stdcall WriteFile(void*, const void*, DWORD, DWORD*, void*);

typedef int (__cdecl *Calculate)(int);
typedef int (__cdecl *Divide)(int, int, Calculate);
#ifdef INLINE_HOOK_HOST
typedef int (__cdecl *InstallHook)(void);
typedef int (__cdecl *RemoveHook)(void);
static RemoveHook remove_hook;
static int hook_ready;
#else
static Divide divide;
#endif
volatile int shim_ready;

__declspec(noinline) __declspec(dllexport) int MenderShimReady(void) {
#ifdef INLINE_HOOK_HOST
    shim_ready = hook_ready;
#else
    shim_ready = divide != 0;
#endif
    return shim_ready;
}
#endif

#ifdef INLINE_HOOK_HOST
__declspec(dllexport)
#endif
volatile int divisor;

__declspec(noinline) __declspec(dllexport) int calculate(int value) {
#ifdef FIXED
    if (!divisor) return 0;
#endif
    return value / divisor;
}

__declspec(noinline) __declspec(dllexport) int run_case(void) {
#if defined(SHIM_HOST) && !defined(INLINE_HOOK_HOST)
    if (divide) return divide(42, divisor, calculate);
#endif
    int result = calculate(42);
    return result;
}

int mainCRTStartup(void) {
#ifdef SHIM_HOST
    WCHAR enabled[2];
    WCHAR shim_path[520];
    DWORD path_length = GetEnvironmentVariableW(L"MENDER_SHIM_PATH", shim_path, 520);
    if (path_length >= 520) return 17;
    if (path_length || (GetEnvironmentVariableW(L"MENDER_DIVISION_SHIM", enabled, 2) == 1
                        && enabled[0] == L'1')) {
        HMODULE module = path_length
            ? LoadLibraryExW(shim_path, 0, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)
            : LoadLibraryExW(L"mender-division.dll", 0, LOAD_LIBRARY_SEARCH_APPLICATION_DIR);
        if (!module) return 100 + (int)GetLastError();
#ifdef INLINE_HOOK_HOST
        InstallHook install_hook = (InstallHook)GetProcAddress(module, "MenderPatchInstallV2");
        remove_hook = (RemoveHook)GetProcAddress(module, "MenderPatchRemoveV2");
        if (!install_hook || !remove_hook) return 11;
        hook_ready = install_hook();
#else
        divide = (Divide)GetProcAddress(module, "MenderDivideV1");
        if (!divide) return 11;
#endif
        if (!MenderShimReady()) return 16;
    }
#ifdef INLINE_HOOK_HOST
    if (hook_ready) {
#else
    if (divide) {
#endif
        if (run_case() != 0) return 12;
        divisor = 7;
        if (run_case() != 6) return 13;
        divisor = -7;
        if (run_case() != -6) return 14;
#ifdef INLINE_HOOK_HOST
        if (!remove_hook()) return 18;
        divisor = 7;
        if (run_case() != 6) return 19;
#endif
        static const char message[] = "division-v1 passed\n";
        DWORD written;
        if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), message, sizeof(message) - 1,
                       &written, 0) || written != sizeof(message) - 1) return 15;
        return 0;
    }
#endif
    return run_case();
}
