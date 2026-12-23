// A real access violation supplies the exception/context for both the controlled
// event-handoff test and an ordinary unhandled crash that actually invokes WER.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cwchar>

static wchar_t** arguments;
static int result = 99;
static LONG handoff(EXCEPTION_POINTERS* exception) {
    SECURITY_ATTRIBUTES security{sizeof(security), nullptr, TRUE};
    HANDLE event = CreateEventW(&security, TRUE, FALSE, nullptr);
    if (!event) return EXCEPTION_EXECUTE_HANDLER;
    JIT_DEBUG_INFO info{}; info.dwSize = sizeof(info);
    info.dwProcessorArchitecture = sizeof(void*) == 8 ? PROCESSOR_ARCHITECTURE_AMD64 : PROCESSOR_ARCHITECTURE_INTEL;
    info.dwThreadID = GetCurrentThreadId();
    info.lpExceptionAddress = reinterpret_cast<ULONG_PTR>(exception->ExceptionRecord->ExceptionAddress);
    info.lpExceptionRecord = reinterpret_cast<ULONG_PTR>(exception->ExceptionRecord);
    info.lpContextRecord = reinterpret_cast<ULONG_PTR>(exception->ContextRecord);
    wchar_t command[32768];
    bool invalid = wcscmp(arguments[4], L"invalid") == 0;
    if (wcscmp(arguments[4], L"large") == 0) {
        void* memory = VirtualAlloc(nullptr, 16 * 1024 * 1024, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (memory) memset(memory, 0x41, 16 * 1024 * 1024);
    }
    swprintf_s(command, L"\"%s\" \"%s\" %lu %ld 0x%p", arguments[2], arguments[3], GetCurrentProcessId(),
               static_cast<LONG>(reinterpret_cast<ULONG_PTR>(event)), invalid ? nullptr : &info);
    STARTUPINFOW startup{sizeof(startup)}; PROCESS_INFORMATION process{};
    if (!CreateProcessW(arguments[2], command, nullptr, nullptr, TRUE, 0, nullptr, nullptr, &startup, &process)) {
        CloseHandle(event); return EXCEPTION_EXECUTE_HANDLER;
    }
    DWORD waited = WaitForSingleObject(process.hProcess, 45000), code = 99;
    GetExitCodeProcess(process.hProcess, &code);
    BOOL debugged = TRUE; CheckRemoteDebuggerPresent(GetCurrentProcess(), &debugged);
    bool signaled = WaitForSingleObject(event, 0) == WAIT_OBJECT_0;
    printf("{\"child_exit\":%lu,\"event_signaled\":%s,\"still_debugged\":%s,\"child_finished\":%s}\n",
           code, signaled ? "true" : "false", debugged ? "true" : "false", waited == WAIT_OBJECT_0 ? "true" : "false");
    fflush(stdout);
    result = waited == WAIT_OBJECT_0 && !signaled && !debugged ? 0 : 2;
    CloseHandle(process.hThread); CloseHandle(process.hProcess); CloseHandle(event);
    return EXCEPTION_EXECUTE_HANDLER;
}
__declspec(noinline) static void crash() { *reinterpret_cast<volatile int*>(0x20) = 42; }
int wmain(int argc, wchar_t** argv) {
    arguments = argv;
    SetErrorMode(0);
    if (argc == 2 && wcscmp(argv[1], L"crash") == 0) { crash(); return 3; }
    if (argc != 5) return 4;
    __try { crash(); } __except(handoff(GetExceptionInformation())) {}
    return result;
}
