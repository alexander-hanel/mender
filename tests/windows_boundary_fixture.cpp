// Windows integration probe for loader identity, ABI and capture behaviour.
// Replacement source is created by windows_binary_review.py when the test runs.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dbghelp.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stddef.h>

#ifndef PROBE_ADD
#define PROBE_ADD 1
#endif
#if defined(PROBE_STDCALL)
#define PROBE_CALL __stdcall
#elif defined(PROBE_FASTCALL)
#define PROBE_CALL __fastcall
#else
#define PROBE_CALL __cdecl
#endif
// Force a memory operand so this probe has a real, relocatable prologue. Tiny
// functions with no patch padding can legitimately be rejected by MinHook.
static volatile int probe_bias=PROBE_ADD;
extern "C" __declspec(dllexport) __declspec(noinline) int PROBE_CALL Probe(int value) { return value + probe_bias; }

#ifndef PROBE_DLL
static volatile LONG tls_seen;
static void NTAPI tls_probe(void*, DWORD reason, void*) {
    if (reason != DLL_PROCESS_ATTACH || !GetEnvironmentVariableW(L"MENDER_TEST_TLS", nullptr, 0)) return;
    __try { __debugbreak(); }
    __except(GetExceptionCode()==EXCEPTION_BREAKPOINT ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        InterlockedIncrement(&tls_seen);
    }
}
#pragma section(".CRT$XLB", long, read)
extern "C" __declspec(allocate(".CRT$XLB")) PIMAGE_TLS_CALLBACK mender_tls_probe = tls_probe;
#ifdef _WIN64
#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:mender_tls_probe")
static_assert(offsetof(CONTEXT, ContextFlags)==48 && offsetof(CONTEXT, Rip)==248 && offsetof(CONTEXT, Rcx)==128, "AMD64 context layout");
#else
#pragma comment(linker, "/INCLUDE:__tls_used")
#pragma comment(linker, "/INCLUDE:_mender_tls_probe")
static_assert(offsetof(CONTEXT, ContextFlags)==0 && offsetof(CONTEXT, Eip)==184 && offsetof(CONTEXT, Ecx)==172, "x86 context layout");
#endif
static_assert(sizeof(MINIDUMP_EXCEPTION_STREAM)==168 && offsetof(MINIDUMP_EXCEPTION_STREAM, ThreadContext)==160, "Dump exception layout");
static_assert(sizeof(MINIDUMP_MODULE)==108, "Dump module layout");

static LONG save_dump(EXCEPTION_POINTERS* exception, const wchar_t* path) {
    HANDLE file=CreateFileW(path,GENERIC_WRITE,0,nullptr,CREATE_ALWAYS,0,nullptr);
    MINIDUMP_EXCEPTION_INFORMATION info{GetCurrentThreadId(),exception,FALSE};
    BOOL okay=file!=INVALID_HANDLE_VALUE && MiniDumpWriteDump(GetCurrentProcess(),GetCurrentProcessId(),file,MiniDumpNormal,&info,nullptr,nullptr);
    if(file!=INVALID_HANDLE_VALUE)CloseHandle(file);
    return okay ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH;
}

int wmain(int argc,wchar_t** argv) {
    if(argc<2)return 2;
    if(!wcscmp(argv[1],L"capture")) { for(int i=0;i<70000;++i)putchar('x'); return 0; }
    if(!wcscmp(argv[1],L"exit124"))return 124;
    if(!wcscmp(argv[1],L"quiet")) { puts("complete");return 0; }
    if(!wcscmp(argv[1],L"startup")) {
        if(GetEnvironmentVariableW(L"MENDER_TEST_TLS",nullptr,0) && tls_seen!=1)return 3;
        int answer=Probe(7);printf("%d\n",answer);return answer==27?0:4;
    }
    if(!wcscmp(argv[1],L"dump") && argc==3) {
        __try { ULONG_PTR information[2]={1,0x20};RaiseException(EXCEPTION_ACCESS_VIOLATION,0,2,information); }
        __except(save_dump(GetExceptionInformation(),argv[2])) { return 0; }
        return 5;
    }
#ifndef _WIN64
    if(!wcscmp(argv[1],L"thiscall") && argc==3) {
        HMODULE patch=LoadLibraryW(argv[2]);
        if(!patch)return 15;
        using Method=int (__thiscall *)(void*,int);
        auto method=(Method)GetProcAddress(patch,"MenderRepair");
        if(!method)return 16;
        int state=20;
        for(int i=0;i<20000;++i)if(method(&state,i)!=i+20)return 17;
        return 0;
    }
#endif
    if(!wcscmp(argv[1],L"modules") && argc==6) {
        HMODULE first=LoadLibraryW(argv[2]),second=LoadLibraryW(argv[3]);
        if(!first || !second || first==second)return 6;
        using Function=int (PROBE_CALL *)(int);
        auto a=(Function)GetProcAddress(first,"Probe"),b=(Function)GetProcAddress(second,"Probe");
        if(!a || !b || a(7)!=8 || b(7)!=_wtoi(argv[5]))return 7;
        HMODULE patch=LoadLibraryW(argv[4]);
        if(!patch)return 8;
        auto install=(DWORD (WINAPI *)(void*))GetProcAddress(patch,"MenderPatchBootstrap");
        if(!install)return 9;
        DWORD status=install(nullptr);
        if(_wtoi(argv[5])==8) return status!=1 && a(7)==8 && b(7)==8 ? 0 : 10;
        if(status!=1){printf("bootstrap=%lu\n",status);return 11;}
        for(int i=0;i<20000;++i)if(a(i)!=i+1 || b(i)!=i+20)return 12;
        FreeLibrary(second); // Installer's reference must retain the selected module.
        return b(7)==27 ? 0 : 13;
    }
    return 14;
}
#endif
