#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static volatile LONG started = 0, finished = 0;
extern "C" __declspec(dllexport) LONG ThreadStarts(void) { return InterlockedCompareExchange(&started, 0, 0); }
extern "C" __declspec(dllexport) LONG ThreadFinishes(void) { return InterlockedCompareExchange(&finished, 0, 0); }
BOOL WINAPI DllMain(HINSTANCE, DWORD reason, void*) {
    if (reason == DLL_THREAD_ATTACH) InterlockedIncrement(&started);
    if (reason == DLL_THREAD_DETACH) InterlockedIncrement(&finished);
    return TRUE;
}
