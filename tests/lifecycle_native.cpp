// Windows integration test: real ANSI/Unicode debug events and LastError.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <string>
#include <fstream>
#include "../host/lifecycle.h"

int main(int argc,char**) {
    if(argc>1) {
        OutputDebugStringA("ANSI debug: \"quote\"\nsecond line");
        OutputDebugStringW(L"Unicode debug: \u6f22\u5b57 \u03a9");
        return 0;
    }
    DeleteFileW(L"native-events.jsonl");
    mender::Trace trace("native-test");trace.open(L"native-events.jsonl");
    SetLastError(1777);trace.emit("test.started");if(GetLastError()!=1777)return 10;
    wchar_t exe[32768];if(!GetModuleFileNameW(nullptr,exe,32768))return 11;
    std::wstring command=L"\""+std::wstring(exe)+L"\" --emit";
    STARTUPINFOW si{};si.cb=sizeof si;PROCESS_INFORMATION pi{};
    if(!CreateProcessW(exe,command.data(),nullptr,nullptr,FALSE,DEBUG_ONLY_THIS_PROCESS,nullptr,nullptr,&si,&pi))return 12;
    bool finished=false;unsigned strings=0;DWORD code=99;
    while(!finished) {
        DEBUG_EVENT event{};if(!mender::wait_debug_event(&event,10000))return 13;
        DWORD status=DBG_CONTINUE;
        if(event.dwDebugEventCode==CREATE_PROCESS_DEBUG_EVENT && event.u.CreateProcessInfo.hFile)CloseHandle(event.u.CreateProcessInfo.hFile);
        if(event.dwDebugEventCode==LOAD_DLL_DEBUG_EVENT && event.u.LoadDll.hFile)CloseHandle(event.u.LoadDll.hFile);
        if(event.dwDebugEventCode==OUTPUT_DEBUG_STRING_EVENT) {
            SetLastError(1888);trace.debug_output(event);if(GetLastError()!=1888)return 14;++strings;
        }
        if(event.dwDebugEventCode==EXCEPTION_DEBUG_EVENT && event.u.Exception.ExceptionRecord.ExceptionCode!=EXCEPTION_BREAKPOINT)status=DBG_EXCEPTION_NOT_HANDLED;
        if(event.dwDebugEventCode==EXIT_PROCESS_DEBUG_EVENT){finished=true;code=event.u.ExitProcess.dwExitCode;}
        if(!ContinueDebugEvent(event.dwProcessId,event.dwThreadId,status))return 15;
    }
    CloseHandle(pi.hProcess);CloseHandle(pi.hThread);
    EXCEPTION_RECORD record{};record.ExceptionCode=EXCEPTION_ACCESS_VIOLATION;record.ExceptionAddress=(void*)0x1234;
    record.NumberParameters=2;record.ExceptionInformation[0]=1;record.ExceptionInformation[1]=0x20;
    SetLastError(1999);trace.exception(123,456,record,0);if(GetLastError()!=1999)return 16;
    std::ifstream file("native-events.jsonl");
    std::string contents((std::istreambuf_iterator<char>(file)),std::istreambuf_iterator<char>());
    if(contents.find("\\u6f22\\u5b57\\u0020\\u03a9")==std::string::npos)return 18;
    if(contents.find("ANSI debug: \\\"quote\\\"\\nsecond line")==std::string::npos)return 19;
    return code || strings<2 ? 17 : 0;
}
