#pragma once
// Diagnostics must not change GetLastError, exception disposition, or target
// lifetime. Each native invocation owns a JSONL sidecar; stdout stays untouched.
#include <windows.h>
#include <cstdio>
#include <cstdint>
#include <string>
#include <sstream>
#include <algorithm>

namespace mender {
inline std::string json_string(const std::string& text) {
    std::string out="\"";
    for(unsigned char c:text) {
        if(c=='"' || c=='\\') {out+='\\';out+=char(c);}
        else if(c<32 || c>=127) {char escaped[7];std::snprintf(escaped,sizeof escaped,"\\u%04x",c);out+=escaped;}
        else out+=char(c);
    }
    return out+'"';
}
inline std::string hex(uint64_t value) {std::ostringstream out;out<<"0x"<<std::hex<<value;return out.str();}
inline BOOL wait_debug_event(DEBUG_EVENT* event,DWORD milliseconds) {
    // Resolve dynamically so older systems still have the ANSI fallback.
    using Wait=BOOL (WINAPI*)(LPDEBUG_EVENT,DWORD);
    static auto extended=reinterpret_cast<Wait>(reinterpret_cast<void*>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"),"WaitForDebugEventEx")));
    return extended?extended(event,milliseconds):WaitForDebugEvent(event,milliseconds);
}
struct Trace {
    const char* component;
    std::wstring path;
    std::string invocation;
    ULONGLONG started=GetTickCount64();
    unsigned sequence=0;
    size_t debug_bytes=0;
    bool debug_limit_reported=false;
    explicit Trace(const char* name):component(name) {}
    void open(const std::wstring& sidecar) noexcept {
        DWORD saved=GetLastError();
        try {path=sidecar;invocation=std::to_string(GetCurrentProcessId())+"-"+std::to_string(GetTickCount64());}
        catch(...) {}
        SetLastError(saved);
    }
    void emit(const char* event,DWORD subject=0,const std::string& fields="") noexcept {
        DWORD saved=GetLastError();
        try {
            SYSTEMTIME now{};GetSystemTime(&now);char utc[32];
            std::snprintf(utc,sizeof utc,"%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
                now.wYear,now.wMonth,now.wDay,now.wHour,now.wMinute,now.wSecond,now.wMilliseconds);
            std::string line="{\"version\":1,\"timestamp_utc\":"+json_string(utc)+
                ",\"elapsed_ms\":"+std::to_string(GetTickCount64()-started)+
                ",\"component\":"+json_string(component)+",\"event\":"+json_string(event)+
                ",\"invocation_id\":"+json_string(invocation)+",\"sequence\":"+std::to_string(++sequence)+
                ",\"pid\":"+std::to_string(GetCurrentProcessId())+",\"tid\":"+std::to_string(GetCurrentThreadId())+
                ",\"subject_pid\":"+std::to_string(subject)+",\"details\":{"+fields+"}}\n";
            if(!path.empty()) {
                HANDLE file=CreateFileW(path.c_str(),FILE_APPEND_DATA,FILE_SHARE_READ|FILE_SHARE_WRITE,
                    nullptr,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);
                if(file!=INVALID_HANDLE_VALUE) {
                    DWORD written=0;BOOL okay=WriteFile(file,line.data(),DWORD(line.size()),&written,nullptr);
                    CloseHandle(file);
                    if(!okay || written!=line.size()) OutputDebugStringA("Mender: lifecycle file write failed\n");
                } else OutputDebugStringA("Mender: lifecycle file open failed\n");
            }
            std::string debug="Mender "+line;OutputDebugStringA(debug.c_str());
        }catch(...) {} // A diagnostic allocation failure cannot interrupt recovery.
        SetLastError(saved);
    }
    void exception(DWORD pid,DWORD tid,const EXCEPTION_RECORD& record,int first_chance=-1) noexcept {
        DWORD saved=GetLastError();
        try {
            std::string fields="\"exception_code\":"+json_string(hex(record.ExceptionCode))+
                ",\"instruction_address\":"+json_string(hex(reinterpret_cast<uintptr_t>(record.ExceptionAddress)))+
                ",\"fault_thread_id\":"+std::to_string(tid);
            if(first_chance>=0)fields+=",\"first_chance\":"+std::string(first_chance?"true":"false");
            if((record.ExceptionCode==EXCEPTION_ACCESS_VIOLATION || record.ExceptionCode==EXCEPTION_IN_PAGE_ERROR) && record.NumberParameters>=2) {
                auto kind=record.ExceptionInformation[0];
                fields+=",\"access_type\":"+json_string(kind==0?"read":kind==1?"write":kind==8?"execute":"unknown")+
                    ",\"access_address\":"+json_string(hex(record.ExceptionInformation[1]));
                if(record.ExceptionCode==EXCEPTION_IN_PAGE_ERROR && record.NumberParameters>=3)
                    fields+=",\"underlying_status\":"+json_string(hex(DWORD(record.ExceptionInformation[2])));
            }
            emit("crash.exception",pid,fields);
        }catch(...) {}
        SetLastError(saved);
    }
    void debug_output(const DEBUG_EVENT& event) noexcept {
        DWORD saved=GetLastError();
        try {
            // Debug strings are untrusted target output, never installation receipts.
            // Bound diagnostic traffic while continuing to service every event.
            if(debug_bytes>=1024*1024) {
                if(!debug_limit_reported){emit("debug.output.limit",event.dwProcessId);debug_limit_reported=true;}
            } else {
                const auto& info=event.u.DebugString;
                HANDLE process=OpenProcess(PROCESS_VM_READ,FALSE,event.dwProcessId);
                char data[4096]{};SIZE_T got=0;
                SIZE_T count=std::min<SIZE_T>(SIZE_T(info.nDebugStringLength)*(info.fUnicode?2:1),sizeof data);
                BOOL okay=FALSE;
                if(process && info.fUnicode) {
                    // Read only through the terminator. The event length is a
                    // 16-bit field; never let a Unicode length or page boundary
                    // cause an unchecked read of adjacent target memory.
                    while(got+2<=count) {
                        SIZE_T n=0;
                        if(!ReadProcessMemory(process,info.lpDebugStringData+got,data+got,2,&n) || n!=2)break;
                        got+=2;okay=TRUE;
                        if(!data[got-2] && !data[got-1])break;
                    }
                } else if(process)okay=ReadProcessMemory(process,info.lpDebugStringData,data,count,&got);
                if(process)CloseHandle(process);
                if(!okay)emit("debug.output.unreadable",event.dwProcessId);
                else {
                    std::string value;
                    if(info.fUnicode) {
                        // Preserve exact UTF-16 code units as JSON escapes, including
                        // surrogate pairs; this does not depend on the host code page.
                        value="\"";
                        for(size_t i=0;i+1<got;i+=2) {
                            unsigned code=static_cast<unsigned char>(data[i])|(static_cast<unsigned char>(data[i+1])<<8);
                            if(!code)break;
                            char escaped[7];std::snprintf(escaped,sizeof escaped,"\\u%04x",code);value+=escaped;
                        }
                        value+='"';
                    } else {
                        size_t size=0;while(size<got && data[size])++size;
                        value=json_string(std::string(data,size));
                    }
                    debug_bytes+=got;
                    emit("debug.output",event.dwProcessId,"\"source_tid\":"+std::to_string(event.dwThreadId)+
                        ",\"encoding\":"+json_string(info.fUnicode?"utf-16le":"ansi-bytes")+
                        ",\"truncated\":"+std::string((info.fUnicode?got<2 || data[got-2] || data[got-1]:
                            !got || data[got-1])?"true":"false")+
                        ",\"text\":"+value);
                }
            }
        }catch(...) {}
        SetLastError(saved);
    }
};
}
