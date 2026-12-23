// Launch an unchanged Windows executable and install a generated repair DLL.
//
// Startup sequence: verify both files, launch under the Windows debugger, stop
// at the executable's PE entry point, load the DLL, call its repair installer,
// detach, and resume the application. The DLL owns the inline hook and trampoline.
// The application does not need to contain a shim loader or readiness export.
//
// This breakpoint is at the PE entry point, which usually precedes main(). TLS
// callbacks and DLL initialization can run earlier and are outside this repair
// window. Only the primary thread is explicitly suspended during installation;
// other threads can run when the debugger continues an event.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <tlhelp32.h>
#include <bcrypt.h>
#include <fstream>
#include <string>
#include <vector>
#include <stdexcept>
#include <cstdint>
#include "lifecycle.h"

static mender::Trace lifecycle("startup");

// Own a Win32 handle so exceptions release files, threads, and snapshots too.
// File handles also keep their sharing restrictions in force until destruction.
struct Handle {
    HANDLE h;
    explicit Handle(HANDLE v=nullptr): h(v) {}
    ~Handle() { if(h && h!=INVALID_HANDLE_VALUE) CloseHandle(h); }
    Handle(const Handle&)=delete;
};
// Each major operation names its stage before calling require(). A failure
// receipt records that stage and the last Win32 error. Logical checks, such as
// comparing hashes, need not set GetLastError(), so the stage also matters.
static const char* stage="arguments";
static void require(bool ok) { if(!ok) throw std::runtime_error(stage); }

// CreateProcessW takes one command-line string. Preserve each argument using
// Windows C/C++ argument quoting: double backslashes before a quote or the final
// closing quote, and escape embedded quotes with one additional backslash.
static std::wstring quote(const std::wstring& text) {
    std::wstring out=L"\""; size_t n=0;
    for(wchar_t c:text) { if(c==L'\\') {++n;continue;}
        out.append(c==L'"'?2*n+1:n,L'\\');out+=c;n=0; }
    out.append(2*n,L'\\');return out+L'"';
}
static std::wstring absolute(const wchar_t* name) {
    std::vector<wchar_t> b(32768); DWORD n=GetFullPathNameW(name,(DWORD)b.size(),b.data(),nullptr);
    require(n>0 && n<b.size());return std::wstring(b.data(),n);
}
// Hash the already-open file, from its current position through EOF, in bounded
// chunks. Callers pass newly opened handles positioned at the start of the file.
static std::string hash(HANDLE file) {
    BCRYPT_ALG_HANDLE a=nullptr; BCRYPT_HASH_HANDLE h=nullptr;
    require(BCryptOpenAlgorithmProvider(&a,BCRYPT_SHA256_ALGORITHM,nullptr,0)>=0);
    if(BCryptCreateHash(a,&h,nullptr,0,nullptr,0,0)<0) {
        BCryptCloseAlgorithmProvider(a,0);require(false);
    }
    BYTE buffer[65536], result[32]; DWORD count=0; bool ok=true;
    for(;;) { if(!ReadFile(file,buffer,sizeof(buffer),&count,nullptr)){ok=false;break;}
        if(!count)break;
        if(BCryptHashData(h,buffer,count,0)<0){ok=false;break;} }
    ok=ok && BCryptFinishHash(h,result,32,0)>=0;
    BCryptDestroyHash(h);BCryptCloseAlgorithmProvider(a,0);require(ok);
    const char* hex="0123456789abcdef";std::string out;
    for(BYTE b:result){out+=hex[b>>4];out+=hex[b&15];}return out;
}
static void read(HANDLE p,uintptr_t address,void* data,size_t size) {
    SIZE_T n=0;require(ReadProcessMemory(p,(void*)address,data,size,&n) && n==size);
}
// Install or remove the one-byte INT3 breakpoint. Restore the page's protection
// and flush the child's instruction cache so it executes the updated byte.
static void byte_at(HANDLE p,uintptr_t address,BYTE value) {
    DWORD old=0;SIZE_T n=0;
    require(VirtualProtectEx(p,(void*)address,1,PAGE_EXECUTE_READWRITE,&old));
    bool ok=WriteProcessMemory(p,(void*)address,&value,1,&n) && n==1;
    DWORD ignored=0;ok=VirtualProtectEx(p,(void*)address,1,old,&ignored) && ok;
    require(FlushInstructionCache(p,(void*)address,1) && ok);
}
// Resolve a base address in the child, using either a module name or a full path.
// Snapshot creation is retried briefly if Windows reports a failure.
static uintptr_t module(DWORD pid,const std::wstring& name,bool full=false) {
    for(int retry=0;retry<20;++retry) {
        Handle snap(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32,pid));
        if(snap.h==INVALID_HANDLE_VALUE){Sleep(10);continue;}
        MODULEENTRY32W e{};e.dwSize=sizeof(e);
        if(Module32FirstW(snap.h,&e))do {
            if(!_wcsicmp(full?e.szExePath:e.szModule,name.c_str()))return (uintptr_t)e.modBaseAddr;
        }while(Module32NextW(snap.h,&e));
        break;
    }
    return 0;
}
// Release file handles supplied with debugger events and decide how to continue.
// The startup loop explicitly allows one loader breakpoint. Other first-chance
// exceptions are passed to the application's handlers; a second-chance exception
// or process exit aborts setup.
static DWORD event_status(DEBUG_EVENT& e,bool allow_loader_break=false) {
    if(e.dwDebugEventCode==OUTPUT_DEBUG_STRING_EVENT)lifecycle.debug_output(e);
    if(e.dwDebugEventCode==LOAD_DLL_DEBUG_EVENT && e.u.LoadDll.hFile)CloseHandle(e.u.LoadDll.hFile);
    if(e.dwDebugEventCode==CREATE_PROCESS_DEBUG_EVENT && e.u.CreateProcessInfo.hFile)CloseHandle(e.u.CreateProcessInfo.hFile);
    if(e.dwDebugEventCode==EXIT_PROCESS_DEBUG_EVENT) {
        lifecycle.emit("process.exited",e.dwProcessId,"\"exit_code\":"+std::to_string(e.u.ExitProcess.dwExitCode));
        SetLastError(e.u.ExitProcess.dwExitCode);require(false);
    }
    if(e.dwDebugEventCode==EXCEPTION_DEBUG_EVENT) {
        if(allow_loader_break && e.u.Exception.ExceptionRecord.ExceptionCode==EXCEPTION_BREAKPOINT)return DBG_CONTINUE;
        lifecycle.exception(e.dwProcessId,e.dwThreadId,e.u.Exception.ExceptionRecord,e.u.Exception.dwFirstChance?1:0);
        require(e.u.Exception.dwFirstChance!=0);
        return DBG_EXCEPTION_NOT_HANDLED;
    }
    return DBG_CONTINUE;
}

static bool loader_breakpoint(const DEBUG_EVENT& e, DWORD pid, DWORD primary) {
    if (e.dwDebugEventCode!=EXCEPTION_DEBUG_EVENT || e.dwThreadId!=primary ||
        !e.u.Exception.dwFirstChance ||
        e.u.Exception.ExceptionRecord.ExceptionCode!=EXCEPTION_BREAKPOINT) return false;
    // A first INT3 in application code is not the loader's initialization stop.
    // Attribute the stop to the child's actual ntdll mapping, accounting for ASLR.
    uintptr_t ntdll=module(pid,L"ntdll.dll");
    Handle process(OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ,FALSE,pid));
    MEMORY_BASIC_INFORMATION region{};
    return ntdll && process.h && VirtualQueryEx(process.h,
        e.u.Exception.ExceptionRecord.ExceptionAddress,&region,sizeof(region)) &&
        (uintptr_t)region.AllocationBase==ntdll;
}

static void check_architecture(HANDLE process) {
    using Query=BOOL (WINAPI *)(HANDLE,USHORT*,USHORT*);
    auto query=reinterpret_cast<Query>(reinterpret_cast<void*>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"),"IsWow64Process2")));
    USHORT machine=0,native=0;
    if(query) {
        require(query(process,&machine,&native));
        // Hybrid/emulated ARM64 processes need a different debugger and hook ABI.
        require(native==IMAGE_FILE_MACHINE_AMD64 || native==IMAGE_FILE_MACHINE_I386);
        if(!machine)machine=native;
    } else {
        SYSTEM_INFO system{};GetNativeSystemInfo(&system);BOOL wow=FALSE;
        require(IsWow64Process(process,&wow));
        require(system.wProcessorArchitecture==PROCESSOR_ARCHITECTURE_AMD64 ||
                system.wProcessorArchitecture==PROCESSOR_ARCHITECTURE_INTEL);
        machine=wow || system.wProcessorArchitecture==PROCESSOR_ARCHITECTURE_INTEL ?
            IMAGE_FILE_MACHINE_I386 : IMAGE_FILE_MACHINE_AMD64;
    }
#ifdef _WIN64
    require(machine==IMAGE_FILE_MACHINE_AMD64);
#else
    require(machine==IMAGE_FILE_MACHINE_I386);
#endif
}
// Run a function at a child-process address with an argument valid in that process.
// Keep servicing debugger events while waiting: thread creation and DLL loading
// can stop the child until ContinueDebugEvent is called. The primary thread's
// explicit suspension remains in place throughout these calls.
//
// The thread exit code is a DWORD. It can carry the bootstrap's status, but cannot
// carry a full 64-bit module address; DLL bases are obtained with module() instead.
static DWORD remote_call(HANDLE p,uintptr_t function,void* arg) {
    Handle thread(CreateRemoteThread(p,nullptr,0,(LPTHREAD_START_ROUTINE)function,arg,0,nullptr));
    require(thread.h!=nullptr);ULONGLONG end=GetTickCount64()+15000;
    DWORD wait=WAIT_TIMEOUT;
    while((wait=WaitForSingleObject(thread.h,0))==WAIT_TIMEOUT) {
        require(GetTickCount64()<end);
        DEBUG_EVENT e{};
        if(mender::wait_debug_event(&e,50)) {
            DWORD status=event_status(e);require(ContinueDebugEvent(e.dwProcessId,e.dwThreadId,status));
        }else require(GetLastError()==ERROR_SEM_TIMEOUT);
    }
    require(wait==WAIT_OBJECT_0);
    DWORD result=0;require(GetExitCodeThread(thread.h,&result));return result;
}
int wmain(int argc,wchar_t** argv) {
    // CLI: receipt.json EXE_SHA256 DLL_SHA256 repair.dll application.exe [args...]
    // Successful setup returns the application's eventual exit code. Launcher
    // failures return 125; too few arguments cannot produce a receipt.
    if(argc<6)return 125;
    PROCESS_INFORMATION pi{};bool detached=false,installed=false;DWORD failure=0,bootstrapStatus=0;
    std::wstring receipt=argv[1];std::string exeHash,dllHash;
    lifecycle.open(receipt+L".events.jsonl");lifecycle.emit("startup.started");
    try {
        stage="identity";auto exe=absolute(argv[5]),dll=absolute(argv[4]);
        // Keep both files open with read-only sharing through the child's lifetime.
        // This denies subsequent write/delete opens while their hashes are checked
        // and the verified executable and DLL are used.
        Handle exeFile(CreateFileW(exe.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,0,nullptr));
        Handle dllFile(CreateFileW(dll.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,0,nullptr));
        require(exeFile.h!=INVALID_HANDLE_VALUE && dllFile.h!=INVALID_HANDLE_VALUE);
        exeHash=hash(exeFile.h);dllHash=hash(dllFile.h);
        require(std::wstring(exeHash.begin(),exeHash.end())==argv[2] && std::wstring(dllHash.begin(),dllHash.end())==argv[3]);
        lifecycle.emit("patch.identity.verified",0,"\"source_sha256\":"+mender::json_string(exeHash)+
            ",\"patch_id\":"+mender::json_string(dllHash));
        std::wstring command=quote(exe);for(int i=6;i<argc;++i)command+=L" "+quote(argv[i]);
        // Debug only the new application. Its standard streams are inherited so
        // the caller's runner can capture output and enforce its own limits.
        stage="create_process";STARTUPINFOW si{};si.cb=sizeof(si);
        si.dwFlags=STARTF_USESTDHANDLES;si.hStdInput=GetStdHandle(STD_INPUT_HANDLE);
        si.hStdOutput=GetStdHandle(STD_OUTPUT_HANDLE);si.hStdError=GetStdHandle(STD_ERROR_HANDLE);
        require(CreateProcessW(exe.c_str(),command.data(),nullptr,nullptr,TRUE,
            DEBUG_ONLY_THIS_PROCESS,nullptr,nullptr,&si,&pi));
        Handle process(pi.hProcess),primary(pi.hThread);
        lifecycle.emit("process.created",pi.dwProcessId);
        try {
            // The launcher, target, and repair DLL must have matching bitness.
            // Distinguish native x86, WOW64, x64 and unsupported hybrid machines.
            stage="architecture";check_architecture(pi.hProcess);
            stage="entry_breakpoint";uintptr_t entry=0;BYTE original=0;bool reached=false,loaderBreak=false;
            ULONGLONG deadline=GetTickCount64()+15000;
            while(!reached) {
                require(GetTickCount64()<deadline);DEBUG_EVENT e{};
                if(!mender::wait_debug_event(&e,100)){require(GetLastError()==ERROR_SEM_TIMEOUT);continue;}
                DWORD status=DBG_CONTINUE;
                if(e.dwDebugEventCode==CREATE_PROCESS_DEBUG_EVENT) {
                    // Read the loaded PE headers. Adding the entry RVA to the
                    // actual image base accounts for address randomization.
                    uintptr_t base=(uintptr_t)e.u.CreateProcessInfo.lpBaseOfImage;
                    IMAGE_DOS_HEADER dos{};read(pi.hProcess,base,&dos,sizeof(dos));
                    require(dos.e_magic==IMAGE_DOS_SIGNATURE && dos.e_lfanew>=64 && dos.e_lfanew<128*1024*1024);
                    IMAGE_NT_HEADERS nt{};read(pi.hProcess,base+dos.e_lfanew,&nt,sizeof(nt));
                    require(nt.Signature==IMAGE_NT_SIGNATURE && nt.OptionalHeader.Magic==IMAGE_NT_OPTIONAL_HDR_MAGIC);
                    require(nt.OptionalHeader.AddressOfEntryPoint && nt.OptionalHeader.AddressOfEntryPoint<nt.OptionalHeader.SizeOfImage);
                    entry=base+nt.OptionalHeader.AddressOfEntryPoint;
                    // Save the original instruction byte before replacing it
                    // with INT3. An existing INT3 is rejected as ambiguous.
                    read(pi.hProcess,entry,&original,1);require(original!=0xcc);byte_at(pi.hProcess,entry,0xcc);
                }
                if(e.dwDebugEventCode==EXCEPTION_DEBUG_EVENT &&
                    e.u.Exception.ExceptionRecord.ExceptionCode==EXCEPTION_BREAKPOINT &&
                    (uintptr_t)e.u.Exception.ExceptionRecord.ExceptionAddress==entry) {
                    // INT3 advances the instruction pointer. Restore both the
                    // byte and RIP/EIP so resuming executes the original entry.
                    require(e.dwThreadId==pi.dwThreadId);byte_at(pi.hProcess,entry,original);
                    CONTEXT context{};context.ContextFlags=CONTEXT_CONTROL;
                    require(GetThreadContext(pi.hThread,&context));
#ifdef _WIN64
                    context.Rip=entry;
#else
                    context.Eip=(DWORD)entry;
#endif
                    require(SetThreadContext(pi.hThread,&context));
                    // ContinueDebugEvent releases the debug stop for the process.
                    // Add a separate suspension to keep this thread at entry while
                    // remote threads load and install the repair.
                    require(SuspendThread(pi.hThread)!=DWORD(-1));reached=true;
                    lifecycle.emit("process.entry.reached",pi.dwProcessId,
                        "\"address\":"+mender::json_string(mender::hex(entry)));
                } else {
                    // Only consume a first-chance stop in the loader, never an
                    // arbitrary application breakpoint or a second-chance fault.
                    bool firstBreak=!loaderBreak && loader_breakpoint(e,pi.dwProcessId,pi.dwThreadId);
                    status=event_status(e,firstBreak);if(firstBreak)loaderBreak=true;
                }
                require(ContinueDebugEvent(e.dwProcessId,e.dwThreadId,status));
            }
            // Inline installation changes executable memory, so a policy that
            // prohibits dynamic code prevents this launcher from proceeding.
            stage="mitigations";PROCESS_MITIGATION_DYNAMIC_CODE_POLICY dynamic{};
            require(GetProcessMitigationPolicy(pi.hProcess,ProcessDynamicCodePolicy,&dynamic,sizeof(dynamic)) && !dynamic.ProhibitDynamicCode);
            // LoadLibraryW may resolve into a different system DLL than kernel32.
            // Find its actual owner locally, then add the function's module-relative
            // offset to that same module's base in the child. ASLR can change bases.
            stage="load_repair";auto load=GetProcAddress(GetModuleHandleW(L"kernel32.dll"),"LoadLibraryW");
            lifecycle.emit("shim.load.started",pi.dwProcessId);
            HMODULE local=nullptr;require(load && GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|
                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,(LPCWSTR)load,&local));
            wchar_t localPath[32768];require(GetModuleFileNameW(local,localPath,32768));
            std::wstring localName=localPath;localName=localName.substr(localName.find_last_of(L"\\/")+1);
            uintptr_t remoteBase=module(pi.dwProcessId,localName);require(remoteBase!=0);
            // The DLL path must live in the child's address space, including its
            // UTF-16 terminator, for the remote LoadLibraryW call to read it.
            SIZE_T bytes=(dll.size()+1)*sizeof(wchar_t),written=0;
            void* path=VirtualAllocEx(pi.hProcess,nullptr,bytes,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);require(path!=nullptr);
            require(WriteProcessMemory(pi.hProcess,path,dll.c_str(),bytes,&written) && written==bytes);
            remote_call(pi.hProcess,remoteBase+((uintptr_t)load-(uintptr_t)local),path);
            require(VirtualFreeEx(pi.hProcess,path,0,MEM_RELEASE));
            // Confirm that the expected DLL was loaded by matching its full path.
            // Inspect a local mapping only to locate the exported bootstrap's RVA;
            // DONT_RESOLVE_DLL_REFERENCES avoids running its initialization here.
            uintptr_t repair=module(pi.dwProcessId,dll,true);require(repair!=0);
            lifecycle.emit("shim.loaded",pi.dwProcessId,"\"module_base\":"+mender::json_string(mender::hex(repair)));
            HMODULE mapped=LoadLibraryExW(dll.c_str(),nullptr,DONT_RESOLVE_DLL_REFERENCES);require(mapped!=nullptr);
            auto bootstrap=GetProcAddress(mapped,"MenderPatchBootstrap");
            MEMORY_BASIC_INFORMATION bootstrapRegion{};
            bool ownExport=bootstrap && VirtualQuery((void*)bootstrap,&bootstrapRegion,sizeof(bootstrapRegion)) &&
                bootstrapRegion.AllocationBase==mapped &&
                (bootstrapRegion.Protect&(PAGE_EXECUTE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY));
            uintptr_t offset=(uintptr_t)bootstrap-(uintptr_t)mapped;FreeLibrary(mapped);require(ownExport);
            // LoadLibraryW has returned, so installation runs outside DllMain.
            // The export follows the Windows thread-entry calling convention and
            // returns 1 on success. Preserve other values for failure diagnosis.
            stage="install_repair";bootstrapStatus=remote_call(pi.hProcess,repair+offset,nullptr);
            require(bootstrapStatus==1);installed=true;
            lifecycle.emit("patch.installed",pi.dwProcessId,"\"patch_id\":"+mender::json_string(dllHash)+
                ",\"bootstrap_status\":1");
            // Detach while the primary thread is still explicitly suspended.
            // Resume it only after the debugger has released the process.
            stage="detach";require(DebugActiveProcessStop(pi.dwProcessId));detached=true;
            lifecycle.emit("debugger.detached",pi.dwProcessId);
            stage="resume";require(ResumeThread(pi.hThread)!=DWORD(-1));
            lifecycle.emit("process.resumed",pi.dwProcessId);
            // Write the installation receipt before waiting for application exit,
            // allowing a supervisor to observe startup for a long-running process.
            {std::ofstream out(receipt.c_str());require((bool)out);
             out<<"{\"installed\":true,\"detached\":true,\"pid\":"<<pi.dwProcessId
                <<",\"source_sha256\":\""<<exeHash<<"\",\"patch_id\":\""<<dllHash<<"\"}";}
            // The caller's runner or lifecycle supervisor supplies any time limit.
            stage="wait";require(WaitForSingleObject(pi.hProcess,INFINITE)==WAIT_OBJECT_0);
            DWORD code=125;require(GetExitCodeProcess(pi.hProcess,&code));
            lifecycle.emit("process.exited",pi.dwProcessId,"\"exit_code\":"+std::to_string(code));return (int)code;
        // Do not leave a child paused or running with an incomplete installation.
        // Save the Win32 error before cleanup APIs can replace GetLastError().
        }catch(...) {failure=GetLastError();TerminateProcess(pi.hProcess,125);
            if(!detached)DebugActiveProcessStop(pi.dwProcessId);
            throw;
        }
    }catch(...) {
        // Record how far setup progressed, including the repair DLL's own status
        // when it was reached. Receipt writing is best effort on this failure path.
        if(!failure)failure=GetLastError();
        lifecycle.emit("startup.failed",pi.dwProcessId,"\"stage\":"+mender::json_string(stage)+
            ",\"win32_error\":"+std::to_string(failure)+",\"bootstrap_status\":"+std::to_string(bootstrapStatus));
        std::ofstream out(receipt.c_str());out<<"{\"installed\":"<<(installed?"true":"false")
            <<",\"detached\":"<<(detached?"true":"false")<<",\"stage\":\""<<stage<<"\",\"error\":"<<failure<<",\"bootstrap_status\":"<<bootstrapStatus
            <<",\"bootstrap_stage\":"<<(bootstrapStatus&0xff)<<",\"hook_status\":"<<((bootstrapStatus>>8)&0xffff)<<"}";
        return 125;
    }
}
