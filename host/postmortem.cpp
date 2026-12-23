// AeDebug crash capture. This process never signals WER's completion event:
// after detaching, its exit lets WER continue reporting the original failure.
// The saved exception is from JIT_DEBUG_INFO, not the debugger attach breakpoint.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <dbghelp.h>
#include <cstdint>
#include <cerrno>
#include <cwchar>
#include <string>
#include <sstream>
#include <stdexcept>
#include "lifecycle.h"

static mender::Trace lifecycle("postmortem");

struct Handle {
    HANDLE value = nullptr;
    explicit Handle(HANDLE h = nullptr) : value(h) {}
    ~Handle() { close(); }
    void close() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); value = nullptr; }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
};
struct Failure { DWORD code; const char* stage; };
static void require(BOOL ok, const char* stage) {
    if (!ok) { DWORD error = GetLastError(); throw Failure{error ? error : ERROR_INVALID_DATA, stage}; }
}
static std::wstring full_path(std::wstring value) {
    for (auto& ch : value) if (ch == L'/') ch = L'\\';
    if (value.compare(0, 4, L"\\\\?\\") == 0) value.erase(0, 4);
    wchar_t buffer[32768];
    DWORD n = GetFullPathNameW(value.c_str(), 32768, buffer, nullptr);
    if (!n || n >= 32768) throw Failure{ERROR_BAD_PATHNAME, "path"};
    return std::wstring(buffer, n);
}
static std::wstring ini(const std::wstring& path, const wchar_t* section, const wchar_t* key) {
    wchar_t value[32768];
    DWORD n = GetPrivateProfileStringW(section, key, L"", value, 32768, path.c_str());
    if (n >= 32767) throw Failure{ERROR_BUFFER_OVERFLOW, "config"};
    return std::wstring(value, n);
}
static uint64_t number(const wchar_t* text, int base = 10) {
    wchar_t* end = nullptr; errno = 0;
    if (!text || !*text || *text == L'-') throw Failure{ERROR_INVALID_PARAMETER, "arguments"};
    auto value = wcstoull(text, &end, base);
    if (errno || !end || *end) throw Failure{ERROR_INVALID_PARAMETER, "arguments"};
    return value;
}
template<class T> static void read_remote(HANDLE process, uint64_t address, T& value) {
    if (!address || address > UINTPTR_MAX) throw Failure{ERROR_INVALID_ADDRESS, "exception_context"};
    SIZE_T read = 0;
    require(ReadProcessMemory(process, reinterpret_cast<void*>(static_cast<uintptr_t>(address)),
                              &value, sizeof(value), &read) && read == sizeof(value), "exception_context");
}

// DbgHelp writes through this callback so an oversized dump cannot exhaust the
// disk before the collector's separate queue limit has a chance to apply.
struct DumpLimits { HANDLE file; ULONGLONG deadline; uint64_t bytes; DWORD error = 0; };
static BOOL CALLBACK dump_callback(PVOID parameter, PMINIDUMP_CALLBACK_INPUT input,
                                  MINIDUMP_CALLBACK_OUTPUT* output) {
    auto& limits = *static_cast<DumpLimits*>(parameter);
    if (input->CallbackType == CancelCallback) {
        output->CheckCancel = TRUE;
        output->Cancel = limits.error || GetTickCount64() >= limits.deadline;
    } else if (input->CallbackType == IoStartCallback) {
        output->Status = S_FALSE; // Use our bounded writer.
    } else if (input->CallbackType == IoWriteAllCallback) {
        const auto& io = input->Io;
        if (GetTickCount64() >= limits.deadline) limits.error = ERROR_TIMEOUT;
        if (io.Offset > limits.bytes || io.BufferBytes > limits.bytes - io.Offset)
            limits.error = ERROR_FILE_TOO_LARGE;
        if (!limits.error) {
            LARGE_INTEGER offset; offset.QuadPart = io.Offset;
            DWORD written = 0;
            if (!SetFilePointerEx(limits.file, offset, nullptr, FILE_BEGIN) ||
                !WriteFile(limits.file, io.Buffer, io.BufferBytes, &written, nullptr) || written != io.BufferBytes)
                limits.error = GetLastError() ? GetLastError() : ERROR_WRITE_FAULT;
        }
        output->Status = limits.error ? HRESULT_FROM_WIN32(limits.error) : S_OK;
    } else if (input->CallbackType == IoFinishCallback) {
        output->Status = S_OK;
    }
    return TRUE;
}

// This watchdog starts only after kill-on-debugger-exit is disabled. Even a
// blocked DbgHelp call then releases the debug connection when our process exits;
// it cannot keep the crashed application waiting for an unbounded model call.
struct Watchdog {
    Handle done{CreateEventW(nullptr, TRUE, FALSE, nullptr)}, thread;
    DWORD milliseconds = 0;
    static DWORD WINAPI run(void* self) {
        auto& watch = *static_cast<Watchdog*>(self);
        if (WaitForSingleObject(watch.done.value, watch.milliseconds) == WAIT_TIMEOUT) ExitProcess(124);
        return 0;
    }
    void start(DWORD timeout) {
        require(done.value != nullptr, "watchdog_event"); milliseconds = timeout;
        thread.value = CreateThread(nullptr, 0, run, this, 0, nullptr);
        require(thread.value != nullptr, "watchdog_thread");
    }
    ~Watchdog() {
        if (thread.value) { SetEvent(done.value); WaitForSingleObject(thread.value, INFINITE); }
    }
};

struct DebugSession {
    DWORD pid; bool attached = false, detached = false, pending = false;
    DEBUG_EVENT event{}; DWORD disposition = DBG_CONTINUE;
    explicit DebugSession(DWORD value) : pid(value) {}
    void release_event() {
        if (!pending) return;
        if (event.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
            if (event.u.CreateProcessInfo.hFile) CloseHandle(event.u.CreateProcessInfo.hFile);
            // Windows closes the process/thread debug-event handles at detach.
        } else if (event.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && event.u.LoadDll.hFile) {
            CloseHandle(event.u.LoadDll.hFile);
        }
        if(event.dwDebugEventCode==OUTPUT_DEBUG_STRING_EVENT)lifecycle.debug_output(event);
        require(ContinueDebugEvent(event.dwProcessId, event.dwThreadId, disposition), "continue_attach_event");
        pending = false;
    }
    void stop() {
        if (!attached || detached) return;
        release_event();
        require(DebugActiveProcessStop(pid), "detach"); detached = true;
        lifecycle.emit("debugger.detached",pid);
    }
    ~DebugSession() { try { stop(); } catch (...) {} }
};

static void receipt(const std::wstring& path, DWORD pid, const char* stage, DWORD error,
                    bool attached, bool detached, bool captured, DWORD exception, DWORD thread,
                    uint64_t address, ULONGLONG elapsed) {
    std::ostringstream out;
    out << "{\"version\":1,\"capture_source\":\"aedebug\",\"pid\":" << pid
        << ",\"stage\":\"" << stage << "\",\"error\":" << error
        << ",\"attached\":" << (attached ? "true" : "false")
        << ",\"detached\":" << (detached ? "true" : "false")
        << ",\"dump_written\":" << (captured ? "true" : "false")
        << ",\"wer_event_signaled\":false,\"exception_code\":" << exception
        << ",\"exception_thread\":" << thread << ",\"exception_address\":\"0x" << std::hex << address
        << std::dec << "\",\"elapsed_ms\":" << elapsed << "}\n";
    auto text = out.str();
    Handle file(CreateFileW((path + L".tmp").c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    require(file.value != INVALID_HANDLE_VALUE, "receipt_open"); DWORD written = 0;
    require(WriteFile(file.value, text.data(), static_cast<DWORD>(text.size()), &written, nullptr)
            && written == text.size(), "receipt_write");
    require(FlushFileBuffers(file.value), "receipt_flush"); file.close();
    require(MoveFileExW((path + L".tmp").c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH), "receipt_publish");
}

int wmain(int argc, wchar_t** argv) {
    const ULONGLONG started = GetTickCount64();
    DWORD pid = 0, exception = 0, thread = 0; uint64_t address = 0;
    bool attached = false, detached = false, captured = false;
    std::wstring report, temporary, dump; const char* stage = "arguments"; DWORD error = 0;
    Handle capture_lock;
    try {
        // Positional arguments keep the registry's three printf substitutions
        // unambiguous: config, PID (%ld), inherited event (%ld), context (0x%p).
        if (argc != 5) throw Failure{ERROR_INVALID_PARAMETER, "arguments"};
        auto pid_value = number(argv[2]);
        if (!pid_value || pid_value > MAXDWORD || pid_value == GetCurrentProcessId())
            throw Failure{ERROR_INVALID_PARAMETER, "pid"};
        pid = static_cast<DWORD>(pid_value);
        // %ld formats the 32-bit handle as signed; accept its negative spelling.
        wchar_t* end = nullptr; errno = 0; auto event_value = wcstoll(argv[3], &end, 10);
        if (errno || !*argv[3] || *end || event_value < INT32_MIN || event_value > UINT32_MAX || !event_value)
            throw Failure{ERROR_INVALID_PARAMETER, "event"};
        HANDLE wer_event = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(static_cast<DWORD>(event_value)));
        DWORD flags = 0; require(GetHandleInformation(wer_event, &flags), "inherited_event");
        // We deliberately never wait on, reset, or signal this inherited event.
        const uint64_t jit_address = number(argv[4], 16);
        const auto config = full_path(argv[1]);
        Handle process(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE, FALSE, pid));
        require(process.value != nullptr, "open_process");
        wchar_t image_buffer[32768]; DWORD length = 32768;
        require(QueryFullProcessImageNameW(process.value, 0, image_buffer, &length), "image_path");
        const auto image = full_path(std::wstring(image_buffer, length));
        std::wstring directory;
        auto count = number(ini(config, L"capture", L"targets").c_str());
        if (count > 1024) throw Failure{ERROR_INVALID_DATA, "config_targets"};
        for (unsigned i = 0; i < count; ++i) {
            auto section = L"target" + std::to_wstring(i);
            auto configured = ini(config, section.c_str(), L"image");
            if (!configured.empty() && _wcsicmp(full_path(configured).c_str(), image.c_str()) == 0) {
                directory = ini(config, section.c_str(), L"dump_dir"); break;
            }
        }
        // AeDebug is global. Unenrolled applications must go straight back to WER.
        if (directory.empty()) return 0;
        directory = full_path(directory);
        auto timeout = number(ini(config, L"capture", L"timeout_seconds").c_str());
        auto limit = number(ini(config, L"capture", L"max_dump_mb").c_str());
        if (timeout < 1 || timeout > 120 || limit < 1 || limit > 16384)
            throw Failure{ERROR_INVALID_DATA, "config_limits"};
        // WER can invoke AeDebug twice for one failure. Key the capture to the
        // process instance and hold a file lock across the entire operation.
        // PID alone is insufficient because Windows reuses process IDs.
        FILETIME created, exited, kernel, user;
        require(GetProcessTimes(process.value, &created, &exited, &kernel, &user), "process_times");
        const uint64_t stamp = (uint64_t(created.dwHighDateTime) << 32) | created.dwLowDateTime;
        auto base = directory + L"\\" + image.substr(image.find_last_of(L'\\') + 1) + L".mender-" +
                    std::to_wstring(pid) + L"-" + std::to_wstring(stamp);
        dump = base + L".dmp"; temporary = base + L".partial"; report = base + L".capture.json";
        capture_lock.value = CreateFileW((base + L".lock").c_str(), GENERIC_WRITE, 0, nullptr,
                                         OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (capture_lock.value == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION) return 0;
        require(capture_lock.value != INVALID_HANDLE_VALUE, "capture_lock");
        if (GetFileAttributesW(dump.c_str()) != INVALID_FILE_ATTRIBUTES) return 0;
        // A timed-out earlier attempt may have left an unpublished partial file.
        DeleteFileW(temporary.c_str());
        receipt(report, pid, "started", 0, false, false, false, 0, 0, 0, 0);
        lifecycle.open(base+L".events.jsonl");lifecycle.emit("crash.capture.started",pid);

        JIT_DEBUG_INFO jit{}; EXCEPTION_RECORD record{}; CONTEXT context{};
        read_remote(process.value, jit_address, jit);
        const DWORD expected_arch = sizeof(void*) == 8 ? PROCESSOR_ARCHITECTURE_AMD64 : PROCESSOR_ARCHITECTURE_INTEL;
        if (jit.dwSize < sizeof(jit) || jit.dwProcessorArchitecture != expected_arch)
            throw Failure{ERROR_BAD_FORMAT, "context_architecture"};
        read_remote(process.value, jit.lpExceptionRecord, record);
        read_remote(process.value, jit.lpContextRecord, context);
        if ((context.ContextFlags & 0x00ff0000) != (sizeof(void*) == 8 ? 0x00100000 : 0x00010000) ||
            record.NumberParameters > EXCEPTION_MAXIMUM_PARAMETERS)
            throw Failure{ERROR_BAD_FORMAT, "context_layout"};
        Handle fault_thread(OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, jit.dwThreadID));
        require(fault_thread.value && GetProcessIdOfThread(fault_thread.value) == pid, "exception_thread");
        record.ExceptionRecord = nullptr; // Do not hand DbgHelp a remote linked-list pointer.
        exception = record.ExceptionCode; thread = jit.dwThreadID;
        address = reinterpret_cast<uintptr_t>(record.ExceptionAddress);
        lifecycle.exception(pid,thread,record);
        EXCEPTION_POINTERS pointers{&record, &context};
        MINIDUMP_EXCEPTION_INFORMATION info{thread, &pointers, FALSE};

        DebugSession session(pid); Watchdog watch;
        require(DebugActiveProcess(pid), "attach"); session.attached = attached = true;
        lifecycle.emit("debugger.attached",pid);
        try {
            require(DebugSetProcessKillOnExit(FALSE), "preserve_target_on_exit");
            watch.start(static_cast<DWORD>(timeout * 1000 + 2000));
            const auto deadline = GetTickCount64() + timeout * 1000;
            // Drain loader notifications to reach the attach breakpoint. Keep
            // that event pending while writing the original exception context.
            for (;;) {
                if (GetTickCount64() >= deadline) throw Failure{ERROR_TIMEOUT, "attach_wait"};
                if (!mender::wait_debug_event(&session.event, 100)) {
                    if (GetLastError() == ERROR_SEM_TIMEOUT) continue;
                    throw Failure{GetLastError(), "attach_wait"};
                }
                session.pending = true;
                session.disposition = session.event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT ? DBG_EXCEPTION_NOT_HANDLED : DBG_CONTINUE;
                if (session.event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT &&
                    session.event.u.Exception.dwFirstChance &&
                    session.event.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT) {
                    session.disposition = DBG_CONTINUE; break;
                }
                if (session.event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT)
                    throw Failure{ERROR_PROCESS_ABORTED, "target_exited"};
                session.release_event();
            }
            Handle file(CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
            require(file.value != INVALID_HANDLE_VALUE, "dump_open");
            DumpLimits limits{file.value, deadline, limit * 1024 * 1024};
            MINIDUMP_CALLBACK_INFORMATION callback{dump_callback, &limits};
            BOOL ok = MiniDumpWriteDump(process.value, pid, file.value,
                static_cast<MINIDUMP_TYPE>(MiniDumpWithFullMemory | MiniDumpWithFullMemoryInfo |
                                          MiniDumpWithThreadInfo | MiniDumpWithUnloadedModules), &info, nullptr, &callback);
            if (!ok || limits.error) throw Failure{limits.error ? limits.error : GetLastError(), "write_dump"};
            require(FlushFileBuffers(file.value), "dump_flush"); file.close();
            session.stop(); detached = session.detached;
            require(MoveFileExW(temporary.c_str(), dump.c_str(), MOVEFILE_WRITE_THROUGH), "dump_publish");
            captured = true; stage = "returned_to_wer";
            lifecycle.emit("crash.dump.saved",pid);
        } catch (...) {
            try { session.stop(); } catch (...) {}
            detached = session.detached; throw;
        }
    } catch (const Failure& failure) { error = failure.code; stage = failure.stage; }
      catch (...) { error = ERROR_UNHANDLED_EXCEPTION; stage = "internal_error"; }
    if (!captured && !temporary.empty()) DeleteFileW(temporary.c_str());
    lifecycle.emit(captured?"crash.returned_to_wer":"crash.capture.failed",pid,
        "\"stage\":"+mender::json_string(stage)+",\"win32_error\":"+std::to_string(error));
    try {
        if (!report.empty()) receipt(report, pid, stage, error, attached, detached, captured,
                                     exception, thread, address, GetTickCount64() - started);
    } catch (...) { error = ERROR_WRITE_FAULT; }
    // A capture failure also hands control back. Exit status is diagnostic only;
    // WER's event must remain unsignaled on every path through this executable.
    return error ? 1 : 0;
}
