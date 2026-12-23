// Run one Windows program with bounded console capture and an optional timeout.
// A Windows job keeps the child and its descendants together for cleanup.
//
// This file builds both mender-runner and mender-build-runner. Defining
// MENDER_BUILD_SANDBOX adds compiler resource limits, explicit handle inheritance,
// and a choice between the dedicated VM's account and an AppContainer.
//
// CLI: [--vm-build] timeout_ms console.txt timeout.txt working_dir program [args...]
// --vm-build is available only in the compiler build. Exit 124 reports an enforced
// timeout, and 125 reports an error caught by the runner. Otherwise, the child's
// exit code is returned, even if it happens to have one of those same values.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <algorithm>
#include <fstream>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
#include "lifecycle.h"

#ifdef MENDER_BUILD_SANDBOX
#include "build_sandbox.h"
#endif

namespace {
 mender::Trace lifecycle("runner");
// Each stream retains at most 64 KiB, for at most 128 KiB in the combined file.
constexpr size_t capture_limit = 65536;

// Own Win32 handles and allow early closure where lifetime affects behavior,
// particularly pipe writers and the job's kill-on-close handle.
struct Handle {
    HANDLE value = nullptr;
    explicit Handle(HANDLE handle = nullptr) : value(handle) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    ~Handle() { close(); }
    void close() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); value = nullptr; }
};

// CreateProcessW receives a single command-line string. Follow Windows C/C++
// argument quoting so spaces, embedded quotes, and trailing backslashes survive
// reconstruction of the argument array in the child.
std::wstring quote(const std::wstring& value) {
    if (value.find(L'\0') != std::wstring::npos) throw std::runtime_error("NUL argument");
    std::wstring result = L"\"";
    size_t slashes = 0;
    for (wchar_t character : value) {
        if (character == L'\\') { ++slashes; continue; }
        result.append(character == L'"' ? 2 * slashes + 1 : slashes, L'\\');
        result += character;
        slashes = 0;
    }
    result.append(2 * slashes, L'\\');
    result += L'"';
    return result;
}

// Continue draining after the capture buffer fills. Stopping at the limit would
// let the pipe fill and block a child that keeps writing. Each reader thread owns
// a separate string; the main thread accesses those strings after joining both.
void read_bounded(HANDLE pipe, std::string& output, unsigned long long& total) {
    char data[8192];
    DWORD count = 0;
    while (ReadFile(pipe, data, sizeof(data), &count, nullptr) && count) {
        total += count;
        const size_t room = capture_limit - output.size();
        output.append(data, std::min<size_t>(count, room));
    }
}

void remove_stale(const std::wstring& path) {
    if (!DeleteFileW(path.c_str()) && GetLastError() != ERROR_FILE_NOT_FOUND)
        throw std::runtime_error("Cannot clear previous runner output");
}

struct Attributes {
    std::vector<BYTE> bytes;
    LPPROC_THREAD_ATTRIBUTE_LIST list = nullptr;
    ~Attributes() { if (list) DeleteProcThreadAttributeList(list); }
    void streams(HANDLE* handles) {
        SIZE_T size = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
        bytes.resize(size);
        auto allocated = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(bytes.data());
        if (!InitializeProcThreadAttributeList(allocated, 1, 0, &size))
            throw std::runtime_error("Cannot initialize inherited handles");
        list = allocated;
        if (!UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                       handles, 3*sizeof(HANDLE), nullptr, nullptr))
            throw std::runtime_error("Cannot restrict inherited handles");
    }
};

// Save stdout followed by stderr as raw bytes. The streams are captured separately,
// so this file does not preserve their original interleaving.
void save(const std::wstring& path, const std::string& output, const std::string& errors) {
    std::ofstream file(path.c_str(), std::ios::binary);
    if (!file) throw std::runtime_error("Cannot write console capture");
    file.write(output.data(), output.size());
    file.write(errors.data(), errors.size());
}

int run(int argc, wchar_t** argv) {
    // Suppress interactive Windows error dialogs during unattended execution.
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#ifdef MENDER_BUILD_SANDBOX
    // VM builds use the normal account inside the dedicated build VM. Job limits
    // still apply, while filesystem and network access follow that account.
    // Without this flag, BuildSandbox configures the AppContainer instead.
    const bool vm_build = argc > 1 && std::wstring(argv[1]) == L"--vm-build";
    if (vm_build) { --argc; ++argv; }
    BuildSandbox sandbox(!vm_build);
    // Provisioning commands expose the AppContainer identity and grant it access
    // to toolchain files. They return before creating a child process.
    if (!vm_build && argc == 2 && std::wstring(argv[1]) == L"--sid") {
        LPWSTR text = nullptr;
        BuildSandbox::check(ConvertSidToStringSidW(sandbox.sid, &text), "Cannot format compiler SID");
        std::wprintf(L"%ls\n", text);
        LocalFree(text);
        return 0;
    }
    if (!vm_build && argc == 3 && std::wstring(argv[1]) == L"--grant-read") {
        sandbox.grant(argv[2], false);
        return 0;
    }
#endif
    if (argc < 6) throw std::runtime_error("Expected timeout, console, marker, work directory and program");
    // Zero disables the ordinary runner's wall-clock timeout. Compiler mode below
    // requires a finite timeout and imposes a tighter upper bound.
    const unsigned long timeout = std::stoul(argv[1]);
    if ((timeout && timeout < 100) || timeout > 3600000) throw std::runtime_error("Invalid timeout");
    const std::wstring console = argv[2], marker = argv[3], directory = argv[4], program = argv[5];
    const std::wstring capture = console + L".capture.json";
    const std::wstring timeline = console + L".events.jsonl";
    if (console == marker || capture == marker || timeline == marker) throw std::runtime_error("Runner output paths overlap");
    lifecycle.open(timeline);lifecycle.emit("runner.started");
    remove_stale(marker); remove_stale(console); remove_stale(capture);
    std::wstring command = quote(program);
    for (int index = 6; index < argc; ++index) command += L" " + quote(argv[index]);

    // Closing our job handle terminates remaining members, including descendants
    // still running after the direct child exits. Each invocation owns its own job.
    Handle job(CreateJobObjectW(nullptr, nullptr));
    if (!job.value) throw std::runtime_error("Cannot create job");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
#ifdef MENDER_BUILD_SANDBOX
    if (!timeout || timeout > 120000) throw std::runtime_error("Compiler requires a timeout of at most 120 seconds");
    // Bound the whole compiler job: 2 GiB of committed memory, eight active
    // processes, and 60 seconds of user-mode CPU time across its processes.
    // CPU time uses 100-nanosecond units and is separate from the wall-clock wait.
    limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY | JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_JOB_TIME;
    limits.JobMemoryLimit = SIZE_T(2) * 1024 * 1024 * 1024;
    limits.BasicLimitInformation.ActiveProcessLimit = 8;
    limits.BasicLimitInformation.PerJobUserTimeLimit.QuadPart = 60LL * 10000000;
    // The AppContainer needs write access to this build's working directory.
    if (!vm_build) sandbox.grant(directory, true);
#endif
    if (!SetInformationJobObject(job.value, JobObjectExtendedLimitInformation, &limits, sizeof(limits)))
        throw std::runtime_error("Cannot contain process");
    // NUL supplies immediate EOF on stdin. Separate pipes let stdout and stderr
    // drain concurrently, so filling either stream cannot stall the other reader.
    SECURITY_ATTRIBUTES inherit{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    Handle input(CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             &inherit, OPEN_EXISTING, 0, nullptr));
    HANDLE out_read = nullptr, out_write = nullptr, err_read = nullptr, err_write = nullptr;
    if (!input.value || input.value == INVALID_HANDLE_VALUE ||
        !CreatePipe(&out_read, &out_write, &inherit, 0) ||
        !CreatePipe(&err_read, &err_write, &inherit, 0))
        throw std::runtime_error("Cannot create process streams");
    Handle stdout_reader(out_read), stdout_writer(out_write), stderr_reader(err_read), stderr_writer(err_write);
    // Keep the read ends in the parent; the child receives the write ends as its
    // standard streams. Compiler mode further restricts inheritance below.
    if (!SetHandleInformation(out_read, HANDLE_FLAG_INHERIT, 0) ||
        !SetHandleInformation(err_read, HANDLE_FLAG_INHERIT, 0))
        throw std::runtime_error("Cannot isolate process streams");
    STARTUPINFOEXW extended{};
    STARTUPINFOW& startup = extended.StartupInfo;
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = input.value;
    startup.hStdOutput = stdout_writer.value;
    startup.hStdError = stderr_writer.value;
    // Keep the primary thread suspended until job containment is established.
    // CREATE_NO_WINDOW suppresses a new console window for console applications.
    DWORD creation = CREATE_SUSPENDED | CREATE_NO_WINDOW;
#ifndef MENDER_BUILD_SANDBOX
    Attributes attributes;
    HANDLE inherited[] = {input.value, stdout_writer.value, stderr_writer.value};
    attributes.streams(inherited);
    extended.lpAttributeList = attributes.list;
    startup.cb = sizeof(extended);
    creation |= EXTENDED_STARTUPINFO_PRESENT;
#endif
#ifdef MENDER_BUILD_SANDBOX
    // Extended attributes assign the job during creation and allow inheritance of
    // only the three standard handles. AppContainer capabilities are added when
    // selected. Both compiler modes use this same atomic job assignment.
    startup.cb = sizeof(extended);
    sandbox.attach(extended, input.value, stdout_writer.value, stderr_writer.value, job.value);
    creation |= EXTENDED_STARTUPINFO_PRESENT;
#endif
    PROCESS_INFORMATION child{};
    if (!CreateProcessW(program.c_str(), command.data(), nullptr, nullptr, TRUE,
                        creation, nullptr, directory.c_str(), &startup, &child)) {
        const DWORD error = GetLastError();
        std::fwprintf(stderr, L"Cannot launch %ls in %ls (Windows error %lu)\n",
                      program.c_str(), directory.c_str(), error);
        throw std::runtime_error("Cannot launch process");
    }
    Handle process(child.hProcess), thread(child.hThread);
    lifecycle.emit("process.created",child.dwProcessId,"\"suspended\":true");
#ifndef MENDER_BUILD_SANDBOX
    // The ordinary runner assigns its job after creation, while the child remains
    // suspended. A failed assignment terminates the child before it can execute.
    if (!AssignProcessToJobObject(job.value, process.value)) {
        TerminateProcess(process.value, 125);
        throw std::runtime_error("Cannot assign process to job");
    }
#endif
    if (ResumeThread(thread.value) == DWORD(-1)) {
        TerminateJobObject(job.value, 125);
        throw std::runtime_error("Cannot start process");
    }
    lifecycle.emit("process.started",child.dwProcessId);
    // The child now owns inherited copies of the writers. Close ours so readers
    // can reach EOF once the child and any descendants close their copies.
    stdout_writer.close();
    stderr_writer.close();
    std::string output, errors;
    unsigned long long stdout_bytes = 0, stderr_bytes = 0;
    std::thread stdout_thread(read_bounded, stdout_reader.value, std::ref(output), std::ref(stdout_bytes));
    std::thread stderr_thread(read_bounded, stderr_reader.value, std::ref(errors), std::ref(stderr_bytes));
    // Wait for the direct child while both reader threads drain its output.
    const DWORD wait = WaitForSingleObject(process.value, timeout ? timeout : INFINITE);
    const bool timed_out = wait == WAIT_TIMEOUT;
    if (timed_out) {lifecycle.emit("process.timeout",child.dwProcessId);TerminateJobObject(job.value, 124);}
    // Close the job before joining readers. This also ends descendants that might
    // otherwise keep pipe writers open after the direct child has exited.
    job.close();
    stdout_thread.join();
    stderr_thread.join();
    save(console, output, errors);
    {
        std::ofstream record(capture.c_str(), std::ios::binary);
        record << "{\"stdout_bytes\":" << stdout_bytes << ",\"stderr_bytes\":" << stderr_bytes
               << ",\"truncated\":" << ((stdout_bytes > output.size() || stderr_bytes > errors.size()) ? "true" : "false") << "}";
        record.flush();
        if (!record) throw std::runtime_error("Cannot write capture receipt");
    }
    if (timed_out) {
        // The marker distinguishes our timeout from a child that returns 124.
        // Prior output and markers were cleared before launching this child.
        std::ofstream record(marker.c_str(), std::ios::binary);
        record << "timeout\n";
        record.flush();
        if (!record) throw std::runtime_error("Cannot write timeout marker");
        return 124;
    }
    if (wait != WAIT_OBJECT_0) throw std::runtime_error("Cannot wait for process");
    // Preserve the child's Windows exit status, including exception status codes.
    DWORD code = 125;
    if (!GetExitCodeProcess(process.value, &code)) throw std::runtime_error("Cannot read exit code");
    lifecycle.emit("process.exited",child.dwProcessId,"\"exit_code\":"+std::to_string(code));
    return static_cast<int>(code);
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    try { return run(argc, argv); }
    catch (const std::exception& error) {
        lifecycle.emit("runner.failed",0,"\"message\":"+mender::json_string(error.what())+
            ",\"win32_error\":"+std::to_string(GetLastError()));
        // Runner errors go to the runner's stderr; the console file captures the
        // child's streams and may not exist if setup failed before launch.
        std::fprintf(stderr, "runner: %s\n", error.what());
        return 125;
    }
}
