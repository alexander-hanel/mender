// Crash reproducers, deliberately independent of the repair engine's capabilities.
// There is no fixed build and no shim loader. Each export is ordinary application code.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <stdint.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#define TARGET extern "C" __declspec(dllexport) __declspec(noinline)

TARGET int allocation_result(uint32_t bytes) {
    volatile BYTE* data = (BYTE*)VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    data[0] = 42; // Failed allocation is not checked.
    int result = data[0];
    VirtualFree((void*)data, 0, MEM_RELEASE);
    return result;
}

TARGET int optional_export(void* name) {
    auto callback = (DWORD (WINAPI*)(void))GetProcAddress(GetModuleHandleW(L"kernel32.dll"), (char*)name);
    return callback() > 0 ? 1 : 0;
}

TARGET int page_lifetime(int release_early, int value) {
    volatile int* data = (int*)VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!data) return -2;
    *data = value;
    if (release_early) VirtualFree((void*)data, 0, MEM_RELEASE);
    int result = *data;
    if (!release_early) VirtualFree((void*)data, 0, MEM_RELEASE);
    return result;
}

TARGET int file_byte(void* path) {
    HANDLE file = CreateFileA((char*)path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    BYTE byte = 0; DWORD read = 0;
    BOOL okay = ReadFile(file, &byte, 1, &read, nullptr);
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    volatile BYTE* payload = okay && read ? &byte : nullptr;
    return *payload;
}

TARGET int utf8_character(void* input, int bytes) {
    WCHAR output[16];
    int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (char*)input, bytes, output, 16);
    volatile WCHAR* first = count ? output : nullptr;
    return *first;
}

TARGET int record_sum(void* input, uint32_t declared, uint32_t available) {
    (void)available;
    volatile BYTE* bytes = (BYTE*)input;
    int sum = 0;
    for (uint32_t i = 0; i < declared; ++i) sum += bytes[i];
    return sum;
}

TARGET int stack_label(void* input, uint32_t length) {
    char local[16];
    std::memcpy(local, input, length);
    return (unsigned char)local[0]; // /GS detects the overwritten cookie on return.
}

TARGET int nested_record(uint32_t depth) {
    volatile BYTE frame[4096];
    frame[0] = 1; frame[4095] = 0;
    if (depth) return frame[0] + nested_record(depth - 1) + frame[4095];
    return frame[0];
}

TARGET int record_allocation(uint32_t count, uint32_t width) {
    if (!count || !width) return 0;
    uint32_t bytes = count * width; // Allocation size wraps before promotion to SIZE_T.
    HANDLE heap = GetProcessHeap();
    volatile BYTE* data = (BYTE*)HeapAlloc(heap, 0, bytes);
    if (!data) return -2;
    for (uint32_t i = 0; i < count; ++i) data[(SIZE_T)i * width] = 7;
    HeapFree(heap, 0, (void*)data);
    return (int)bytes;
}

TARGET int event_result(int exists, int signaled) {
    HANDLE event = exists ? CreateEventW(nullptr, TRUE, signaled != 0, nullptr) :
        OpenEventW(SYNCHRONIZE, FALSE, L"Local\\MenderCorpusMissingEvent-5a63f02a");
    DWORD state = WaitForSingleObject(event, 0);
    int ready = 1, pending = 0;
    volatile int* result = state == WAIT_OBJECT_0 ? &ready : state == WAIT_TIMEOUT ? &pending : nullptr;
    if (event) CloseHandle(event);
    return *result;
}

struct AsyncRead { HANDLE resume; volatile int* data; int result; };
TARGET DWORD WINAPI async_reader(void* argument) {
    AsyncRead* state = (AsyncRead*)argument;
    WaitForSingleObject(state->resume, INFINITE);
    state->result = *state->data;
    return 0;
}
TARGET int asynchronous_lifetime(int release_early, int value) {
    AsyncRead state{};
    state.data = (int*)VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    state.resume = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!state.data || !state.resume) return -2;
    *state.data = value;
    HANDLE thread = CreateThread(nullptr, 0, async_reader, &state, 0, nullptr);
    if (!thread) return -2;
    if (release_early) VirtualFree((void*)state.data, 0, MEM_RELEASE);
    SetEvent(state.resume); // Force the troublesome interleaving without relying on a sleep.
    WaitForSingleObject(thread, INFINITE);
    if (!release_early) VirtualFree((void*)state.data, 0, MEM_RELEASE);
    CloseHandle(thread); CloseHandle(state.resume);
    return state.result;
}

struct LockState { CRITICAL_SECTION locks[2]; HANDLE held[2]; int opposite; int rounds; int count; };
struct LockWorker { LockState* state; int index; };
TARGET DWORD WINAPI lock_worker(void* argument) {
    LockWorker* worker = (LockWorker*)argument; LockState* state = worker->state;
    int first = state->opposite ? worker->index : 0;
    for (int i = 0; i < state->rounds; ++i) {
        EnterCriticalSection(&state->locks[first]);
        if (state->opposite) {
            SetEvent(state->held[worker->index]);
            WaitForSingleObject(state->held[1 - worker->index], INFINITE);
        }
        EnterCriticalSection(&state->locks[1 - first]);
        ++state->count;
        LeaveCriticalSection(&state->locks[1 - first]);
        LeaveCriticalSection(&state->locks[first]);
    }
    return 0;
}
TARGET int lock_order(int opposite, int rounds) {
    LockState state{}; state.opposite = opposite; state.rounds = rounds;
    HANDLE threads[2]; LockWorker workers[2];
    for (int i = 0; i < 2; ++i) {
        InitializeCriticalSection(&state.locks[i]);
        state.held[i] = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        workers[i] = {&state, i};
    }
    for (int i = 0; i < 2; ++i) threads[i] = CreateThread(nullptr, 0, lock_worker, &workers[i], 0, nullptr);
    WaitForMultipleObjects(2, threads, TRUE, INFINITE);
    for (int i = 0; i < 2; ++i) { CloseHandle(threads[i]); CloseHandle(state.held[i]); DeleteCriticalSection(&state.locks[i]); }
    return state.count;
}

TARGET int numeric_setting(void* text) {
    return std::stoi(std::string((char*)text)); // Invalid/out-of-range configuration is uncaught.
}

TARGET int heap_release(int duplicate, uint32_t bytes) {
    HeapSetInformation(nullptr, HeapEnableTerminationOnCorruption, nullptr, 0);
    HANDLE heap = HeapCreate(0, 0, 0);
    void* allocation = HeapAlloc(heap, 0, bytes);
    if (!allocation) { HeapDestroy(heap); return -2; }
    std::memset(allocation, 0x41, bytes);
    HeapFree(heap, 0, allocation);
    if (duplicate) HeapFree(heap, 0, allocation);
    HeapDestroy(heap);
    return (int)bytes;
}

int main(int argc, char** argv) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    if (argc < 3) return 2;
    const char* which = argv[1]; int result = -99;
    uint32_t a = (uint32_t)std::strtoul(argv[2], nullptr, 0);
    int b = argc > 3 ? std::atoi(argv[3]) : 0;
    if (!std::strcmp(which, "allocation")) result = allocation_result(a);
    else if (!std::strcmp(which, "export")) result = optional_export(argv[2]);
    else if (!std::strcmp(which, "lifetime")) result = page_lifetime((int)a, b);
    else if (!std::strcmp(which, "file")) {
        const char* path = "input.dat";
        if (std::strcmp(argv[2], "missing")) {
            HANDLE file = CreateFileA(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
            if (file == INVALID_HANDLE_VALUE) return 3;
            DWORD written; if (std::strcmp(argv[2], "empty")) WriteFile(file, argv[2], 1, &written, nullptr);
            CloseHandle(file);
        }
        result = file_byte((void*)path);
    } else if (!std::strcmp(which, "utf8")) {
        char malformed[] = {(char)0xc3, '('};
        result = !std::strcmp(argv[2], "invalid") ? utf8_character(malformed, 2) : utf8_character(argv[2], (int)std::strlen(argv[2]));
    } else if (!std::strcmp(which, "bounds")) {
        SYSTEM_INFO info; GetSystemInfo(&info); SIZE_T page = info.dwPageSize;
        BYTE* region = (BYTE*)VirtualAlloc(nullptr, page * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!region) return 3;
        DWORD old; if (!VirtualProtect(region + page, page, PAGE_NOACCESS, &old)) return 3;
        BYTE* data = region + page - 4; for (int i = 0; i < 4; ++i) data[i] = (BYTE)(i + 1);
        result = record_sum(data, a, 4);
        VirtualFree(region, 0, MEM_RELEASE);
    } else if (!std::strcmp(which, "stack")) {
        char input[128]; std::memset(input, b ? 'B' : 'A', sizeof(input));
        if (a > sizeof(input)) return 2;
        result = stack_label(input, a);
    } else if (!std::strcmp(which, "recursion")) result = nested_record(a);
    else if (!std::strcmp(which, "overflow")) result = record_allocation(a, (uint32_t)b);
    else if (!std::strcmp(which, "handle")) result = event_result((int)a, b);
    else if (!std::strcmp(which, "async")) result = asynchronous_lifetime((int)a, b);
    else if (!std::strcmp(which, "deadlock")) result = lock_order((int)a, b);
    else if (!std::strcmp(which, "exception")) result = numeric_setting(argv[2]);
    else if (!std::strcmp(which, "double-free")) result = heap_release((int)a, (uint32_t)b);
    else return 2;
    std::printf("%d\n", result);
    return 0;
}
