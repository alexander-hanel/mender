#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
int main(int argc, char** argv) {
    if (argc == 2 && !std::strcmp(argv[1], "wait-child")) { Sleep(INFINITE); return 0; }
    if (argc == 2 && !std::strcmp(argv[1], "job")) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        if (!QueryInformationJobObject(nullptr, JobObjectExtendedLimitInformation, &limits, sizeof(limits), nullptr)) return 20;
        DWORD flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_JOB_MEMORY |
                      JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_JOB_TIME;
        if ((limits.BasicLimitInformation.LimitFlags & flags) != flags ||
            limits.JobMemoryLimit != SIZE_T(2) * 1024 * 1024 * 1024 ||
            limits.BasicLimitInformation.ActiveProcessLimit != 8 ||
            limits.BasicLimitInformation.PerJobUserTimeLimit.QuadPart != 60LL * 10000000) return 21;
        char executable[MAX_PATH];
        if (!GetModuleFileNameA(nullptr, executable, MAX_PATH)) return 22;
        std::string command = "\"" + std::string(executable) + "\" wait-child";
        STARTUPINFOA startup{}; startup.cb = sizeof(startup); PROCESS_INFORMATION child{};
        if (!CreateProcessA(executable, &command[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                            nullptr, nullptr, &startup, &child)) return 23;
        FILE* marker = std::fopen("child.pid", "w");
        if (!marker) return 24;
        std::fprintf(marker, "%lu", child.dwProcessId); std::fclose(marker);
        CloseHandle(child.hThread); CloseHandle(child.hProcess);
        std::puts("PASS compiler job limits and child startup"); std::fflush(stdout);
        Sleep(INFINITE); return 0;
    }
    if (argc != 3) return 1;
    HANDLE token = nullptr; DWORD value = 0, size = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) ||
        !GetTokenInformation(token, TokenIsAppContainer, &value, sizeof(value), &size) || !value) return 2;
    CloseHandle(token);
    std::puts("AppContainer token confirmed"); std::fflush(stdout);
    HANDLE file = CreateFileA(argv[1], GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (file != INVALID_HANDLE_VALUE) { CloseHandle(file); return 3; }
    if (GetLastError() != ERROR_ACCESS_DENIED) return 4;
    std::puts("Unrelated file access denied"); std::fflush(stdout);
    file = CreateFileA("local-output.txt", GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    if (file == INVALID_HANDLE_VALUE) return 5;
    CloseHandle(file);
    std::puts("Job directory write succeeded"); std::fflush(stdout);
    WSADATA data{}; if (WSAStartup(MAKEWORD(2,2), &data)) return 6;
    SOCKET connection = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    u_long nonblocking = 1;
    if (ioctlsocket(connection, FIONBIO, &nonblocking)) return 8;
    sockaddr_in address{}; address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK); address.sin_port = htons((u_short)atoi(argv[2]));
    const int result = connect(connection, (sockaddr*)&address, sizeof(address));
    int error = WSAGetLastError();
    if (result == 0) return 7;
    if (error == WSAEWOULDBLOCK) {
        fd_set writable, failed; FD_ZERO(&writable); FD_ZERO(&failed);
        FD_SET(connection, &writable); FD_SET(connection, &failed);
        timeval timeout{3,0};
        const int ready = select(0, nullptr, &writable, &failed, &timeout);
        if (ready < 0) return 9;
        if (ready > 0) {
            int length = sizeof(error);
            if (getsockopt(connection, SOL_SOCKET, SO_ERROR, (char*)&error, &length) || error != WSAEACCES) return 10;
        }
    } else if (error != WSAEACCES) return 11;
    closesocket(connection); WSACleanup();
    std::puts("PASS AppContainer token, private file denied, job write allowed, compiler network denied");
    return 0;
}
