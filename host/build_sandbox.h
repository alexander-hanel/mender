// Compiler process attributes: explicit inherited handles, atomic job assignment,
// and optional AppContainer capabilities. Default VM mode relies on the dedicated
// VM for filesystem separation and permits normal networking.
#include <userenv.h>
#include <sddl.h>
#include <aclapi.h>
#include <vector>

struct BuildSandbox {
    PSID sid = nullptr;
    std::vector<unsigned char> attributes;
    LPPROC_THREAD_ATTRIBUTE_LIST list = nullptr;
    SECURITY_CAPABILITIES capabilities{};
    HANDLE inherited[3]{};
    HANDLE job_handle = nullptr;

    static void check(bool success, const char* operation) {
        if (!success) throw std::runtime_error(std::string(operation) + ": " + std::to_string(GetLastError()));
    }
    explicit BuildSandbox(bool appcontainer = true) {
        if (!appcontainer) return;
        const wchar_t* name = L"Mender.Build.v1";
        HRESULT hr = CreateAppContainerProfile(name, name, L"Isolated Mender compiler", nullptr, 0, &sid);
        if (hr == HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS))
            hr = DeriveAppContainerSidFromAppContainerName(name, &sid);
        if (FAILED(hr)) throw std::runtime_error("Cannot create compiler AppContainer: " + std::to_string(hr));
        capabilities.AppContainerSid = sid;
    }
    ~BuildSandbox() {
        if (list) DeleteProcThreadAttributeList(list);
        if (sid) FreeSid(sid);
    }
    BuildSandbox(const BuildSandbox&) = delete;

    void grant(const std::wstring& path, bool writable) {
        PACL old_acl = nullptr, next_acl = nullptr;
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        DWORD error = GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                           nullptr, nullptr, &old_acl, nullptr, &descriptor);
        if (error) throw std::runtime_error("Cannot read workspace ACL: " + std::to_string(error));
        EXPLICIT_ACCESSW entry{};
        entry.grfAccessPermissions = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
        if (writable) entry.grfAccessPermissions |= FILE_GENERIC_WRITE | DELETE;
        entry.grfAccessMode = SET_ACCESS;
        entry.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
        entry.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entry.Trustee.TrusteeType = TRUSTEE_IS_UNKNOWN;
        entry.Trustee.ptstrName = static_cast<LPWSTR>(sid);
        error = SetEntriesInAclW(1, &entry, old_acl, &next_acl);
        if (!error) error = SetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
                                                 DACL_SECURITY_INFORMATION, nullptr, nullptr, next_acl, nullptr);
        if (next_acl) LocalFree(next_acl);
        LocalFree(descriptor);
        if (error) throw std::runtime_error("Cannot grant compiler workspace access: " + std::to_string(error));
        if (writable) {
            PSECURITY_DESCRIPTOR label = nullptr;
            check(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"S:(ML;OICI;NW;;;LW)",
                SDDL_REVISION_1, &label, nullptr), "Cannot create workspace integrity label");
            PACL acl = nullptr; BOOL present = FALSE, defaulted = FALSE;
            check(GetSecurityDescriptorSacl(label, &present, &acl, &defaulted), "Cannot read integrity label");
            error = SetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
                                          LABEL_SECURITY_INFORMATION, nullptr, nullptr, nullptr, acl);
            LocalFree(label);
            if (error) throw std::runtime_error("Cannot label compiler workspace: " + std::to_string(error));
        }
    }
    void attach(STARTUPINFOEXW& startup, HANDLE input, HANDLE output, HANDLE errors, HANDLE job) {
        SIZE_T bytes = 0;
        const DWORD count = sid ? 3 : 2;
        InitializeProcThreadAttributeList(nullptr, count, 0, &bytes);
        attributes.resize(bytes);
        auto prepared = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributes.data());
        check(InitializeProcThreadAttributeList(prepared, count, 0, &bytes), "Cannot initialize compiler attributes");
        list = prepared;
        inherited[0] = input; inherited[1] = output; inherited[2] = errors; job_handle = job;
        if (sid) check(UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            &capabilities, sizeof(capabilities), nullptr, nullptr), "Cannot set compiler capabilities");
        check(UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            inherited, sizeof(inherited), nullptr, nullptr), "Cannot restrict inherited handles");
        check(UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST,
            &job_handle, sizeof(job_handle), nullptr, nullptr), "Cannot assign compiler job");
        startup.lpAttributeList = list;
    }
};
