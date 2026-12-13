#pragma once
// ===========================================================================
// elevation.h  -  Windows privilege escalation utilities
// Two-stage Admin -> SYSTEM -> TrustedInstaller impersonation.
// Header-only, zero exceptions, zero SEH.  Requires admin.
// ===========================================================================

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <winsvc.h>
#include <tlhelp32.h>

namespace elevation {

// ===========================================================================
// Result
// ===========================================================================
struct Result {
    DWORD code;
    bool  ok()       const { return code == 0; }
    explicit operator bool() const { return ok(); }
    static Result success()          { return {0}; }
    static Result last_error()       { return {GetLastError()}; }
    static Result from(DWORD c)      { return {c}; }
};

inline const char* error_hint(DWORD code) {
    switch (code) {
    case ERROR_ACCESS_DENIED:      return " (run as administrator)";
    case ERROR_SERVICE_NOT_ACTIVE: return " (service not running)";
    case ERROR_PRIVILEGE_NOT_HELD: return " (missing required privilege)";
    case ERROR_NOT_FOUND:          return " (no suitable thread found)";
    case ERROR_PROC_NOT_FOUND:     return " (NtImpersonateThread not found in ntdll)";
    default:                       return "";
    }
}

// ===========================================================================
// Privilege helpers
// ===========================================================================
namespace detail {

inline Result enable_privilege(HANDLE token, const wchar_t* priv) {
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!LookupPrivilegeValueW(nullptr, priv, &tp.Privileges[0].Luid))
        return Result::last_error();
    AdjustTokenPrivileges(token, FALSE, &tp, 0, nullptr, nullptr);
    DWORD err = GetLastError();
    return (err == ERROR_SUCCESS) ? Result::success() : Result::from(err);
}

// Get the PID of a running service.
inline Result query_service_pid(const wchar_t* svc_name, DWORD& pid) {
    pid = 0;
    SC_HANDLE scm = OpenSCManagerW(nullptr, L"ServicesActive", SC_MANAGER_CONNECT);
    if (!scm) return Result::last_error();

    SC_HANDLE svc = OpenServiceW(scm, svc_name, SERVICE_QUERY_STATUS);
    if (!svc) {
        DWORD e = GetLastError();
        CloseServiceHandle(scm);
        return Result::from(e);
    }

    SERVICE_STATUS_PROCESS ssp{};
    DWORD needed;
    BOOL ok = QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
        (BYTE*)&ssp, sizeof(ssp), &needed);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    if (!ok) return Result::last_error();

    pid = ssp.dwProcessId;
    return pid ? Result::success() : Result::from((DWORD)ERROR_SERVICE_NOT_ACTIVE);
}

// Steal a service's token via NtImpersonateThread (bypasses OpenProcessToken).
inline Result open_service_token(const wchar_t* svc_name, HANDLE& out) {
    out = nullptr;

    // 1. Resolve service PID
    DWORD svc_pid = 0;
    Result r = query_service_pid(svc_name, svc_pid);
    if (!r) return r;

    // 2. Snapshot threads, find one belonging to the service
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return Result::last_error();

    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    HANDLE hThread = nullptr;

    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID == svc_pid) {
                hThread = OpenThread(THREAD_DIRECT_IMPERSONATION, FALSE, te.th32ThreadID);
                if (hThread) break;
            }
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    if (!hThread) return Result::from((DWORD)ERROR_NOT_FOUND);

    // 3. NtImpersonateThread — direct impersonation, no OpenProcessToken needed
    typedef LONG (NTAPI *NtImpersonateThreadFn)(HANDLE, HANDLE, void*);
    auto pNtImpersonate = (NtImpersonateThreadFn)
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtImpersonateThread");
    if (!pNtImpersonate) { CloseHandle(hThread); return Result::from((DWORD)ERROR_PROC_NOT_FOUND); }

    SECURITY_QUALITY_OF_SERVICE sqos{};
    sqos.Length              = sizeof(sqos);
    sqos.ImpersonationLevel = SecurityImpersonation;

    LONG status = pNtImpersonate(GetCurrentThread(), hThread, &sqos);
    CloseHandle(hThread);
    if (status < 0) return Result::from((DWORD)ERROR_ACCESS_DENIED);

    // 4. Read the impersonation token from our thread, then revert
    BOOL ok = OpenThreadToken(GetCurrentThread(), MAXIMUM_ALLOWED, FALSE, &out);
    DWORD err = ok ? 0 : GetLastError();
    RevertToSelf();

    return ok ? Result::success() : Result::from(err);
}

} // namespace detail

// ===========================================================================
// TiGuard  -  RAII TrustedInstaller impersonation (two-stage)
//   Stage 1: admin -> SYSTEM  (Schedule service, always running)
//   Stage 2: SYSTEM -> TI     (start TrustedInstaller, steal its token)
// ===========================================================================
struct TiGuard {
    HANDLE sys_token    = nullptr;   // SYSTEM token (intermediate)
    HANDLE ti_token     = nullptr;   // TrustedInstaller token (final)
    bool   impersonated = false;

    TiGuard() = default;
    ~TiGuard() { release(); }
    TiGuard(const TiGuard&)            = delete;
    TiGuard& operator=(const TiGuard&) = delete;

    void release() {
        if (impersonated) { RevertToSelf(); impersonated = false; }
        if (ti_token)     { CloseHandle(ti_token);  ti_token  = nullptr; }
        if (sys_token)    { CloseHandle(sys_token); sys_token = nullptr; }
    }

    [[nodiscard]] Result acquire() {
        // 1. Enable our process privileges
        HANDLE proc_tok;
        if (!OpenProcessToken(GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &proc_tok))
            return Result::last_error();
        Result r = detail::enable_privilege(proc_tok, L"SeImpersonatePrivilege");
        if (!r) { CloseHandle(proc_tok); return r; }
        r = detail::enable_privilege(proc_tok, L"SeDebugPrivilege");
        if (!r) { CloseHandle(proc_tok); return r; }
        CloseHandle(proc_tok);

        // 2. Stage 1: steal SYSTEM token from Schedule service
        r = detail::open_service_token(L"Schedule", sys_token);
        if (!r) return r;
        detail::enable_privilege(sys_token, L"SeTcbPrivilege");
        detail::enable_privilege(sys_token, L"SeImpersonatePrivilege");

        // 3. Impersonate SYSTEM so we can start TrustedInstaller
        if (!SetThreadToken(nullptr, sys_token))
            return Result::last_error();

        // 4. Start TrustedInstaller service (it's demand-start)
        SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!scm) { RevertToSelf(); return Result::last_error(); }
        SC_HANDLE svc = OpenServiceW(scm, L"TrustedInstaller",
            SERVICE_START | SERVICE_QUERY_STATUS);
        if (!svc) {
            DWORD e = GetLastError();
            CloseServiceHandle(scm);
            RevertToSelf();
            return Result::from(e);
        }
        StartServiceW(svc, 0, nullptr);   // OK if already running

        SERVICE_STATUS_PROCESS ssp{};
        DWORD needed;
        for (int i = 0; i < 100; ++i) {
            if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                    (BYTE*)&ssp, sizeof(ssp), &needed))
                break;
            if (ssp.dwCurrentState == SERVICE_RUNNING) break;
            Sleep(50);
        }
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);

        if (ssp.dwCurrentState != SERVICE_RUNNING || ssp.dwProcessId == 0) {
            RevertToSelf();
            return Result::from((DWORD)ERROR_SERVICE_NOT_ACTIVE);
        }

        // 5. Revert SYSTEM, then Stage 2: steal TI token
        RevertToSelf();
        r = detail::open_service_token(L"TrustedInstaller", ti_token);
        if (!r) return r;

        // 6. Light up privileges on the TI token
        detail::enable_privilege(ti_token, L"SeTakeOwnershipPrivilege");
        detail::enable_privilege(ti_token, L"SeRestorePrivilege");
        detail::enable_privilege(ti_token, L"SeBackupPrivilege");

        // 7. Impersonate TrustedInstaller
        if (!SetThreadToken(nullptr, ti_token))
            return Result::last_error();
        impersonated = true;
        return Result::success();
    }
};

} // namespace elevation
