#include "security.h"
#include "webhook_sender.h"
#include <windows.h>
#include <sddl.h>
#include <iostream>

bool IsTestModeEnabled() {
    HKEY hKey;
    DWORD testMode = 0;
    DWORD dataSize = sizeof(DWORD);

    std::cout << "[SECURITY] Checking for Test Signing mode..." << std::endl;

    LONG result = RegOpenKeyExA(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\CI\\Policy",
        0,
        KEY_READ,
        &hKey
    );

    if (result == ERROR_SUCCESS) {
        result = RegQueryValueExA(
            hKey,
            "TestSigning",
            NULL,
            NULL,
            (LPBYTE)&testMode,
            &dataSize
        );

        RegCloseKey(hKey);

        if (result == ERROR_SUCCESS && testMode == 1) {
            std::cout << "[SECURITY] ⚠️ Test Signing is ENABLED!" << std::endl;
            return true;
        }
    }

    result = RegOpenKeyExA(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\CI\\Config",
        0,
        KEY_READ,
        &hKey
    );

    if (result == ERROR_SUCCESS) {
        DWORD vulnDriversBlocked = 0;
        dataSize = sizeof(DWORD);
        result = RegQueryValueExA(
            hKey,
            "VulnerableDriverBlocklistEnable",
            NULL,
            NULL,
            (LPBYTE)&vulnDriversBlocked,
            &dataSize
        );
        RegCloseKey(hKey);

        if (result == ERROR_SUCCESS && vulnDriversBlocked == 0) {
            std::cout << "[SECURITY] ⚠️ Warning: Vulnerable driver blocklist is disabled (not critical)" << std::endl;
        }
    }

    std::cout << "[SECURITY] ✅ Test Signing check passed" << std::endl;
    return false;
}

bool IsDebugModeEnabled() {
    std::cout << "[SECURITY] Checking for Debug mode..." << std::endl;

    HKEY hKey;
    LONG result = RegOpenKeyExA(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Debug Print Filter",
        0,
        KEY_READ,
        &hKey
    );

    if (result == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        std::cout << "[SECURITY] ⚠️ Debug mode is ENABLED!" << std::endl;
        return true;
    }

    std::cout << "[SECURITY] ✅ Debug mode check passed" << std::endl;
    return false;
}

bool IsRunningAsAdmin() {
    std::cout << "[SECURITY] Checking for Administrator privileges..." << std::endl;

    BOOL isAdmin = FALSE;
    PSID adminGroup = NULL;
    SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;

    if (AllocateAndInitializeSid(&ntAuthority, 2, SECURITY_BUILTIN_DOMAIN_RID,
        DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminGroup))
    {
        CheckTokenMembership(NULL, adminGroup, &isAdmin);
        FreeSid(adminGroup);
    }

    if (isAdmin) {
        std::cout << "[SECURITY] ✅ Running with Administrator privileges" << std::endl;
    }
    else {
        std::cout << "[SECURITY] ⚠️ NOT running as Administrator!" << std::endl;
    }

    return isAdmin;
}

void PerformSecurityChecks() {
    std::cout << "\n========================================" << std::endl;
    std::cout << "[SECURITY] Starting security checks..." << std::endl;
    std::cout << "========================================\n" << std::endl;

    if (IsTestModeEnabled()) {
        MessageBoxA(NULL,
            "WraithAC cannot run while Windows Test Signing is enabled.\n\n"
            "To disable Test Signing:\n"
            "1. Open Command Prompt as Administrator\n"
            "2. Run: bcdedit /set testsigning off\n"
            "3. Restart your computer\n\n"
            "WraithAC will now exit.",
            "WraithAC - Test Mode Detected",
            MB_OK | MB_ICONERROR);

        ExitProcess(1);
    }

    if (IsDebugModeEnabled()) {
        MessageBoxA(NULL,
            "WraithAC detected kernel debugging is enabled.\n\n"
            "Please disable kernel debugging and restart.\n\n"
            "WraithAC will now exit.",
            "WraithAC - Debug Mode Detected",
            MB_OK | MB_ICONERROR);

        ExitProcess(1);
    }

    if (!IsRunningAsAdmin()) {
        MessageBoxA(NULL,
            "WraithAC requires administrator privileges!\n\n"
            "Please run WraithAC as Administrator.",
            "WraithAC - Admin Required",
            MB_OK | MB_ICONERROR);

        char exePath[MAX_PATH];
        GetModuleFileNameA(NULL, exePath, MAX_PATH);

        SHELLEXECUTEINFOA sei = { sizeof(sei) };
        sei.lpVerb = "runas";
        sei.lpFile = exePath;
        sei.hwnd = NULL;
        sei.nShow = SW_NORMAL;

        if (!ShellExecuteExA(&sei)) {
            ExitProcess(1);
        }

        ExitProcess(0);
    }

    std::cout << "\n========================================" << std::endl;
    std::cout << "[SECURITY] ✅ All security checks passed!" << std::endl;
    std::cout << "========================================\n" << std::endl;
}
