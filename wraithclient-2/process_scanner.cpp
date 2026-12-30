#include "process_scanner.h"
#include "xorstr.hpp"
#include "webhook_sender.h"
#include <TlHelp32.h>
#include <Psapi.h>
#include <algorithm>
#include <iostream>
#include "utils.h"

#pragma comment(lib, "psapi.lib")

typedef void (WINAPI* QFPIN)(HANDLE, DWORD, LPWSTR, PDWORD);

CProcessScanner::CProcessScanner() : isRunning(false), threatsDetected(0), threatCallback(nullptr) {
    InitializeWhitelist();
}

void CProcessScanner::SetThreatCallback(std::function<void(const std::string&, const std::string&)> callback) {
    threatCallback = callback;
}

void SendProcessKillAlert(const std::string& processName, const std::string& fullPath, const std::string& reason);

void CProcessScanner::InitializeWhitelist() {
    whitelistedProcesses.insert(xorstr_(L"system"));
    whitelistedProcesses.insert(xorstr_(L"system idle process"));
    whitelistedProcesses.insert(xorstr_(L"smss.exe"));
    whitelistedProcesses.insert(xorstr_(L"csrss.exe"));
    whitelistedProcesses.insert(xorstr_(L"wininit.exe"));
    whitelistedProcesses.insert(xorstr_(L"services.exe"));
    whitelistedProcesses.insert(xorstr_(L"lsass.exe"));
    whitelistedProcesses.insert(xorstr_(L"lsm.exe"));
    whitelistedProcesses.insert(xorstr_(L"svchost.exe"));
    whitelistedProcesses.insert(xorstr_(L"winlogon.exe"));
    whitelistedProcesses.insert(xorstr_(L"explorer.exe"));
    whitelistedProcesses.insert(xorstr_(L"dwm.exe"));
    whitelistedProcesses.insert(xorstr_(L"taskhostw.exe"));
    whitelistedProcesses.insert(xorstr_(L"taskhost.exe"));
    whitelistedProcesses.insert(xorstr_(L"runtimebroker.exe"));
    whitelistedProcesses.insert(xorstr_(L"dllhost.exe"));
    whitelistedProcesses.insert(xorstr_(L"conhost.exe"));
    whitelistedProcesses.insert(xorstr_(L"sihost.exe"));
    whitelistedProcesses.insert(xorstr_(L"fontdrvhost.exe"));
    whitelistedProcesses.insert(xorstr_(L"ctfmon.exe"));
    whitelistedProcesses.insert(xorstr_(L"spoolsv.exe"));
    whitelistedProcesses.insert(xorstr_(L"searchindexer.exe"));
    whitelistedProcesses.insert(xorstr_(L"searchprotocolhost.exe"));
    whitelistedProcesses.insert(xorstr_(L"searchfilterhost.exe"));
    whitelistedProcesses.insert(xorstr_(L"audiodg.exe"));
    whitelistedProcesses.insert(xorstr_(L"wudfhost.exe"));
    whitelistedProcesses.insert(xorstr_(L"wmiprvse.exe"));
    whitelistedProcesses.insert(xorstr_(L"taskmgr.exe"));
    whitelistedProcesses.insert(xorstr_(L"smartscreen.exe"));

    whitelistedProcesses.insert(xorstr_(L"msmpeng.exe"));
    whitelistedProcesses.insert(xorstr_(L"nissrv.exe"));
    whitelistedProcesses.insert(xorstr_(L"securityhealthservice.exe"));
    whitelistedProcesses.insert(xorstr_(L"securityhealthsystray.exe"));
    whitelistedProcesses.insert(xorstr_(L"antimalwareservice.exe"));

    whitelistedProcesses.insert(xorstr_(L"wuauclt.exe"));
    whitelistedProcesses.insert(xorstr_(L"trustedinstaller.exe"));

    whitelistedProcesses.insert(xorstr_(L"chrome.exe"));
    whitelistedProcesses.insert(xorstr_(L"firefox.exe"));
    whitelistedProcesses.insert(xorstr_(L"msedge.exe"));
    whitelistedProcesses.insert(xorstr_(L"opera.exe"));
    whitelistedProcesses.insert(xorstr_(L"brave.exe"));
    whitelistedProcesses.insert(xorstr_(L"nvoawrappercache.exe"));

    whitelistedProcesses.insert(xorstr_(L"discord.exe"));
    whitelistedProcesses.insert(xorstr_(L"skype.exe"));
    whitelistedProcesses.insert(xorstr_(L"teamspeak3.exe"));
    whitelistedProcesses.insert(xorstr_(L"slack.exe"));
    whitelistedProcesses.insert(xorstr_(L"telegram.exe"));
    whitelistedProcesses.insert(xorstr_(L"medal.exe"));

    whitelistedProcesses.insert(xorstr_(L"spotify.exe"));
    whitelistedProcesses.insert(xorstr_(L"vlc.exe"));
    whitelistedProcesses.insert(xorstr_(L"musicbee.exe"));

    whitelistedProcesses.insert(xorstr_(L"steam.exe"));
    whitelistedProcesses.insert(xorstr_(L"steamwebhelper.exe"));
    whitelistedProcesses.insert(xorstr_(L"epicgameslauncher.exe"));
    whitelistedProcesses.insert(xorstr_(L"origin.exe"));
    whitelistedProcesses.insert(xorstr_(L"battle.net.exe"));
    whitelistedProcesses.insert(xorstr_(L"vgtray.exe"));
    whitelistedProcesses.insert(xorstr_(L"vgc.exe"));
    whitelistedProcesses.insert(xorstr_(L"valorant.exe"));
    whitelistedProcesses.insert(xorstr_(L"valorant-win64-shipping.exe"));
    whitelistedProcesses.insert(xorstr_(L"leagueclient.exe"));
    whitelistedProcesses.insert(xorstr_(L"leagueclientux.exe"));
    whitelistedProcesses.insert(xorstr_(L"oawrapper.exe"));
    whitelistedProcesses.insert(xorstr_(L"discordsystemhelper.exe"));

    whitelistedProcesses.insert(xorstr_(L"easyanticheat.exe"));
    whitelistedProcesses.insert(xorstr_(L"battleye.exe"));
    whitelistedProcesses.insert(xorstr_(L"bedaisy.sys"));

    whitelistedProcesses.insert(xorstr_(L"onedrive.exe"));
    whitelistedProcesses.insert(xorstr_(L"dropbox.exe"));
    whitelistedProcesses.insert(xorstr_(L"googledrivesync.exe"));
    whitelistedProcesses.insert(xorstr_(L"backup and sync.exe"));

    whitelistedProcesses.insert(xorstr_(L"code.exe"));
    whitelistedProcesses.insert(xorstr_(L"devenv.exe"));
    whitelistedProcesses.insert(xorstr_(L"signal.exe"));
    whitelistedProcesses.insert(xorstr_(L"curseforge.exe"));

    whitelistedProcesses.insert(xorstr_(L"gta_sa.exe"));
    whitelistedProcesses.insert(xorstr_(L"samp.exe"));

    whitelistedProcesses.insert(xorstr_(L"wraithac.exe"));
    whitelistedProcesses.insert(xorstr_(L"wraith-ac.exe"));
    whitelistedProcesses.insert(xorstr_(L"wraithv2.exe"));
}

bool CProcessScanner::IsWhitelistedProcess(const std::wstring& processName) {
    std::wstring lower = processName;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);
    return whitelistedProcesses.find(lower) != whitelistedProcesses.end();
}

bool CProcessScanner::IsLegitimateLocation(const std::wstring& path) {
    std::wstring lower = path;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);

    if (lower.find(xorstr_(L"c:\\windows\\")) != std::wstring::npos) return true;
    if (lower.find(xorstr_(L"\\windows\\system32\\")) != std::wstring::npos) return true;
    if (lower.find(xorstr_(L"\\windows\\syswow64\\")) != std::wstring::npos) return true;
    if (lower.find(xorstr_(L"\\windows\\winsxs\\")) != std::wstring::npos) return true;

    if (lower.find(xorstr_(L"\\program files\\")) != std::wstring::npos) return true;
    if (lower.find(xorstr_(L"\\program files (x86)\\")) != std::wstring::npos) return true;

    if (lower.find(xorstr_(L"\\steam\\")) != std::wstring::npos) return true;
    if (lower.find(xorstr_(L"\\steamapps\\")) != std::wstring::npos) return true;
    if (lower.find(xorstr_(L"\\epic games\\")) != std::wstring::npos) return true;
    if (lower.find(xorstr_(L"\\origin games\\")) != std::wstring::npos) return true;
    if (lower.find(xorstr_(L"\\riot games\\")) != std::wstring::npos) return true;

    if (lower.find(xorstr_(L"\\appdata\\local\\discord\\")) != std::wstring::npos) return true;
    if (lower.find(xorstr_(L"\\appdata\\local\\mozilla firefox\\")) != std::wstring::npos) return true;
    if (lower.find(xorstr_(L"\\appdata\\local\\programs\\opera gx\\")) != std::wstring::npos) return true;
    if (lower.find(xorstr_(L"\\appdata\\local\\programs\\opera\\")) != std::wstring::npos) return true;
    if (lower.find(xorstr_(L"\\appdata\\local\\medal\\")) != std::wstring::npos) return true;
    if (lower.find(xorstr_(L"\\appdata\\local\\discord\\")) != std::wstring::npos) return true;

    if (lower.find(xorstr_(L"\\microsoft\\onedrive\\")) != std::wstring::npos) return true;
    if (lower.find(xorstr_(L"\\appdata\\local\\microsoft\\onedrive\\")) != std::wstring::npos) return true;
    if (lower.find(xorstr_(L"\\dropbox\\")) != std::wstring::npos) return true;
    if (lower.find(xorstr_(L"\\google\\drive\\")) != std::wstring::npos) return true;

    return false;
}

bool CProcessScanner::IsSuspiciousName(const std::wstring& processName) {
    std::wstring lower = processName;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);

    if (lower.find(xorstr_(L"cheat")) != std::wstring::npos) return true;
    if (lower.find(xorstr_(L"hack")) != std::wstring::npos) return true;
    if (lower.find(xorstr_(L"inject")) != std::wstring::npos) return true;
    if (lower.find(xorstr_(L"trainer")) != std::wstring::npos) return true;
    if (lower.find(xorstr_(L"bypass")) != std::wstring::npos) return true;
    if (lower.find(xorstr_(L"crack")) != std::wstring::npos) return true;

    return false;
}

void CProcessScanner::AdjustTokens(HANDLE process) {
    TOKEN_PRIVILEGES token_privileges;
    DWORD dwSize;
    ZeroMemory(&token_privileges, sizeof(token_privileges));

    if (process != NULL) {
        HANDLE hToken;
        if (OpenProcessToken(process, TOKEN_ALL_ACCESS, &hToken)) {
            LookupPrivilegeValue(NULL, SE_DEBUG_NAME,
                &token_privileges.Privileges[0].Luid);
            token_privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            token_privileges.PrivilegeCount = 1;
            AdjustTokenPrivileges(hToken, FALSE, &token_privileges,
                0, NULL, &dwSize);
            CloseHandle(hToken);
        }
    }
}

bool CProcessScanner::HasProcessBeenScanned(DWORD pid) {
    std::wstring pidStr = std::to_wstring(pid);
    return scannedProcesses.find(pidStr) != scannedProcesses.end();
}

void CProcessScanner::MarkProcessAsScanned(DWORD pid) {
    std::wstring pidStr = std::to_wstring(pid);
    scannedProcesses.insert(pidStr);
}

void CProcessScanner::ScanProcesses() {
    std::lock_guard<std::mutex> lock(scanMutex);

    HANDLE hProcessSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hProcessSnap == INVALID_HANDLE_VALUE) {
        return;
    }

    PROCESSENTRY32W pe32;
    pe32.dwSize = sizeof(PROCESSENTRY32W);

    if (Process32FirstW(hProcessSnap, &pe32)) {
        DWORD myPid = GetCurrentProcessId();

        while (Process32NextW(hProcessSnap, &pe32)) {
            if (pe32.th32ProcessID == myPid || HasProcessBeenScanned(pe32.th32ProcessID)) {
                continue;
            }

            std::string procNameStr = WideToString(pe32.szExeFile);

            if (IsWhitelistedProcess(pe32.szExeFile)) {
                MarkProcessAsScanned(pe32.th32ProcessID);
                continue;
            }

            HANDLE process = OpenProcess(TOKEN_ADJUST_PRIVILEGES, FALSE, pe32.th32ProcessID);
            if (process) {
                AdjustTokens(process);
                CloseHandle(process);
            }

            HANDLE pHandle = OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
                FALSE, pe32.th32ProcessID);

            if (pHandle != NULL) {
                wchar_t processpath[MAX_PATH] = { 0 };
                DWORD size = MAX_PATH;

                if (QueryFullProcessImageNameW(pHandle, 0, processpath, &size)) {
                    std::wstring fullPath(processpath);
                    std::wstring procName = pe32.szExeFile;
                    std::string fullPathStr = WideToString(processpath);

                    if (IsSuspiciousName(procName)) {
                        threatsDetected++;
                        if (threatCallback) {
                            threatCallback("Suspicious Process Name", procNameStr + "\n" + fullPathStr);
                        }
                        SendProcessKillAlert(procNameStr, fullPathStr, "Suspicious Process Name");
                        TerminateProcess(pHandle, 0);

                        CloseHandle(pHandle);
                        CloseHandle(hProcessSnap);
                        return;
                    }

                    if (size > 0 && IsLegitimateLocation(fullPath)) {
                        MarkProcessAsScanned(pe32.th32ProcessID);
                        CloseHandle(pHandle);
                        continue;
                    }

                    if (size > 0) {
                        threatsDetected++;
                        if (threatCallback) {
                            threatCallback("Unauthorized Location", procNameStr + "\n" + fullPathStr);
                        }
                        SendProcessKillAlert(procNameStr, fullPathStr, "Unauthorized location");
                        TerminateProcess(pHandle, 0);

                        CloseHandle(pHandle);
                        CloseHandle(hProcessSnap);
                        return;
                    }
                }

                MarkProcessAsScanned(pe32.th32ProcessID);
                CloseHandle(pHandle);
            }
        }
    }
    CloseHandle(hProcessSnap);
}

void CProcessScanner::StartMonitoring() {
    AdjustTokens(GetCurrentProcess());
    isRunning = true;

    scanThread = std::thread([this]() {
        std::cout << xorstr_("[Process Scanner] Started") << std::endl;
        std::this_thread::sleep_for(std::chrono::seconds(5));

        while (isRunning) {
            try {
                ScanProcesses();
            }
            catch (...) {
                std::cerr << xorstr_("[Process Scanner] Exception in scanner") << std::endl;
            }
            std::this_thread::sleep_for(std::chrono::seconds(10));
        }
        });
    scanThread.detach();
}

void CProcessScanner::StopMonitoring() {
    isRunning = false;
    std::cout << xorstr_("[Process Scanner] Stopped") << std::endl;
}

static CProcessScanner g_ProcessScanner;

void StartProcessScanning() {
    g_ProcessScanner.StartMonitoring();
}

void StopProcessScanning() {
    g_ProcessScanner.StopMonitoring();
}

int GetThreatsDetected() {
    return g_ProcessScanner.GetThreatsDetected();
}

void SetThreatDetectionCallback(std::function<void(const std::string&, const std::string&)> callback) {
    g_ProcessScanner.SetThreatCallback(callback);
}
