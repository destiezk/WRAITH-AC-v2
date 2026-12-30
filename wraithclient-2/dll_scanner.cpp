#include "dll_scanner.h"
#include "utils.h"
#include "webhook_sender.h"
#include "ai_dll_detector.h"
#include "xorstr.hpp"
#include <windows.h>
#include <Psapi.h>
#include <algorithm>
#include <iostream>
#include <filesystem>
#include <thread>

#pragma comment(lib, "Psapi.lib")

DllScanner::DllScanner() : isRunning(false), detectionCallback(nullptr), threatsDetected(0), targetPID(0) {
    aiDetector = std::make_unique<AIDllDetector>();
}

DllScanner::~DllScanner() {
    StopMonitoring();
}

void DllScanner::SetDetectionCallback(std::function<void(const std::string&, float)> callback) {
    detectionCallback = callback;
}

bool DllScanner::IsSafePath(const std::string& path) {
    std::string lower = path;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);

    if (lower.find(xorstr_("\\windows\\")) != std::string::npos) return true;
    if (lower.find(xorstr_("\\system32\\")) != std::string::npos) return true;
    if (lower.find(xorstr_("\\syswow64\\")) != std::string::npos) return true;
    if (lower.find(xorstr_("\\winsxs\\")) != std::string::npos) return true;
    if (lower.find(xorstr_("\\program files\\")) != std::string::npos) return true;
    if (lower.find(xorstr_("\\program files (x86)\\")) != std::string::npos) return true;
    if (lower.find(xorstr_("\\appdata\\local\\medal\\")) != std::string::npos) return true;

    return false;
}

bool DllScanner::IsKnownGameDll(const std::string& dllName) {
    std::string lower = dllName;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);

    if (lower.find(xorstr_("samp")) != std::string::npos) return true;
    if (lower.find(xorstr_("bass")) != std::string::npos) return true;
    if (lower.find(xorstr_("vorbis")) != std::string::npos) return true;
    if (lower.find(xorstr_("ogg")) != std::string::npos) return true;
    if (lower.find(xorstr_("eax")) != std::string::npos) return true;
    if (lower.find(xorstr_("gta_sa.exe")) != std::string::npos) return true;
    if (lower.find(xorstr_("d3d9")) != std::string::npos) return true;
    if (lower.find(xorstr_("dinput")) != std::string::npos) return true;
    if (lower.find(xorstr_("std.")) != std::string::npos) return true;
    if (lower.find(xorstr_("wraithv2")) != std::string::npos) return true;

    return false;
}

void DllScanner::SendDllFeaturesToWebhook(const std::string& dllPath) {
    DllFeatureExtractor extractor;
    DllFeatures features = extractor.ExtractFeatures(dllPath);

    size_t lastSlash = dllPath.find_last_of("\\/");
    std::string dllName = (lastSlash != std::string::npos) ? dllPath.substr(lastSlash + 1) : dllPath;

    char imageBaseStr[32];
    sprintf_s(imageBaseStr, "%.5e", features.imageBase);

    char entropyStr[32];
    sprintf_s(entropyStr, "%.5g", features.entropy);

    std::string header = "{\n";
    header += "    \"" + dllName + "\",\n";

    std::string structFormat;
    structFormat += "    " + std::to_string((int)features.fileSize) + ".0f,\n";
    structFormat += "    " + std::to_string((int)features.numSections) + ".0f,\n";
    structFormat += "    " + std::to_string((int)features.numImports) + ".0f,\n";
    structFormat += "    " + std::to_string((int)features.numExports) + ".0f,\n";
    structFormat += "    " + std::to_string((int)features.entryPointRVA) + ".0f,\n";
    structFormat += "    " + std::string(imageBaseStr) + "f,\n";
    structFormat += "    " + std::to_string((int)features.hasDebugInfo) + ".0f,\n";
    structFormat += "    " + std::to_string((int)features.hasTLS) + ".0f,\n";
    structFormat += "    " + std::to_string((int)features.suspiciousAPICount) + ".0f,\n";
    structFormat += "    " + std::string(entropyStr) + ",\n";
    structFormat += "    0.01f\n";
    structFormat += "},";

    std::cout << xorstr_("[WEBHOOK] Sending DLL features to Discord...") << std::endl;
    SendWebhookAsync2(header.c_str());
    Sleep(100);
    SendWebhookAsync2(structFormat.c_str());
}

void DllScanner::ScanLoadedDlls(DWORD targetPID) {
    std::lock_guard<std::mutex> lock(scanMutex);

    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, targetPID);
    if (!hProcess) {
        std::cerr << xorstr_("[DLL Scanner] Failed to open GTA process!") << std::endl;
        return;
    }

    HMODULE hMods[1024];
    DWORD cbNeeded;

    if (EnumProcessModules(hProcess, hMods, sizeof(hMods), &cbNeeded)) {
        int moduleCount = cbNeeded / sizeof(HMODULE);
        std::cout << xorstr_("\n[DLL Scanner] Found ") << moduleCount << xorstr_(" modules") << std::endl;

        for (unsigned int i = 0; i < moduleCount; i++) {
            wchar_t szModName[MAX_PATH];

            if (GetModuleFileNameExW(hProcess, hMods[i], szModName, sizeof(szModName) / sizeof(wchar_t))) {
                std::wstring modPath(szModName);
                std::string modPathStr = WideToString(modPath.c_str());

                std::filesystem::path p(modPath);
                std::string modName = WideToString(p.filename().wstring().c_str());

                if (scannedDlls.find(modPathStr) != scannedDlls.end()) {
                    continue;
                }

                scannedDlls.insert(modPathStr);

                if (IsSafePath(modPathStr)) {
                    std::cout << xorstr_("[OK] ") << modName << xorstr_(" (Safe path)") << std::endl;
                    continue;
                }

                if (IsKnownGameDll(modName)) {
                    std::cout << xorstr_("[OK] ") << modName << xorstr_(" (Known game DLL)") << std::endl;
                    continue;
                }

                std::cout << xorstr_("\n========================================") << std::endl;
                std::cout << xorstr_("[SCANNING] ") << modName << std::endl;
                std::cout << xorstr_("Path: ") << modPathStr << std::endl;

                if (aiDetector) {
                    bool isSuspicious = aiDetector->IsSuspicious(modPathStr);
                    float confidence = aiDetector->GetLastConfidence();

                    std::cout << xorstr_("AI Result: ") << (isSuspicious ? xorstr_("SUSPICIOUS") : xorstr_("CLEAN")) << std::endl;
                    std::cout << xorstr_("Confidence: ") << (confidence * 100.0f) << "%" << std::endl;
                    std::cout << xorstr_("Threshold: 99.95%") << std::endl;
                    std::cout << xorstr_("========================================\n") << std::endl;

                    if (isSuspicious) {
                        threatsDetected++;

                        SendDllFeaturesToWebhook(modPathStr);
                        SendDllDetectionAlert(modPathStr, confidence);

                        if (detectionCallback) {
                            detectionCallback(modPathStr, confidence);
                        }

                        CloseHandle(hProcess);

                        std::thread([targetPID]() {
                            Sleep(5000);

                            std::cout << xorstr_("[DLL Scanner] Terminating GTA_SA.exe due to suspicious DLL...") << std::endl;

                            HANDLE hTerminate = OpenProcess(PROCESS_TERMINATE, FALSE, targetPID);
                            if (hTerminate) {
                                if (TerminateProcess(hTerminate, 1)) {
                                    std::cout << xorstr_("[DLL Scanner] GTA_SA.exe terminated successfully!") << std::endl;
                                }
                                else {
                                    std::cout << xorstr_("[DLL Scanner] TerminateProcess failed! Error: ") << GetLastError() << std::endl;
                                }
                                CloseHandle(hTerminate);
                            }
                            else {
                                std::cout << xorstr_("[DLL Scanner] Failed to open process for termination! Error: ") << GetLastError() << std::endl;
                            }
                            }).detach();

                        return;       
                    }
                }
                else {
                    std::cout << xorstr_("[ERROR] AI detector is NULL!") << std::endl;
                    std::cout << xorstr_("========================================\n") << std::endl;
                }
            }
        }
    }

    CloseHandle(hProcess);
    std::cout << xorstr_("[DLL Scanner] Scan complete. Threats: ") << threatsDetected << std::endl;
}

void DllScanner::StartMonitoring(DWORD targetPID) {
    if (isRunning) return;

    this->targetPID = targetPID;

    std::cout << xorstr_("[DLL Scanner] Initializing AI model...") << std::endl;
    if (!aiDetector->InitializeFromResource()) {
        std::cerr << xorstr_("[DLL Scanner] Failed to initialize AI model!") << std::endl;
        return;
    }

    isRunning = true;

    scanThread = std::thread([this, targetPID]() {
        std::cout << xorstr_("[DLL Scanner] Started monitoring GTA_SA.exe (PID: ") << targetPID << ")" << std::endl;

        Sleep(2000);
        ScanLoadedDlls(targetPID);

        while (isRunning) {
            Sleep(10000);
            ScanLoadedDlls(targetPID);
        }
        });

    scanThread.detach();
}

void DllScanner::StopMonitoring() {
    isRunning = false;
    std::cout << xorstr_("[DLL Scanner] Stopped monitoring") << std::endl;
}

DllScanner g_dllScanner;

void StartDllScanning(DWORD gtaPID) {
    g_dllScanner.StartMonitoring(gtaPID);
}

void StopDllScanning() {
    g_dllScanner.StopMonitoring();
}

int GetDllThreatsDetected() {
    return g_dllScanner.GetThreatsDetected();
}

void SetDllDetectionCallback(std::function<void(const std::string&, float)> callback) {
    g_dllScanner.SetDetectionCallback(callback);
}
