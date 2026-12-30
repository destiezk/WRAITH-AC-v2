#pragma once
#include "ai_dll_detector.h"
#include <memory>
#include <thread>
#include <mutex>
#include <set>
#include <string>
#include <functional>

class DllScanner {
private:
    std::unique_ptr<AIDllDetector> aiDetector;
    std::thread scanThread;
    std::mutex scanMutex;
    std::set<std::string> scannedDlls;
    bool isRunning;
    int threatsDetected;
    DWORD targetPID;
    std::function<void(const std::string&, float)> detectionCallback;

    bool IsSafePath(const std::string& path);
    bool IsKnownGameDll(const std::string& dllName);
    void ScanLoadedDlls(DWORD targetPID);
    void SendDllFeaturesToWebhook(const std::string& dllPath);

public:
    DllScanner();
    ~DllScanner();

    void StartMonitoring(DWORD targetPID);
    void StopMonitoring();
    void SetDetectionCallback(std::function<void(const std::string&, float)> callback);
    int GetThreatsDetected() const { return threatsDetected; }
};

void StartDllScanning(DWORD gtaPID);
void StopDllScanning();
int GetDllThreatsDetected();
void SetDllDetectionCallback(std::function<void(const std::string&, float)> callback);

extern DllScanner g_dllScanner;
