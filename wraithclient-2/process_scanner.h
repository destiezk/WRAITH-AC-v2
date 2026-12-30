#pragma once
#include <windows.h>
#include <string>
#include <unordered_set>
#include <mutex>
#include <thread>
#include <functional>

class CProcessScanner {
private:
    std::mutex scanMutex;
    bool isRunning;
    std::thread scanThread;
    std::unordered_set<std::wstring> whitelistedProcesses;
    std::unordered_set<std::wstring> scannedProcesses;
    std::function<void(const std::string&, const std::string&)> threatCallback;    

    void InitializeWhitelist();
    bool IsWhitelistedProcess(const std::wstring& processName);
    bool IsLegitimateLocation(const std::wstring& path);
    bool IsSuspiciousName(const std::wstring& processName);
    void AdjustTokens(HANDLE process);
    bool DoesFileExist(const std::wstring& path);
    bool HasProcessBeenScanned(DWORD pid);
    void MarkProcessAsScanned(DWORD pid);
    void LogToFile(const std::string& message);

public:
    CProcessScanner();
    void ScanProcesses();
    void StartMonitoring();
    void StopMonitoring();
    bool GetIsRunning() const { return isRunning; }
    int GetThreatsDetected() const { return threatsDetected; }
    void SetThreatCallback(std::function<void(const std::string&, const std::string&)> callback);    

private:
    int threatsDetected;
};

void StartProcessScanning();
void StopProcessScanning();
int GetThreatsDetected();
void SetThreatDetectionCallback(std::function<void(const std::string&, const std::string&)> callback);    
