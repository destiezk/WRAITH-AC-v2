#pragma once
#include <windows.h>
#include <unordered_map>
#include <functional>
#include <Psapi.h>
#include <TlHelp32.h>

typedef LONG NTSTATUS;
extern "C" NTSTATUS NTAPI NtQueryInformationThread(
    HANDLE ThreadHandle,
    LONG ThreadInformationClass,       
    PVOID ThreadInformation,
    ULONG ThreadInformationLength,
    PULONG ReturnLength
);

struct MemorySnapshot {
    LPVOID address;
    SIZE_T size;
    DWORD protection;

    bool operator<(const MemorySnapshot& other) const {
        return address < other.address;
    }
};

class MemoryScanner {
private:
    std::unordered_map<uintptr_t, MemorySnapshot> snapshot;
    std::unordered_map<uintptr_t, DWORD> protectionHistory;
    bool running;
    bool alertShown;
    HANDLE thread;
    HANDLE targetProcess;
    DWORD targetPID;
    std::function<void(LPVOID, SIZE_T)> detectionCallback;

    static DWORD WINAPI MonitorThread(LPVOID param);

    bool IsRegionBacked(LPVOID address);
    bool HasPEStructure(LPVOID address, SIZE_T size);
    bool HasSuspiciousCode(LPVOID address, SIZE_T size);
    bool CheckThreads();

public:
    MemoryScanner();
    ~MemoryScanner();

    void SetTargetProcess(DWORD pid);
    void SetDetectionCallback(std::function<void(LPVOID, SIZE_T)> callback);
    void TakeSnapshot();
    bool CheckForNewRegions();
    void StartMonitoring();
    void StopMonitoring();
};
