#include "main.h"
#include "memory_scanner.h"
#include "webhook_sender.h"
#include "xorstr.hpp"
#include <iostream>
#include <thread>
#include <TlHelp32.h>
#include <unordered_map>

#pragma comment(lib, "Psapi.lib")
#pragma comment(lib, "ntdll.lib")

MemoryScanner::MemoryScanner() {
    running = false;
    alertShown = false;
    thread = NULL;
    targetProcess = NULL;
    targetPID = 0;
    detectionCallback = nullptr;
}

MemoryScanner::~MemoryScanner() {
    StopMonitoring();
    if (targetProcess) {
        CloseHandle(targetProcess);
    }
}

void MemoryScanner::SetTargetProcess(DWORD pid) {
    targetPID = pid;
    targetProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_TERMINATE, FALSE, pid);

    if (!targetProcess) {
        std::cout << xorstr_("[MEMORY] Failed to open target process!") << std::endl;
    }
    else {
        std::cout << xorstr_("[MEMORY] Target process opened: PID ") << pid << std::endl;
    }
}

void MemoryScanner::SetDetectionCallback(std::function<void(LPVOID, SIZE_T)> callback) {
    detectionCallback = callback;
}

void MemoryScanner::TakeSnapshot() {
    if (!targetProcess) {
        std::cout << xorstr_("[MEMORY] ERROR: No target process set!") << std::endl;
        return;
    }

    snapshot.clear();
    protectionHistory.clear();

    MEMORY_BASIC_INFORMATION mbi;
    LPVOID address = 0;

    while (VirtualQueryEx(targetProcess, address, &mbi, sizeof(mbi))) {
        MemorySnapshot region;
        region.address = mbi.BaseAddress;
        region.size = mbi.RegionSize;
        region.protection = mbi.Protect;

        snapshot[reinterpret_cast<uintptr_t>(mbi.BaseAddress)] = region;
        protectionHistory[reinterpret_cast<uintptr_t>(mbi.BaseAddress)] = mbi.Protect;

        address = (BYTE*)mbi.BaseAddress + mbi.RegionSize;
    }

    std::cout << xorstr_("[MEMORY] Snapshot taken: ") << snapshot.size() << xorstr_(" regions (PID: ") << targetPID << ")" << std::endl;
}

bool MemoryScanner::IsRegionBacked(LPVOID address) {
    HMODULE modules[1024];
    DWORD needed;

    if (EnumProcessModules(targetProcess, modules, sizeof(modules), &needed)) {
        for (unsigned int i = 0; i < (needed / sizeof(HMODULE)); i++) {
            MODULEINFO modInfo;
            if (GetModuleInformation(targetProcess, modules[i], &modInfo, sizeof(modInfo))) {
                uintptr_t modBase = reinterpret_cast<uintptr_t>(modInfo.lpBaseOfDll);
                uintptr_t modEnd = modBase + modInfo.SizeOfImage;
                uintptr_t checkAddr = reinterpret_cast<uintptr_t>(address);

                if (checkAddr >= modBase && checkAddr < modEnd) {
                    return true;
                }
            }
        }
    }
    return false;
}

bool MemoryScanner::HasPEStructure(LPVOID address, SIZE_T size) {
    if (size < 64) return false;

    unsigned char buffer[512];
    SIZE_T bytesRead;

    if (!ReadProcessMemory(targetProcess, address, buffer, min(size, 512), &bytesRead)) {
        return false;
    }

    if (bytesRead >= 2 && buffer[0] == 'M' && buffer[1] == 'Z') {
        return true;
    }

    for (SIZE_T i = 0; i < bytesRead - 4; i++) {
        if (buffer[i] == 'P' && buffer[i + 1] == 'E' && buffer[i + 2] == 0 && buffer[i + 3] == 0) {
            return true;
        }
    }

    return false;
}

bool MemoryScanner::HasSuspiciousCode(LPVOID address, SIZE_T size) {
    if (size < 32) return false;

    unsigned char buffer[256];
    SIZE_T bytesRead;

    if (!ReadProcessMemory(targetProcess, address, buffer, min(size, 256), &bytesRead)) {
        return false;
    }

    for (SIZE_T i = 0; i < bytesRead - 10; i++) {
        if (buffer[i] == 0x48 && buffer[i + 1] == 0xB8 && buffer[i + 10] == 0xFF && buffer[i + 11] == 0xE0) {
            return true;
        }
    }

    for (SIZE_T i = 0; i < bytesRead - 6; i++) {
        if (buffer[i] == 0xFF && buffer[i + 1] == 0x25) {
            return true;
        }
    }

    int nopCount = 0;
    for (SIZE_T i = 0; i < bytesRead; i++) {
        if (buffer[i] == 0x90) {
            nopCount++;
            if (nopCount > 8) return true;
        }
        else {
            nopCount = 0;
        }
    }

    return false;
}

bool MemoryScanner::CheckThreads() {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return false;

    THREADENTRY32 te32;
    te32.dwSize = sizeof(THREADENTRY32);

    if (!Thread32First(snapshot, &te32)) {
        CloseHandle(snapshot);
        return false;
    }

    bool detected = false;
    do {
        if (te32.th32OwnerProcessID == targetPID) {
            HANDLE hThread = OpenThread(THREAD_QUERY_INFORMATION, FALSE, te32.th32ThreadID);
            if (hThread) {
                PVOID startAddress = nullptr;     
                ULONG returnLength = 0;

                NTSTATUS status = NtQueryInformationThread(
                    hThread,
                    (LONG)9,     
                    &startAddress,
                    sizeof(startAddress),
                    &returnLength
                );

                if (status == 0 && startAddress != nullptr) {
                    MEMORY_BASIC_INFORMATION mbi;
                    if (VirtualQueryEx(targetProcess, startAddress, &mbi, sizeof(mbi))) {
                        bool isExecutable = (mbi.Protect & PAGE_EXECUTE) ||
                            (mbi.Protect & PAGE_EXECUTE_READ) ||
                            (mbi.Protect & PAGE_EXECUTE_READWRITE) ||
                            (mbi.Protect & PAGE_EXECUTE_WRITECOPY);

                        if (isExecutable && mbi.Type == MEM_PRIVATE && !IsRegionBacked(startAddress)) {
                            std::cout << xorstr_("\n*** [THREAD INJECTION DETECTED] ***") << std::endl;
                            std::cout << xorstr_("  Thread ID: ") << te32.th32ThreadID << std::endl;
                            std::cout << xorstr_("  Start Address: 0x") << std::hex << startAddress << std::dec << std::endl;
                            detected = true;
                        }
                    }
                }

                CloseHandle(hThread);
            }
        }
    } while (Thread32Next(snapshot, &te32));

    CloseHandle(snapshot);
    return detected;
}

bool MemoryScanner::CheckForNewRegions() {
    if (!targetProcess) {
        std::cout << xorstr_("[MEMORY] ERROR: No target process!") << std::endl;
        return false;
    }

    MEMORY_BASIC_INFORMATION mbi;
    LPVOID address = 0;

    while (VirtualQueryEx(targetProcess, address, &mbi, sizeof(mbi))) {
        uintptr_t key = reinterpret_cast<uintptr_t>(mbi.BaseAddress);

        bool isNewRegion = (snapshot.find(key) == snapshot.end());
        bool protectionChanged = false;

        if (!isNewRegion) {
            auto it = protectionHistory.find(key);
            if (it != protectionHistory.end() && it->second != mbi.Protect) {
                protectionChanged = true;
            }
        }

        if (isNewRegion || protectionChanged) {
            bool isExecutable = (mbi.Protect & PAGE_EXECUTE) ||
                (mbi.Protect & PAGE_EXECUTE_READ) ||
                (mbi.Protect & PAGE_EXECUTE_READWRITE) ||
                (mbi.Protect & PAGE_EXECUTE_WRITECOPY);

            bool isRWX = (mbi.Protect & PAGE_EXECUTE_READWRITE);

            if (isExecutable && mbi.Type == MEM_PRIVATE && mbi.State == MEM_COMMIT) {

                if (isRWX && mbi.RegionSize >= 8192 && !IsRegionBacked(mbi.BaseAddress)) {
                    std::cout << xorstr_("\n*** [RWX MEMORY DETECTED - CRITICAL] ***") << std::endl;
                    std::cout << xorstr_("  Address: 0x") << std::hex << mbi.BaseAddress << std::dec << std::endl;
                    std::cout << xorstr_("  Size: ") << (mbi.RegionSize / 1024) << xorstr_(" KB") << std::endl;
                    std::cout << xorstr_("  Protection: PAGE_EXECUTE_READWRITE") << std::endl;

                    SendMemoryAlertToDiscord(mbi.BaseAddress, mbi.RegionSize);
                    return true;
                }

                if (!IsRegionBacked(mbi.BaseAddress) && mbi.RegionSize >= 16384) {

                    if (HasPEStructure(mbi.BaseAddress, mbi.RegionSize)) {
                        std::cout << xorstr_("\n*** [MANUAL MAPPED DLL DETECTED] ***") << std::endl;
                        std::cout << xorstr_("  Address: 0x") << std::hex << mbi.BaseAddress << std::dec << std::endl;
                        std::cout << xorstr_("  Size: ") << (mbi.RegionSize / 1024) << xorstr_(" KB") << std::endl;

                        SendMemoryAlertToDiscord(mbi.BaseAddress, mbi.RegionSize);
                        return true;
                    }

                    if (mbi.RegionSize >= 32768 && HasSuspiciousCode(mbi.BaseAddress, mbi.RegionSize)) {
                        std::cout << xorstr_("\n*** [SHELLCODE/HOOK DETECTED] ***") << std::endl;
                        std::cout << xorstr_("  Address: 0x") << std::hex << mbi.BaseAddress << std::dec << std::endl;
                        std::cout << xorstr_("  Size: ") << (mbi.RegionSize / 1024) << xorstr_(" KB") << std::endl;

                        SendMemoryAlertToDiscord(mbi.BaseAddress, mbi.RegionSize);
                        return true;
                    }

                    if (mbi.RegionSize > 262144) {   
                        std::cout << xorstr_("\n*** [LARGE UNBACKED EXECUTABLE DETECTED] ***") << std::endl;
                        std::cout << xorstr_("  Address: 0x") << std::hex << mbi.BaseAddress << std::dec << std::endl;
                        std::cout << xorstr_("  Size: ") << (mbi.RegionSize / 1024) << xorstr_(" KB") << std::endl;

                        SendMemoryAlertToDiscord(mbi.BaseAddress, mbi.RegionSize);
                        return true;
                    }
                }

            }

            MemorySnapshot region;
            region.address = mbi.BaseAddress;
            region.size = mbi.RegionSize;
            region.protection = mbi.Protect;
            snapshot[key] = region;
            protectionHistory[key] = mbi.Protect;
        }

        address = (BYTE*)mbi.BaseAddress + mbi.RegionSize;
    }

    return false;
}

DWORD WINAPI MemoryScanner::MonitorThread(LPVOID param) {
    MemoryScanner* scanner = (MemoryScanner*)param;

    std::cout << xorstr_("[MEMORY] Enhanced monitoring started") << std::endl;

    Sleep(10000);

    while (scanner->running) {
        Sleep(5000);         

        bool memoryDetected = scanner->CheckForNewRegions();

        static int scanCount = 0;
        scanCount++;
        bool threadDetected = false;
        if (scanCount % 3 == 0) {
            threadDetected = scanner->CheckThreads();
        }

        if (memoryDetected || threadDetected) {
            if (!scanner->alertShown) {
                scanner->alertShown = true;

                std::cout << xorstr_("[MEMORY] Detection confirmed!") << std::endl;

                if (scanner->detectionCallback) {
                    scanner->detectionCallback(nullptr, 0);
                }

                std::thread([scanner]() {
                    Sleep(1000);

                    std::cout << xorstr_("[MEMORY] Terminating GTA_SA.exe...") << std::endl;

                    if (scanner->targetProcess) {
                        TerminateProcess(scanner->targetProcess, 1);
                        std::cout << xorstr_("[MEMORY] GTA_SA.exe terminated!") << std::endl;
                    }
                    }).detach();
            }
        }
    }

    return 0;
}


void MemoryScanner::StartMonitoring() {
    running = true;
    thread = CreateThread(NULL, 0, MonitorThread, this, 0, NULL);
    std::cout << xorstr_("[MEMORY] Enhanced monitoring active") << std::endl;
}

void MemoryScanner::StopMonitoring() {
    running = false;
    if (thread) {
        WaitForSingleObject(thread, 5000);
        CloseHandle(thread);
        thread = NULL;
    }
}
