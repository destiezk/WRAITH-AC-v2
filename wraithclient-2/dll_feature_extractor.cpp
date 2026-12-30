#include "main.h"
#include "Discord.h"
#include "dll_feature_extractor.h"
#include "webhook_sender.h"
#include "xorstr.hpp"
#include <set>
#include <algorithm>

float DllFeatureExtractor::CalculateEntropy(LPVOID data, DWORD size) {
    if (!data || size == 0) return 0.0f;

    int freq[256] = { 0 };
    BYTE* bytes = (BYTE*)data;

    DWORD sampleSize = min(size, 10000);
    for (DWORD i = 0; i < sampleSize; i++) {
        freq[bytes[i]]++;
    }

    float entropy = 0.0f;
    for (int i = 0; i < 256; i++) {
        if (freq[i] > 0) {
            float p = (float)freq[i] / sampleSize;
            entropy -= p * log2f(p);
        }
    }

    return entropy;
}

DWORD RvaToFileOffset(PIMAGE_NT_HEADERS ntHeaders, DWORD rva, LPVOID lpBase) {
    PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(ntHeaders);

    for (int i = 0; i < ntHeaders->FileHeader.NumberOfSections; i++, section++) {
        DWORD sectionStart = section->VirtualAddress;
        DWORD sectionEnd = sectionStart + max(section->SizeOfRawData, section->Misc.VirtualSize);

        if (rva >= sectionStart && rva < sectionEnd) {
            return rva - section->VirtualAddress + section->PointerToRawData;
        }
    }

    if (rva < ntHeaders->OptionalHeader.SizeOfHeaders) {
        return rva;
    }

    return 0;   
}

int DllFeatureExtractor::CountSuspiciousAPIs(LPVOID lpBase, PIMAGE_NT_HEADERS ntHeaders) {
    int suspiciousCount = 0;

    static const std::set<std::string> suspiciousAPIs = {
        xorstr_("CreateRemoteThread"),
        xorstr_("WriteProcessMemory"),
        xorstr_("ReadProcessMemory"),
        xorstr_("VirtualAllocEx"),
        xorstr_("VirtualProtectEx"),
        xorstr_("SetWindowsHookEx"),
        xorstr_("GetAsyncKeyState"),
        xorstr_("NtQuerySystemInformation"),
        xorstr_("NtSetInformationThread"),
        xorstr_("ZwQuerySystemInformation"),
        xorstr_("OpenProcess"),
        xorstr_("VirtualProtect"),
        xorstr_("VirtualAlloc"),
        xorstr_("CreateToolhelp32Snapshot"),
        xorstr_("Process32First"),
        xorstr_("Process32Next"),
        xorstr_("Module32First"),
        xorstr_("Module32Next")
    };

    try {
        DWORD importRVA = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        if (importRVA == 0) return 0;

        DWORD importOffset = RvaToFileOffset(ntHeaders, importRVA, lpBase);
        if (importOffset == 0) return 0;

        PIMAGE_IMPORT_DESCRIPTOR importDesc = (PIMAGE_IMPORT_DESCRIPTOR)((BYTE*)lpBase + importOffset);

        int dllCount = 0;
        while (importDesc->Name != 0 && dllCount < 1000) {
            PIMAGE_THUNK_DATA thunk = nullptr;
            DWORD thunkRVA = 0;

            if (importDesc->OriginalFirstThunk) {
                thunkRVA = importDesc->OriginalFirstThunk;
            }
            else if (importDesc->FirstThunk) {
                thunkRVA = importDesc->FirstThunk;
            }

            if (thunkRVA != 0) {
                DWORD thunkOffset = RvaToFileOffset(ntHeaders, thunkRVA, lpBase);
                if (thunkOffset != 0) {
                    thunk = (PIMAGE_THUNK_DATA)((BYTE*)lpBase + thunkOffset);

                    int funcCount = 0;
                    while (thunk && thunk->u1.AddressOfData != 0 && funcCount < 5000) {
                        if (!(thunk->u1.Ordinal & IMAGE_ORDINAL_FLAG)) {
                            DWORD nameRVA = (DWORD)thunk->u1.AddressOfData;
                            DWORD nameOffset = RvaToFileOffset(ntHeaders, nameRVA, lpBase);

                            if (nameOffset != 0) {
                                PIMAGE_IMPORT_BY_NAME importByName = (PIMAGE_IMPORT_BY_NAME)((BYTE*)lpBase + nameOffset);

                                if ((BYTE*)importByName->Name >= (BYTE*)lpBase &&
                                    (BYTE*)importByName->Name < (BYTE*)lpBase + ntHeaders->OptionalHeader.SizeOfImage) {

                                    std::string apiName = (char*)importByName->Name;

                                    if (suspiciousAPIs.find(apiName) != suspiciousAPIs.end()) {
                                        suspiciousCount++;
                                    }
                                }
                            }
                        }
                        thunk++;
                        funcCount++;
                    }
                }
            }
            importDesc++;
            dllCount++;
        }
    }
    catch (...) {
        return suspiciousCount;       
    }

    return suspiciousCount;
}

DllFeatures DllFeatureExtractor::ExtractFeatures(const std::string& dllPath) {
    DllFeatures features = {};

    HANDLE hFile = CreateFileA(dllPath.c_str(), GENERIC_READ,
        FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

    if (hFile == INVALID_HANDLE_VALUE) {
        return features;
    }

    DWORD fileSize = GetFileSize(hFile, NULL);
    features.fileSize = static_cast<float>(fileSize);

    if (fileSize == 0 || fileSize > 100000000) {   
        CloseHandle(hFile);
        return features;
    }

    HANDLE hMapping = CreateFileMappingA(hFile, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!hMapping) {
        CloseHandle(hFile);
        return features;
    }

    LPVOID lpBase = MapViewOfFile(hMapping, FILE_MAP_READ, 0, 0, 0);
    if (!lpBase) {
        CloseHandle(hMapping);
        CloseHandle(hFile);
        return features;
    }

    try {
        PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)lpBase;

        if (dosHeader->e_magic == IMAGE_DOS_SIGNATURE) {
            if (dosHeader->e_lfanew > 0 && dosHeader->e_lfanew < fileSize - sizeof(IMAGE_NT_HEADERS)) {
                PIMAGE_NT_HEADERS ntHeaders = (PIMAGE_NT_HEADERS)((BYTE*)lpBase + dosHeader->e_lfanew);

                if (ntHeaders->Signature == IMAGE_NT_SIGNATURE) {
                    features.numSections = static_cast<float>(ntHeaders->FileHeader.NumberOfSections);
                    features.entryPointRVA = static_cast<float>(ntHeaders->OptionalHeader.AddressOfEntryPoint);
                    features.imageBase = static_cast<float>(ntHeaders->OptionalHeader.ImageBase);

                    features.hasDebugInfo = (ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size > 0) ? 1.0f : 0.0f;
                    features.hasTLS = (ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size > 0) ? 1.0f : 0.0f;

                    DWORD importRVA = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
                    if (importRVA != 0) {
                        DWORD importOffset = RvaToFileOffset(ntHeaders, importRVA, lpBase);
                        if (importOffset != 0 && importOffset < fileSize) {
                            PIMAGE_IMPORT_DESCRIPTOR importDesc = (PIMAGE_IMPORT_DESCRIPTOR)((BYTE*)lpBase + importOffset);
                            int importCount = 0;
                            while (importDesc->Name != 0 && importCount < 1000) {
                                features.numImports += 1.0f;
                                importDesc++;
                                importCount++;
                            }
                        }
                    }

                    DWORD exportRVA = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
                    if (exportRVA != 0) {
                        DWORD exportOffset = RvaToFileOffset(ntHeaders, exportRVA, lpBase);
                        if (exportOffset != 0 && exportOffset < fileSize) {
                            PIMAGE_EXPORT_DIRECTORY exportDir = (PIMAGE_EXPORT_DIRECTORY)((BYTE*)lpBase + exportOffset);
                            features.numExports = static_cast<float>(exportDir->NumberOfFunctions);
                        }
                    }

                    features.suspiciousAPICount = static_cast<float>(CountSuspiciousAPIs(lpBase, ntHeaders));

                    features.entropy = CalculateEntropy(lpBase, fileSize);
                }
            }
        }
    }
    catch (...) {
    }

    UnmapViewOfFile(lpBase);
    CloseHandle(hMapping);
    CloseHandle(hFile);

    return features;
}
