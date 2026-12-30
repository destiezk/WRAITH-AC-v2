#include <Windows.h>
#include <cstdint>
#include <random>
#include <string>
#include <filesystem>
#include <iostream>
#include <fstream>
#include <sstream>
#include <unordered_set>
#include <mutex>

#include <bcrypt.h>
#include <vector>
#include <iomanip>
#include <tlhelp32.h>
#include <psapi.h>
#include <locale>
#include <wininet.h>

#include "dll_scanner.h"
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "wininet.lib")

std::string WideToAnsi(const wchar_t* wideStr);
std::string WideToString(const wchar_t* wstr);
std::string EscapeBackslashes(const std::string& input);
std::string BytesToHexString(const BYTE* data, DWORD len);
DWORD GetProcessID(const std::wstring& processName);
std::string GetFileSHA256_WinCrypto(const std::string& filePath);
std::string DownloadTextFromURL(const char* url);

void StartLoadLibraryDetectionAndWorker();
void StopLoadLibraryDetectionAndWorker();

void LogStep(const std::string& message);

void InitializeWebhookUrls();