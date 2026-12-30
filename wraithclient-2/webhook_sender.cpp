#include "main.h"
#include "Discord.h"
#include <string>
#include <thread>
#include <iostream>
#include <sstream>
#include <iomanip>
#include <random>
#include "utils.h"
#include "xorstr.hpp"
#include <wininet.h>
#include <windows.h>
#include <wincrypt.h>

#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "advapi32.lib")

extern std::string GetHWID();
extern std::string g_sessionToken;

inline const char* GetHMACSecret() {
    static std::string key = xorstr_("YOUR_64_CHAR_HEX_HMAC_SECRET");
    return key.c_str();
}

inline const char* GetAPIServer() {
    static std::string url = xorstr_("api.your-domain.com");
    return url.c_str();
}

inline const char* GetSecretKey() {
    static std::string key = xorstr_("YOUR_CLIENT_SECRET_KEY");
    return key.c_str();
}

std::string GenerateNonce() {
    std::random_device rd;
    std::mt19937_64 gen(rd());
    std::uniform_int_distribution<unsigned long long> dis;

    unsigned long long nonce = dis(gen);
    std::stringstream ss;
    ss << std::hex << nonce;
    return ss.str();
}

std::string CalculateHMAC(const std::string& data, const std::string& secret) {
    HCRYPTPROV hProv = 0;
    HCRYPTHASH hHash = 0;
    HCRYPTKEY hKey = 0;
    BYTE hash[32];
    DWORD hashLen = 32;

    struct {
        BLOBHEADER header;
        DWORD keySize;
        BYTE key[256];
    } keyBlob;

    keyBlob.header.bType = PLAINTEXTKEYBLOB;
    keyBlob.header.bVersion = CUR_BLOB_VERSION;
    keyBlob.header.reserved = 0;
    keyBlob.header.aiKeyAlg = CALG_RC2;
    keyBlob.keySize = secret.length();
    memcpy(keyBlob.key, secret.c_str(), secret.length());

    if (!CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        return "";
    }

    if (!CryptImportKey(hProv, (BYTE*)&keyBlob, sizeof(BLOBHEADER) + sizeof(DWORD) + secret.length(), 0, CRYPT_IPSEC_HMAC_KEY, &hKey)) {
        CryptReleaseContext(hProv, 0);
        return "";
    }

    if (!CryptCreateHash(hProv, CALG_HMAC, hKey, 0, &hHash)) {
        CryptDestroyKey(hKey);
        CryptReleaseContext(hProv, 0);
        return "";
    }

    HMAC_INFO hmacInfo;
    ZeroMemory(&hmacInfo, sizeof(hmacInfo));
    hmacInfo.HashAlgid = CALG_SHA_256;

    if (!CryptSetHashParam(hHash, HP_HMAC_INFO, (BYTE*)&hmacInfo, 0)) {
        CryptDestroyHash(hHash);
        CryptDestroyKey(hKey);
        CryptReleaseContext(hProv, 0);
        return "";
    }

    if (!CryptHashData(hHash, (BYTE*)data.c_str(), data.length(), 0)) {
        CryptDestroyHash(hHash);
        CryptDestroyKey(hKey);
        CryptReleaseContext(hProv, 0);
        return "";
    }

    if (!CryptGetHashParam(hHash, HP_HASHVAL, hash, &hashLen, 0)) {
        CryptDestroyHash(hHash);
        CryptDestroyKey(hKey);
        CryptReleaseContext(hProv, 0);
        return "";
    }

    std::stringstream ss;
    for (DWORD i = 0; i < hashLen; i++) {
        ss << std::hex << std::setw(2) << std::setfill('0') << (int)hash[i];
    }

    CryptDestroyHash(hHash);
    CryptDestroyKey(hKey);
    CryptReleaseContext(hProv, 0);

    return ss.str();
}

bool SendWebhookViaRelay(const std::string& webhookType, const std::string& webhookJsonData) {
    try {
        time_t timestamp = time(nullptr);
        std::string nonce = GenerateNonce();

        std::string signatureData = g_sessionToken + "|" + webhookType + "|" +
            std::to_string(timestamp) + "|" + nonce + "|" + webhookJsonData;

        std::string signature = CalculateHMAC(signatureData, GetHMACSecret());

        std::cout << "[DEBUG] C++ Signature Data (first 200): " << signatureData.substr(0, 200) << "..." << std::endl;
        std::cout << "[DEBUG] C++ HMAC Signature: " << signature << std::endl;
        std::cout << "[DEBUG] C++ Timestamp: " << timestamp << std::endl;
        std::cout << "[DEBUG] C++ Nonce: " << nonce << std::endl;

        if (signature.empty()) {
            std::cout << "[WEBHOOK] HMAC calculation failed" << std::endl;
            return false;
        }

        std::string payload = "{";
        payload += "\"secret\":\"" + std::string(GetSecretKey()) + "\",";
        payload += "\"session_token\":\"" + g_sessionToken + "\",";
        payload += "\"webhook_type\":\"" + webhookType + "\",";
        payload += "\"timestamp\":" + std::to_string(timestamp) + ",";
        payload += "\"nonce\":\"" + nonce + "\",";
        payload += "\"signature\":\"" + signature + "\",";
        payload += "\"webhook_data\":" + webhookJsonData;
        payload += "}";

        HINTERNET hInternet = InternetOpenA("WraithAC/2.0", INTERNET_OPEN_TYPE_PRECONFIG, NULL, NULL, 0);
        if (!hInternet) return false;

        HINTERNET hConnect = InternetConnectA(hInternet, GetAPIServer(), INTERNET_DEFAULT_HTTPS_PORT,
            NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
        if (!hConnect) {
            InternetCloseHandle(hInternet);
            return false;
        }

        HINTERNET hRequest = HttpOpenRequestA(hConnect, "POST", "/api.php?action=send_webhook",
            NULL, NULL, NULL, INTERNET_FLAG_SECURE | INTERNET_FLAG_NO_CACHE_WRITE, 0);
        if (!hRequest) {
            InternetCloseHandle(hConnect);
            InternetCloseHandle(hInternet);
            return false;
        }

        const char* headers = "Content-Type: application/json\r\n";
        BOOL bResult = HttpSendRequestA(hRequest, headers, strlen(headers),
            (LPVOID)payload.c_str(), payload.length());

        std::string response;
        char buffer[4096];
        DWORD bytesRead = 0;

        while (InternetReadFile(hRequest, buffer, sizeof(buffer) - 1, &bytesRead) && bytesRead > 0) {
            buffer[bytesRead] = '\0';
            response += buffer;
        }

        InternetCloseHandle(hRequest);
        InternetCloseHandle(hConnect);
        InternetCloseHandle(hInternet);

        bool success = (response.find("\"success\":true") != std::string::npos);
        return success;
    }
    catch (...) {
        return false;
    }
}

std::string GetCurrentTimestamp() {
    time_t now = time(nullptr);
    struct tm timeinfo;
    localtime_s(&timeinfo, &now);
    char buffer[30];
    strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%S", &timeinfo);
    return std::string(buffer) + "+01:00";
}

std::string GetPCName() {
    char computerName[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD size = sizeof(computerName);
    if (GetComputerNameA(computerName, &size)) {
        return std::string(computerName);
    }
    return "Unknown PC";
}

void SendLoginNotification(const std::string& username) {
    std::thread([username]() {
        try {
            Sleep(500);

            std::string pcName = GetPCName();
            std::string hwid = GetHWID();

            time_t now = time(nullptr);
            struct tm timeinfo;
            localtime_s(&timeinfo, &now);
            char timeBuffer[100];
            strftime(timeBuffer, sizeof(timeBuffer), "%B %d, %Y at %I:%M %p", &timeinfo);

            DiscordWebhook webhook("");
            webhook.setUsername("WraithAC");
            webhook.setAvatarUrl("https://your-domain.com/w-ac-logo.jpg");

            DiscordEmbed embed;
            embed.setTitle(":shield: WraithAC Session Started");

            std::string description = "> *Anti-cheat system successfully initialized*\n\n";
            description += "**:bust_in_silhouette: User Information**\n```\n";
            description += "Username: " + username + "\n";
            description += "HWID:     " + hwid.substr(0, 16) + "...\n```\n\n";
            description += "**:desktop: System Information**\n```\n";
            description += "PC Name:  " + pcName + "\n";
            description += "Time:     " + std::string(timeBuffer) + "\n```\n\n";
            description += "**:satellite: Status**\n";
            description += ":green_circle: All systems operational\n";
            description += ":mag_right: Real-time monitoring active\n";
            description += ":robot: AI detection online";

            embed.setDescription(description);
            embed.setColor(0x00D166);
            embed.setFooter("WraithAC v2.0 | Secure Session");
            embed.setTimestamp(GetCurrentTimestamp());

            webhook.addEmbed(embed);

            std::string webhookJson = webhook.toJson();

            if (SendWebhookViaRelay("v2", webhookJson)) {
                std::cout << "[WEBHOOK] Login notification sent! ✅" << std::endl;
            }
            else {
                std::cout << "[WEBHOOK] Failed to send" << std::endl;
            }
        }
        catch (const std::exception& e) {
            std::cout << "[WEBHOOK] Error: " << e.what() << std::endl;
        }
        }).detach();
}

void SendLogoutNotification(const std::string& username) {
    std::thread([username]() {
        try {
            Sleep(300);

            std::string pcName = GetPCName();
            std::string hwid = GetHWID();

            time_t now = time(nullptr);
            struct tm timeinfo;
            localtime_s(&timeinfo, &now);
            char timeBuffer[100];
            strftime(timeBuffer, sizeof(timeBuffer), "%B %d, %Y at %I:%M %p", &timeinfo);

            DiscordWebhook webhook("");
            webhook.setUsername("WraithAC");
            webhook.setAvatarUrl("https://your-domain.com/w-ac-logo.jpg");

            DiscordEmbed embed;
            embed.setTitle(":octagonal_sign: WraithAC Session Ended");

            std::string description = "> *Anti-cheat session has been terminated*\n\n";
            description += "**:bust_in_silhouette: User Information**\n```\n";
            description += "Username: " + username + "\n";
            description += "HWID:     " + hwid.substr(0, 16) + "...\n```\n\n";
            description += "**:desktop: System Information**\n```\n";
            description += "PC Name:  " + pcName + "\n";
            description += "Time:     " + std::string(timeBuffer) + "\n```\n\n";
            description += "**:satellite: Status**\n";
            description += ":red_circle: Session terminated\n";
            description += ":pause_button: Monitoring stopped\n";
            description += ":lock: Client disconnected";

            embed.setDescription(description);
            embed.setColor(0xE74C3C);
            embed.setFooter("WraithAC v2.0 | Session Ended");
            embed.setTimestamp(GetCurrentTimestamp());

            webhook.addEmbed(embed);

            std::string webhookJson = webhook.toJson();
            SendWebhookViaRelay("v2", webhookJson);
        }
        catch (...) {}
        }).detach();
}

void SendDetectionToDiscord(const std::string& dllName, const std::string& fullPath, float aiConfidence) {
    std::thread([dllName, fullPath, aiConfidence]() {
        try {
            std::string pcName = GetComputerName();
            std::string hwid = GetHWID();

            std::string message = "**" + GetPlayerName() + "** (" + hwid + "): unauthorized " + dllName + " was injected, terminating game!\n**Path:** `" + fullPath + "` | **Confidence:** `" + std::to_string((int)(aiConfidence * 100)) + "%`";

            DiscordWebhook webhook("");
            webhook.setContent(message);
            webhook.setUsername("Wraith AI");

            std::string webhookJson = webhook.toJson();
            SendWebhookViaRelay("detection", webhookJson);

            std::thread([]() {
                Sleep(2000);
                TerminateProcess(GetCurrentProcess(), 1);
                }).detach();
        }
        catch (...) {}
        }).detach();
}

void SendWebhookAsync(const std::string& message) {
    std::thread([message]() {
        try {
            Sleep(1000);

            DiscordWebhook webhook("");
            webhook.setContent(message);
            webhook.setUsername("Wraith AI");

            std::string webhookJson = webhook.toJson();
            SendWebhookViaRelay("detection", webhookJson);
        }
        catch (...) {}
        }).detach();
}

void SendWebhookAsync2(const std::string& message) {
    std::thread([message]() {
        try {
            Sleep(1000);

            DiscordWebhook webhook("");
            webhook.setContent(message);
            webhook.setUsername("Wraith AI");

            std::string webhookJson = webhook.toJson();
            SendWebhookViaRelay("debug", webhookJson);
        }
        catch (...) {}
        }).detach();
}

void SendMemoryAlertToDiscord(LPVOID address, SIZE_T size) {
    std::thread([address, size]() {
        try {
            Sleep(300);

            time_t now = time(nullptr);
            struct tm timeinfo;
            localtime_s(&timeinfo, &now);
            char timeBuffer[100];
            strftime(timeBuffer, sizeof(timeBuffer), "%B %d, %Y at %I:%M %p", &timeinfo);

            std::string playerName = GetPlayerName();
            std::string hwid = GetHWID();
            std::string pcName = GetPCName();

            char addrStr[32];
            sprintf_s(addrStr, "0x%p", address);

            std::string protectionType = "Unknown";
            MEMORY_BASIC_INFORMATION mbi;
            if (VirtualQuery(address, &mbi, sizeof(mbi))) {
                if (mbi.Protect & PAGE_EXECUTE_READWRITE) protectionType = "RWX (Highly Suspicious)";
                else if (mbi.Protect & PAGE_EXECUTE_READ) protectionType = "RX (Executable)";
                else if (mbi.Protect & PAGE_EXECUTE) protectionType = "X (Execute Only)";
            }

            DiscordWebhook webhook("");
            webhook.setUsername("WraithAC - Memory Scanner");
            webhook.setAvatarUrl("https://your-domain.com/w-ac-logo.jpg");

            DiscordEmbed embed;
            embed.setTitle(":warning: Memory Injection Detected");

            std::string description = "> **CRITICAL ALERT:** Unauthorized executable memory allocation\n\n";
            description += "**:bust_in_silhouette: Player Information**\n```\n";
            description += "Username: " + playerName + "\n";
            description += "HWID:     " + hwid.substr(0, 16) + "...\n";
            description += "PC Name:  " + pcName + "\n```\n\n";
            description += "**:desktop: Memory Details**\n```\n";
            description += "Address:     " + std::string(addrStr) + "\n";
            description += "Size:        " + std::to_string(size / 1024) + " KB\n";
            description += "Protection:  " + protectionType + "\n```\n\n";
            description += "**:rotating_light: Threat Assessment**\n";
            if (protectionType.find("RWX") != std::string::npos) {
                description += ":red_circle: **CRITICAL** - RWX detected\n";
            }
            description += ":mag_right: Investigation recommended";

            embed.setDescription(description);
            embed.setColor(0xE74C3C);
            embed.setFooter("WraithAC v2.0 | Memory Protection");
            embed.setTimestamp(GetCurrentTimestamp());

            webhook.addEmbed(embed);

            std::string webhookJson = webhook.toJson();
            SendWebhookViaRelay("v2", webhookJson);
        }
        catch (...) {}
        }).detach();
}

void SendDllDetectionAlert(const std::string& dllPath, float confidence) {
    std::thread([dllPath, confidence]() {
        try {
            Sleep(300);

            size_t lastSlash = dllPath.find_last_of("\\/");
            std::string dllName = (lastSlash != std::string::npos) ? dllPath.substr(lastSlash + 1) : dllPath;

            time_t now = time(nullptr);
            struct tm timeinfo;
            localtime_s(&timeinfo, &now);
            char timeBuffer[100];
            strftime(timeBuffer, sizeof(timeBuffer), "%B %d, %Y at %I:%M %p", &timeinfo);

            std::string playerName = GetPlayerName();
            std::string hwid = GetHWID();
            std::string pcName = GetPCName();

            DiscordWebhook webhook("");
            webhook.setUsername("WraithAC - AI Detection");
            webhook.setAvatarUrl("https://your-domain.com/w-ac-logo.jpg");

            DiscordEmbed embed;
            embed.setTitle(":rotating_light: Suspicious DLL Detected");

            std::string description = "> **AI MODEL ALERT:** Malicious DLL injection detected\n\n";
            description += "**:bust_in_silhouette: Player Information**\n```\n";
            description += "Username: " + playerName + "\n";
            description += "HWID:     " + hwid.substr(0, 16) + "...\n```\n\n";
            description += "**:file_folder: DLL Information**\n```\n";
            description += "Name: " + dllName + "\n";
            description += "Path: " + (dllPath.length() > 60 ? dllPath.substr(0, 60) + "..." : dllPath) + "\n```\n\n";
            description += "**:robot: AI Analysis**\n```\n";
            char confStr[32];
            sprintf_s(confStr, sizeof(confStr), "%.4f%%", confidence * 100.0f);
            description += "Confidence: " + std::string(confStr) + "\n";
            description += "Confidence: " + std::string(confStr) + "\n";
            description += "Verdict:    MALICIOUS\n```\n\n";
            description += "**:shield: Action Taken**\n";
            description += ":octagonal_sign: Process terminated\n";
            description += ":mag_right: Player flagged\n";
            description += ":bell: Admin notified";

            embed.setDescription(description);
            embed.setColor(confidence >= 0.999 ? 0x8B0000 : 0xE74C3C);
            embed.setFooter("WraithAC v2.0 | AI Detection");
            embed.setTimestamp(GetCurrentTimestamp());

            webhook.addEmbed(embed);

            std::string webhookJson = webhook.toJson();
            SendWebhookViaRelay("v2", webhookJson);
        }
        catch (...) {}
        }).detach();
}

void SendProcessKillAlert(const std::string& processName, const std::string& fullPath, const std::string& reason) {
    std::thread([processName, fullPath, reason]() {
        try {
            Sleep(300);

            time_t now = time(nullptr);
            struct tm timeinfo;
            localtime_s(&timeinfo, &now);
            char timeBuffer[100];
            strftime(timeBuffer, sizeof(timeBuffer), "%B %d, %Y at %I:%M %p", &timeinfo);

            std::string playerName = GetPlayerName();
            std::string hwid = GetHWID();
            std::string pcName = GetPCName();

            DiscordWebhook webhook("");
            webhook.setUsername("WraithAC - Process Scanner");
            webhook.setAvatarUrl("https://your-domain.com/w-ac-logo.jpg");

            DiscordEmbed embed;
            embed.setTitle(":octagonal_sign: Malicious Process Terminated");

            std::string description = "> **SECURITY ALERT:** Unauthorized process detected\n\n";
            description += "**:bust_in_silhouette: Player Information**\n```\n";
            description += "Username: " + playerName + "\n";
            description += "HWID:     " + hwid.substr(0, 16) + "...\n```\n\n";
            description += "**:gear: Process Information**\n```\n";
            description += "Name: " + processName + "\n";
            description += "Path: " + (fullPath.length() > 60 ? fullPath.substr(0, 60) + "..." : fullPath) + "\n```\n\n";
            description += "**:mag_right: Detection**\n```\n";
            description += "Reason: " + reason + "\n```\n\n";
            description += "**:shield: Action Taken**\n";
            description += ":x: Process terminated\n";
            description += ":mag: Logged for review\n";
            description += ":bell: Admin notified";

            embed.setDescription(description);
            embed.setColor(0xFF6347);
            embed.setFooter("WraithAC v2.0 | Process Protection");
            embed.setTimestamp(GetCurrentTimestamp());

            webhook.addEmbed(embed);

            std::string webhookJson = webhook.toJson();
            SendWebhookViaRelay("v2", webhookJson);
        }
        catch (...) {}
        }).detach();
}
