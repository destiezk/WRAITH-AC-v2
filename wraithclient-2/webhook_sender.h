#pragma once
#include <string>


void SendDetectionToDiscord(const std::string& dllName, const std::string& fullPath, float aiConfidence);


void SendWebhookAsync(const std::string& message);
void SendWebhookAsync2(const std::string& message);
void SendMemoryAlertToDiscord(LPVOID address, SIZE_T size);
void SendLoginNotification(const std::string& username);
void SendDllDetectionAlert(const std::string& dllPath, float confidence);
void SendLogoutNotification(const std::string& username);
void SendProcessKillAlert(const std::string& processName, const std::string& fullPath, const std::string& reason);