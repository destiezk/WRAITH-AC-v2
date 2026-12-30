#define _CRT_SECURE_NO_WARNINGS

#pragma comment(linker,"/manifestdependency:\"type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")
#pragma comment(linker, "/SUBSYSTEM:WINDOWS")
#pragma comment(linker, "/MANIFESTUAC:\"level='requireAdministrator' uiAccess='false'\"")
#pragma comment(lib, "shell32.lib")

#include "main.h"
#include "imgui/imgui.h"
#include "imgui/imgui_impl_win32.h"
#include "imgui/imgui_impl_dx11.h"
#include "xorstr.hpp"
#include "process_scanner.h"
#include "dll_scanner.h"
#include "memory_scanner.h"
#include "webhook_sender.h"
#include "security.h"
#include "resource.h"

#include <d3d11.h>
#include <tchar.h>
#include <windows.h>
#include <tlhelp32.h>
#include <wininet.h>
#include <string>
#include <sstream>
#include <ctime>
#include <sddl.h>
#include <fstream>
#include <iostream>
#include <mutex>
#include <shellapi.h>
#include <wincred.h>

#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "d3d11.lib")

#include "hwidwin.h"

static ID3D11Device* g_pd3dDevice = NULL;
static ID3D11DeviceContext* g_pd3dDeviceContext = NULL;
static IDXGISwapChain* g_pSwapChain = NULL;
static ID3D11RenderTargetView* g_mainRenderTargetView = NULL;
HINSTANCE g_hInstance = NULL;

static char username[128] = "";
static char password[128] = "";
static bool loginSuccessful = false;
static bool showLoginError = false;
static std::string errorMessage = "";
static std::string sessionToken = "";
static bool showLoginWindow = true;
static bool showMainWindow = false;
static bool scannerStarted = false;
static bool dllScannerStarted = false;
static bool memScannerStarted = false;
static bool wasGtaRunning = false;
static bool showReLoginModal = false;

static bool showThreadInjectionPopup = false;
static std::wstring threadInjectorName = L"";
static DWORD threadInjectorPid = 0;
static std::mutex threadInjectionMutex;
static bool threadDetectorStarted = false;

static bool loginWindowInitialized = false;
static bool mainWindowInitialized = false;

static bool showThreatPopup = false;
static std::string threatTitle = "";
static std::string threatMessage = "";
static std::mutex threatMutex;

static bool showAIDetectionPopup = false;
static std::string aiDetectedDll = "";
static float aiDetectionConfidence = 0.0f;
static std::mutex aiDetectionMutex;
static bool gtaTerminated = false;

static bool showMemoryDetectionPopup = false;
static LPVOID memoryDetectionAddress = 0;
static SIZE_T memoryDetectionSize = 0;
static std::mutex memoryDetectionMutex;

static MemoryScanner g_memScanner;

std::string g_sessionToken = "";
static HANDLE g_heartbeatThread = NULL;
static bool g_stopHeartbeat = false;

static bool isDragging = false;
static POINT dragOffset = { 0, 0 };

static bool showUpdateModal = false;
static std::string updateDownloadUrl = "";

inline const char* GetAPIUrl() {
    static std::string url = xorstr_("https://api.your-domain.com/api.php");
    return url.c_str();
}

inline const char* GetSecretKey() {
    static std::string key = xorstr_("YOUR_CLIENT_SECRET_KEY");
    return key.c_str();
}

#define API_URL GetAPIUrl()
#define SECRET_KEY GetSecretKey()
#define WM_TRAYICON (WM_USER + 1)
#define WRAITH_VERSION "2.0.0"

bool CreateDeviceD3D(HWND hWnd);
void CleanupDeviceD3D();
void CreateRenderTarget();
void CleanupRenderTarget();
LRESULT WINAPI WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);
std::string HttpPost(const char* url, const char* data);
bool LoginToAPI(const char* user, const char* pass);
std::string GenerateACToken();
DWORD WINAPI HeartbeatThread(LPVOID param);
bool IsProcessRunning(const char* processName);
DWORD GetProcessID(const wchar_t* processName);
static bool rememberMe = false;

bool SaveCredentialsWin(const char* user, const char* pass, bool remember) {
    if (!remember) {
        // If user unchecked "Remember Me", delete any existing credentials
        CredDeleteA(xorstr_("WraithAC_Credentials"), CRED_TYPE_GENERIC, 0);
        return true;
    }

    CREDENTIALA credential = { 0 };
    credential.Type = CRED_TYPE_GENERIC;
    credential.TargetName = (LPSTR)xorstr_("WraithAC_Credentials");
    credential.CredentialBlobSize = (DWORD)strlen(pass);
    credential.CredentialBlob = (LPBYTE)pass;
    credential.Persist = CRED_PERSIST_LOCAL_MACHINE;
    credential.UserName = (LPSTR)user;

    return CredWriteA(&credential, 0);
}

void LoadCredentialsWin() {
    PCREDENTIALA pCred;
    if (CredReadA(xorstr_("WraithAC_Credentials"), CRED_TYPE_GENERIC, 0, &pCred)) {
        // Copy stored username
        if (pCred->UserName) {
            strncpy_s(username, pCred->UserName, sizeof(username) - 1);
        }
        // Copy stored password (blob)
        if (pCred->CredentialBlob && pCred->CredentialBlobSize > 0) {
            size_t passLen = (pCred->CredentialBlobSize < sizeof(password) - 1)
                ? pCred->CredentialBlobSize : sizeof(password) - 1;
            memcpy(password, pCred->CredentialBlob, passLen);
            password[passLen] = '\0';
        }
        rememberMe = true;
        CredFree(pCred);
    }
}

void MinimizeToTray(HWND hWnd) {
    NOTIFYICONDATA nid = { sizeof(nid) };
    nid.hWnd = hWnd;
    nid.uID = 1;
    nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    nid.uCallbackMessage = WM_TRAYICON;

    nid.hIcon = LoadIcon(GetModuleHandle(NULL), MAKEINTRESOURCE(IDI_ICON1));
    wcscpy(nid.szTip, xorstr_(L"Wraith AC"));

    Shell_NotifyIcon(NIM_ADD, &nid);
    ShowWindow(hWnd, SW_MINIMIZE);
}

std::string GenerateACToken()
{
    std::stringstream ss;
    ss << time(nullptr) << xorstr_("_") << (rand() % 100000);
    std::string data = ss.str();
    std::string signature = data;
    return data + xorstr_(":") + signature;
}

void LogStep(const std::string& message) {
    std::ofstream logFile(xorstr_("wraith_debug.log"), std::ios::app);
    if (logFile.is_open()) {
        auto now = std::time(nullptr);
        auto tm = *std::localtime(&now);
        logFile << xorstr_("[") << std::put_time(&tm, xorstr_("%H:%M:%S")) << xorstr_("] ") << message << std::endl;
        logFile.flush();
        logFile.close();
    }
}

bool CheckForUpdates(std::string& downloadUrl) {
    std::stringstream json;
    json << xorstr_("{\"current_version\":\"") << WRAITH_VERSION << xorstr_("\",\"secret\":\"") << SECRET_KEY << xorstr_("\"}");

    std::string apiUrl = std::string(API_URL) + xorstr_("?action=check_update");
    std::string response = HttpPost(apiUrl.c_str(), json.str().c_str());

    // Expecting JSON: {"status":"update_available", "url":"https://site.com/new.exe"}
    if (response.find(xorstr_("\"status\":\"update_available\"")) != std::string::npos) {
        size_t urlPos = response.find(xorstr_("\"url\":\""));
        if (urlPos != std::string::npos) {
            urlPos += 7;
            size_t endPos = response.find("\"", urlPos);
            downloadUrl = response.substr(urlPos, endPos - urlPos);
            return true;
        }
    }
    return false;
}

#define LOG_HERE(msg) LogStep(std::string(xorstr_("[LINE ")) + std::to_string(__LINE__) + xorstr_("] ") + xorstr_(msg))

DWORD WINAPI HeartbeatThread(LPVOID param)
{
    while (!g_stopHeartbeat)
    {
        Sleep(15000);

        if (g_sessionToken.empty()) break;

        std::stringstream json;
        json << xorstr_("{\"session_token\":\"") << g_sessionToken << xorstr_("\",")
            << xorstr_("\"ac_token\":\"") << GenerateACToken() << xorstr_("\",")
            << xorstr_("\"secret\":\"") << SECRET_KEY << xorstr_("\"}");

        std::string apiUrl = std::string(API_URL) + xorstr_("?action=heartbeat");
        std::string response = HttpPost(apiUrl.c_str(), json.str().c_str());

        if (response.find(xorstr_("\"status\":\"ok\"")) != std::string::npos)
        {
        }
        else if (response.find(xorstr_("\"status\":\"invalid_session\"")) != std::string::npos)
        {
            g_stopHeartbeat = true;
            break;
        }
    }

    return 0;
}


std::string HttpPost(const char* url, const char* postData)
{
    std::string response;

    char hostname[256] = { 0 };
    char path[512] = { 0 };

    const char* urlStart = strstr(url, xorstr_("://"));
    if (urlStart)
        urlStart += 3;
    else
        urlStart = url;

    const char* pathStart = strchr(urlStart, '/');
    if (pathStart)
    {
        size_t hostnameLen = pathStart - urlStart;
        strncpy(hostname, urlStart, hostnameLen);
        hostname[hostnameLen] = '\0';
        strcpy(path, pathStart);
    }
    else
    {
        strcpy(hostname, urlStart);
        strcpy(path, xorstr_("/"));
    }

    HINTERNET hInternet = InternetOpenA(xorstr_("WraithAC/2.0"), INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);

    if (!hInternet)
    {
        return xorstr_("{\"error\":\"InternetOpen failed\"}");
    }

    DWORD port = (strstr(url, xorstr_("https://")) != NULL) ? INTERNET_DEFAULT_HTTPS_PORT : INTERNET_DEFAULT_HTTP_PORT;
    DWORD flags = (strstr(url, xorstr_("https://")) != NULL) ? INTERNET_FLAG_SECURE : 0;

    HINTERNET hConnect = InternetConnectA(hInternet, hostname, port,
        NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);

    if (!hConnect)
    {
        InternetCloseHandle(hInternet);
        return xorstr_("{\"error\":\"InternetConnect failed\"}");
    }

    HINTERNET hRequest = HttpOpenRequestA(hConnect, xorstr_("POST"), path, NULL, NULL, NULL,
        INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE | flags, 0);

    if (!hRequest)
    {
        InternetCloseHandle(hConnect);
        InternetCloseHandle(hInternet);
        return xorstr_("{\"error\":\"HttpOpenRequest failed\"}");
    }

    const char* headers = xorstr_("Content-Type: application/json\r\n");
    DWORD headersLen = strlen(headers);

    BOOL result = HttpSendRequestA(
        hRequest,
        headers,
        headersLen,
        (LPVOID)postData,
        strlen(postData)
    );

    if (result)
    {
        char buffer[4096];
        DWORD bytesRead;

        while (InternetReadFile(hRequest, buffer, sizeof(buffer) - 1, &bytesRead) && bytesRead > 0)
        {
            buffer[bytesRead] = '\0';
            response += buffer;
        }
    }
    else
    {
        DWORD error = GetLastError();
        char errorMsg[256];
        sprintf(errorMsg, xorstr_("{\"error\":\"HttpSendRequest failed with code %lu\"}"), error);
        response = errorMsg;
    }

    InternetCloseHandle(hRequest);
    InternetCloseHandle(hConnect);
    InternetCloseHandle(hInternet);

    return response;
}

bool LoginToAPI(const char* user, const char* pass)
{
    std::string hwid = GetHWID();

    std::string key_username = xorstr_("username");
    std::string key_password = xorstr_("password");
    std::string key_hwid = xorstr_("hwid");
    std::string key_secret = xorstr_("secret");

    std::stringstream json;
    json << "{\"" << key_username << "\":\"" << user
        << "\",\"" << key_password << "\":\"" << pass
        << "\",\"" << key_hwid << "\":\"" << hwid
        << "\",\"" << key_secret << "\":\"" << SECRET_KEY << "\"}";

    std::string jsonStr = json.str();
    std::string apiUrl = std::string(API_URL) + xorstr_("?action=ac_login");

    std::string response = HttpPost(apiUrl.c_str(), jsonStr.c_str());

    std::string success_key = xorstr_("\"success\":true");
    if (response.find(success_key) != std::string::npos)
    {
        std::string token_key = xorstr_("\"session_token\":\"");
        size_t tokenPos = response.find(token_key);
        if (tokenPos != std::string::npos)
        {
            tokenPos += 17;
            size_t endPos = response.find("\"", tokenPos);
            sessionToken = response.substr(tokenPos, endPos - tokenPos);

            g_sessionToken = sessionToken;

            SendLoginNotification(user);
        }

        return true;
    }
    else
    {
        std::string msg_key = xorstr_("\"message\":\"");
        size_t msgPos = response.find(msg_key);
        if (msgPos != std::string::npos)
        {
            msgPos += 11;
            size_t endPos = response.find("\"", msgPos);
            errorMessage = response.substr(msgPos, endPos - msgPos);
        }
        else
        {
            errorMessage = xorstr_("Connection failed");
        }

        return false;
    }
}

bool IsProcessRunning(const char* processName)
{
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        return false;

    PROCESSENTRY32 pe32;
    pe32.dwSize = sizeof(PROCESSENTRY32);

    bool found = false;
    if (Process32First(snapshot, &pe32))
    {
        do
        {
            char exeFileName[MAX_PATH];
            size_t converted;
            wcstombs_s(&converted, exeFileName, MAX_PATH, pe32.szExeFile, _TRUNCATE);

            if (_stricmp(exeFileName, processName) == 0)
            {
                found = true;
                break;
            }
        } while (Process32Next(snapshot, &pe32));
    }

    CloseHandle(snapshot);
    return found;
}

DWORD GetProcessID(const wchar_t* processName) {
    DWORD processID = 0;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W pe32;
    pe32.dwSize = sizeof(PROCESSENTRY32W);

    if (Process32FirstW(snapshot, &pe32)) {
        do {
            if (_wcsicmp(pe32.szExeFile, processName) == 0) {
                processID = pe32.th32ProcessID;
                break;
            }
        } while (Process32NextW(snapshot, &pe32));
    }

    CloseHandle(snapshot);
    return processID;
}

void SetupImGuiStyle() {
    ImGuiStyle& style = ImGui::GetStyle();

    style.WindowPadding = ImVec2(20, 20);
    style.FramePadding = ImVec2(10, 8);        
    style.ItemSpacing = ImVec2(12, 10);         
    style.ItemInnerSpacing = ImVec2(8, 6);
    style.IndentSpacing = 25.0f;
    style.ScrollbarSize = 12.0f;
    style.GrabMinSize = 12.0f;

    style.WindowRounding = 10.0f;
    style.ChildRounding = 8.0f;
    style.FrameRounding = 6.0f;
    style.PopupRounding = 8.0f;
    style.ScrollbarRounding = 12.0f;
    style.GrabRounding = 6.0f;
    style.TabRounding = 6.0f;
    style.WindowBorderSize = 0.0f;   

    ImVec4* colors = style.Colors;

    const ImVec4 col_text_main = ImVec4(0.92f, 0.92f, 0.94f, 1.00f);
    const ImVec4 col_text_dim = ImVec4(0.60f, 0.60f, 0.65f, 1.00f);
    const ImVec4 col_bg_win = ImVec4(0.08f, 0.08f, 0.09f, 1.00f);   
    const ImVec4 col_bg_child = ImVec4(0.12f, 0.12f, 0.13f, 1.00f);   
    const ImVec4 col_bg_popup = ImVec4(0.08f, 0.08f, 0.09f, 0.98f);

    const ImVec4 col_accent = ImVec4(0.44f, 0.38f, 0.88f, 1.00f);   
    const ImVec4 col_accent_h = ImVec4(0.51f, 0.45f, 0.92f, 1.00f);
    const ImVec4 col_accent_a = ImVec4(0.58f, 0.53f, 0.96f, 1.00f);

    const ImVec4 col_input = ImVec4(0.16f, 0.16f, 0.17f, 1.00f);

    colors[ImGuiCol_Text] = col_text_main;
    colors[ImGuiCol_TextDisabled] = col_text_dim;
    colors[ImGuiCol_WindowBg] = col_bg_win;
    colors[ImGuiCol_ChildBg] = col_bg_child;
    colors[ImGuiCol_PopupBg] = col_bg_popup;
    colors[ImGuiCol_Border] = ImVec4(0.20f, 0.20f, 0.22f, 1.00f);
    colors[ImGuiCol_BorderShadow] = ImVec4(0.00f, 0.00f, 0.00f, 0.00f);

    colors[ImGuiCol_FrameBg] = col_input;
    colors[ImGuiCol_FrameBgHovered] = ImVec4(0.20f, 0.20f, 0.22f, 1.00f);
    colors[ImGuiCol_FrameBgActive] = ImVec4(0.24f, 0.24f, 0.26f, 1.00f);

    colors[ImGuiCol_TitleBg] = col_bg_win;
    colors[ImGuiCol_TitleBgActive] = col_bg_win;
    colors[ImGuiCol_TitleBgCollapsed] = col_bg_win;

    colors[ImGuiCol_Button] = col_accent;
    colors[ImGuiCol_ButtonHovered] = col_accent_h;
    colors[ImGuiCol_ButtonActive] = col_accent_a;

    colors[ImGuiCol_Header] = ImVec4(0.20f, 0.20f, 0.23f, 1.00f);
    colors[ImGuiCol_HeaderHovered] = ImVec4(0.25f, 0.25f, 0.28f, 1.00f);
    colors[ImGuiCol_HeaderActive] = ImVec4(0.30f, 0.30f, 0.33f, 1.00f);

    colors[ImGuiCol_Separator] = ImVec4(0.20f, 0.20f, 0.22f, 1.00f);
    colors[ImGuiCol_SeparatorHovered] = ImVec4(0.30f, 0.30f, 0.33f, 1.00f);
    colors[ImGuiCol_SeparatorActive] = ImVec4(0.40f, 0.40f, 0.44f, 1.00f);

    colors[ImGuiCol_ResizeGrip] = col_accent;
    colors[ImGuiCol_ResizeGripHovered] = col_accent_h;
    colors[ImGuiCol_ResizeGripActive] = col_accent_a;

    colors[ImGuiCol_PlotLines] = col_accent;
    colors[ImGuiCol_PlotLinesHovered] = col_accent_h;
    colors[ImGuiCol_PlotHistogram] = col_accent;
    colors[ImGuiCol_PlotHistogramHovered] = col_accent_h;

    colors[ImGuiCol_TextSelectedBg] = ImVec4(col_accent.x, col_accent.y, col_accent.z, 0.35f);
    colors[ImGuiCol_DragDropTarget] = ImVec4(1.00f, 1.00f, 0.00f, 0.90f);
    colors[ImGuiCol_NavHighlight] = col_accent;
    colors[ImGuiCol_NavWindowingHighlight] = col_accent;
    colors[ImGuiCol_NavWindowingDimBg] = ImVec4(0.80f, 0.80f, 0.80f, 0.20f);
    colors[ImGuiCol_ModalWindowDimBg] = ImVec4(0.00f, 0.00f, 0.00f, 0.70f);
}

void LoadModernFont(ImGuiIO& io) {
    ImFontConfig config;
    config.OversampleH = 3;
    config.OversampleV = 3;

    if (io.Fonts->AddFontFromFileTTF(xorstr_("C:\\Windows\\Fonts\\segoeui.ttf"), 18.0f, &config) == nullptr) {
        io.Fonts->AddFontDefault();
    }

    io.Fonts->AddFontFromFileTTF(xorstr_("C:\\Windows\\Fonts\\segoeuib.ttf"), 28.0f, &config);
}

void DrawStatusIndicator(const char* label, bool active, const char* statusText) {
    ImGui::TextColored(ImVec4(0.6f, 0.6f, 0.6f, 1.0f), label);
    ImGui::SameLine();

    float avail = ImGui::GetContentRegionAvail().x;
    float textWidth = ImGui::CalcTextSize(statusText).x;
    ImGui::SetCursorPosX(ImGui::GetCursorPosX() + avail - textWidth);

    if (active)
        ImGui::TextColored(ImVec4(0.2f, 0.9f, 0.4f, 1.0f), statusText);  
    else
        ImGui::TextColored(ImVec4(0.9f, 0.2f, 0.2f, 1.0f), statusText);  
}

void AllocateConsole() {
    AllocConsole();

    FILE* fDummy;
    freopen_s(&fDummy, xorstr_("CONOUT$"), xorstr_("w"), stdout);
    freopen_s(&fDummy, xorstr_("CONOUT$"), xorstr_("w"), stderr);
    freopen_s(&fDummy, xorstr_("CONIN$"), xorstr_("r"), stdin);

    std::cout.clear();
    std::clog.clear();
    std::cerr.clear();
    std::cin.clear();

    SetConsoleTitleA(xorstr_("WraithAC - Debug Console"));

    HANDLE hConsole = GetStdHandle(STD_OUTPUT_HANDLE);
    SetConsoleTextAttribute(hConsole, FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_RED);
}

int APIENTRY WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nCmdShow)
{
    std::cout << xorstr_("[WRAITH] Console initialized") << std::endl;

    g_hInstance = GetModuleHandle(NULL);

    PerformSecurityChecks();

    if (IsProcessRunning(xorstr_("gta_sa.exe")))
    {
        MessageBoxA(NULL,
            xorstr_("WraithAC must be ran first. Close SA:MP."),
            xorstr_("WraithAC - Error"),
            MB_OK | MB_ICONERROR);
        return 1;
    }

    srand(time(NULL));

    WNDCLASSEX wc = { sizeof(WNDCLASSEX), CS_CLASSDC, WndProc, 0L, 0L, hInstance, NULL, NULL, NULL, NULL, _T("wraithclient"), NULL };
    ::RegisterClassEx(&wc);

    HICON hIcon = LoadIcon(GetModuleHandle(NULL), MAKEINTRESOURCE(IDI_ICON1));
    wc.hIcon = hIcon;
    wc.hIconSm = hIcon;

    int screenWidth = GetSystemMetrics(SM_CXSCREEN);
    int screenHeight = GetSystemMetrics(SM_CYSCREEN);

    int w_login = 450;
    int h_login = 500;

    int x_login = (screenWidth - w_login) / 2;
    int y_login = (screenHeight - h_login) / 2;

    HWND hwnd = ::CreateWindowEx(
        WS_EX_LAYERED | WS_EX_APPWINDOW,
        wc.lpszClassName,
        _T("WraithAC"),
        WS_POPUP | WS_VISIBLE,
        x_login, y_login,      
        w_login, h_login,
        NULL, NULL, hInstance, NULL
    );
    SetLayeredWindowAttributes(hwnd, RGB(0, 0, 0), 0, LWA_COLORKEY);

    if (!CreateDeviceD3D(hwnd))
    {
        CleanupDeviceD3D();
        ::UnregisterClass(wc.lpszClassName, wc.hInstance);
        return 1;
    }

    /*::ShowWindow(hwnd, SW_SHOWDEFAULT);
    ::UpdateWindow(hwnd);
    SetWindowPos(hwnd, HWND_NOTOPMOST, x_login, y_login, 0, 0, SWP_NOSIZE | SWP_SHOWWINDOW);*/

    ::ShowWindow(hwnd, SW_SHOW); // Force it to show normally
    ::UpdateWindow(hwnd);
    ::SetForegroundWindow(hwnd); // Bring to front
    ::SetFocus(hwnd);            // Ensure keyboard focus

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO(); (void)io;
    io.IniFilename = NULL;

    SetupImGuiStyle();
    LoadModernFont(io);

    ImGui_ImplWin32_Init(hwnd);
    ImGui_ImplDX11_Init(g_pd3dDevice, g_pd3dDeviceContext);

    LoadCredentialsWin();

    // Check for updates on startup
    if (CheckForUpdates(updateDownloadUrl)) {
        showUpdateModal = true;
    }

    bool done = false;
    bool isLoggingIn = false;

    while (!done)
    {
        MSG msg;
        while (::PeekMessage(&msg, NULL, 0U, 0U, PM_REMOVE))
        {
            ::TranslateMessage(&msg);
            ::DispatchMessage(&msg);
            if (msg.message == WM_QUIT)
                done = true;
        }
        if (done)
            break;

        bool gtaRunningNow = IsProcessRunning(xorstr_("gta_sa.exe"));

        if (wasGtaRunning && !gtaRunningNow && !showAIDetectionPopup && !showMemoryDetectionPopup && !showThreatPopup)
        {
            showReLoginModal = true;
            g_stopHeartbeat = true;       

            if (!g_sessionToken.empty())
            {
                std::stringstream json;
                json << xorstr_("{\"session_token\":\"") << g_sessionToken << xorstr_("\",\"secret\":\"") << SECRET_KEY << xorstr_("\"}");
                std::string apiUrl = std::string(API_URL) + xorstr_("?action=logout");
                HttpPost(apiUrl.c_str(), json.str().c_str());

                g_sessionToken = "";
                sessionToken = "";
            }
        }
        wasGtaRunning = gtaRunningNow;
        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();

        ImGuiWindowFlags winFlags = ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoScrollbar;

        // --- ADD THIS BLOCK RIGHT BEFORE "if (showLoginWindow)" ---
        if (showUpdateModal)
        {
            ImGui::OpenPopup(xorstr_("Update Available"));
        }

        if (ImGui::BeginPopupModal(xorstr_("Update Available"), NULL, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoTitleBar))
        {
            ImGui::PushFont(io.Fonts->Fonts[1]); // Use your bold font
            ImGui::TextColored(ImVec4(0.44f, 0.38f, 0.88f, 1.0f), xorstr_("UPDATE REQUIRED"));
            ImGui::PopFont();

            ImGui::Separator();
            ImGui::Spacing();
            ImGui::Text(xorstr_("A new version of WraithAC is available."));
            ImGui::Text(xorstr_("You must update to the latest version to continue."));
            ImGui::Spacing();

            if (ImGui::Button(xorstr_("DOWNLOAD NOW"), ImVec2(150, 40)))
            {
                ShellExecuteA(NULL, "open", updateDownloadUrl.c_str(), NULL, NULL, SW_SHOWNORMAL);
                done = true; // Exit the app so they can replace the file
            }

            ImGui::SameLine();

            if (ImGui::Button(xorstr_("EXIT"), ImVec2(100, 40)))
            {
                done = true;
            }
            ImGui::EndPopup();
        }

        if (showLoginWindow)
        {
            ImGui::SetNextWindowPos(ImVec2(0, 0));
            ImGui::SetNextWindowSize(io.DisplaySize);
            ImGui::Begin(xorstr_("LoginContext"), &showLoginWindow, winFlags);

            // --- TOP RIGHT EXIT BUTTON ---
            float exitBtnSize = 30.0f;
            // Position it at (WindowWidth - Size - Padding)
            ImGui::SetCursorPos(ImVec2(ImGui::GetWindowWidth() - exitBtnSize - 15, 15));

            ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.8f, 0.2f, 0.2f, 0.0f)); // Transparent red bg
            ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.8f, 0.2f, 0.2f, 0.6f));
            if (ImGui::Button(xorstr_("X"), ImVec2(exitBtnSize, exitBtnSize))) {
                done = true;
            }
            ImGui::PopStyleColor(2);

            // --- HEADER ---
            ImGui::SetCursorPosY(40); // Move below the X button
            ImGui::PushFont(io.Fonts->Fonts[1]);
            float textW = ImGui::CalcTextSize(xorstr_("WRAITH-AC")).x;
            ImGui::SetCursorPosX((ImGui::GetWindowSize().x - textW) * 0.5f);
            ImGui::TextColored(ImVec4(1.0f, 1.0f, 1.0f, 1.0f), xorstr_("WRAITH-"));
            ImGui::SameLine(0.0f, 0.0f);
            ImGui::TextColored(ImVec4(0.44f, 0.38f, 0.88f, 1.0f), xorstr_("AC"));
            ImGui::PopFont();

            ImGui::Spacing();
            ImGui::Separator();

            // --- CENTERED LOGIN FORM ---
            // We use (0,0) but keep the internal items tight
            ImGui::BeginChild(xorstr_("LoginForm"), ImVec2(0, 0), true, ImGuiWindowFlags_NoScrollbar);

            // Center the "AUTHENTICATION" text
            float authTextWidth = ImGui::CalcTextSize(xorstr_("AUTHENTICATION")).x;
            ImGui::SetCursorPosX((ImGui::GetWindowSize().x - authTextWidth) * 0.5f);
            ImGui::TextColored(ImVec4(0.6f, 0.6f, 0.7f, 1.0f), xorstr_("AUTHENTICATION"));
            ImGui::Spacing();

            ImGui::Text(xorstr_("Username"));
            ImGui::SetNextItemWidth(-1);
            ImGui::InputText(xorstr_("##username"), username, IM_ARRAYSIZE(username));

            ImGui::Spacing();

            ImGui::Text(xorstr_("Password"));
            ImGui::SetNextItemWidth(-1);
            ImGui::InputText(xorstr_("##password"), password, IM_ARRAYSIZE(password), ImGuiInputTextFlags_Password);

            // Tight checkbox
            ImGui::SetCursorPosY(ImGui::GetCursorPosY() + 5);
            ImGui::Checkbox(xorstr_("Remember Me"), &rememberMe);

            // Display error message if it exists
            if (showLoginError) {
                ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1.0f, 0.3f, 0.3f, 1.0f));
                ImGui::TextWrapped("%s", errorMessage.c_str());
                ImGui::PopStyleColor();
            }

            // --- ADJUSTED BUTTON POSITION ---
            // We use a relative offset (Dummy) instead of forcing it to the window bottom
            // Change 30.0f to 20.0f if you want it even closer to the fields
            ImGui::Dummy(ImVec2(0.0f, 30.0f));

            if (!isLoggingIn) {
                if (ImGui::Button(xorstr_("LOGIN"), ImVec2(-1, 45))) {
                    if (strlen(username) > 0 && strlen(password) > 0) {
                        isLoggingIn = true;
                        showLoginError = false;
                        if (LoginToAPI(username, password)) {
                            // ... (Login success logic remains exactly the same)
                            loginSuccessful = true;
                            SaveCredentialsWin(username, password, rememberMe);
                            g_sessionToken = sessionToken;
                            g_stopHeartbeat = false;
                            g_heartbeatThread = CreateThread(NULL, 0, HeartbeatThread, NULL, 0, NULL);

                            int w_main = 850;
                            int h_main = 600;
                            SetWindowPos(hwnd, NULL, (GetSystemMetrics(SM_CXSCREEN) - w_main) / 2, (GetSystemMetrics(SM_CYSCREEN) - h_main) / 2, w_main, h_main, SWP_NOZORDER);
                            showLoginWindow = false;
                            showMainWindow = true;
                        }
                        else {
                            showLoginError = true;
                        }
                        isLoggingIn = false;
                    }
                }
            }
            else {
                ImGui::BeginDisabled();
                ImGui::Button(xorstr_("VERIFYING..."), ImVec2(-1, 45));
                ImGui::EndDisabled();
            }

            ImGui::EndChild();
            //ImGui::BeginChild(xorstr_("LoginForm"), ImVec2(0, 0), true, ImGuiWindowFlags_NoScrollbar);

            //ImGui::TextColored(ImVec4(0.6f, 0.6f, 0.7f, 1.0f), xorstr_("AUTHENTICATION"));
            //ImGui::Spacing();

            //ImGui::Text(xorstr_("Username"));
            //ImGui::SetNextItemWidth(-1);
            //ImGui::InputText(xorstr_("##username"), username, IM_ARRAYSIZE(username));

            //ImGui::Spacing();

            //ImGui::Text(xorstr_("Password"));
            //ImGui::SetNextItemWidth(-1);
            //ImGui::InputText(xorstr_("##password"), password, IM_ARRAYSIZE(password), ImGuiInputTextFlags_Password);

            //// Tight checkbox
            //ImGui::SetCursorPosY(ImGui::GetCursorPosY() + 5);
            //ImGui::Checkbox(xorstr_("Remember Me"), &rememberMe);

            //if (showLoginError) {
            //    ImGui::SetCursorPosY(ImGui::GetCursorPosY() + 5);
            //    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1.0f, 0.3f, 0.3f, 1.0f));
            //    ImGui::TextWrapped("%s", errorMessage.c_str());
            //    ImGui::PopStyleColor();
            //}

            //// Anchor the LOGIN button further down, but with room to spare
            //ImGui::SetCursorPosY(ImGui::GetWindowHeight() - 75);

            //if (!isLoggingIn) {
            //    if (ImGui::Button(xorstr_("LOGIN"), ImVec2(-1, 45))) {
            //        if (strlen(username) > 0 && strlen(password) > 0) {
            //            isLoggingIn = true;
            //            showLoginError = false;
            //            if (LoginToAPI(username, password)) {
            //                loginSuccessful = true;
            //                SaveCredentialsWin(username, password, rememberMe);
            //                g_sessionToken = sessionToken;
            //                g_stopHeartbeat = false;
            //                g_heartbeatThread = CreateThread(NULL, 0, HeartbeatThread, NULL, 0, NULL);

            //                int w_main = 850;
            //                int h_main = 600;
            //                SetWindowPos(hwnd, NULL, (GetSystemMetrics(SM_CXSCREEN) - w_main) / 2, (GetSystemMetrics(SM_CYSCREEN) - h_main) / 2, w_main, h_main, SWP_NOZORDER);
            //                showLoginWindow = false;
            //                showMainWindow = true;
            //            }
            //            else {
            //                showLoginError = true;
            //            }
            //            isLoggingIn = false;
            //        }
            //    }
            //}
            //else {
            //    ImGui::BeginDisabled();
            //    ImGui::Button(xorstr_("VERIFYING..."), ImVec2(-1, 45));
            //    ImGui::EndDisabled();
            //}

            //ImGui::EndChild();
            ImGui::End();
        }

        if (showMainWindow)
        {
            ImGui::SetNextWindowPos(ImVec2(0, 0));
            ImGui::SetNextWindowSize(io.DisplaySize);
            ImGui::Begin(xorstr_("MainContext"), &showMainWindow, winFlags);

            ImGui::PushFont(io.Fonts->Fonts[1]);
            ImGui::Text(xorstr_("WRAITH - MONITORING"));
            ImGui::PopFont();

            ImGui::SameLine();
            float avail = ImGui::GetContentRegionAvail().x;

            ImGui::SetCursorPosX(ImGui::GetCursorPosX() + avail - 225);

            if (ImGui::Button(xorstr_("_"), ImVec2(100, 30)))
            {
                MinimizeToTray(hwnd);
            }

            ImGui::SameLine();

            ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.8f, 0.2f, 0.2f, 0.8f));
            if (ImGui::Button(xorstr_("EXIT"), ImVec2(100, 30))) done = true;
            ImGui::PopStyleColor();

            ImGui::Separator();
            ImGui::Spacing();

            ImGuiWindowFlags childFlags = ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse;

            ImGui::BeginChild(xorstr_("LeftCol"), ImVec2(ImGui::GetContentRegionAvail().x * 0.5f - 5, 0), false, childFlags);

            ImGui::BeginChild(xorstr_("UserCard"), ImVec2(0, 100), true, childFlags);
            ImGui::TextColored(ImVec4(0.6f, 0.6f, 0.7f, 1.0f), xorstr_("SESSION USER"));
            ImGui::PushFont(io.Fonts->Fonts[1]);
            ImGui::Text("%s", username);
            ImGui::PopFont();
            ImGui::EndChild();

            ImGui::Spacing();

            ImGui::BeginChild(xorstr_("StatusCard"), ImVec2(0, 240), true, childFlags);
            ImGui::TextColored(ImVec4(0.6f, 0.6f, 0.7f, 1.0f), xorstr_("SYSTEM HEALTH"));
            ImGui::Spacing();

            DrawStatusIndicator(xorstr_("Anti-Cheat:"), true, xorstr_("ACTIVE"));
            ImGui::Spacing();

            DrawStatusIndicator(xorstr_("Session:"), true, xorstr_("AUTHENTICATED"));
            ImGui::Spacing();

            DrawStatusIndicator(xorstr_("API:"), true, xorstr_("UP"));
            ImGui::Spacing();

            ImGui::Spacing();
            ImGui::Separator();
            ImGui::Spacing();

            bool gtaRunning = IsProcessRunning(xorstr_("gta_sa.exe"));
            DrawStatusIndicator(xorstr_("SAMP Status:"), gtaRunning, gtaRunning ? xorstr_("MONITORED") : xorstr_("WAITING"));

            if (gtaRunning)
            {
                if (!scannerStarted) {
                    try {
                        SetThreatDetectionCallback([](const std::string& title, const std::string& message) {
                            std::lock_guard<std::mutex> lock(threatMutex);
                            threatTitle = title;
                            threatMessage = message;
                            showThreatPopup = true;
                            });

                        StartProcessScanning();
                        scannerStarted = true;
                    }
                    catch (...) {}
                }

                if (!dllScannerStarted) {
                    try {
                        DWORD gtaPID = GetProcessID(xorstr_(L"gta_sa.exe"));

                        if (gtaPID != 0) {
                            SetDllDetectionCallback([](const std::string& dllPath, float confidence) {
                                std::lock_guard<std::mutex> lock(aiDetectionMutex);
                                aiDetectedDll = dllPath;
                                aiDetectionConfidence = confidence;
                                showAIDetectionPopup = true;
                                });

                            StartDllScanning(gtaPID);
                            dllScannerStarted = true;
                        }
                    }
                    catch (...) {
                        dllScannerStarted = true;
                    }
                }

                if (!memScannerStarted) {
                    try {
                        DWORD gtaPID = GetProcessID(xorstr_(L"gta_sa.exe"));

                        if (gtaPID != 0) {
                            g_memScanner.SetDetectionCallback([](LPVOID address, SIZE_T size) {
                                std::lock_guard<std::mutex> lock(memoryDetectionMutex);
                                memoryDetectionAddress = address;
                                memoryDetectionSize = size;
                                showMemoryDetectionPopup = true;
                                });

                            g_memScanner.SetTargetProcess(gtaPID);
                            g_memScanner.TakeSnapshot();
                            g_memScanner.StartMonitoring();
                            memScannerStarted = true;
                        }
                    }
                    catch (...) {}
                }
            }
            else
            {
                scannerStarted = false;
                dllScannerStarted = false;
                memScannerStarted = false;
                threadDetectorStarted = false;
            }
            ImGui::EndChild();

            ImGui::EndChild();    

            ImGui::SameLine();

            ImGui::BeginChild(xorstr_("RightCol"), ImVec2(0, 0), false, childFlags);

            ImGui::BeginChild(xorstr_("ThreatCard"), ImVec2(0, 0), true, childFlags);
            ImGui::TextColored(ImVec4(0.8f, 0.3f, 0.3f, 1.0f), xorstr_("THREAT INTELLIGENCE"));
            ImGui::Separator();
            ImGui::Spacing();

            int pThreats = 0;
            try {
                pThreats = GetThreatsDetected();
            }
            catch (...) {}

            int dThreats = 0;
            try {
                dThreats = GetDllThreatsDetected();
            }
            catch (...) {}

            ImGui::Text(xorstr_("Process Violations"));
            ImGui::PushFont(io.Fonts->Fonts[1]);
            ImGui::TextColored(pThreats > 0 ? ImVec4(1, 0, 0, 1) : ImVec4(1, 1, 1, 1), "%d", pThreats);
            ImGui::PopFont();

            ImGui::Spacing();

            ImGui::Text(xorstr_("Module Violations"));
            ImGui::PushFont(io.Fonts->Fonts[1]);
            ImGui::TextColored(dThreats > 0 ? ImVec4(1, 0, 0, 1) : ImVec4(1, 1, 1, 1), "%d", dThreats);
            ImGui::PopFont();

            ImGui::Spacing();
            ImGui::Separator();
            ImGui::Spacing();

            ImGui::TextWrapped(xorstr_("All systems up and running."));

            ImGui::EndChild();

            ImGui::EndChild();

            ImGui::End();
        }

        if (showThreatPopup) ImGui::OpenPopup(xorstr_("Threat Detected"));
        if (ImGui::BeginPopupModal(xorstr_("Threat Detected"), NULL, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoTitleBar))
        {
            std::lock_guard<std::mutex> lock(threatMutex);
            ImGui::TextColored(ImVec4(1.0f, 0.3f, 0.0f, 1.0f), xorstr_("SECURITY ALERT"));
            ImGui::Separator();
            ImGui::Spacing();
            ImGui::Text(xorstr_("An illegal or unwanted process has been detected."));
            ImGui::Spacing();
            ImGui::TextColored(ImVec4(1.0f, 0.0f, 0.0f, 1.0f), xorstr_("The process was shut down."));
            ImGui::Spacing();
            if (ImGui::Button(xorstr_("ACKNOWLEDGE"), ImVec2(120, 30))) {
                showThreatPopup = false;
                ImGui::CloseCurrentPopup();
            }
            ImGui::EndPopup();
        }

        if (showAIDetectionPopup) {
            ImGui::OpenPopup(xorstr_("AI Detection"));
            if (!gtaTerminated) {
                DWORD gtaPID = GetProcessID(xorstr_(L"gta_sa.exe"));
                if (gtaPID != 0) {
                    HANDLE hProcess = OpenProcess(PROCESS_TERMINATE, FALSE, gtaPID);
                    if (hProcess) { TerminateProcess(hProcess, 1); CloseHandle(hProcess); gtaTerminated = true; }
                }
            }
        }
        if (ImGui::BeginPopupModal(xorstr_("AI Detection"), NULL, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoTitleBar))
        {
            std::lock_guard<std::mutex> lock(aiDetectionMutex);
            ImGui::TextColored(ImVec4(1.0f, 0.3f, 0.0f, 1.0f), xorstr_("MODULE ALERT"));
            ImGui::Separator();
            ImGui::Spacing();
            ImGui::Text(xorstr_("Suspicious injection detected."));
            ImGui::TextColored(ImVec4(1.0f, 0.0f, 0.0f, 1.0f), xorstr_("GTA was shut down."));
            ImGui::Spacing();
            if (ImGui::Button(xorstr_("ACKNOWLEDGE"), ImVec2(120, 30))) {
                showAIDetectionPopup = false;
                gtaTerminated = false;
                ImGui::CloseCurrentPopup();
                done = true;
            }
            ImGui::EndPopup();
        }

        if (showMemoryDetectionPopup) ImGui::OpenPopup(xorstr_("Memory Tampering Detected"));
        if (ImGui::BeginPopupModal(xorstr_("Memory Tampering Detected"), NULL, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoTitleBar))
        {
            std::lock_guard<std::mutex> lock(memoryDetectionMutex);
            ImGui::TextColored(ImVec4(1.0f, 0.3f, 0.0f, 1.0f), xorstr_("MEMORY ALERT"));
            ImGui::Separator();
            ImGui::Spacing();
            ImGui::Text(xorstr_("Memory tampering detected."));
            ImGui::TextColored(ImVec4(1.0f, 0.0f, 0.0f, 1.0f), xorstr_("GTA was shut down."));
            ImGui::Spacing();
            if (ImGui::Button(xorstr_("ACKNOWLEDGE"), ImVec2(120, 30))) {
                showMemoryDetectionPopup = false;
                ImGui::CloseCurrentPopup();
                done = true;
            }
            ImGui::EndPopup();
        }

        if (showReLoginModal)
        {
            ImVec2 windowSize = ImGui::GetIO().DisplaySize;
            ImGui::SetNextWindowPos(ImVec2(windowSize.x * 0.5f, windowSize.y * 0.5f), ImGuiCond_Always, ImVec2(0.5f, 0.5f));

            ImGui::OpenPopup(xorstr_("Session Expired"));
        }

        if (ImGui::BeginPopupModal(xorstr_("Session Expired"), NULL, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoTitleBar))
        {
            ImGui::TextColored(ImVec4(1.0f, 0.8f, 0.0f, 1.0f), xorstr_("SESSION ENDED"));
            ImGui::Separator();
            ImGui::Spacing();
            ImGui::Text(xorstr_("The game was closed. Your session has been terminated."));
            ImGui::Text(xorstr_("Please log in again to start a new session."));
            ImGui::Spacing();

            if (ImGui::Button(xorstr_("RE-LOGIN"), ImVec2(130, 35)))
            {
                showReLoginModal = false;
                showMainWindow = false;
                showLoginWindow = true;
                loginSuccessful = false;
                loginWindowInitialized = false;
                scannerStarted = false;
                dllScannerStarted = false;
                memScannerStarted = false;

                memset(username, 0, sizeof(username));
                memset(password, 0, sizeof(password));

                int screenW = GetSystemMetrics(SM_CXSCREEN);
                int screenH = GetSystemMetrics(SM_CYSCREEN);
                SetWindowPos(hwnd, NULL, (screenW - 450) / 2, (screenH - 500) / 2, 450, 500, SWP_NOZORDER);

                ImGui::CloseCurrentPopup();
            }

            ImGui::SameLine();

            if (ImGui::Button(xorstr_("QUIT"), ImVec2(130, 35)))
            {
                done = true;
            }
            ImGui::EndPopup();
        }
        ImGui::Render();
        const float clear_color[4] = { 0.0f, 0.0f, 0.0f, 0.0f };
        g_pd3dDeviceContext->OMSetRenderTargets(1, &g_mainRenderTargetView, NULL);
        g_pd3dDeviceContext->ClearRenderTargetView(g_mainRenderTargetView, clear_color);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());

        g_pSwapChain->Present(1, 0);
    }

    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();

    CleanupDeviceD3D();
    ::DestroyWindow(hwnd);
    ::UnregisterClass(wc.lpszClassName, wc.hInstance);

    return 0;
}

bool CreateDeviceD3D(HWND hWnd)
{
    DXGI_SWAP_CHAIN_DESC sd;
    ZeroMemory(&sd, sizeof(sd));
    sd.BufferCount = 2;
    sd.BufferDesc.Width = 0;
    sd.BufferDesc.Height = 0;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferDesc.RefreshRate.Numerator = 60;
    sd.BufferDesc.RefreshRate.Denominator = 1;
    sd.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = hWnd;
    sd.SampleDesc.Count = 1;
    sd.SampleDesc.Quality = 0;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    UINT createDeviceFlags = 0;
    D3D_FEATURE_LEVEL featureLevel;
    const D3D_FEATURE_LEVEL featureLevelArray[2] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0, };
    if (D3D11CreateDeviceAndSwapChain(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, createDeviceFlags, featureLevelArray, 2, D3D11_SDK_VERSION, &sd, &g_pSwapChain, &g_pd3dDevice, &featureLevel, &g_pd3dDeviceContext) != S_OK)
        return false;

    CreateRenderTarget();
    return true;
}

void CleanupDeviceD3D()
{
    CleanupRenderTarget();
    if (g_pSwapChain) { g_pSwapChain->Release(); g_pSwapChain = NULL; }
    if (g_pd3dDeviceContext) { g_pd3dDeviceContext->Release(); g_pd3dDeviceContext = NULL; }
    if (g_pd3dDevice) { g_pd3dDevice->Release(); g_pd3dDevice = NULL; }
}

void CreateRenderTarget()
{
    ID3D11Texture2D* pBackBuffer;
    g_pSwapChain->GetBuffer(0, IID_PPV_ARGS(&pBackBuffer));
    g_pd3dDevice->CreateRenderTargetView(pBackBuffer, NULL, &g_mainRenderTargetView);
    pBackBuffer->Release();
}

void CleanupRenderTarget()
{
    if (g_mainRenderTargetView) { g_mainRenderTargetView->Release(); g_mainRenderTargetView = NULL; }
}

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

LRESULT WINAPI WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    if (ImGui_ImplWin32_WndProcHandler(hWnd, msg, wParam, lParam))
        return true;

    switch (msg)
    {
    case WM_TRAYICON:
        if (lParam == WM_LBUTTONDBLCLK || lParam == WM_LBUTTONUP)
        {
            ShowWindow(hWnd, SW_SHOW);
            ShowWindow(hWnd, SW_RESTORE);
            SetForegroundWindow(hWnd);

            NOTIFYICONDATA nid = { sizeof(nid) };
            nid.hWnd = hWnd;
            nid.uID = 1;
            Shell_NotifyIcon(NIM_DELETE, &nid);
        }
        return 0;

    case WM_LBUTTONDOWN:
    {
        isDragging = true;
        POINT cursorPos;
        GetCursorPos(&cursorPos);
        RECT windowRect;
        GetWindowRect(hWnd, &windowRect);
        dragOffset.x = cursorPos.x - windowRect.left;
        dragOffset.y = cursorPos.y - windowRect.top;
        SetCapture(hWnd);
        return 0;
    }

    case WM_LBUTTONUP:
    {
        isDragging = false;
        ReleaseCapture();
        return 0;
    }

    case WM_MOUSEMOVE:
    {
        if (isDragging)
        {
            POINT cursorPos;
            GetCursorPos(&cursorPos);
            SetWindowPos(hWnd, NULL,
                cursorPos.x - dragOffset.x,
                cursorPos.y - dragOffset.y,
                0, 0,
                SWP_NOSIZE | SWP_NOZORDER);
        }
        return 0;
    }

    case WM_SIZE:
        if (g_pd3dDevice != NULL && wParam != SIZE_MINIMIZED)
        {
            CleanupRenderTarget();
            g_pSwapChain->ResizeBuffers(0, (UINT)LOWORD(lParam), (UINT)HIWORD(lParam), DXGI_FORMAT_UNKNOWN, 0);
            CreateRenderTarget();
        }
        return 0;

    case WM_SYSCOMMAND:
        if ((wParam & 0xfff0) == SC_MINIMIZE)
        {
            MinimizeToTray(hWnd);
            return 0;
        }
        if ((wParam & 0xfff0) == SC_KEYMENU)
            return 0;
        break;

    case WM_DESTROY:
    {
        NOTIFYICONDATA nid = { sizeof(nid) };
        nid.hWnd = hWnd;
        nid.uID = 1;
        Shell_NotifyIcon(NIM_DELETE, &nid);

        SendLogoutNotification(std::string(username));
        try { StopProcessScanning(); }
        catch (...) {}
        try { StopDllScanning(); }
        catch (...) {}
        try { g_memScanner.StopMonitoring(); }
        catch (...) {}

        g_stopHeartbeat = true;
        if (g_heartbeatThread)
        {
            WaitForSingleObject(g_heartbeatThread, 2000);
            CloseHandle(g_heartbeatThread);
        }
        if (!g_sessionToken.empty())
        {
            std::stringstream json;
            json << xorstr_("{\"session_token\":\"") << g_sessionToken << xorstr_("\",\"secret\":\"") << SECRET_KEY << xorstr_("\"}");
            std::string apiUrl = std::string(API_URL) + xorstr_("?action=logout");
            HttpPost(apiUrl.c_str(), json.str().c_str());
        }

        ::PostQuitMessage(0);
        return 0;
    }
    }
    return ::DefWindowProc(hWnd, msg, wParam, lParam);
}