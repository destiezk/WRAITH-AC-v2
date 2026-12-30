# WRAITH-AC v2 — Hybrid SA-MP Anti-Cheat & API Backend

![C++17](https://img.shields.io/badge/C%2B%2B-17-00599C?logo=cplusplus&logoColor=white)
![Dear ImGui](https://img.shields.io/badge/UI-Dear%20ImGui%20%2B%20DX11-18181B)
![ONNX Runtime](https://img.shields.io/badge/ML-ONNX%20Runtime-005CED?logo=onnx&logoColor=white)
![PHP](https://img.shields.io/badge/Backend-PHP%20%2B%20MySQL-777BB4?logo=php&logoColor=white)
![Game](https://img.shields.io/badge/Game-GTA%3ASA%20%2F%20SA--MP-F59E0B)
![Status](https://img.shields.io/badge/Status-Unmaintained-64748B)

> [!NOTE]
> **Project Status — Unmaintained:** This project is no longer actively maintained as I have left SA-MP — the game got boring and wasn't worth maintaining tools for anymore. While active, however, it proved very successful in production: running smoothly across **~500 users** and catching **100+ cheaters during live matches**.

**WRAITH-AC v2** (`2.0.0`) is a standalone Windows C++17 anti-cheat client and authenticated PHP/MySQL API backend for **GTA: San Andreas Multiplayer (SA-MP)**. Unlike v1 (injected `.asi`), v2 runs as a standalone **Dear ImGui + DirectX 11** desktop application with system tray support, external process/memory/DLL scanning, an embedded **ONNX machine learning** classifier, server-side session verification, and an **HMAC-SHA256** signed Discord webhook relay.

---

## Architecture

```text
┌───────────────────────────┐  HTTPS (WinINet + HMAC-SHA256)
│    WRAITH-AC v2 Client    │ ──────────────────────────────┐
│ C++17 · ImGui+DX11 · ONNX │  ac_login · heartbeat · relay │
└─────────────┬─────────────┘                               ▼
              │ External DLL, Memory,          ┌────────────────────────┐
              │ Process & Thread scan          │    PHP API Backend     │
              ▼                                │     (api/api.php)      │
┌───────────────────────────┐                  └────┬────────┬────────┬─┘
│        gta_sa.exe         │                       ▲        │        │
└───────────────────────────┘                       │        │        │ Server-side relay
                                                    │        ▼        ▼ (URLs hidden)
                                   ┌────────────────┴───┐  ┌────────────┐ ┌──────────────────┐
                                   │ SA-MP Game Server  │  │   MySQL    │ │ Discord Webhooks │
                                   │ ?action=validate_ac│  │ ac_sessions│ │ detection · v2   │
                                   │ (heartbeat < 45s)  │  │  ac_nonces │ │  debug · dump    │
                                   └────────────────────┘  └────────────┘ └──────────────────┘
```

---

## Key Features

### Standalone Desktop Client (`wraithclient-2/`)
- **Dear ImGui + DirectX 11 UI & System Tray:** Clean desktop launcher with login modal, Windows Credential Manager (`wincred.h`) "Remember Me" support, real-time detection popups, update modal (`?action=check_update`), and minimize-to-tray (`WM_TRAYICON`).
- **AI-Powered DLL Scanner (`dll_scanner.cpp` / `ai_dll_detector.cpp`):** Monitors modules loaded into `gta_sa.exe`, skips whitelisted paths and known game DLL fingerprints (`dll_fingerprints.h`), extracts PE structural & entropy features (`dll_feature_extractor.cpp`), and runs real-time inference against an embedded ONNX model (`dll_detector.onnx`) loaded directly from PE resources.
- **External Memory Scanner (`memory_scanner.cpp`):** Takes a baseline memory snapshot of `gta_sa.exe`, monitors region protection changes, and detects unbacked private executable regions, manual-mapped PE headers (`HasPEStructure`), suspicious code patterns (`HasSuspiciousCode`), and anomalous thread start addresses (`NtQueryInformationThread`).
- **Process & Injection Monitoring (`process_scanner.cpp`):** Continuously scans running processes against a whitelist and suspicious-name list, validates executable paths on disk, and watches for external `LoadLibrary` / remote thread injection attempts.
- **Environment Security Checks (`security.cpp`):** Verifies Administrator elevation (`IsRunningAsAdmin`) and checks for Windows Test Signing (`IsTestModeEnabled`) and kernel debug mode (`IsDebugModeEnabled`).
- **HWID Fingerprinting & Compile-Time Obfuscation:** Collects encoded volume-based hardware IDs (`hwidwin.h`) and obfuscates sensitive client strings at compile time (`xorstr.hpp`).

### Authenticated PHP & MySQL Backend (`api/api.php`)
- **SA-MP Account Authentication (`?action=ac_login`):** Verifies player accounts directly against the SA-MP `users` table (Whirlpool password hashes), validates the client `User-Agent` (`WraithAC/2.0`) and shared `secret`, and issues a 64-character hex `session_token` stored in `ac_sessions`.
- **Live Session Heartbeats (`?action=heartbeat` & `?action=validate_ac`):** The client sends heartbeats every 10 seconds with timestamped `ac_token` payloads; sessions expire after 120 seconds of inactivity, and SA-MP servers can query `?action=validate_ac` (45-second active window) before letting players spawn.
- **Zero-Exposure Discord Webhook Relay (`?action=send_webhook`):** Discord webhook URLs live exclusively on the server and are never embedded in the client binary. Every relay request is validated with:
  1. `User-Agent` check (`WraithAC/2.0`)
  2. Timestamp freshness check (`±30s` window)
  3. Single-use nonce replay protection (`ac_nonces` table, 5-minute retention)
  4. **HMAC-SHA256** signature verification (`session_token|webhook_type|timestamp|nonce|webhook_data`) computed via Windows CryptoAPI on the client and `hash_hmac('sha256', ...)` on PHP
  5. Active `ac_sessions` validation

---

## API Endpoints (`api/api.php`)

All endpoints require `POST` requests with `User-Agent` containing `WraithAC/2.0` and JSON bodies.

| Action (`?action=`) | Auth / Validation | Purpose |
|---|---|---|
| `ac_login` | `secret` + SA-MP Whirlpool credentials | Authenticates player, binds HWID, returns `session_token` |
| `heartbeat` | `session_token` + `ac_token` (`< 30s` old) | Refreshes `last_heartbeat` in `ac_sessions` |
| `validate_ac` | `username` | Lets the SA-MP game server verify active AC heartbeat (`< 45s`) |
| `logout` | `session_token` | Removes the active session from `ac_sessions` |
| `send_webhook` | `session_token` + `timestamp` + unique `nonce` + `HMAC-SHA256` signature | Relays signed Discord embeds (`detection`, `debug`, `dump`, `v2`) |
| `check_update` *(optional)* | `current_version` + `secret` | Client startup check (`WRAITH_VERSION "2.0.0"`) expecting `{"status":"update_available","url":"..."}` |

---

## Project Structure

| Path | Description |
|---|---|
| [`WraithV2.sln`](WraithV2.sln) | Visual Studio 2022 (`v143`) C++17 solution |
| [`api/api.php`](api/api.php) | PHP + MySQL authentication, heartbeat, server validation, and HMAC Discord relay backend |
| [`imgui/`](imgui/) | Dear ImGui source and Win32 / DirectX 11 backends |
| [`wraithclient-2/main.cpp`](wraithclient-2/main.cpp) | Entry point, DirectX 11 + ImGui UI, login/heartbeat threads, Credential Manager, update check |
| [`wraithclient-2/dll_scanner.cpp`](wraithclient-2/dll_scanner.cpp) | Module enumeration, whitelist/fingerprint checks, and ONNX classification trigger |
| [`wraithclient-2/ai_dll_detector.cpp`](wraithclient-2/ai_dll_detector.cpp) | ONNX Runtime inference engine loading embedded `dll_detector.onnx` |
| [`wraithclient-2/dll_feature_extractor.cpp`](wraithclient-2/dll_feature_extractor.cpp) | PE header, section, import/export, and Shannon entropy feature extractor |
| [`wraithclient-2/dll_fingerprints.h`](wraithclient-2/dll_fingerprints.h) | Known-good game and system DLL fingerprint whitelist |
| [`wraithclient-2/memory_scanner.cpp`](wraithclient-2/memory_scanner.cpp) | Baseline memory snapshots, private executable region & PE/shellcode/thread scanner |
| [`wraithclient-2/process_scanner.cpp`](wraithclient-2/process_scanner.cpp) | Running process scanner, path validator, and suspicious tool detection |
| [`wraithclient-2/security.cpp`](wraithclient-2/security.cpp) | Test-signing, kernel debugger, and Administrator privilege checks |
| [`wraithclient-2/webhook_sender.cpp`](wraithclient-2/webhook_sender.cpp) | WinINet HTTPS client + Windows CryptoAPI `HMAC-SHA256` request signing |
| [`wraithclient-2/Discord.cpp`](wraithclient-2/Discord.cpp) | Discord embed JSON builder |
| [`wraithclient-2/hwidwin.h`](wraithclient-2/hwidwin.h) | Windows volume serial HWID generator |
| [`wraithclient-2/dll_detector.onnx`](wraithclient-2/dll_detector.onnx) | Pre-trained ONNX model embedded into client resources |

---

## Setup & Build

### 1. Backend Setup (`api/api.php`)

1. Host [`api/api.php`](api/api.php) on an **HTTPS**-enabled web server with PHP 7.4+ and the `mysqli` extension.
2. Create the MySQL database (`samp`) with your SA-MP `users` table (`Username`, `Password` Whirlpool hash). The `ac_sessions` and `ac_nonces` tables are auto-created by `api.php`.
3. Configure the placeholders in [`api/api.php`](api/api.php):
   - `$db_host`, `$db_user`, `$db_pass`, `$db_name`
   - `$SECRET_KEY` (random high-entropy secret)
   - `$HMAC_SECRET` (random 64-character hex string, e.g., `openssl rand -hex 32`)
   - `$webhookUrls` (`detection`, `debug`, `dump`, `v2`)
4. Disable `display_errors` and restrict or disable `api_debug.log` before deploying to production.

### 2. Client Compilation (`wraithclient-2/`)

**Requirements:**
- Visual Studio 2022 (`v143` toolset, C++17) & Windows 10/11 SDK
- [ONNX Runtime](https://github.com/microsoft/onnxruntime/releases) C++ SDK (`include/` and `lib/onnxruntime.lib`)

**Steps:**
1. Open [`WraithV2.sln`](WraithV2.sln) in Visual Studio 2022.
2. Update the Include/Library paths in `wraithclient-2.vcxproj` to point to your local ONNX Runtime SDK and repository root.
3. Configure matching server endpoints and secrets in:
   - [`wraithclient-2/main.cpp`](wraithclient-2/main.cpp): `GetAPIUrl()`, `GetSecretKey()`
   - [`wraithclient-2/webhook_sender.cpp`](wraithclient-2/webhook_sender.cpp): `GetAPIServer()`, `GetSecretKey()`, `GetHMACSecret()`, and avatar URL
4. Build in **Release** mode (`x86` or `x64` matching your ONNX Runtime binary). Ensure `onnxruntime.dll` is placed alongside the compiled executable.

---

## Security Notes

- **Always serve `api.php` over HTTPS** and remove `'verify_peer' => false` in production if your PHP CA bundle is properly configured.
- **Never commit real credentials:** Replace all placeholders locally or load secrets from environment variables before deployment.
- **Protect the `validate_ac` endpoint:** Restrict `?action=validate_ac` by server IP or an admin API key so external callers cannot enumerate online players.
- **Admin elevation:** The client requests Administrator privileges (`requireAdministrator` manifest) to inspect `gta_sa.exe` memory regions and running processes.

---

## Related Projects

- **[WRAITH-AC](https://github.com/destiezk/WRAITH-AC)** — v1 injected `.asi` anti-cheat client for GTA:SA-MP.
- **[wraith-updater](https://github.com/destiezk/wraith-updater)** — C++ WinHTTP auto-updater & token-authenticated PHP distribution backend for WRAITH-AC v1.

---

## Disclaimer

Provided for anti-cheat development and educational purposes. Only monitor systems and processes you own or have explicit permission to inspect, and comply with all applicable laws and game Terms of Service.
