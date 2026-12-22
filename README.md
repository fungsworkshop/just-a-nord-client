# Just a NordVPN Client (`nordlite`)

Ultralightweight pure **Windows GUI** NordVPN client written in Rust using **WireGuardNT** (`wireguard.dll`), **WinHTTP**, **BCrypt**, **Windows Credential Manager**, and native **Win32 UI**.

- Target size: **< 500 KB** single `.exe` (Stable Rust, zero external runtime dependencies beyond `windows-sys` + `wireguard.dll`)
- Pure GUI (`windows_subsystem = "windows"` — **no console window**)
- **Minimize / close to system tray** (shield icon in notification area; left-click to restore, right-click for menu)
- **Auto-saves settings to Registry** (`HKCU\Software\nordlite`)
- **Automatic `nordvpn://` OAuth browser login** (`HKCU\Software\Classes\nordvpn`, no manual copy-paste)
- **Dedicated IP mode** & country presets (`tw`, `jp`, `hk`, `sg`, `us`)
- **Kill Switch + IPv6 leak protection** (Windows Firewall rules, toggleable in GUI/tray, plus `Reset Firewall` in tray menu)
- **Automatic UAC elevation** on launch
- Official `wireguard.dll` (amd64, v0.10.1) included under `deps/wireguard-nt/`

## Quick Start (Windows)

1. Run `build.bat` (self-bootstrapping: automatically installs Rust, MSVC Build Tools, and WireGuardNT DLL if missing), or download `prebuilt/nordlite.exe` + `deps/wireguard-nt/wireguard.dll` into the same folder.
2. Double-click **`dist\nordlite.exe`** (automatically prompts for UAC).
3. Click **`Login (OAuth)`** once, complete sign-in in your browser, then choose your location and click **`Connect`**.

## Notes

- **Dedicated IP**: Over NordLynx/WireGuard, NordVPN allows **1 simultaneous connection** per Dedicated IP.
- **Registry Settings**: Stored at `HKCU\Software\nordlite` (`ProfileIndex`, `KillSwitch`, `MinimizeToTray`).
- **Security**: Your API token and `nordlynx_private_key` are stored in **Windows Credential Manager**, never written in plaintext to disk.
- **Emergency Firewall Recovery**: Right-click the tray shield icon → **`Reset Firewall`**.
