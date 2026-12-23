# Just a Nord Client (`v0.9`)

100% native, ultralightweight **Windows GUI** NordVPN client in Rust — **zero CLI, zero console window, zero subprocesses, zero idle threads**.

- **Sub-500 KB single `.exe`** (Stable Rust, only `windows-sys` + official `wireguard.dll`)
- **Zero subprocesses**: no `netsh.exe`, `route.exe`, `powershell.exe`, or `rundll32.exe`
  - Direct **WireGuardNT** (`wireguard.dll`) kernel-mode tunnel
  - Native **IpHelper** (`iphlpapi.dll`) for IP address, DNS, and routes
  - Native **Windows Filtering Platform (WFP)** (`fwpuclnt.dll`) dynamic-session Kill Switch + IPv6 & DNS leak block (automatically cleared by the Windows kernel on exit, crash, or power loss)
  - Direct **`ShellExecuteW`** for browser launch and UAC elevation
- **Zero idle threads & low memory**:
  - Single message-pump thread while connected (WireGuardNT sockets live in the kernel/process)
  - 2s live RX/TX/handshake stats timer runs **only** while connected and visible
  - Working-set memory trim (`SetProcessWorkingSetSize`) on minimize/hide to tray
- **100% native Win32 GUI**:
  - Common Controls v6 + `PerMonitorV2` DPI scaling + native Segoe UI font
  - Custom NordVPN-blue VPN shield logo embedded in exe, window, taskbar, and system tray
  - Live **Public IP + city** readout (`ipinfo.io/json`, with `api.ipify.org`/`ipv4.icanhazip.com` fallback) + **Refresh** button
  - Single-instance mutex (re-launching restores the existing window)
  - Minimize / close to system tray (left-click restores, right-click menu)
  - **OAuth Login** (auto `nordvpn://` callback via `WM_COPYDATA` with zero temp files, plus **Paste Callback** fallback button)
  - **Access Token Login** (masked native modal dialog; accepts either a raw token or a URL containing `access_token=` / `token=`) & **Logout**
  - **Dedicated IP mode**, **Fastest (Auto)**, and country presets (`tw`, `jp`, `hk`, `sg`, `us`, `gb`, `de`, `nl`, `ca`, `au`)
  - **Auto-connect on launch** toggle
  - Settings auto-saved to **`HKCU\Software\Just a Nord Client`** (`ProfileIndex`, `KillSwitch`, `MinimizeToTray`, `AutoConnect`)
  - Credentials stored securely in **Windows Credential Manager**

## Quick Start (Windows)

1. Run **`build.bat`** (self-bootstrapping: automatically installs Rust, MSVC Build Tools via `winget`, and WireGuardNT DLL if missing).
   - Stable build: `build.bat`
   - Optional nightly `build-std` build: `build.bat nightly`
2. Double-click **`dist\Just a Nord Client.exe`** (prompts UAC once).
3. Click **`OAuth Login`** (or **`Access Token`**) to sign in, pick your location (e.g. `Dedicated IP`), and click **`Connect`**.

## Notes

- **Diagnosing a stalled handshake**: the WireGuardNT driver log is captured and written to both `%LOCALAPPDATA%\Just a Nord Client\driver.log` and `driver.log` next to the exe (each capped at 256 KB; written from the first app note at startup), and the newest line is shown in the stats strip while the handshake is still `Pending`.
- Route conflicts are replaced instead of ignored: if a stale route for the server `/32` or the split defaults already exists, the app deletes and re-creates it and errors out if the prefix is owned by another adapter.
- **Dedicated IP**: Over NordLynx/WireGuard, NordVPN allows **1 simultaneous connection** per Dedicated IP.
- **Safety**: Because the Kill Switch uses a WFP **dynamic session** (`FWPM_SESSION_FLAG_DYNAMIC`), the Windows kernel automatically drops all `Just a Nord Client` firewall filters if the app closes, crashes, is terminated, or loses power — no manual firewall reset is ever needed.
- **Manifest**: Embedded with `asInvoker` so browser-triggered `nordvpn://` callbacks never trigger an extra UAC prompt; the main GUI self-elevates via UAC only when needed.
- **Building on Linux (cross-compile)**: Requires `x86_64-pc-windows-gnu` Rust target, `x86_64-w64-mingw32-gcc`, and `x86_64-w64-mingw32-windres`.
