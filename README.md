# Just a NordVPN Client (`nordlite`)

Ultralightweight Windows NordVPN client written in Rust using **WireGuardNT** (`wireguard.dll`), **WinHTTP**, **BCrypt**, **Windows Credential Manager**, and native **Win32 Tray UI**.

- Target size: **< 500 KB** single `.exe` (Stable Rust, zero external runtime dependencies beyond `windows-sys` + `wireguard.dll`)
- Kernel-mode WireGuardNT tunnel (no userspace packet forwarding)
- **Automatic `nordvpn://` OAuth browser login** (registers `HKCU\Software\Classes\nordvpn`, no Admin needed, with `--manual` paste fallback)
- **Access Token login** (`--token`)
- **Dedicated IP mode** (`dedicated` / `connect --dedicated` / `connect --server-id <ID>`)
- **Kill Switch + IPv6 leak protection** (Windows Firewall rules, enabled by default on `connect`, toggleable in Tray)
- **Minimal native Win32 System Tray UI** (`nordlite.exe tray`)
- **Automatic UAC elevation** for privileged commands (`connect`, `disconnect`, `tray`, `reset-firewall`)
- Official `wireguard.dll` (amd64, v0.10.1) included under `deps/wireguard-nt/`

## Quick Start (Windows)

Run `build.bat` (self-bootstrapping: automatically installs Rust, MSVC Build Tools, and WireGuardNT DLL if missing), or download `prebuilt/nordlite.exe` + `deps/wireguard-nt/wireguard.dll` into the same folder.

```cmd
:: 1. OAuth login (auto-captures nordvpn:// callback; no manual copy-paste)
nordlite.exe login

:: Or manual paste fallback:
nordlite.exe login --manual

:: Or Access Token:
nordlite.exe login --token <ACCESS_TOKEN>

:: 2. Launch minimal System Tray UI (auto-prompts UAC)
nordlite.exe tray

:: 3. Or CLI connect (auto-prompts UAC; Kill Switch + IPv6 block ON by default)
nordlite.exe connect --dedicated
nordlite.exe connect tw
nordlite.exe connect jp --no-killswitch

:: 4. Status / disconnect / emergency firewall restore
nordlite.exe status
nordlite.exe disconnect
nordlite.exe reset-firewall
```

## Commands

| Command | Description |
| :--- | :--- |
| `nordlite login` | Default OAuth login with automatic `nordvpn://` callback handler |
| `nordlite login --manual` | OAuth login with manual paste fallback |
| `nordlite login --token <TOKEN>` | Login directly with a NordVPN Access Token |
| `nordlite logout` | Remove saved credentials and unregister `nordvpn://` handler |
| `nordlite dedicated` | List Dedicated IP server(s) attached to your account |
| `nordlite connect [country] [--no-killswitch]` | Connect to the recommended WireGuard server |
| `nordlite connect --dedicated [--no-killswitch]` | Connect in Dedicated IP mode |
| `nordlite connect --server-id <ID> [--no-killswitch]` | Connect to a specific NordVPN server ID |
| `nordlite tray` | Launch minimal Win32 system tray UI |
| `nordlite disconnect` | Stop active `nordlite` adapter and disable Kill Switch |
| `nordlite reset-firewall` | Emergency restore Windows Firewall outbound policy |
| `nordlite status` | Show tunnel status, handshake state, and TX/RX bytes |

## Notes

- **Dedicated IP**: Over NordLynx/WireGuard, NordVPN allows **1 simultaneous connection** per Dedicated IP.
- **Kill Switch**: If Windows loses power while connected, run `nordlite.exe reset-firewall` to restore default outbound firewall policy and remove all `nordlite-ks-*` rules.
- **Security**: Your API token and `nordlynx_private_key` are stored in **Windows Credential Manager**, never written in plaintext to disk.
