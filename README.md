# Just a NordVPN Client (`nordlite`)

Ultralightweight Windows NordVPN CLI client written in Rust using **WireGuardNT** (`wireguard.dll`), **WinHTTP**, **BCrypt**, and **Windows Credential Manager**.

- Zero external Rust runtime dependencies (only `windows-sys`)
- Kernel-mode WireGuardNT tunnel (no userspace packet forwarding)
- Default **OAuth browser login** (paste callback URL or `exchange_token`)
- Basic **Access Token login** (`--token`)
- **Dedicated IP mode** (`dedicated` / `connect --dedicated` / `connect --server-id <ID>`)
- Official `wireguard.dll` (amd64, v0.10.1) included under `deps/wireguard-nt/`

## Quick Start (Windows)

> Requires **Administrator** privileges to create the WireGuardNT adapter and update routes/DNS.

1. Run `build.bat` (builds `dist\nordlite.exe` and copies `dist\wireguard.dll`).
   - Stable build: `build.bat`
   - Ultra-small nightly `build-std` build: `build.bat nightly`
2. Log in:
   ```cmd
   dist\nordlite.exe login
   ```
   Or with a NordVPN Access Token:
   ```cmd
   dist\nordlite.exe login --token <ACCESS_TOKEN>
   ```
3. Connect:
   ```cmd
   dist\nordlite.exe connect tw
   dist\nordlite.exe connect --dedicated
   dist\nordlite.exe connect --server-id <ID>
   ```
4. Check status / disconnect:
   ```cmd
   dist\nordlite.exe status
   dist\nordlite.exe disconnect
   ```
   (Press `Ctrl+C` while `connect` is running to tear down the tunnel cleanly.)

## Commands

| Command | Description |
| :--- | :--- |
| `nordlite login` | Default OAuth login flow (opens browser, paste callback URL or `exchange_token`) |
| `nordlite login --token <TOKEN>` | Login directly with a NordVPN Access Token |
| `nordlite logout` | Remove saved token and private key from Windows Credential Manager |
| `nordlite dedicated` | List Dedicated IP server(s) attached to your account |
| `nordlite connect [country]` | Connect to the recommended WireGuard server (optional country code/name) |
| `nordlite connect --dedicated` | Connect in Dedicated IP mode |
| `nordlite connect --server-id <ID>` | Connect to a specific NordVPN server ID |
| `nordlite disconnect` | Stop an active `nordlite` adapter |
| `nordlite status` | Show tunnel status, handshake state, and TX/RX bytes |

## Notes

- **Dedicated IP**: Over NordLynx/WireGuard, NordVPN allows **1 simultaneous connection** per Dedicated IP.
- **WireGuardNT DLL**: Official prebuilt `wireguard.dll` (amd64) and `wireguard.h` from WireGuard LLC (`wireguard-nt-0.10.1.zip`) are included in `deps/wireguard-nt/` alongside `LICENSE.txt`.
- **Security**: Your API token and `nordlynx_private_key` are stored in **Windows Credential Manager**, never written in plaintext to disk.
