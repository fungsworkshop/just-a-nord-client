//! Dynamic WireGuardNT (`wireguard.dll`) loader and tunnel lifecycle manager for Windows.

use crate::crypto::base64_decode_key32;
use crate::nord_api::ServerInfo;

pub const ADAPTER_NAME: &str = "nordlite";
pub const CLIENT_IPV4: &str = "10.5.0.2";
pub const NORD_DNS_1: &str = "103.86.96.100";
pub const NORD_DNS_2: &str = "103.86.99.100";
pub const WIREGUARD_PORT: u16 = 51820;

#[cfg(windows)]
mod win {
    use super::*;
    use core::ffi::c_void;
    use core::ptr::{null, null_mut};
    use std::net::Ipv4Addr;
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};
    use windows_sys::Win32::Foundation::{FreeLibrary, GetLastError, HMODULE};
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestRoute, MIB_IPFORWARDROW};
    use windows_sys::Win32::Networking::WinSock::{AF_INET, IN_ADDR, SOCKADDR_IN, SOCKADDR_INET};
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    const WIREGUARD_KEY_LENGTH: usize = 32;
    const WIREGUARD_ADAPTER_STATE_DOWN: u32 = 0;
    const WIREGUARD_ADAPTER_STATE_UP: u32 = 1;

    const WIREGUARD_INTERFACE_HAS_PRIVATE_KEY: u32 = 1 << 1;
    const WIREGUARD_INTERFACE_REPLACE_PEERS: u32 = 1 << 3;

    const WIREGUARD_PEER_HAS_PUBLIC_KEY: u32 = 1 << 0;
    const WIREGUARD_PEER_HAS_PERSISTENT_KEEPALIVE: u32 = 1 << 2;
    const WIREGUARD_PEER_HAS_ENDPOINT: u32 = 1 << 3;
    const WIREGUARD_PEER_REPLACE_ALLOWED_IPS: u32 = 1 << 5;

    static STOP_FLAG: AtomicBool = AtomicBool::new(false);

    unsafe extern "system" fn ctrl_handler(_ctrl_type: u32) -> i32 {
        STOP_FLAG.store(true, Ordering::SeqCst);
        1
    }

    #[repr(C, align(8))]
    #[derive(Clone, Copy)]
    struct WireGuardAllowedIp {
        address: [u8; 16],
        address_family: u16,
        cidr: u8,
    }

    #[repr(C, align(8))]
    struct WireGuardPeer {
        flags: u32,
        reserved: u32,
        public_key: [u8; WIREGUARD_KEY_LENGTH],
        preshared_key: [u8; WIREGUARD_KEY_LENGTH],
        persistent_keepalive: u16,
        endpoint: SOCKADDR_INET,
        tx_bytes: u64,
        rx_bytes: u64,
        last_handshake: u64,
        allowed_ips_count: u32,
    }

    #[repr(C, align(8))]
    struct WireGuardInterface {
        flags: u32,
        listen_port: u16,
        private_key: [u8; WIREGUARD_KEY_LENGTH],
        public_key: [u8; WIREGUARD_KEY_LENGTH],
        peers_count: u32,
    }

    #[repr(C, align(8))]
    struct SinglePeerConfig {
        iface: WireGuardInterface,
        peer: WireGuardPeer,
        allowed_ip: WireGuardAllowedIp,
    }

    type AdapterHandle = *mut c_void;
    type CreateAdapterFn =
        unsafe extern "system" fn(*const u16, *const u16, *const c_void) -> AdapterHandle;
    type OpenAdapterFn = unsafe extern "system" fn(*const u16) -> AdapterHandle;
    type CloseAdapterFn = unsafe extern "system" fn(AdapterHandle);
    type SetAdapterStateFn = unsafe extern "system" fn(AdapterHandle, u32) -> i32;
    type SetConfigFn =
        unsafe extern "system" fn(AdapterHandle, *const WireGuardInterface, u32) -> i32;
    type GetConfigFn =
        unsafe extern "system" fn(AdapterHandle, *mut WireGuardInterface, *mut u32) -> i32;
    type GetDriverVersionFn = unsafe extern "system" fn() -> u32;

    struct WgDll {
        module: HMODULE,
        create_adapter: CreateAdapterFn,
        open_adapter: OpenAdapterFn,
        close_adapter: CloseAdapterFn,
        set_adapter_state: SetAdapterStateFn,
        set_config: SetConfigFn,
        get_config: GetConfigFn,
        get_driver_version: GetDriverVersionFn,
    }

    impl WgDll {
        fn load() -> Result<Self, String> {
            let dll_name = wide("wireguard.dll");
            let module = unsafe { LoadLibraryW(dll_name.as_ptr()) };
            if module.is_null() {
                return Err(
                    "Failed to load wireguard.dll. Place wireguard.dll next to nordlite.exe."
                        .to_string(),
                );
            }

            unsafe {
                let get_sym = |name: &[u8]| -> Result<*const c_void, String> {
                    let p = GetProcAddress(module, name.as_ptr());
                    match p {
                        Some(f) => Ok(f as *const c_void),
                        None => {
                            FreeLibrary(module);
                            Err(format!(
                                "Missing export in wireguard.dll: {}",
                                String::from_utf8_lossy(name)
                            ))
                        }
                    }
                };

                Ok(Self {
                    module,
                    create_adapter: core::mem::transmute(get_sym(b"WireGuardCreateAdapter\0")?),
                    open_adapter: core::mem::transmute(get_sym(b"WireGuardOpenAdapter\0")?),
                    close_adapter: core::mem::transmute(get_sym(b"WireGuardCloseAdapter\0")?),
                    set_adapter_state: core::mem::transmute(get_sym(
                        b"WireGuardSetAdapterState\0",
                    )?),
                    set_config: core::mem::transmute(get_sym(b"WireGuardSetConfiguration\0")?),
                    get_config: core::mem::transmute(get_sym(b"WireGuardGetConfiguration\0")?),
                    get_driver_version: core::mem::transmute(get_sym(
                        b"WireGuardGetRunningDriverVersion\0",
                    )?),
                })
            }
        }
    }

    impl Drop for WgDll {
        fn drop(&mut self) {
            unsafe {
                FreeLibrary(self.module);
            }
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(core::iter::once(0)).collect()
    }

    fn run_netsh(args: &[&str]) -> Result<(), String> {
        let out = Command::new("netsh")
            .args(args)
            .output()
            .map_err(|e| format!("failed to run netsh: {e}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            return Err(format!("netsh {:?} failed: {} {}", args, stdout.trim(), stderr.trim()));
        }
        Ok(())
    }

    fn run_route(args: &[&str]) -> Result<(), String> {
        let out = Command::new("route")
            .args(args)
            .output()
            .map_err(|e| format!("failed to run route: {e}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            return Err(format!("route {:?} failed: {} {}", args, stdout.trim(), stderr.trim()));
        }
        Ok(())
    }

    fn get_original_route(dest: Ipv4Addr) -> Option<(Ipv4Addr, u32)> {
        let dest_u32 = u32::from_ne_bytes(dest.octets());
        let mut row: MIB_IPFORWARDROW = unsafe { core::mem::zeroed() };
        let res = unsafe { GetBestRoute(dest_u32, 0, &mut row) };
        if res == 0 {
            let gw = Ipv4Addr::from(row.dwForwardNextHop.to_ne_bytes());
            if gw != Ipv4Addr::UNSPECIFIED {
                return Some((gw, row.dwForwardIfIndex));
            }
        }
        None
    }

    fn read_peer_stats(dll: &WgDll, adapter: AdapterHandle) -> Option<(u64, u64, u64)> {
        let mut buf = vec![0u8; 4096];
        let mut size = buf.len() as u32;
        let ok = unsafe {
            (dll.get_config)(
                adapter,
                buf.as_mut_ptr() as *mut WireGuardInterface,
                &mut size,
            )
        };
        if ok != 0 && size as usize >= core::mem::size_of::<SinglePeerConfig>() {
            let cfg = unsafe { &*(buf.as_ptr() as *const SinglePeerConfig) };
            Some((cfg.peer.tx_bytes, cfg.peer.rx_bytes, cfg.peer.last_handshake))
        } else {
            None
        }
    }

    pub fn connect_with_signal(
        private_key_b64: &str,
        server: &ServerInfo,
        killswitch: bool,
        stop_flag: &AtomicBool,
    ) -> Result<(), String> {
        let priv_key = base64_decode_key32(private_key_b64)?;
        let pub_key = base64_decode_key32(&server.public_key)?;
        let server_ip: Ipv4Addr = server
            .station
            .parse()
            .map_err(|_| format!("invalid server IPv4 address: {}", server.station))?;

        let dll = WgDll::load()?;
        let name_w = wide(ADAPTER_NAME);
        let tunnel_w = wide("WireGuard");

        // Ensure no stale kill-switch rules remain from a previous crash.
        crate::firewall::disable_killswitch();

        let orig_route = get_original_route(server_ip);

        let adapter = unsafe { (dll.create_adapter)(name_w.as_ptr(), tunnel_w.as_ptr(), null()) };
        if adapter.is_null() {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "WireGuardCreateAdapter failed (error {err}). Are you running as Administrator?"
            ));
        }

        let octets = server_ip.octets();
        let mut endpoint: SOCKADDR_INET = unsafe { core::mem::zeroed() };
        endpoint.Ipv4 = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: WIREGUARD_PORT.to_be(),
            sin_addr: IN_ADDR {
                S_un: unsafe { core::mem::transmute(octets) },
            },
            sin_zero: [0; 8],
        };

        let cfg = SinglePeerConfig {
            iface: WireGuardInterface {
                flags: WIREGUARD_INTERFACE_HAS_PRIVATE_KEY | WIREGUARD_INTERFACE_REPLACE_PEERS,
                listen_port: 0,
                private_key: priv_key,
                public_key: [0u8; WIREGUARD_KEY_LENGTH],
                peers_count: 1,
            },
            peer: WireGuardPeer {
                flags: WIREGUARD_PEER_HAS_PUBLIC_KEY
                    | WIREGUARD_PEER_HAS_ENDPOINT
                    | WIREGUARD_PEER_HAS_PERSISTENT_KEEPALIVE
                    | WIREGUARD_PEER_REPLACE_ALLOWED_IPS,
                reserved: 0,
                public_key: pub_key,
                preshared_key: [0u8; WIREGUARD_KEY_LENGTH],
                persistent_keepalive: 25,
                endpoint,
                tx_bytes: 0,
                rx_bytes: 0,
                last_handshake: 0,
                allowed_ips_count: 1,
            },
            allowed_ip: WireGuardAllowedIp {
                address: [0u8; 16],
                address_family: AF_INET,
                cidr: 0,
            },
        };

        let cfg_bytes = core::mem::size_of::<SinglePeerConfig>() as u32;
        let ok = unsafe { (dll.set_config)(adapter, &cfg.iface, cfg_bytes) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            unsafe { (dll.close_adapter)(adapter) };
            return Err(format!("WireGuardSetConfiguration failed (error {err})"));
        }

        let ok = unsafe { (dll.set_adapter_state)(adapter, WIREGUARD_ADAPTER_STATE_UP) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            unsafe { (dll.close_adapter)(adapter) };
            return Err(format!("WireGuardSetAdapterState(UP) failed (error {err})"));
        }

        let ver = unsafe { (dll.get_driver_version)() };
        println!(
            "WireGuardNT driver v{}.{} active.",
            (ver >> 16) & 0xffff,
            ver & 0xffff
        );

        let addr_arg = format!("name={ADAPTER_NAME}");
        let iface_arg = format!("interface={ADAPTER_NAME}");
        if let Err(e) = run_netsh(&[
            "interface",
            "ipv4",
            "set",
            "address",
            &addr_arg,
            "static",
            CLIENT_IPV4,
            "255.255.255.255",
        ]) {
            unsafe {
                (dll.set_adapter_state)(adapter, WIREGUARD_ADAPTER_STATE_DOWN);
                (dll.close_adapter)(adapter);
            }
            return Err(e);
        }

        if let Err(e) = run_netsh(&[
            "interface",
            "ipv4",
            "set",
            "dnsservers",
            &addr_arg,
            "static",
            NORD_DNS_1,
            "primary",
            "validate=no",
        ]) {
            eprintln!("Warning: DNS 1 setup failed: {e}");
        }
        if let Err(e) = run_netsh(&[
            "interface",
            "ipv4",
            "add",
            "dnsservers",
            &addr_arg,
            NORD_DNS_2,
            "index=2",
            "validate=no",
        ]) {
            eprintln!("Warning: DNS 2 setup failed: {e}");
        }

        let server_str = server_ip.to_string();
        if let Some((gw, if_idx)) = orig_route {
            let gw_str = gw.to_string();
            let if_str = if_idx.to_string();
            if let Err(e) = run_route(&[
                "add",
                &server_str,
                "mask",
                "255.255.255.255",
                &gw_str,
                "IF",
                &if_str,
            ]) {
                eprintln!("Warning: endpoint bypass route failed: {e}");
            }
        }

        let r1 = run_netsh(&[
            "interface",
            "ipv4",
            "add",
            "route",
            "0.0.0.0/1",
            &iface_arg,
            "nexthop=0.0.0.0",
            "metric=1",
            "store=active",
        ]);
        let r2 = run_netsh(&[
            "interface",
            "ipv4",
            "add",
            "route",
            "128.0.0.0/1",
            &iface_arg,
            "nexthop=0.0.0.0",
            "metric=1",
            "store=active",
        ]);
        if let Err(e) = r1.and(r2) {
            let _ = run_netsh(&["interface", "ipv4", "delete", "route", "0.0.0.0/1", &iface_arg, "store=active"]);
            let _ = run_netsh(&["interface", "ipv4", "delete", "route", "128.0.0.0/1", &iface_arg, "store=active"]);
            if orig_route.is_some() {
                let _ = run_route(&["delete", &server_str]);
            }
            unsafe {
                (dll.set_adapter_state)(adapter, WIREGUARD_ADAPTER_STATE_DOWN);
                (dll.close_adapter)(adapter);
            }
            return Err(format!("Failed to install VPN routes: {e}"));
        }

        let _ = run_netsh(&["interface", "ipv4", "set", "interface", &iface_arg, "metric=1"]);

        if killswitch {
            if let Err(e) =
                crate::firewall::enable_killswitch(&server_str, WIREGUARD_PORT, ADAPTER_NAME)
            {
                eprintln!("Warning: Kill Switch failed to enable: {e}");
            }
        }

        println!(
            "Routes active via '{ADAPTER_NAME}' (server {}:{}). Checking handshake...",
            server.station, WIREGUARD_PORT
        );

        let mut established = false;
        for _ in 0..20 {
            if stop_flag.load(Ordering::SeqCst) {
                break;
            }
            if let Some((tx, rx, hs)) = read_peer_stats(&dll, adapter) {
                if hs > 0 {
                    println!("Handshake established! (tx={tx} B, rx={rx} B)");
                    established = true;
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        if !established && !stop_flag.load(Ordering::SeqCst) {
            if let Some((tx, rx, _)) = read_peer_stats(&dll, adapter) {
                eprintln!(
                    "Warning: handshake still pending after 5s (tx={tx} B, rx={rx} B)."
                );
            }
        }

        println!(
            "Connected to {} ({}:{}). Press Ctrl+C to disconnect.",
            server.hostname, server.station, WIREGUARD_PORT
        );

        while !stop_flag.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(250));
        }

        println!("\nDisconnecting...");
        if killswitch {
            crate::firewall::disable_killswitch();
        }
        let _ = run_netsh(&["interface", "ipv4", "delete", "route", "0.0.0.0/1", &iface_arg, "store=active"]);
        let _ = run_netsh(&["interface", "ipv4", "delete", "route", "128.0.0.0/1", &iface_arg, "store=active"]);
        if orig_route.is_some() {
            let _ = run_route(&["delete", &server_str]);
        }

        unsafe {
            (dll.set_adapter_state)(adapter, WIREGUARD_ADAPTER_STATE_DOWN);
            (dll.close_adapter)(adapter);
        }
        println!("Disconnected.");
        Ok(())
    }

    pub fn connect_and_wait(
        private_key_b64: &str,
        server: &ServerInfo,
        killswitch: bool,
    ) -> Result<(), String> {
        STOP_FLAG.store(false, Ordering::SeqCst);
        unsafe {
            SetConsoleCtrlHandler(Some(ctrl_handler), 1);
        }
        connect_with_signal(private_key_b64, server, killswitch, &STOP_FLAG)
    }

    pub fn disconnect_existing() -> Result<(), String> {
        crate::firewall::disable_killswitch();
        let dll = WgDll::load()?;
        let name_w = wide(ADAPTER_NAME);
        let adapter = unsafe { (dll.open_adapter)(name_w.as_ptr()) };
        if adapter.is_null() {
            println!("No active '{ADAPTER_NAME}' adapter found.");
            return Ok(());
        }
        let iface_arg = format!("interface={ADAPTER_NAME}");
        let _ = run_netsh(&["interface", "ipv4", "delete", "route", "0.0.0.0/1", &iface_arg, "store=active"]);
        let _ = run_netsh(&["interface", "ipv4", "delete", "route", "128.0.0.0/1", &iface_arg, "store=active"]);
        unsafe {
            (dll.set_adapter_state)(adapter, WIREGUARD_ADAPTER_STATE_DOWN);
            (dll.close_adapter)(adapter);
        }
        println!("Adapter '{ADAPTER_NAME}' stopped.");
        Ok(())
    }

    pub fn show_status() -> Result<(), String> {
        let dll = WgDll::load()?;
        let name_w = wide(ADAPTER_NAME);
        let adapter = unsafe { (dll.open_adapter)(name_w.as_ptr()) };
        if adapter.is_null() {
            println!("Status: disconnected");
            return Ok(());
        }

        if let Some((tx, rx, hs)) = read_peer_stats(&dll, adapter) {
            println!("Status: connected ({ADAPTER_NAME})");
            println!("  TX bytes: {tx}");
            println!("  RX bytes: {rx}");
            println!(
                "  Last handshake: {}",
                if hs > 0 { "established" } else { "pending" }
            );
        } else {
            println!("Status: adapter active (no peer stats available)");
        }

        unsafe {
            let _ = null_mut::<c_void>();
            (dll.close_adapter)(adapter);
        }
        Ok(())
    }
}

#[cfg(windows)]
pub use win::{connect_and_wait, connect_with_signal, disconnect_existing, show_status};

#[cfg(not(windows))]
pub fn connect_and_wait(
    _private_key_b64: &str,
    _server: &ServerInfo,
    _killswitch: bool,
) -> Result<(), String> {
    Err("WireGuardNT is only available on Windows".to_string())
}

#[cfg(not(windows))]
pub fn connect_with_signal(
    _private_key_b64: &str,
    _server: &ServerInfo,
    _killswitch: bool,
    _stop_flag: &std::sync::atomic::AtomicBool,
) -> Result<(), String> {
    Err("WireGuardNT is only available on Windows".to_string())
}

#[cfg(not(windows))]
pub fn disconnect_existing() -> Result<(), String> {
    Err("WireGuardNT is only available on Windows".to_string())
}

#[cfg(not(windows))]
pub fn show_status() -> Result<(), String> {
    Err("WireGuardNT is only available on Windows".to_string())
}
