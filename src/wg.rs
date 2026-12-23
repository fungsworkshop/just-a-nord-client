//! Dynamic WireGuardNT (`wireguard.dll`) loader + native IpHelper RAII tunnel engine.

use crate::crypto::base64_decode_key32;
use crate::firewall::WfpKillSwitch;
use crate::nord_api::ServerInfo;
use core::ffi::c_void;
use core::mem::{size_of, transmute, zeroed};
use core::ptr::null;
use core::sync::atomic::{AtomicBool, Ordering};
use std::net::Ipv4Addr;
use std::time::Duration;
use windows_sys::core::GUID;
use std::sync::Mutex;
use windows_sys::Win32::Foundation::{
    FreeLibrary, GetLastError, ERROR_INVALID_DATA, ERROR_MORE_DATA, ERROR_OBJECT_ALREADY_EXISTS,
    HMODULE,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToGuid, CreateIpForwardEntry2,
    CreateUnicastIpAddressEntry, DeleteIpForwardEntry2, GetBestRoute, GetIfEntry2,
    GetIpInterfaceEntry, MIB_IF_ROW2,
    InitializeIpForwardEntry, InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry,
    SetInterfaceDnsSettings, SetIpInterfaceEntry, DNS_INTERFACE_SETTINGS,
    DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_NAMESERVER, MIB_IPFORWARDROW, MIB_IPFORWARD_ROW2,
    MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{AF_INET, IN_ADDR, SOCKADDR_IN, SOCKADDR_INET};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

pub const ADAPTER_NAME: &str = "nordlite";
pub const CLIENT_IPV4: Ipv4Addr = Ipv4Addr::new(10, 5, 0, 2);
pub const NORD_DNS: &str = "103.86.96.100,103.86.99.100";
pub const WIREGUARD_PORT: u16 = 51820;

const WIREGUARD_KEY_LENGTH: usize = 32;
const WIREGUARD_ADAPTER_STATE_DOWN: u32 = 0;
const WIREGUARD_ADAPTER_STATE_UP: u32 = 1;

const WIREGUARD_INTERFACE_HAS_PRIVATE_KEY: u32 = 1 << 1;
const WIREGUARD_INTERFACE_REPLACE_PEERS: u32 = 1 << 3;

const WIREGUARD_PEER_HAS_PUBLIC_KEY: u32 = 1 << 0;
const WIREGUARD_PEER_HAS_PERSISTENT_KEEPALIVE: u32 = 1 << 2;
const WIREGUARD_PEER_HAS_ENDPOINT: u32 = 1 << 3;
const WIREGUARD_PEER_REPLACE_ALLOWED_IPS: u32 = 1 << 5;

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
type CloseAdapterFn = unsafe extern "system" fn(AdapterHandle);
type GetAdapterLuidFn = unsafe extern "system" fn(AdapterHandle, *mut NET_LUID_LH);
type SetAdapterStateFn = unsafe extern "system" fn(AdapterHandle, u32) -> i32;
type LoggerCallbackFn = unsafe extern "system" fn(u32, u64, *const u16);
type SetLoggerFn = unsafe extern "system" fn(Option<LoggerCallbackFn>);
type SetAdapterLoggingFn = unsafe extern "system" fn(AdapterHandle, u32) -> i32;
type SetConfigFn =
    unsafe extern "system" fn(AdapterHandle, *const WireGuardInterface, u32) -> i32;
type GetConfigFn =
    unsafe extern "system" fn(AdapterHandle, *mut WireGuardInterface, *mut u32) -> i32;

struct WgDll {
    module: HMODULE,
    create_adapter: CreateAdapterFn,
    close_adapter: CloseAdapterFn,
    get_adapter_luid: GetAdapterLuidFn,
    set_adapter_state: SetAdapterStateFn,
    set_config: SetConfigFn,
    get_config: GetConfigFn,
    set_logger: SetLoggerFn,
    set_adapter_logging: SetAdapterLoggingFn,
}

// ---- WireGuardNT driver log capture (the only way to see why a handshake stalls) ----

const DRIVER_LOG_MAX_LINES: usize = 200;
const DRIVER_LOG_FILE_MAX_BYTES: u64 = 256 * 1024;

static DRIVER_LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());

unsafe extern "system" fn wg_log_callback(level: u32, _timestamp: u64, message: *const u16) {
    if message.is_null() {
        return;
    }
    let mut len = 0usize;
    while len < 1024 && *message.add(len) != 0 {
        len += 1;
    }
    let text = String::from_utf16_lossy(core::slice::from_raw_parts(message, len));
    let tag = match level {
        0 => "info",
        1 => "warn",
        _ => "err",
    };
    driver_log_line(tag, &text);
}

/// Record one diagnostic line (driver message or app-side note) in the ring buffer + log file.
fn driver_log_line(tag: &str, text: &str) {
    let line = format!("[{tag}] {text}");
    if let Ok(mut log) = DRIVER_LOG.lock() {
        if log.len() >= DRIVER_LOG_MAX_LINES {
            log.remove(0);
        }
        log.push(line.clone());
    }
    append_driver_log_file(&line);
}

/// Every place the diagnostic log is written to. The elevated process may run under a
/// different profile than the one the user browses, so also write next to the exe.
fn driver_log_targets() -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    if let Ok(base) = std::env::var("LOCALAPPDATA") {
        out.push(
            std::path::Path::new(&base)
                .join("nordlite")
                .join("driver.log"),
        );
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            out.push(dir.join("nordlite-driver.log"));
        }
    }
    out
}

/// Path that was actually written to last (for showing in errors/UI).
pub fn driver_log_path() -> Option<std::path::PathBuf> {
    driver_log_targets().into_iter().next()
}

fn append_driver_log_file(line: &str) {
    for path in driver_log_targets() {
        if let Some(dir) = path.parent() {
            if std::fs::create_dir_all(dir).is_err() {
                continue;
            }
        }
        if let Ok(meta) = std::fs::metadata(&path) {
            if meta.len() > DRIVER_LOG_FILE_MAX_BYTES {
                let _ = std::fs::write(&path, b"");
            }
        }
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            use std::io::Write;
            let _ = writeln!(file, "{line}");
        }
    }
}

/// Record an app-side note in the same log the driver writes to.
pub fn log_app_note(text: &str) {
    driver_log_line("app", text);
}

/// Most recent WireGuardNT driver message, for surfacing a stalled handshake.
pub fn last_driver_log() -> Option<String> {
    DRIVER_LOG.lock().ok()?.last().cloned()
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
                match GetProcAddress(module, name.as_ptr()) {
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
                create_adapter: transmute(get_sym(b"WireGuardCreateAdapter\0")?),
                close_adapter: transmute(get_sym(b"WireGuardCloseAdapter\0")?),
                get_adapter_luid: transmute(get_sym(b"WireGuardGetAdapterLUID\0")?),
                set_adapter_state: transmute(get_sym(b"WireGuardSetAdapterState\0")?),
                set_config: transmute(get_sym(b"WireGuardSetConfiguration\0")?),
                get_config: transmute(get_sym(b"WireGuardGetConfiguration\0")?),
                set_logger: transmute(get_sym(b"WireGuardSetLogger\0")?),
                set_adapter_logging: transmute(get_sym(b"WireGuardSetAdapterLogging\0")?),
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

pub struct TunnelStats {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub handshake_ok: bool,
    pub allowed_ips_count: u32,
}

pub struct ActiveTunnel {
    dll: WgDll,
    adapter: AdapterHandle,
    server: ServerInfo,
    routes: Vec<MIB_IPFORWARD_ROW2>,
    killswitch: Option<WfpKillSwitch>,
}

// AdapterHandle and WgDll are owned exclusively by ActiveTunnel and freed on Drop.
unsafe impl Send for ActiveTunnel {}

impl Drop for ActiveTunnel {
    fn drop(&mut self) {
        // 1. Remove dynamic WFP Kill Switch filters first so connectivity resumes cleanly.
        self.killswitch = None;
        // 2. Delete all routes we installed.
        for row in self.routes.drain(..) {
            unsafe {
                DeleteIpForwardEntry2(&row);
            }
        }
        // 3. Tear down the WireGuardNT adapter.
        if !self.adapter.is_null() {
            unsafe {
                (self.dll.set_adapter_state)(self.adapter, WIREGUARD_ADAPTER_STATE_DOWN);
                (self.dll.close_adapter)(self.adapter);
            }
            self.adapter = core::ptr::null_mut();
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

fn make_sockaddr_v4(ip: Ipv4Addr, port: u16) -> SOCKADDR_INET {
    let mut sa: SOCKADDR_INET = unsafe { zeroed() };
    sa.Ipv4 = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: port.to_be(),
        sin_addr: IN_ADDR {
            S_un: unsafe { transmute(ip.octets()) },
        },
        sin_zero: [0; 8],
    };
    sa
}

fn get_best_route_v4(dest: Ipv4Addr) -> Result<(NET_LUID_LH, SOCKADDR_INET), String> {
    let dest_u32 = u32::from_ne_bytes(dest.octets());
    let mut row: MIB_IPFORWARDROW = unsafe { zeroed() };
    let status = unsafe { GetBestRoute(dest_u32, 0, &mut row) };
    if status != 0 {
        return Err(format!("GetBestRoute({dest}) failed (error {status})"));
    }
    let mut phys_luid: NET_LUID_LH = unsafe { zeroed() };
    let status = unsafe { ConvertInterfaceIndexToLuid(row.dwForwardIfIndex, &mut phys_luid) };
    if status != 0 {
        return Err(format!(
            "ConvertInterfaceIndexToLuid({}) failed (error {status})",
            row.dwForwardIfIndex
        ));
    }
    let next_hop = make_sockaddr_v4(Ipv4Addr::from(row.dwForwardNextHop.to_ne_bytes()), 0);
    Ok((phys_luid, next_hop))
}

fn add_route_v4(
    luid: NET_LUID_LH,
    prefix: Ipv4Addr,
    prefix_len: u8,
    next_hop: SOCKADDR_INET,
    metric: u32,
) -> Result<Option<MIB_IPFORWARD_ROW2>, String> {
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { zeroed() };
    unsafe {
        InitializeIpForwardEntry(&mut row);
    }
    row.InterfaceLuid = luid;
    row.DestinationPrefix.Prefix = make_sockaddr_v4(prefix, 0);
    row.DestinationPrefix.PrefixLength = prefix_len;
    row.NextHop = next_hop;
    row.Metric = metric;

    let status = unsafe { CreateIpForwardEntry2(&row) };
    if status == 0 {
        return Ok(Some(row));
    }
    if status == ERROR_OBJECT_ALREADY_EXISTS {
        // A stale entry from a previous run or session may still hold this prefix with a
        // wrong next hop / interface (e.g. the bypass route pointing back into the tunnel,
        // which turns every handshake packet into a loop). Replace it instead of trusting it.
        let _ = unsafe { DeleteIpForwardEntry2(&row) };
        let retry = unsafe { CreateIpForwardEntry2(&row) };
        if retry == 0 {
            return Ok(Some(row));
        }
        return Err(format!(
            "CreateIpForwardEntry2({prefix}/{prefix_len}) still conflicts after replace (error {retry}); \
             another adapter owns this prefix or a stale route is stuck"
        ));
    }
    Err(format!(
        "CreateIpForwardEntry2({prefix}/{prefix_len}) failed (error {status})"
    ))
}

/// NDIS interface counters for the tunnel adapter (reveals whether packets handed to the
/// driver are dropped there: OutErrors/OutDiscards climb, OutOctets stays flat).
fn log_ndis_stats(tag: &str, luid: NET_LUID_LH) {
    let mut row: MIB_IF_ROW2 = unsafe { zeroed() };
    row.InterfaceLuid = luid;
    if unsafe { GetIfEntry2(&mut row) } == 0 {
        driver_log_line(
            "app",
            &format!(
                "{tag}: oper={} media={} out_octets={} out_ucast={} out_discards={} out_errors={} in_octets={} in_ucast={}",
                row.OperStatus, row.MediaConnectState, row.OutOctets, row.OutUcastPkts,
                row.OutDiscards, row.OutErrors, row.InOctets, row.InUcastPkts
            ),
        );
    } else {
        driver_log_line("app", &format!("{tag}: GetIfEntry2 failed ({})", unsafe { GetLastError() }));
    }
}

/// WireGuardNT only initiates a handshake when there is outbound traffic for the peer.
/// Send a throwaway datagram through the tunnel so the initiator fires immediately instead
/// of waiting for the 25 s persistent-keepalive timer.
fn trigger_handshake() {
    if let Ok(sock) = std::net::UdpSocket::bind(("0.0.0.0", 0)) {
        let _ = sock.set_write_timeout(Some(Duration::from_millis(200)));
        for _ in 0..3 {
            let _ = sock.send_to(&[0u8; 8], ("1.1.1.1", 53));
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl ActiveTunnel {
    pub fn connect(
        private_key_b64: &str,
        server: ServerInfo,
        killswitch: bool,
        cancel: &AtomicBool,
    ) -> Result<Self, String> {
        let priv_key = base64_decode_key32(private_key_b64)?;
        let pub_key = base64_decode_key32(&server.public_key)?;
        let server_ip: Ipv4Addr = server
            .station
            .parse()
            .map_err(|_| format!("Invalid server IPv4 address: {}", server.station))?;

        let dll = WgDll::load()?;
        // Hook the driver logger before creating the adapter so driver messages
        // (handshake sent / no response / invalid peer, etc.) are captured from line one.
        unsafe {
            (dll.set_logger)(Some(wg_log_callback));
        }
        driver_log_line(
            "app",
            &format!(
                "logger attached, nordlite {} -> {} ({}) port {}",
                env!("CARGO_PKG_VERSION"),
                server.hostname,
                server_ip,
                WIREGUARD_PORT
            ),
        );
        // Capture physical default route BEFORE touching adapter or routes.
        let (orig_luid, orig_nh) = get_best_route_v4(server_ip)?;

        let name_w = wide(ADAPTER_NAME);
        let tunnel_w = wide("WireGuard");
        let adapter = unsafe { (dll.create_adapter)(name_w.as_ptr(), tunnel_w.as_ptr(), null()) };
        if adapter.is_null() {
            return Err(format!(
                "WireGuardCreateAdapter failed (error {}). Run as Administrator.",
                unsafe { GetLastError() }
            ));
        }

        // Wrap immediately so any early error or cancellation tears down cleanly via Drop.
        let mut tunnel = Self {
            dll,
            adapter,
            server,
            routes: Vec::with_capacity(3),
            killswitch: None,
        };

        // Turn on driver logging for this adapter (WIREGUARD_ADAPTER_LOG_ON = 1).
        unsafe {
            (tunnel.dll.set_adapter_logging)(tunnel.adapter, 1);
        }

        let mut luid: NET_LUID_LH = unsafe { zeroed() };
        unsafe {
            (tunnel.dll.get_adapter_luid)(tunnel.adapter, &mut luid);
        }

        // 1. Assign tunnel IPv4 address 10.5.0.2/32.
        let mut addr_row: MIB_UNICASTIPADDRESS_ROW = unsafe { zeroed() };
        unsafe {
            InitializeUnicastIpAddressEntry(&mut addr_row);
        }
        addr_row.InterfaceLuid = luid;
        addr_row.Address = make_sockaddr_v4(CLIENT_IPV4, 0);
        addr_row.OnLinkPrefixLength = 32;
        addr_row.DadState = 4; // IpDadStatePreferred
        let status = unsafe { CreateUnicastIpAddressEntry(&addr_row) };
        if status != 0 && status != ERROR_OBJECT_ALREADY_EXISTS {
            return Err(format!("CreateUnicastIpAddressEntry failed (error {status})"));
        }

        // 2. Set IPv4 interface metric=1 and MTU=1420 (retry briefly while NDIS binds).
        let mut iface_row: MIB_IPINTERFACE_ROW = unsafe { zeroed() };
        unsafe {
            InitializeIpInterfaceEntry(&mut iface_row);
        }
        iface_row.Family = AF_INET;
        iface_row.InterfaceLuid = luid;
        let mut got_iface = false;
        for _ in 0..10 {
            if unsafe { GetIpInterfaceEntry(&mut iface_row) } == 0 {
                got_iface = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if got_iface {
            iface_row.SitePrefixLength = 0; // Required for IPv4 SetIpInterfaceEntry.
            iface_row.UseAutomaticMetric = 0;
            iface_row.Metric = 1;
            iface_row.NlMtu = 1420;
            let st = unsafe { SetIpInterfaceEntry(&mut iface_row) };
            driver_log_line(
                "app",
                &format!(
                    "interface metric=1 mtu=1420 -> SetIpInterfaceEntry status={st}, mtu now={}",
                    iface_row.NlMtu
                ),
            );
        } else {
            driver_log_line("app", "GetIpInterfaceEntry failed for tunnel adapter");
        }

        // 3. Configure NordVPN DNS servers natively on the adapter GUID.
        let mut guid: GUID = unsafe { zeroed() };
        if unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) } == 0 {
            let mut dns_w = wide(NORD_DNS);
            let mut dns_settings: DNS_INTERFACE_SETTINGS = unsafe { zeroed() };
            dns_settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
            dns_settings.Flags = DNS_SETTING_NAMESERVER as u64;
            dns_settings.NameServer = dns_w.as_mut_ptr();
            let st = unsafe { SetInterfaceDnsSettings(guid, &dns_settings) };
            driver_log_line("app", &format!("SetInterfaceDnsSettings status={st}"));
        } else {
            driver_log_line("app", "ConvertInterfaceLuidToGuid failed for tunnel adapter");
        }

        // 4. Configure WireGuard interface & peer.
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
                endpoint: make_sockaddr_v4(server_ip, WIREGUARD_PORT),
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

        let ok = unsafe {
            (tunnel.dll.set_config)(tunnel.adapter, &cfg.iface, size_of::<SinglePeerConfig>() as u32)
        };
        if ok == 0 {
            return Err(format!(
                "WireGuardSetConfiguration failed (error {})",
                unsafe { GetLastError() }
            ));
        }

        let ok = unsafe { (tunnel.dll.set_adapter_state)(tunnel.adapter, WIREGUARD_ADAPTER_STATE_UP) };
        if ok == 0 {
            return Err(format!(
                "WireGuardSetAdapterState(UP) failed (error {})",
                unsafe { GetLastError() }
            ));
        }

        // 5. Install endpoint bypass route + split default routes (0.0.0.0/1 & 128.0.0.0/1).
        if let Some(row) = add_route_v4(orig_luid, server_ip, 32, orig_nh, 0)? {
            tunnel.routes.push(row);
        }
        let zero_nh = make_sockaddr_v4(Ipv4Addr::UNSPECIFIED, 0);
        if let Some(row) = add_route_v4(luid, Ipv4Addr::new(0, 0, 0, 0), 1, zero_nh, 0)? {
            tunnel.routes.push(row);
        }
        if let Some(row) = add_route_v4(luid, Ipv4Addr::new(128, 0, 0, 0), 1, zero_nh, 0)? {
            tunnel.routes.push(row);
        }

        let orig_luid_v = unsafe { orig_luid.Value };
        let tunnel_luid_v = unsafe { luid.Value };
        driver_log_line(
            "app",
            &format!(
                "routes installed: bypass /32 server={} on physical luid={}, split defaults on tunnel luid={}, killswitch={}",
                server_ip, orig_luid_v, tunnel_luid_v, killswitch
            ),
        );

        // Verify the kernel actually resolves internet traffic to the tunnel adapter.
        match get_best_route_v4(Ipv4Addr::new(1, 1, 1, 1)) {
            Ok((check_luid, _)) => {
                let check_v = unsafe { check_luid.Value };
                driver_log_line(
                    "app",
                    &format!(
                        "route check 1.1.1.1 -> luid={} (tunnel luid={}, routing_ok={})",
                        check_v,
                        tunnel_luid_v,
                        check_v == tunnel_luid_v
                    ),
                );
            }
            Err(e) => driver_log_line("app", &format!("route check 1.1.1.1 failed: {e}")),
        }

        // 6. Enable dynamic WFP Kill Switch + IPv6/DNS leak block if requested.
        if killswitch {
            let luid_u64 = unsafe { luid.Value };
            tunnel.killswitch = Some(WfpKillSwitch::enable(luid_u64, server_ip, WIREGUARD_PORT)?);
        }

        // 7. Kick the handshake with a throwaway datagram, then wait for it while honoring cancel.
        trigger_handshake();
        for i in 0..16 {
            if cancel.load(Ordering::SeqCst) {
                return Err("Cancelled".to_string());
            }
            if let Ok(st) = tunnel.stats() {
                if st.handshake_ok {
                    break;
                }
            }
            if i == 3 || i == 9 {
                // Retry the trigger if the first packets went out before the routes settled.
                trigger_handshake();
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        if cancel.load(Ordering::SeqCst) {
            return Err("Cancelled".to_string());
        }

        match tunnel.stats() {
            Ok(st) => driver_log_line(
                "app",
                &format!(
                    "handshake wait done: ok={} tx={} rx={} allowed_ips={}",
                    st.handshake_ok, st.tx_bytes, st.rx_bytes, st.allowed_ips_count
                ),
            ),
            Err(code) => driver_log_line("app", &format!("stats unavailable after wait: error {code}")),
        }

        // Data-plane probe: one raw UDP datagram into the tunnel, then compare the NDIS
        // counters of the tunnel adapter and the peer byte counters.
        log_ndis_stats("ndis before probe", luid);
        match std::net::UdpSocket::bind("0.0.0.0:0") {
            Ok(sock) => match sock.send_to(&[0u8; 8], ("1.1.1.1", 53)) {
                Ok(n) => driver_log_line("app", &format!("probe udp 1.1.1.1:53 -> send_to ok, {n} bytes")),
                Err(e) => driver_log_line("app", &format!("probe udp 1.1.1.1:53 -> send_to FAILED: {e}")),
            },
            Err(e) => driver_log_line("app", &format!("probe socket bind failed: {e}")),
        }
        std::thread::sleep(Duration::from_millis(300));
        log_ndis_stats("ndis after probe", luid);
        match tunnel.stats() {
            Ok(st) => driver_log_line(
                "app",
                &format!("peer after probe: tx={} rx={}", st.tx_bytes, st.rx_bytes),
            ),
            Err(code) => driver_log_line("app", &format!("peer after probe: stats err {code}")),
        }

        // Read back the tunnel interface state: a 'General failure' ping usually means the
        // adapter is not connected / the address is not usable in the IP stack's eyes.
        let mut probe: MIB_IPINTERFACE_ROW = unsafe { zeroed() };
        unsafe {
            InitializeIpInterfaceEntry(&mut probe);
        }
        probe.Family = AF_INET;
        probe.InterfaceLuid = luid;
        if unsafe { GetIpInterfaceEntry(&mut probe) } == 0 {
            driver_log_line(
                "app",
                &format!(
                    "tunnel iface state: ifindex={} connected={} metric={} mtu={} weak_host_send={} auto_metric={}",
                    probe.InterfaceIndex,
                    probe.Connected,
                    probe.Metric,
                    probe.NlMtu,
                    probe.WeakHostSend,
                    probe.UseAutomaticMetric
                ),
            );
        } else {
            driver_log_line("app", "tunnel iface state: GetIpInterfaceEntry failed");
        }

        Ok(tunnel)
    }

    pub fn stats(&self) -> Result<TunnelStats, u32> {
        let mut buf = vec![0u64; 512]; // 4096 bytes, 8-byte aligned for WIREGUARD_INTERFACE
        for _ in 0..4 {
            let mut size = (buf.len() * size_of::<u64>()) as u32;
            let ok = unsafe {
                (self.dll.get_config)(
                    self.adapter,
                    buf.as_mut_ptr() as *mut WireGuardInterface,
                    &mut size,
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err == ERROR_MORE_DATA {
                    buf.resize((size as usize).div_ceil(8), 0);
                    continue;
                }
                return Err(err);
            }
            let min_size = size_of::<WireGuardInterface>() + size_of::<WireGuardPeer>();
            if (size as usize) < min_size {
                return Err(ERROR_INVALID_DATA);
            }
            let iface = unsafe { &*(buf.as_ptr() as *const WireGuardInterface) };
            if iface.peers_count < 1 {
                return Err(ERROR_INVALID_DATA);
            }
            let peer = unsafe {
                &*((buf.as_ptr() as *const u8).add(size_of::<WireGuardInterface>())
                    as *const WireGuardPeer)
            };
            return Ok(TunnelStats {
                tx_bytes: peer.tx_bytes,
                rx_bytes: peer.rx_bytes,
                handshake_ok: peer.last_handshake > 0,
                allowed_ips_count: peer.allowed_ips_count,
            });
        }
        Err(ERROR_MORE_DATA)
    }

    pub fn server(&self) -> &ServerInfo {
        &self.server
    }
}
