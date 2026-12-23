//! Native Windows Filtering Platform (WFP) dynamic-session Kill Switch.
//!
//! All filters live inside a `FWPM_SESSION_FLAG_DYNAMIC` session, so the Windows
//! kernel automatically removes them on disconnect, crash, Task Manager kill, or
//! power loss.

use core::ffi::c_void;
use core::mem::zeroed;
use core::ptr::{null, null_mut};
use std::net::Ipv4Addr;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmSubLayerAdd0, FWPM_ACTION0,
    FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_LOCAL_PORT,
    FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
    FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0,
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0,
    FWP_EMPTY, FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT16, FWP_UINT32, FWP_UINT64,
    FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK,
    FWP_VALUE0,
};
use windows_sys::Win32::Networking::WinSock::IPPROTO_UDP;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

const JANC_SUBLAYER_GUID: GUID = GUID::from_u128(0x8e5c71a4_2d9b_4f3c_91b7_6a40e5c2d81f);

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

pub struct WfpKillSwitch {
    engine: HANDLE,
}

// A WFP engine handle opened with dynamic session flags can be safely closed from another thread.
unsafe impl Send for WfpKillSwitch {}

impl Drop for WfpKillSwitch {
    fn drop(&mut self) {
        if !self.engine.is_null() {
            unsafe {
                FwpmEngineClose0(self.engine);
            }
            self.engine = null_mut();
        }
    }
}

fn add_filter(
    engine: HANDLE,
    layer: GUID,
    name: &str,
    weight: u8,
    permit: bool,
    conds: &mut [FWPM_FILTER_CONDITION0],
) -> Result<(), String> {
    let mut name_w = wide(name);
    let mut filter: FWPM_FILTER0 = unsafe { zeroed() };
    filter.displayData = FWPM_DISPLAY_DATA0 {
        name: name_w.as_mut_ptr(),
        description: null_mut(),
    };
    filter.layerKey = layer;
    filter.subLayerKey = JANC_SUBLAYER_GUID;
    filter.weight = FWP_VALUE0 {
        r#type: FWP_UINT8,
        Anonymous: unsafe {
            let mut v = zeroed::<windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_VALUE0_0>();
            v.uint8 = weight;
            v
        },
    };
    filter.numFilterConditions = conds.len() as u32;
    filter.filterCondition = if conds.is_empty() {
        null_mut()
    } else {
        conds.as_mut_ptr()
    };
    filter.action = FWPM_ACTION0 {
        r#type: if permit {
            FWP_ACTION_PERMIT
        } else {
            FWP_ACTION_BLOCK
        },
        Anonymous: unsafe { zeroed() },
    };

    let mut id: u64 = 0;
    let status = unsafe { FwpmFilterAdd0(engine, &filter, null_mut::<c_void>(), &mut id) };
    if status != 0 {
        return Err(format!("FwpmFilterAdd0({name}) failed (0x{status:08x})"));
    }
    Ok(())
}

fn cond_u8(field: GUID, val: u8) -> FWPM_FILTER_CONDITION0 {
    let mut cv: FWP_CONDITION_VALUE0 = unsafe { zeroed() };
    cv.r#type = FWP_UINT8;
    cv.Anonymous.uint8 = val;
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: cv,
    }
}

fn cond_u16(field: GUID, val: u16) -> FWPM_FILTER_CONDITION0 {
    let mut cv: FWP_CONDITION_VALUE0 = unsafe { zeroed() };
    cv.r#type = FWP_UINT16;
    cv.Anonymous.uint16 = val;
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: cv,
    }
}

fn cond_flags_all_set(flags: u32) -> FWPM_FILTER_CONDITION0 {
    let mut cv: FWP_CONDITION_VALUE0 = unsafe { zeroed() };
    cv.r#type = FWP_UINT32;
    cv.Anonymous.uint32 = flags;
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_FLAGS,
        matchType: FWP_MATCH_FLAGS_ALL_SET,
        conditionValue: cv,
    }
}

fn cond_luid(luid_ptr: *mut u64) -> FWPM_FILTER_CONDITION0 {
    let mut cv: FWP_CONDITION_VALUE0 = unsafe { zeroed() };
    cv.r#type = FWP_UINT64;
    cv.Anonymous.uint64 = luid_ptr;
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: cv,
    }
}

fn cond_v4_mask(mask_ptr: *mut FWP_V4_ADDR_AND_MASK) -> FWPM_FILTER_CONDITION0 {
    let mut cv: FWP_CONDITION_VALUE0 = unsafe { zeroed() };
    cv.r#type = FWP_V4_ADDR_MASK;
    cv.Anonymous.v4AddrMask = mask_ptr;
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: cv,
    }
}

fn cond_v6_mask(mask_ptr: *mut FWP_V6_ADDR_AND_MASK) -> FWPM_FILTER_CONDITION0 {
    let mut cv: FWP_CONDITION_VALUE0 = unsafe { zeroed() };
    cv.r#type = FWP_V6_ADDR_MASK;
    cv.Anonymous.v6AddrMask = mask_ptr;
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: cv,
    }
}

impl WfpKillSwitch {
    pub fn enable(adapter_luid: u64, server_ip: Ipv4Addr, wg_port: u16) -> Result<Self, String> {
        let mut session_name = wide("Just a Nord Client WFP Kill Switch");
        let mut session: FWPM_SESSION0 = unsafe { zeroed() };
        session.displayData = FWPM_DISPLAY_DATA0 {
            name: session_name.as_mut_ptr(),
            description: null_mut(),
        };
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;

        let mut engine: HANDLE = null_mut();
        let status = unsafe {
            FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut engine)
        };
        if status != 0 || engine.is_null() {
            return Err(format!("FwpmEngineOpen0 failed (0x{status:08x})"));
        }

        // Wrap immediately so any subsequent error automatically closes the dynamic session.
        let ks = Self { engine };

        let mut sublayer_name = wide("Just a Nord Client Kill Switch");
        let mut sublayer: FWPM_SUBLAYER0 = unsafe { zeroed() };
        sublayer.subLayerKey = JANC_SUBLAYER_GUID;
        sublayer.displayData = FWPM_DISPLAY_DATA0 {
            name: sublayer_name.as_mut_ptr(),
            description: null_mut(),
        };
        sublayer.weight = 0xFFFF;

        let status = unsafe { FwpmSubLayerAdd0(ks.engine, &sublayer, null_mut::<c_void>()) };
        if status != 0 {
            return Err(format!("FwpmSubLayerAdd0 failed (0x{status:08x})"));
        }

        // Verify FWP_EMPTY isn't required — FWPM_FILTER0 zeroed uses FWP_EMPTY by default.
        let _ = FWP_EMPTY;

        // Weight 15: Permit loopback (V4 + V6)
        let mut loopback_cond = [cond_flags_all_set(FWP_CONDITION_FLAG_IS_LOOPBACK)];
        add_filter(
            ks.engine,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            "Just a Nord Client permit v4 loopback",
            15,
            true,
            &mut loopback_cond,
        )?;
        add_filter(
            ks.engine,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            "Just a Nord Client permit v6 loopback",
            15,
            true,
            &mut loopback_cond,
        )?;

        // Weight 15: Permit all traffic exiting the WireGuard tunnel interface (V4 + V6)
        let mut luid_val = adapter_luid;
        let mut tunnel_cond = [cond_luid(&mut luid_val)];
        add_filter(
            ks.engine,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            "Just a Nord Client permit v4 tunnel",
            15,
            true,
            &mut tunnel_cond,
        )?;
        add_filter(
            ks.engine,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            "Just a Nord Client permit v6 tunnel",
            15,
            true,
            &mut tunnel_cond,
        )?;

        // Weight 14: Block outbound DNS (port 53) on all non-tunnel interfaces (anti-DNS-leak)
        let mut dns_cond = [cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, 53)];
        add_filter(
            ks.engine,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            "Just a Nord Client block v4 dns leak",
            14,
            false,
            &mut dns_cond,
        )?;
        add_filter(
            ks.engine,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            "Just a Nord Client block v6 dns leak",
            14,
            false,
            &mut dns_cond,
        )?;

        // Weight 10: Permit encrypted UDP traffic to VPN server endpoint (host byte order)
        let mut server_mask = FWP_V4_ADDR_AND_MASK {
            addr: u32::from_be_bytes(server_ip.octets()),
            mask: 0xFFFF_FFFF,
        };
        let mut server_cond = [
            cond_v4_mask(&mut server_mask),
            cond_u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP as u8),
            cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, wg_port),
        ];
        add_filter(
            ks.engine,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            "Just a Nord Client permit vpn endpoint",
            10,
            true,
            &mut server_cond,
        )?;

        // Weight 10: Permit DHCP renewal (UDP 68 -> 67)
        let mut dhcp_cond = [
            cond_u8(FWPM_CONDITION_IP_PROTOCOL, IPPROTO_UDP as u8),
            cond_u16(FWPM_CONDITION_IP_LOCAL_PORT, 68),
            cond_u16(FWPM_CONDITION_IP_REMOTE_PORT, 67),
        ];
        add_filter(
            ks.engine,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            "Just a Nord Client permit dhcp",
            10,
            true,
            &mut dhcp_cond,
        )?;

        // Weight 10: Permit private LAN IPv4 subnets (host byte order)
        let lan_ranges: &[(&str, u32, u32)] = &[
            ("Just a Nord Client permit lan 10/8", 0x0A00_0000, 0xFF00_0000),
            ("Just a Nord Client permit lan 172.16/12", 0xAC10_0000, 0xFFF0_0000),
            ("Just a Nord Client permit lan 192.168/16", 0xC0A8_0000, 0xFFFF_0000),
            ("Just a Nord Client permit link-local 169.254/16", 0xA9FE_0000, 0xFFFF_0000),
        ];
        for &(label, addr, mask) in lan_ranges {
            let mut m = FWP_V4_ADDR_AND_MASK { addr, mask };
            let mut cond = [cond_v4_mask(&mut m)];
            add_filter(
                ks.engine,
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                label,
                10,
                true,
                &mut cond,
            )?;
        }

        // Weight 10: Permit IPv6 link-local (fe80::/10)
        let mut fe80 = FWP_V6_ADDR_AND_MASK {
            addr: [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            prefixLength: 10,
        };
        let mut fe80_cond = [cond_v6_mask(&mut fe80)];
        add_filter(
            ks.engine,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            "Just a Nord Client permit v6 link-local",
            10,
            true,
            &mut fe80_cond,
        )?;

        // Weight 1: Block all other outbound IPv4 and IPv6 traffic
        add_filter(
            ks.engine,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            "Just a Nord Client block all v4",
            1,
            false,
            &mut [],
        )?;
        add_filter(
            ks.engine,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            "Just a Nord Client block all v6",
            1,
            false,
            &mut [],
        )?;

        Ok(ks)
    }
}
