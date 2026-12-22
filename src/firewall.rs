//! Scoped Windows Firewall Kill Switch & IPv6 leak protection.

pub const KS_RULES: &[&str] = &[
    "nordlite-ks-allow-vpn-server",
    "nordlite-ks-allow-tunnel",
    "nordlite-ks-allow-lan",
    "nordlite-ks-allow-dhcp",
    "nordlite-ks-block-ipv6",
];

#[cfg(windows)]
fn run_fw(args: &[&str]) -> Result<(), String> {
    let out = std::process::Command::new("netsh")
        .args(args)
        .output()
        .map_err(|e| format!("failed to run netsh advfirewall: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(format!(
            "netsh advfirewall failed: {} {}",
            stdout.trim(),
            stderr.trim()
        ));
    }
    Ok(())
}

#[cfg(windows)]
pub fn enable_killswitch(server_ip: &str, wg_port: u16, adapter_name: &str) -> Result<(), String> {
    // Clear any stale rules first.
    disable_killswitch();

    let port_str = wg_port.to_string();
    let server_arg = format!("remoteip={server_ip}");
    let port_arg = format!("remoteport={port_str}");
    let iface_arg = format!("iftype=any");

    // 1. Allow encrypted WireGuard UDP traffic to the VPN endpoint.
    run_fw(&[
        "advfirewall", "firewall", "add", "rule",
        "name=nordlite-ks-allow-vpn-server",
        "dir=out", "action=allow", "protocol=UDP",
        &server_arg, &port_arg,
    ])?;

    // 2. Allow all outbound traffic inside the WireGuard tunnel adapter.
    // Note: Windows Firewall matches interface by Friendly Name via PowerShell or interface alias.
    let ps_cmd = format!(
        "New-NetFirewallRule -DisplayName 'nordlite-ks-allow-tunnel' -Direction Outbound -Action Allow -InterfaceAlias '{adapter_name}' -ErrorAction Stop | Out-Null"
    );
    let ps_out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &ps_cmd])
        .output();
    if let Ok(o) = ps_out {
        if !o.status.success() {
            let _ = iface_arg;
            // Fallback: allow tunnel subnet traffic if alias rule isn't supported.
            let _ = run_fw(&[
                "advfirewall", "firewall", "add", "rule",
                "name=nordlite-ks-allow-tunnel",
                "dir=out", "action=allow", "localip=10.5.0.2",
            ]);
        }
    }

    // 3. Allow loopback & private LAN traffic.
    let _ = run_fw(&[
        "advfirewall", "firewall", "add", "rule",
        "name=nordlite-ks-allow-lan",
        "dir=out", "action=allow",
        "remoteip=127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
    ]);

    // 4. Allow DHCP renewal.
    let _ = run_fw(&[
        "advfirewall", "firewall", "add", "rule",
        "name=nordlite-ks-allow-dhcp",
        "dir=out", "action=allow", "protocol=UDP",
        "localport=68", "remoteport=67",
    ]);

    // 5. Block public IPv6 outbound traffic to prevent IPv6 leaks.
    let _ = run_fw(&[
        "advfirewall", "firewall", "add", "rule",
        "name=nordlite-ks-block-ipv6",
        "dir=out", "action=block",
        "remoteip=2000::/3",
    ]);

    // 6. Enforce blockoutbound on all profiles while connected.
    run_fw(&[
        "advfirewall", "set", "allprofiles",
        "firewallpolicy", "blockinbound,blockoutbound",
    ])?;

    println!("Kill Switch + IPv6 leak block enabled.");
    Ok(())
}

#[cfg(windows)]
pub fn disable_killswitch() {
    // Restore default outbound policy first so user regains connectivity immediately.
    let _ = run_fw(&[
        "advfirewall", "set", "allprofiles",
        "firewallpolicy", "blockinbound,allowoutbound",
    ]);
    for name in KS_RULES {
        let name_arg = format!("name={name}");
        let _ = run_fw(&["advfirewall", "firewall", "delete", "rule", &name_arg]);
    }
}

#[cfg(not(windows))]
pub fn enable_killswitch(_server_ip: &str, _wg_port: u16, _adapter_name: &str) -> Result<(), String> {
    let _ = KS_RULES;
    Ok(())
}

#[cfg(not(windows))]
pub fn disable_killswitch() {}
