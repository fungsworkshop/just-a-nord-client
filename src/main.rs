#![cfg_attr(windows, windows_subsystem = "windows")]

mod cred_store;
mod crypto;
mod elevate;
mod firewall;
mod json;
mod nord_api;
mod oauth_cb;
mod settings;
mod tray;
mod wg;
mod winhttp;

use std::env;

fn show_error_dialog(msg: &str) {
    #[cfg(windows)]
    {
        use core::ptr::null;
        use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
        let text: Vec<u16> = msg.encode_utf16().chain(core::iter::once(0)).collect();
        let title: Vec<u16> = "nordlite".encode_utf16().chain(core::iter::once(0)).collect();
        unsafe {
            MessageBoxW(null::<core::ffi::c_void>() as _, text.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR);
        }
    }
    #[cfg(not(windows))]
    {
        eprintln!("Error: {msg}");
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();

    // Internal URI handler callback invoked by Windows when browser redirects to nordvpn://...
    if args.first().map(String::as_str) == Some("--oauth-callback") {
        let url = args
            .get(1)
            .ok_or("missing callback URL after --oauth-callback")?;
        return oauth_cb::write_callback_url(url);
    }

    // Pure GUI mode: always elevate via UAC and open the main window.
    if !elevate::is_elevated() {
        elevate::relaunch_as_admin(&[])?;
        return Ok(());
    }

    tray::run_tray()
}

fn main() {
    if let Err(err) = run() {
        show_error_dialog(&err);
        std::process::exit(1);
    }
}
