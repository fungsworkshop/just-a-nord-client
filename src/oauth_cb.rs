//! Automatic `nordvpn://` URI callback via HKCU registry + zero-file `WM_COPYDATA` IPC.

use core::ffi::c_void;
use core::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::LPARAM;
use windows_sys::Win32::System::DataExchange::COPYDATASTRUCT;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
    KEY_WRITE, REG_SZ,
};
use windows_sys::Win32::UI::Shell::{SHChangeNotify, SHCNE_ASSOCCHANGED, SHCNF_IDLIST};
use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, SendMessageW, WM_COPYDATA};

pub const MAIN_WND_CLASS: &str = "JustANordClientMainWindow";
pub const COPYDATA_OAUTH_MAGIC: usize = 0x4E4F_5244;

const SUBKEY: &str = "Software\\Classes\\nordvpn";
const ICON_SUBKEY: &str = "Software\\Classes\\nordvpn\\DefaultIcon";
const SHELL_SUBKEY: &str = "Software\\Classes\\nordvpn\\shell";
const CMD_SUBKEY: &str = "Software\\Classes\\nordvpn\\shell\\open\\command";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

fn set_sz(key: HKEY, name: Option<&str>, value: &str) -> Result<(), String> {
    let name_w = name.map(wide);
    let val_w = wide(value);
    let status = unsafe {
        RegSetValueExW(
            key,
            name_w.as_ref().map_or(null(), |v| v.as_ptr()),
            0,
            REG_SZ,
            val_w.as_ptr().cast(),
            (val_w.len() * 2) as u32,
        )
    };
    if status != 0 {
        return Err(format!("RegSetValueExW failed (error {status})"));
    }
    Ok(())
}

pub fn register_handler() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| format!("failed to get exe path: {e}"))?;
    let exe_str = exe.to_string_lossy();
    let cmd = format!("\"{exe_str}\" --oauth-callback \"%1\"");
    let icon_val = format!("\"{exe_str}\",0");

    unsafe {
        let mut key: HKEY = null_mut();
        let sub_w = wide(SUBKEY);
        let status = RegCreateKeyExW(
            HKEY_CURRENT_USER,
            sub_w.as_ptr(),
            0,
            null(),
            0,
            KEY_WRITE,
            null(),
            &mut key,
            null_mut(),
        );
        if status != 0 {
            return Err(format!("RegCreateKeyExW(nordvpn) failed (error {status})"));
        }
        let r1 = set_sz(key, None, "URL:NordVPN Protocol");
        let r2 = set_sz(key, Some("URL Protocol"), "");
        RegCloseKey(key);
        r1.and(r2)?;

        let mut icon_key: HKEY = null_mut();
        let icon_sub_w = wide(ICON_SUBKEY);
        if RegCreateKeyExW(
            HKEY_CURRENT_USER,
            icon_sub_w.as_ptr(),
            0,
            null(),
            0,
            KEY_WRITE,
            null(),
            &mut icon_key,
            null_mut(),
        ) == 0
        {
            let _ = set_sz(icon_key, None, &icon_val);
            RegCloseKey(icon_key);
        }

        let mut shell_key: HKEY = null_mut();
        let shell_sub_w = wide(SHELL_SUBKEY);
        if RegCreateKeyExW(
            HKEY_CURRENT_USER,
            shell_sub_w.as_ptr(),
            0,
            null(),
            0,
            KEY_WRITE,
            null(),
            &mut shell_key,
            null_mut(),
        ) == 0
        {
            let _ = set_sz(shell_key, None, "open");
            RegCloseKey(shell_key);
        }

        let mut cmd_key: HKEY = null_mut();
        let cmd_sub_w = wide(CMD_SUBKEY);
        let status = RegCreateKeyExW(
            HKEY_CURRENT_USER,
            cmd_sub_w.as_ptr(),
            0,
            null(),
            0,
            KEY_WRITE,
            null(),
            &mut cmd_key,
            null_mut(),
        );
        if status != 0 {
            return Err(format!("RegCreateKeyExW(command) failed (error {status})"));
        }
        let r3 = set_sz(cmd_key, None, &cmd);
        RegCloseKey(cmd_key);
        r3?;

        // Notify Windows Shell / browsers immediately that the URL protocol changed.
        SHChangeNotify(SHCNE_ASSOCCHANGED as i32, SHCNF_IDLIST, null(), null());
        Ok(cmd)
    }
}

pub fn unregister_handler() {
    let sub_w = wide(SUBKEY);
    unsafe {
        RegDeleteTreeW(HKEY_CURRENT_USER, sub_w.as_ptr());
        SHChangeNotify(SHCNE_ASSOCCHANGED as i32, SHCNF_IDLIST, null(), null());
    }
}

/// Forward the `nordvpn://...` callback URL directly to the running elevated GUI via `WM_COPYDATA`.
pub fn forward_callback_to_running_gui(url: &str) -> Result<(), String> {
    let class_w = wide(MAIN_WND_CLASS);
    let hwnd = unsafe { FindWindowW(class_w.as_ptr(), null()) };
    if hwnd.is_null() {
        return Err("Just a Nord Client window is not running".to_string());
    }
    let bytes = url.trim().as_bytes();
    let cds = COPYDATASTRUCT {
        dwData: COPYDATA_OAUTH_MAGIC,
        cbData: bytes.len() as u32,
        lpData: bytes.as_ptr() as *mut c_void,
    };
    unsafe {
        SendMessageW(hwnd, WM_COPYDATA, 0, (&cds as *const COPYDATASTRUCT) as LPARAM);
    }
    Ok(())
}
