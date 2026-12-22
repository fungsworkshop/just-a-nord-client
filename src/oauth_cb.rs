//! Automatic `nordvpn://` URI protocol callback handler via HKCU registry (no Admin required).

use std::path::PathBuf;

pub fn callback_file_path() -> PathBuf {
    let base = std::env::temp_dir();
    base.join("nordlite_oauth_callback.txt")
}

/// Write the received `nordvpn://...` callback URL to the temp handoff file.
pub fn write_callback_url(url: &str) -> Result<(), String> {
    let path = callback_file_path();
    std::fs::write(&path, url.trim())
        .map_err(|e| format!("failed to write OAuth callback file: {e}"))
}

/// Poll the handoff file until a callback URL arrives or timeout expires.
pub fn wait_for_callback(timeout_secs: u64) -> Option<String> {
    let path = callback_file_path();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    while std::time::Instant::now() < deadline {
        if let Ok(content) = std::fs::read_to_string(&path) {
            let trimmed = content.trim().to_string();
            let _ = std::fs::remove_file(&path);
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    None
}

#[cfg(windows)]
pub mod reg {
    use core::ptr::{null, null_mut};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_WRITE, REG_SZ,
    };

    const SUBKEY: &str = "Software\\Classes\\nordvpn";
    const CMD_SUBKEY: &str = "Software\\Classes\\nordvpn\\shell\\open\\command";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(core::iter::once(0)).collect()
    }

    fn set_sz(key: HKEY, name: Option<&str>, value: &str) -> Result<(), String> {
        let name_w = name.map(wide);
        let val_w = wide(value);
        let byte_len = (val_w.len() * 2) as u32;
        let status = unsafe {
            RegSetValueExW(
                key,
                name_w.as_ref().map_or(null(), |v| v.as_ptr()),
                0,
                REG_SZ,
                val_w.as_ptr().cast(),
                byte_len,
            )
        };
        if status != 0 {
            return Err(format!("RegSetValueExW failed (error {status})"));
        }
        Ok(())
    }

    pub fn register_handler() -> Result<(), String> {
        let exe = std::env::current_exe().map_err(|e| format!("failed to get exe path: {e}"))?;
        let cmd = format!("\"{}\" --oauth-callback \"%1\"", exe.to_string_lossy());

        unsafe {
            let mut key: HKEY = null_mut();
            let subkey_w = wide(SUBKEY);
            let status = RegCreateKeyExW(
                HKEY_CURRENT_USER,
                subkey_w.as_ptr(),
                0,
                null(),
                0,
                KEY_WRITE,
                null(),
                &mut key,
                null_mut(),
            );
            if status != 0 {
                return Err(format!("RegCreateKeyExW failed (error {status})"));
            }
            let r1 = set_sz(key, None, "URL:NordVPN Protocol");
            let r2 = set_sz(key, Some("URL Protocol"), "");
            RegCloseKey(key);
            r1.and(r2)?;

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
            r3
        }
    }

    pub fn unregister_handler() {
        let subkey_w = wide(SUBKEY);
        unsafe {
            RegDeleteTreeW(HKEY_CURRENT_USER, subkey_w.as_ptr());
        }
    }
}

#[cfg(not(windows))]
pub mod reg {
    pub fn register_handler() -> Result<(), String> {
        Ok(())
    }
    pub fn unregister_handler() {}
}
