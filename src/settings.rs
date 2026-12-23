//! Persistent user settings stored in Windows Registry (`HKCU\Software\Just a Nord Client`).

use core::ptr::{null, null_mut};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD, REG_SZ,
};

const SUBKEY: &str = "Software\\Just a Nord Client";
const RUN_SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const RUN_VALUE_NAME: &str = "Just a Nord Client";

#[derive(Debug, Clone)]
pub struct Settings {
    pub profile_index: u32,
    pub killswitch: bool,
    pub minimize_to_tray: bool,
    pub auto_connect: bool,
    pub run_at_startup: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            profile_index: 0,
            killswitch: true,
            minimize_to_tray: true,
            auto_connect: false,
            run_at_startup: false,
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

fn read_dword(key: HKEY, name: &str) -> Option<u32> {
    let name_w = wide(name);
    let mut val: u32 = 0;
    let mut size: u32 = core::mem::size_of::<u32>() as u32;
    let mut ty: u32 = 0;
    let status = unsafe {
        RegQueryValueExW(
            key,
            name_w.as_ptr(),
            null(),
            &mut ty,
            (&mut val as *mut u32).cast(),
            &mut size,
        )
    };
    if status == 0 && ty == REG_DWORD {
        Some(val)
    } else {
        None
    }
}

fn write_dword(key: HKEY, name: &str, val: u32) {
    let name_w = wide(name);
    unsafe {
        RegSetValueExW(
            key,
            name_w.as_ptr(),
            0,
            REG_DWORD,
            (&val as *const u32).cast(),
            core::mem::size_of::<u32>() as u32,
        );
    }
}

pub fn load(profile_count: u32) -> Settings {
    let mut s = Settings::default();
    s.run_at_startup = is_startup_enabled();
    let sub_w = wide(SUBKEY);
    let mut key: HKEY = null_mut();
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_READ, &mut key) } != 0
        || key.is_null()
    {
        return s;
    }
    if let Some(v) = read_dword(key, "ProfileIndex") {
        if v < profile_count {
            s.profile_index = v;
        }
    }
    if let Some(v) = read_dword(key, "KillSwitch") {
        s.killswitch = v != 0;
    }
    if let Some(v) = read_dword(key, "MinimizeToTray") {
        s.minimize_to_tray = v != 0;
    }
    if let Some(v) = read_dword(key, "AutoConnect") {
        s.auto_connect = v != 0;
    }
    unsafe {
        RegCloseKey(key);
    }
    s.run_at_startup = is_startup_enabled();
    s
}

pub fn is_startup_enabled() -> bool {
    let sub_w = wide(RUN_SUBKEY);
    let name_w = wide(RUN_VALUE_NAME);
    let mut key: HKEY = null_mut();
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_READ, &mut key) } != 0
        || key.is_null()
    {
        return false;
    }
    let mut ty: u32 = 0;
    let mut size: u32 = 0;
    let status = unsafe {
        RegQueryValueExW(
            key,
            name_w.as_ptr(),
            null(),
            &mut ty,
            null_mut(),
            &mut size,
        )
    };
    unsafe {
        RegCloseKey(key);
    }
    status == 0 && ty == REG_SZ && size > 2
}

pub fn set_startup_enabled(enable: bool) -> Result<(), String> {
    let sub_w = wide(RUN_SUBKEY);
    let name_w = wide(RUN_VALUE_NAME);
    let mut key: HKEY = null_mut();
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            sub_w.as_ptr(),
            0,
            null(),
            0,
            KEY_WRITE,
            null(),
            &mut key,
            null_mut(),
        )
    };
    if status != 0 || key.is_null() {
        return Err(format!("Failed to open Run key (error {status})"));
    }
    let res = if enable {
        let exe = std::env::current_exe().map_err(|e| format!("failed to get exe path: {e}"))?;
        let val = format!("\"{}\"", exe.to_string_lossy());
        let val_w = wide(&val);
        let st = unsafe {
            RegSetValueExW(
                key,
                name_w.as_ptr(),
                0,
                REG_SZ,
                val_w.as_ptr().cast(),
                (val_w.len() * 2) as u32,
            )
        };
        if st != 0 {
            Err(format!("Failed to write Run entry (error {st})"))
        } else {
            Ok(())
        }
    } else {
        unsafe {
            let _ = RegDeleteValueW(key, name_w.as_ptr());
        }
        Ok(())
    };
    unsafe {
        RegCloseKey(key);
    }
    res
}

pub fn save(s: &Settings) {
    let sub_w = wide(SUBKEY);
    let mut key: HKEY = null_mut();
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            sub_w.as_ptr(),
            0,
            null(),
            0,
            KEY_WRITE,
            null(),
            &mut key,
            null_mut(),
        )
    };
    if status != 0 || key.is_null() {
        return;
    }
    write_dword(key, "ProfileIndex", s.profile_index);
    write_dword(key, "KillSwitch", u32::from(s.killswitch));
    write_dword(key, "MinimizeToTray", u32::from(s.minimize_to_tray));
    write_dword(key, "AutoConnect", u32::from(s.auto_connect));
    unsafe {
        RegCloseKey(key);
    }
}
