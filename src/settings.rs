//! Persistent user settings stored in Windows Registry (`HKCU\Software\nordlite`).

#[derive(Debug, Clone)]
pub struct Settings {
    pub profile_index: u32, // 0=Dedicated IP, 1=tw, 2=jp, 3=hk, 4=sg, 5=us
    pub killswitch: bool,
    pub minimize_to_tray: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            profile_index: 0,
            killswitch: true,
            minimize_to_tray: true,
        }
    }
}

#[cfg(windows)]
mod reg {
    use super::Settings;
    use core::ptr::{null, null_mut};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
        HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD,
    };

    const SUBKEY: &str = "Software\\nordlite";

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

    pub fn load() -> Settings {
        let mut s = Settings::default();
        let sub_w = wide(SUBKEY);
        let mut key: HKEY = null_mut();
        let status = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_READ, &mut key) };
        if status != 0 || key.is_null() {
            return s;
        }
        if let Some(v) = read_dword(key, "ProfileIndex") {
            if v <= 5 {
                s.profile_index = v;
            }
        }
        if let Some(v) = read_dword(key, "KillSwitch") {
            s.killswitch = v != 0;
        }
        if let Some(v) = read_dword(key, "MinimizeToTray") {
            s.minimize_to_tray = v != 0;
        }
        unsafe {
            RegCloseKey(key);
        }
        s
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
        unsafe {
            RegCloseKey(key);
        }
    }
}

#[cfg(windows)]
pub use reg::{load, save};

#[cfg(not(windows))]
pub fn load() -> Settings {
    Settings::default()
}

#[cfg(not(windows))]
pub fn save(_s: &Settings) {}
