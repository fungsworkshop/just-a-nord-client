//! Windows UAC elevation detection and direct ShellExecuteW self-relaunch.

use core::mem::size_of;
use core::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

pub fn relaunch_as_admin() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("failed to get exe path: {e}"))?;
    let verb_w = wide("runas");
    let file_w = wide(&exe.to_string_lossy());
    let cwd_w = std::env::current_dir()
        .ok()
        .map(|p| wide(&p.to_string_lossy()));

    let res = unsafe {
        ShellExecuteW(
            null_mut(),
            verb_w.as_ptr(),
            file_w.as_ptr(),
            null(),
            cwd_w.as_ref().map_or(null(), |v| v.as_ptr()),
            SW_SHOWNORMAL,
        ) as isize
    };
    if res <= 32 {
        return Err(format!("UAC elevation cancelled or failed (code {res})"));
    }
    Ok(())
}
