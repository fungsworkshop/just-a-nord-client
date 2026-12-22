//! Windows UAC elevation detection and automatic self-relaunch.

#[cfg(windows)]
pub fn is_elevated() -> bool {
    use core::mem::size_of;
    use core::ptr::null_mut;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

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

#[cfg(windows)]
pub fn relaunch_as_admin(args: &[String]) -> Result<(), String> {
    use core::ffi::c_void;
    use core::ptr::null;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(core::iter::once(0)).collect()
    }

    type ShellExecuteWFn = unsafe extern "system" fn(
        *mut c_void,
        *const u16,
        *const u16,
        *const u16,
        *const u16,
        i32,
    ) -> isize;

    let exe = std::env::current_exe().map_err(|e| format!("failed to get exe path: {e}"))?;
    let exe_str = exe.to_string_lossy();
    let params = args
        .iter()
        .map(|a| {
            if a.contains(' ') {
                format!("\"{a}\"")
            } else {
                a.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");

    let dll_w = wide("shell32.dll");
    let verb_w = wide("runas");
    let file_w = wide(&exe_str);
    let params_w = wide(&params);
    let cwd_w = std::env::current_dir()
        .ok()
        .map(|p| wide(&p.to_string_lossy()));

    unsafe {
        let lib = LoadLibraryW(dll_w.as_ptr());
        if lib.is_null() {
            return Err("failed to load shell32.dll".to_string());
        }
        let Some(sym) = GetProcAddress(lib, b"ShellExecuteW\0".as_ptr()) else {
            return Err("missing ShellExecuteW in shell32.dll".to_string());
        };
        let shell_exec: ShellExecuteWFn = core::mem::transmute(sym);
        let cwd_ptr = cwd_w.as_ref().map_or(null(), |v| v.as_ptr());
        let res = shell_exec(
            core::ptr::null_mut(),
            verb_w.as_ptr(),
            file_w.as_ptr(),
            params_w.as_ptr(),
            cwd_ptr,
            1, // SW_SHOWNORMAL
        );
        if res <= 32 {
            return Err(format!("UAC elevation cancelled or failed (code {res})"));
        }
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    true
}

#[cfg(not(windows))]
pub fn relaunch_as_admin(_args: &[String]) -> Result<(), String> {
    Err("UAC elevation is only available on Windows".to_string())
}
