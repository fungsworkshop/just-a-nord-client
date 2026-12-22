//! Secure credential storage backed by Windows Credential Manager.

pub const TARGET_TOKEN: &str = "nordlite/api_token";
pub const TARGET_PRIVATE_KEY: &str = "nordlite/nordlynx_private_key";

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

#[cfg(windows)]
pub fn save(target: &str, secret: &str) -> Result<(), String> {
    use windows_sys::Win32::Security::Credentials::{
        CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
    };

    let mut target_w = wide(target);
    let mut user_w = wide("nordlite");
    let bytes = secret.as_bytes();

    let cred = CREDENTIALW {
        Flags: 0,
        Type: CRED_TYPE_GENERIC,
        TargetName: target_w.as_mut_ptr(),
        Comment: core::ptr::null_mut(),
        LastWritten: windows_sys::Win32::Foundation::FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        },
        CredentialBlobSize: bytes.len() as u32,
        CredentialBlob: bytes.as_ptr() as *mut u8,
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        AttributeCount: 0,
        Attributes: core::ptr::null_mut(),
        TargetAlias: core::ptr::null_mut(),
        UserName: user_w.as_mut_ptr(),
    };

    let ok = unsafe { CredWriteW(&cred, 0) };
    if ok == 0 {
        let err = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        return Err(format!("CredWriteW failed for '{target}' (error {err})"));
    }
    Ok(())
}

#[cfg(windows)]
pub fn load(target: &str) -> Result<String, String> {
    use windows_sys::Win32::Security::Credentials::{
        CredFree, CredReadW, CREDENTIALW, CRED_TYPE_GENERIC,
    };

    let target_w = wide(target);
    let mut ptr: *mut CREDENTIALW = core::ptr::null_mut();
    let ok = unsafe { CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut ptr) };
    if ok == 0 || ptr.is_null() {
        return Err(format!("No stored credential for '{target}'. Run 'nordlite login' first."));
    }

    let secret = unsafe {
        let cred = &*ptr;
        let slice = core::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize);
        let s = String::from_utf8_lossy(slice).into_owned();
        CredFree(ptr.cast());
        s
    };
    Ok(secret)
}

#[cfg(windows)]
pub fn delete(target: &str) {
    use windows_sys::Win32::Security::Credentials::{CredDeleteW, CRED_TYPE_GENERIC};
    let target_w = wide(target);
    unsafe {
        CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0);
    }
}

#[cfg(not(windows))]
pub fn save(_target: &str, _secret: &str) -> Result<(), String> {
    Err("Windows Credential Manager is only available on Windows".to_string())
}

#[cfg(not(windows))]
pub fn load(_target: &str) -> Result<String, String> {
    Err("Windows Credential Manager is only available on Windows".to_string())
}

#[cfg(not(windows))]
pub fn delete(_target: &str) {}
