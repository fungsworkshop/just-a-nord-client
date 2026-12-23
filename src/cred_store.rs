//! Secure credential storage backed by Windows Credential Manager.

use windows_sys::Win32::Foundation::{GetLastError, FILETIME};
use windows_sys::Win32::Security::Credentials::{
    CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE,
    CRED_TYPE_GENERIC,
};

pub const TARGET_TOKEN: &str = "just-a-nord-client/api_token";
pub const TARGET_PRIVATE_KEY: &str = "just-a-nord-client/nordlynx_private_key";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

pub fn save(target: &str, secret: &str) -> Result<(), String> {
    let mut target_w = wide(target);
    let mut user_w = wide("Just a Nord Client");
    let bytes = secret.as_bytes();

    let cred = CREDENTIALW {
        Flags: 0,
        Type: CRED_TYPE_GENERIC,
        TargetName: target_w.as_mut_ptr(),
        Comment: core::ptr::null_mut(),
        LastWritten: FILETIME {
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

    if unsafe { CredWriteW(&cred, 0) } == 0 {
        return Err(format!(
            "CredWriteW failed for '{target}' (error {})",
            unsafe { GetLastError() }
        ));
    }
    Ok(())
}

pub fn load(target: &str) -> Result<String, String> {
    let target_w = wide(target);
    let mut ptr: *mut CREDENTIALW = core::ptr::null_mut();
    if unsafe { CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut ptr) } == 0 || ptr.is_null()
    {
        return Err("Not signed in. Click OAuth Login or Access Token first.".to_string());
    }

    let secret = unsafe {
        let cred = &*ptr;
        let slice =
            core::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize);
        let s = String::from_utf8_lossy(slice).into_owned();
        CredFree(ptr.cast());
        s
    };
    Ok(secret)
}

pub fn delete(target: &str) {
    let target_w = wide(target);
    unsafe {
        CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0);
    }
}

pub fn has_credentials() -> bool {
    load(TARGET_PRIVATE_KEY).is_ok()
}
