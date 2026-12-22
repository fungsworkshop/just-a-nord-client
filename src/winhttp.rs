//! Minimal HTTPS client backed by Windows native WinHTTP (uses OS Schannel TLS & root certs).

use crate::nord_api::{basic_auth_header, HttpClient, API_HOST};

pub struct WinHttpClient;

#[cfg(windows)]
impl HttpClient for WinHttpClient {
    fn request(
        &self,
        method: &str,
        path: &str,
        auth_basic_token: Option<&str>,
        json_body: Option<&str>,
    ) -> Result<(u16, String), String> {
        use core::ptr::{null, null_mut};
        use windows_sys::Win32::Networking::WinHttp::{
            WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest,
            WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData,
            WinHttpReceiveResponse, WinHttpSendRequest, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            WINHTTP_FLAG_SECURE, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
        };

        fn wide(s: &str) -> Vec<u16> {
            s.encode_utf16().chain(core::iter::once(0)).collect()
        }

        let ua = wide("nordlite/0.1");
        let host = wide(API_HOST);
        let method_w = wide(method);
        let path_w = wide(path);

        let mut headers = String::from("Accept: application/json\r\n");
        if json_body.is_some() {
            headers.push_str("Content-Type: application/json\r\n");
        }
        if let Some(tok) = auth_basic_token {
            headers.push_str(&format!("Authorization: {}\r\n", basic_auth_header(tok)));
        }
        let headers_w = wide(&headers);

        unsafe {
            let session = WinHttpOpen(
                ua.as_ptr(),
                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                null(),
                null(),
                0,
            );
            if session.is_null() {
                return Err("WinHttpOpen failed".to_string());
            }

            let conn = WinHttpConnect(session, host.as_ptr(), 443, 0);
            if conn.is_null() {
                WinHttpCloseHandle(session);
                return Err("WinHttpConnect failed".to_string());
            }

            let req = WinHttpOpenRequest(
                conn,
                method_w.as_ptr(),
                path_w.as_ptr(),
                null(),
                null(),
                null(),
                WINHTTP_FLAG_SECURE,
            );
            if req.is_null() {
                WinHttpCloseHandle(conn);
                WinHttpCloseHandle(session);
                return Err("WinHttpOpenRequest failed".to_string());
            }

            let (body_ptr, body_len) = match json_body {
                Some(b) => (b.as_ptr() as *const core::ffi::c_void, b.len() as u32),
                None => (null(), 0),
            };

            let ok = WinHttpSendRequest(
                req,
                headers_w.as_ptr(),
                headers_w.len().saturating_sub(1) as u32,
                body_ptr,
                body_len,
                body_len,
                0,
            );
            if ok == 0 || WinHttpReceiveResponse(req, null_mut()) == 0 {
                let err = windows_sys::Win32::Foundation::GetLastError();
                WinHttpCloseHandle(req);
                WinHttpCloseHandle(conn);
                WinHttpCloseHandle(session);
                return Err(format!("WinHTTP request failed (error {err})"));
            }

            let mut status_code: u32 = 0;
            let mut status_len: u32 = core::mem::size_of::<u32>() as u32;
            WinHttpQueryHeaders(
                req,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                null(),
                (&mut status_code as *mut u32).cast(),
                &mut status_len,
                null_mut(),
            );

            let mut resp = Vec::new();
            loop {
                let mut avail: u32 = 0;
                if WinHttpQueryDataAvailable(req, &mut avail) == 0 || avail == 0 {
                    break;
                }
                let start = resp.len();
                resp.resize(start + avail as usize, 0);
                let mut read: u32 = 0;
                if WinHttpReadData(req, resp[start..].as_mut_ptr().cast(), avail, &mut read) == 0 {
                    break;
                }
                resp.truncate(start + read as usize);
            }

            WinHttpCloseHandle(req);
            WinHttpCloseHandle(conn);
            WinHttpCloseHandle(session);

            let text = String::from_utf8_lossy(&resp).into_owned();
            Ok((status_code as u16, text))
        }
    }
}

#[cfg(not(windows))]
impl HttpClient for WinHttpClient {
    fn request(
        &self,
        _method: &str,
        _path: &str,
        _auth_basic_token: Option<&str>,
        _json_body: Option<&str>,
    ) -> Result<(u16, String), String> {
        Err("WinHTTP is only available on Windows".to_string())
    }
}
