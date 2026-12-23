//! Minimal HTTPS client backed by Windows native WinHTTP (uses OS Schannel TLS & root certs).

use crate::nord_api::{basic_auth_header, HttpClient, API_HOST};
use core::ffi::c_void;
use core::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryDataAvailable,
    WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
    WinHttpSetTimeouts, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_FLAG_SECURE,
    WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
};

pub struct WinHttpClient;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

struct HandleGuard(*mut c_void);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                WinHttpCloseHandle(self.0);
            }
        }
    }
}

impl HttpClient for WinHttpClient {
    fn request(
        &self,
        method: &str,
        path: &str,
        auth_basic_token: Option<&str>,
        json_body: Option<&str>,
    ) -> Result<(u16, String), String> {
        let ua = wide("JustANordClient/0.9");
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
            let session = HandleGuard(WinHttpOpen(
                ua.as_ptr(),
                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                null(),
                null(),
                0,
            ));
            if session.0.is_null() {
                return Err(format!("WinHttpOpen failed ({})", GetLastError()));
            }
            WinHttpSetTimeouts(session.0, 10_000, 10_000, 15_000, 15_000);

            let conn = HandleGuard(WinHttpConnect(session.0, host.as_ptr(), 443, 0));
            if conn.0.is_null() {
                return Err(format!("WinHttpConnect failed ({})", GetLastError()));
            }

            let req = HandleGuard(WinHttpOpenRequest(
                conn.0,
                method_w.as_ptr(),
                path_w.as_ptr(),
                null(),
                null(),
                null(),
                WINHTTP_FLAG_SECURE,
            ));
            if req.0.is_null() {
                return Err(format!("WinHttpOpenRequest failed ({})", GetLastError()));
            }

            let (body_ptr, body_len) = match json_body {
                Some(b) => (b.as_ptr() as *const c_void, b.len() as u32),
                None => (null(), 0),
            };

            let ok = WinHttpSendRequest(
                req.0,
                headers_w.as_ptr(),
                headers_w.len().saturating_sub(1) as u32,
                body_ptr,
                body_len,
                body_len,
                0,
            );
            if ok == 0 || WinHttpReceiveResponse(req.0, null_mut()) == 0 {
                return Err(format!("WinHTTP request failed (error {})", GetLastError()));
            }

            let mut status_code: u32 = 0;
            let mut status_len: u32 = core::mem::size_of::<u32>() as u32;
            WinHttpQueryHeaders(
                req.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                null(),
                (&mut status_code as *mut u32).cast(),
                &mut status_len,
                null_mut(),
            );

            let mut resp = Vec::new();
            loop {
                let mut avail: u32 = 0;
                if WinHttpQueryDataAvailable(req.0, &mut avail) == 0 || avail == 0 {
                    break;
                }
                let start = resp.len();
                resp.resize(start + avail as usize, 0);
                let mut read: u32 = 0;
                if WinHttpReadData(req.0, resp[start..].as_mut_ptr().cast(), avail, &mut read) == 0
                {
                    resp.truncate(start);
                    break;
                }
                resp.truncate(start + read as usize);
            }

            Ok((status_code as u16, String::from_utf8_lossy(&resp).into_owned()))
        }
    }
}

fn https_get_text(
    host: &str,
    path: &str,
    accept: &str,
    max_bytes: usize,
    timeout_ms: i32,
) -> Result<String, String> {
    let ua = wide("JustANordClient/0.9");
    let host_w = wide(host);
    let method_w = wide("GET");
    let path_w = wide(path);
    let headers_w = wide(&format!("Accept: {accept}\r\n"));

    unsafe {
        let session = HandleGuard(WinHttpOpen(
            ua.as_ptr(),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            null(),
            null(),
            0,
        ));
        if session.0.is_null() {
            return Err(format!("WinHttpOpen failed ({})", GetLastError()));
        }
        WinHttpSetTimeouts(session.0, timeout_ms, timeout_ms, timeout_ms, timeout_ms);

        let conn = HandleGuard(WinHttpConnect(session.0, host_w.as_ptr(), 443, 0));
        if conn.0.is_null() {
            return Err(format!("WinHttpConnect failed ({})", GetLastError()));
        }

        let req = HandleGuard(WinHttpOpenRequest(
            conn.0,
            method_w.as_ptr(),
            path_w.as_ptr(),
            null(),
            null(),
            null(),
            WINHTTP_FLAG_SECURE,
        ));
        if req.0.is_null() {
            return Err(format!("WinHttpOpenRequest failed ({})", GetLastError()));
        }

        let ok = WinHttpSendRequest(
            req.0,
            headers_w.as_ptr(),
            headers_w.len().saturating_sub(1) as u32,
            null(),
            0,
            0,
            0,
        );
        if ok == 0 || WinHttpReceiveResponse(req.0, null_mut()) == 0 {
            return Err(format!("WinHTTP request failed (error {})", GetLastError()));
        }

        let mut status_code: u32 = 0;
        let mut status_len: u32 = core::mem::size_of::<u32>() as u32;
        WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&mut status_code as *mut u32).cast(),
            &mut status_len,
            null_mut(),
        );
        if status_code != 200 {
            return Err(format!("HTTP {status_code}"));
        }

        let mut resp = Vec::new();
        loop {
            let mut avail: u32 = 0;
            if WinHttpQueryDataAvailable(req.0, &mut avail) == 0 || avail == 0 {
                break;
            }
            // Cap response so a captive portal / error body cannot grow unbounded.
            if resp.len() >= max_bytes {
                break;
            }
            let to_read = avail.min((max_bytes - resp.len()) as u32);
            let start = resp.len();
            resp.resize(start + to_read as usize, 0);
            let mut read: u32 = 0;
            if WinHttpReadData(req.0, resp[start..].as_mut_ptr().cast(), to_read, &mut read) == 0 {
                resp.truncate(start);
                break;
            }
            resp.truncate(start + read as usize);
        }

        Ok(String::from_utf8_lossy(&resp).trim().to_string())
    }
}

/// Current public IPv4 address and (when available) its city/country.
pub struct PublicIpInfo {
    pub ip: String,
    pub city: String,
    pub country: String,
}

fn fetch_ip_only() -> Result<String, String> {
    let text = https_get_text("api.ipify.org", "/", "text/plain", 128, 6_000)
        .or_else(|_| https_get_text("ipv4.icanhazip.com", "/", "text/plain", 128, 6_000))?;
    if text.parse::<std::net::IpAddr>().is_ok() {
        Ok(text)
    } else {
        Err("Invalid IP response".to_string())
    }
}

/// Fetch the current public IP plus its geolocated city (ipinfo.io/json, then IPv4-only fallback).
pub fn fetch_public_ip_info() -> Result<PublicIpInfo, String> {
    if let Ok(text) = https_get_text("ipinfo.io", "/json", "application/json", 1024, 6_000) {
        if let Ok(v) = crate::json::parse(&text) {
            if let Some(ip) = v.get_str("ip") {
                if ip.parse::<std::net::IpAddr>().is_ok() {
                    let city = v.get_str("city").unwrap_or("").trim().to_string();
                    let country = v.get_str("country").unwrap_or("").trim().to_string();
                    return Ok(PublicIpInfo {
                        ip: ip.to_string(),
                        city,
                        country,
                    });
                }
            }
        }
    }
    let ip = fetch_ip_only()?;
    Ok(PublicIpInfo {
        ip,
        city: String::new(),
        country: String::new(),
    })
}
