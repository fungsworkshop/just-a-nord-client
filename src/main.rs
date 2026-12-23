#![cfg_attr(windows, windows_subsystem = "windows")]

mod crypto;
mod json;
mod nord_api;

#[cfg(windows)]
mod cred_store;
#[cfg(windows)]
mod elevate;
#[cfg(windows)]
mod firewall;
#[cfg(windows)]
mod gui;
#[cfg(windows)]
mod oauth_cb;
#[cfg(windows)]
mod settings;
#[cfg(windows)]
mod wg;
#[cfg(windows)]
mod winhttp;

#[cfg(windows)]
fn show_error(msg: &str) {
    use core::ptr::null_mut;
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
    let text: Vec<u16> = msg.encode_utf16().chain(core::iter::once(0)).collect();
    let title: Vec<u16> = "Just a Nord Client".encode_utf16().chain(core::iter::once(0)).collect();
    unsafe {
        MessageBoxW(null_mut(), text.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR);
    }
}

#[cfg(windows)]
fn main() {
    use core::ptr::null;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, PostMessageW};

    let mut args = std::env::args().skip(1);
    if args.next().as_deref() == Some("--oauth-callback") {
        if let Some(url) = args.next() {
            let _ = oauth_cb::forward_callback_to_running_gui(&url);
        }
        return;
    }

    if !elevate::is_elevated() {
        if let Err(err) = elevate::relaunch_as_admin() {
            show_error(&err);
            std::process::exit(1);
        }
        return;
    }

    let mutex_name: Vec<u16> = "Local\\just_a_nord_client_gui_instance"
        .encode_utf16()
        .chain(core::iter::once(0))
        .collect();
    let mutex = unsafe { CreateMutexW(null(), 0, mutex_name.as_ptr()) };
    let already_running = !mutex.is_null() && unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    if already_running {
        let cls_w: Vec<u16> = oauth_cb::MAIN_WND_CLASS
            .encode_utf16()
            .chain(core::iter::once(0))
            .collect();
        let existing = unsafe { FindWindowW(cls_w.as_ptr(), null()) };
        if !existing.is_null() {
            unsafe {
                PostMessageW(existing, gui::WM_SHOW_EXISTING, 0, 0);
            }
        }
        unsafe {
            CloseHandle(mutex);
        }
        return;
    }

    if let Err(err) = gui::run() {
        show_error(&err);
        if !mutex.is_null() {
            unsafe {
                CloseHandle(mutex);
            }
        }
        std::process::exit(1);
    }

    if !mutex.is_null() {
        unsafe {
            CloseHandle(mutex);
        }
    }
}

#[cfg(not(windows))]
fn main() {}
