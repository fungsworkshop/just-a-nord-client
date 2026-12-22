//! Minimal native Win32 system tray UI (`Shell_NotifyIconW`) with zero GUI framework bloat.

#[cfg(windows)]
mod win {
    use crate::{cred_store, nord_api, wg, winhttp::WinHttpClient};
    use core::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
        NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
        DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, LoadIconW, PostQuitMessage,
        RegisterClassW, SetForegroundWindow, TrackPopupMenu, TranslateMessage, IDI_SHIELD,
        MF_CHECKED, MF_GRAYED, MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG, TPM_BOTTOMALIGN,
        TPM_LEFTALIGN, TPM_RIGHTBUTTON, WM_APP, WM_COMMAND, WM_DESTROY, WM_RBUTTONUP,
        WNDCLASSW,
    };

    const WM_TRAYICON: u32 = WM_APP + 1;
    const ID_STATUS: usize = 100;
    const ID_DEDICATED: usize = 101;
    const ID_TW: usize = 102;
    const ID_JP: usize = 103;
    const ID_HK: usize = 104;
    const ID_SG: usize = 105;
    const ID_US: usize = 106;
    const ID_DISCONNECT: usize = 110;
    const ID_KILLSWITCH: usize = 120;
    const ID_EXIT: usize = 199;

    struct TrayState {
        status_text: String,
        killswitch: bool,
        stop_flag: Arc<AtomicBool>,
        worker: Option<JoinHandle<()>>,
    }

    static mut STATE: *mut Mutex<TrayState> = null_mut();
    static mut TRAY_HWND: HWND = null_mut();

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(core::iter::once(0)).collect()
    }

    fn set_tip(hwnd: HWND, msg_id: u32, tip: &str) {
        let mut nid: NOTIFYICONDATAW = unsafe { core::mem::zeroed() };
        nid.cbSize = core::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAYICON;
        nid.hIcon = unsafe { LoadIconW(null_mut(), IDI_SHIELD) };
        let tip_w: Vec<u16> = tip.encode_utf16().take(127).collect();
        for (i, ch) in tip_w.iter().enumerate() {
            nid.szTip[i] = *ch;
        }
        unsafe {
            Shell_NotifyIconW(msg_id, &nid);
        }
    }

    fn stop_tunnel(st: &mut TrayState) {
        st.stop_flag.store(true, Ordering::SeqCst);
        if let Some(handle) = st.worker.take() {
            let _ = handle.join();
        }
        st.status_text = "Disconnected".to_string();
        unsafe {
            if !TRAY_HWND.is_null() {
                set_tip(TRAY_HWND, NIM_MODIFY, "nordlite — Disconnected");
            }
        }
    }

    fn start_connect(dedicated: bool, country: Option<&'static str>) {
        let state_ref = unsafe {
            if STATE.is_null() {
                return;
            }
            &*STATE
        };

        let (ks, new_flag) = {
            let mut st = state_ref.lock().unwrap();
            stop_tunnel(&mut st);
            let flag = Arc::new(AtomicBool::new(false));
            st.stop_flag = flag.clone();
            st.status_text = "Connecting...".to_string();
            unsafe {
                if !TRAY_HWND.is_null() {
                    set_tip(TRAY_HWND, NIM_MODIFY, "nordlite — Connecting...");
                }
            }
            (st.killswitch, flag)
        };

        let state_ptr = state_ref as *const Mutex<TrayState> as usize;
        let handle = std::thread::spawn(move || {
            let http = WinHttpClient;
            let result = (|| -> Result<(), String> {
                let priv_key = cred_store::load(cred_store::TARGET_PRIVATE_KEY)?;
                let server = if dedicated {
                    let token = cred_store::load(cred_store::TARGET_TOKEN)?;
                    let dips = nord_api::fetch_dedicated_ip_services(&http, &token)?;
                    let first = dips.first().ok_or("No Dedicated IP found")?;
                    nord_api::fetch_server_by_id(&http, first.server_id)?
                } else {
                    nord_api::fetch_recommended_server(&http, country)?
                };
                let label = format!("Connected: {}", server.hostname);
                let tip = format!("nordlite — {}", server.hostname);
                unsafe {
                    let m = &*(state_ptr as *const Mutex<TrayState>);
                    if let Ok(mut s) = m.lock() {
                        s.status_text = label;
                    }
                    if !TRAY_HWND.is_null() {
                        set_tip(TRAY_HWND, NIM_MODIFY, &tip);
                    }
                }
                wg::connect_with_signal(&priv_key, &server, ks, &new_flag)
            })();

            unsafe {
                let m = &*(state_ptr as *const Mutex<TrayState>);
                if let Ok(mut s) = m.lock() {
                    s.status_text = match result {
                        Ok(()) => "Disconnected".to_string(),
                        Err(e) => format!("Error: {e}"),
                    };
                }
                if !TRAY_HWND.is_null() {
                    set_tip(TRAY_HWND, NIM_MODIFY, "nordlite — Disconnected");
                }
            }
        });

        let mut st = state_ref.lock().unwrap();
        st.worker = Some(handle);
    }

    fn show_menu(hwnd: HWND) {
        let (status, ks) = unsafe {
            if STATE.is_null() {
                ("Disconnected".to_string(), true)
            } else {
                let st = (*STATE).lock().unwrap();
                (st.status_text.clone(), st.killswitch)
            }
        };

        unsafe {
            let menu = CreatePopupMenu();
            if menu.is_null() {
                return;
            }
            let status_w = wide(&status);
            AppendMenuW(menu, MF_STRING | MF_GRAYED, ID_STATUS, status_w.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, null());

            let items: &[(usize, &str)] = &[
                (ID_DEDICATED, "Connect: Dedicated IP"),
                (ID_TW, "Connect: Taiwan (tw)"),
                (ID_JP, "Connect: Japan (jp)"),
                (ID_HK, "Connect: Hong Kong (hk)"),
                (ID_SG, "Connect: Singapore (sg)"),
                (ID_US, "Connect: United States (us)"),
                (ID_DISCONNECT, "Disconnect"),
            ];
            for (id, label) in items {
                let w = wide(label);
                AppendMenuW(menu, MF_STRING, *id, w.as_ptr());
            }

            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            let ks_flags = MF_STRING | if ks { MF_CHECKED } else { MF_UNCHECKED };
            let ks_w = wide("Kill Switch + IPv6 Block");
            AppendMenuW(menu, ks_flags, ID_KILLSWITCH, ks_w.as_ptr());

            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            let exit_w = wide("Exit");
            AppendMenuW(menu, MF_STRING, ID_EXIT, exit_w.as_ptr());

            let mut pt = POINT { x: 0, y: 0 };
            GetCursorPos(&mut pt);
            SetForegroundWindow(hwnd);
            TrackPopupMenu(
                menu,
                TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON,
                pt.x,
                pt.y,
                0,
                hwnd,
                null(),
            );
            DestroyMenu(menu);
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_TRAYICON => {
                if lparam as u32 == WM_RBUTTONUP {
                    show_menu(hwnd);
                }
                0
            }
            WM_COMMAND => {
                let id = wparam & 0xffff;
                match id {
                    ID_DEDICATED => start_connect(true, None),
                    ID_TW => start_connect(false, Some("tw")),
                    ID_JP => start_connect(false, Some("jp")),
                    ID_HK => start_connect(false, Some("hk")),
                    ID_SG => start_connect(false, Some("sg")),
                    ID_US => start_connect(false, Some("us")),
                    ID_DISCONNECT => {
                        if !STATE.is_null() {
                            let mut st = (*STATE).lock().unwrap();
                            stop_tunnel(&mut st);
                        }
                    }
                    ID_KILLSWITCH => {
                        if !STATE.is_null() {
                            let mut st = (*STATE).lock().unwrap();
                            st.killswitch = !st.killswitch;
                        }
                    }
                    ID_EXIT => {
                        if !STATE.is_null() {
                            let mut st = (*STATE).lock().unwrap();
                            stop_tunnel(&mut st);
                        }
                        DestroyWindow(hwnd);
                    }
                    _ => {}
                }
                0
            }
            WM_DESTROY => {
                let mut nid: NOTIFYICONDATAW = core::mem::zeroed();
                nid.cbSize = core::mem::size_of::<NOTIFYICONDATAW>() as u32;
                nid.hWnd = hwnd;
                nid.uID = 1;
                Shell_NotifyIconW(NIM_DELETE, &nid);
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    pub fn run_tray() -> Result<(), String> {
        let class_name = wide("NordLiteTrayClass");
        let hinst = unsafe { GetModuleHandleW(null()) };

        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: unsafe { LoadIconW(null_mut(), IDI_SHIELD) },
            hCursor: null_mut(),
            hbrBackground: null_mut(),
            lpszMenuName: null(),
            lpszClassName: class_name.as_ptr(),
        };

        unsafe {
            RegisterClassW(&wc);
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                wide("nordlite").as_ptr(),
                0,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                hinst,
                null(),
            );
            if hwnd.is_null() {
                return Err("CreateWindowExW failed for tray window".to_string());
            }

            let state = Box::new(Mutex::new(TrayState {
                status_text: "Disconnected".to_string(),
                killswitch: true,
                stop_flag: Arc::new(AtomicBool::new(false)),
                worker: None,
            }));
            STATE = Box::into_raw(state);
            TRAY_HWND = hwnd;
            set_tip(hwnd, NIM_ADD, "nordlite — Disconnected");

            let mut msg: MSG = core::mem::zeroed();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            if !STATE.is_null() {
                drop(Box::from_raw(STATE));
                STATE = null_mut();
            }
            TRAY_HWND = null_mut();
        }
        Ok(())
    }
}

#[cfg(windows)]
pub use win::run_tray;

#[cfg(not(windows))]
pub fn run_tray() -> Result<(), String> {
    Err("System tray UI is only available on Windows".to_string())
}
