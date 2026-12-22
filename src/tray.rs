//! Minimal native Win32 GUI app with minimize-to-tray and registry-backed settings.

#[cfg(windows)]
mod win {
    use crate::{cred_store, nord_api, oauth_cb, settings, wg, winhttp::WinHttpClient};
    use core::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;
    use windows_sys::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{
        GetStockObject, GetSysColor, SetBkMode, COLOR_BTNFACE, DEFAULT_GUI_FONT, HDC, HBRUSH,
        TRANSPARENT,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
        NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
        DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, LoadIconW, PostQuitMessage,
        RegisterClassW, SendMessageW, SetForegroundWindow, SetWindowTextW, ShowWindow,
        TrackPopupMenu, TranslateMessage, BM_GETCHECK, BM_SETCHECK, BS_AUTOCHECKBOX,
        BS_PUSHBUTTON, CB_ADDSTRING, CB_GETCURSEL, CB_SETCURSEL, CBN_SELCHANGE, CBS_DROPDOWNLIST,
        IDI_SHIELD, MF_CHECKED, MF_GRAYED, MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG,
        SIZE_MINIMIZED, SW_HIDE, SW_RESTORE, SW_SHOW, TPM_BOTTOMALIGN, TPM_LEFTALIGN,
        TPM_RIGHTBUTTON, WM_APP, WM_CLOSE, WM_COMMAND, WM_CTLCOLORSTATIC, WM_DESTROY,
        WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_RBUTTONUP, WM_SETFONT, WM_SIZE, WNDCLASSW,
        WS_CAPTION, WS_CHILD, WS_MINIMIZEBOX, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
    };

    const WM_TRAYICON: u32 = WM_APP + 1;
    const WM_STATUS_UPDATE: u32 = WM_APP + 2;

    const ID_STATUS_LBL: usize = 10;
    const ID_PROFILE_CB: usize = 11;
    const ID_KS_CHK: usize = 12;
    const ID_MIN_CHK: usize = 13;
    const ID_BTN_CONNECT: usize = 14;
    const ID_BTN_LOGIN: usize = 15;
    const ID_BTN_HIDE: usize = 16;

    const IDM_OPEN: usize = 200;
    const IDM_STATUS: usize = 201;
    const IDM_CONNECT: usize = 202;
    const IDM_DISCONNECT: usize = 203;
    const IDM_KILLSWITCH: usize = 204;
    const IDM_RESET_FW: usize = 205;
    const IDM_EXIT: usize = 299;

    const PROFILES: &[(&str, bool, Option<&str>)] = &[
        ("Dedicated IP", true, None),
        ("Taiwan (tw)", false, Some("tw")),
        ("Japan (jp)", false, Some("jp")),
        ("Hong Kong (hk)", false, Some("hk")),
        ("Singapore (sg)", false, Some("sg")),
        ("United States (us)", false, Some("us")),
    ];

    struct AppState {
        settings: settings::Settings,
        status_text: String,
        connected: bool,
        connecting: bool,
        stop_flag: Arc<AtomicBool>,
        worker: Option<JoinHandle<()>>,
        hwnd_status: HWND,
        hwnd_profile: HWND,
        hwnd_ks: HWND,
        hwnd_min: HWND,
        hwnd_connect: HWND,
    }

    static mut STATE: *mut Mutex<AppState> = null_mut();
    static mut MAIN_HWND: HWND = null_mut();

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

    fn refresh_ui(hwnd: HWND) {
        unsafe {
            if STATE.is_null() {
                return;
            }
            let st = (*STATE).lock().unwrap();
            let status_w = wide(&st.status_text);
            SetWindowTextW(st.hwnd_status, status_w.as_ptr());

            let btn_text = if st.connected || st.connecting {
                "Disconnect"
            } else {
                "Connect"
            };
            let btn_w = wide(btn_text);
            SetWindowTextW(st.hwnd_connect, btn_w.as_ptr());

            SendMessageW(
                st.hwnd_ks,
                BM_SETCHECK,
                usize::from(st.settings.killswitch),
                0,
            );
            SendMessageW(
                st.hwnd_min,
                BM_SETCHECK,
                usize::from(st.settings.minimize_to_tray),
                0,
            );
            let tip = format!("nordlite — {}", st.status_text);
            set_tip(hwnd, NIM_MODIFY, &tip);
        }
    }

    fn post_status(text: String, connected: bool, connecting: bool) {
        unsafe {
            if STATE.is_null() || MAIN_HWND.is_null() {
                return;
            }
            if let Ok(mut st) = (*STATE).lock() {
                st.status_text = text;
                st.connected = connected;
                st.connecting = connecting;
            }
            SendMessageW(MAIN_HWND, WM_STATUS_UPDATE, 0, 0);
        }
    }

    fn stop_tunnel(st: &mut AppState) {
        st.stop_flag.store(true, Ordering::SeqCst);
        if let Some(handle) = st.worker.take() {
            let _ = handle.join();
        }
        st.connected = false;
        st.connecting = false;
        st.status_text = "Disconnected".to_string();
    }

    fn start_connect() {
        let (profile_idx, ks, new_flag) = unsafe {
            if STATE.is_null() {
                return;
            }
            let mut st = (*STATE).lock().unwrap();
            stop_tunnel(&mut st);
            let flag = Arc::new(AtomicBool::new(false));
            st.stop_flag = flag.clone();
            st.connecting = true;
            st.status_text = "Connecting...".to_string();
            (st.settings.profile_index as usize, st.settings.killswitch, flag)
        };
        refresh_ui(unsafe { MAIN_HWND });

        let (_, dedicated, country) = PROFILES
            .get(profile_idx)
            .copied()
            .unwrap_or(PROFILES[0]);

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
                post_status(format!("Connected: {}", server.hostname), true, false);
                wg::connect_with_signal(&priv_key, &server, ks, &new_flag)
            })();

            match result {
                Ok(()) => post_status("Disconnected".to_string(), false, false),
                Err(e) => post_status(format!("Error: {e}"), false, false),
            }
        });

        unsafe {
            if !STATE.is_null() {
                let mut st = (*STATE).lock().unwrap();
                st.worker = Some(handle);
            }
        }
    }

    fn start_oauth_login() {
        post_status("Opening browser for OAuth login...".to_string(), false, false);
        std::thread::spawn(|| {
            let http = WinHttpClient;
            let res = (|| -> Result<(), String> {
                let auto_cb = oauth_cb::reg::register_handler().is_ok();
                if auto_cb {
                    let _ = std::fs::remove_file(oauth_cb::callback_file_path());
                }
                let session = nord_api::oauth_start(&http)?;
                let _ = std::process::Command::new("rundll32")
                    .args(["url.dll,FileProtocolHandler", &session.redirect_uri])
                    .spawn();
                let url = oauth_cb::wait_for_callback(180)
                    .ok_or("OAuth login timed out")?;
                oauth_cb::reg::unregister_handler();
                let token = nord_api::oauth_exchange(&http, &session, &url)?;
                let priv_key = nord_api::fetch_nordlynx_private_key(&http, &token)?;
                cred_store::save(cred_store::TARGET_TOKEN, &token)?;
                cred_store::save(cred_store::TARGET_PRIVATE_KEY, &priv_key)?;
                Ok(())
            })();
            match res {
                Ok(()) => post_status("Login complete! Ready to connect.".to_string(), false, false),
                Err(e) => post_status(format!("Login error: {e}"), false, false),
            }
        });
    }

    fn show_main_window(hwnd: HWND) {
        unsafe {
            ShowWindow(hwnd, SW_RESTORE);
            ShowWindow(hwnd, SW_SHOW);
            SetForegroundWindow(hwnd);
        }
    }

    fn show_tray_menu(hwnd: HWND) {
        let (status, ks, active) = unsafe {
            if STATE.is_null() {
                ("Disconnected".to_string(), true, false)
            } else {
                let st = (*STATE).lock().unwrap();
                (
                    st.status_text.clone(),
                    st.settings.killswitch,
                    st.connected || st.connecting,
                )
            }
        };

        unsafe {
            let menu = CreatePopupMenu();
            if menu.is_null() {
                return;
            }
            let open_w = wide("Open nordlite");
            AppendMenuW(menu, MF_STRING, IDM_OPEN, open_w.as_ptr());
            let status_w = wide(&status);
            AppendMenuW(menu, MF_STRING | MF_GRAYED, IDM_STATUS, status_w.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, null());

            if active {
                let w = wide("Disconnect");
                AppendMenuW(menu, MF_STRING, IDM_DISCONNECT, w.as_ptr());
            } else {
                let w = wide("Connect");
                AppendMenuW(menu, MF_STRING, IDM_CONNECT, w.as_ptr());
            }

            let ks_flags = MF_STRING | if ks { MF_CHECKED } else { MF_UNCHECKED };
            let ks_w = wide("Kill Switch + IPv6 Block");
            AppendMenuW(menu, ks_flags, IDM_KILLSWITCH, ks_w.as_ptr());

            let fw_w = wide("Reset Firewall");
            AppendMenuW(menu, MF_STRING, IDM_RESET_FW, fw_w.as_ptr());

            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            let exit_w = wide("Exit");
            AppendMenuW(menu, MF_STRING, IDM_EXIT, exit_w.as_ptr());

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

    unsafe fn make_ctrl(
        class: &str,
        text: &str,
        style: u32,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        parent: HWND,
        id: usize,
        font: isize,
    ) -> HWND {
        let cls_w = wide(class);
        let txt_w = wide(text);
        let hinst = GetModuleHandleW(null());
        let hwnd = CreateWindowExW(
            0,
            cls_w.as_ptr(),
            txt_w.as_ptr(),
            style,
            x,
            y,
            w,
            h,
            parent,
            id as _,
            hinst,
            null(),
        );
        SendMessageW(hwnd, WM_SETFONT, font as WPARAM, 1);
        hwnd
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_STATUS_UPDATE => {
                refresh_ui(hwnd);
                0
            }
            WM_CTLCOLORSTATIC => {
                let hdc = wparam as HDC;
                SetBkMode(hdc, TRANSPARENT as i32);
                let _ = COLORREF::from(GetSysColor(COLOR_BTNFACE));
                (COLOR_BTNFACE + 1) as HBRUSH as LRESULT
            }
            WM_SIZE => {
                if wparam == SIZE_MINIMIZED as usize && !STATE.is_null() {
                    let min_to_tray = (*STATE).lock().unwrap().settings.minimize_to_tray;
                    if min_to_tray {
                        ShowWindow(hwnd, SW_HIDE);
                        return 0;
                    }
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_CLOSE => {
                if !STATE.is_null() {
                    let min_to_tray = (*STATE).lock().unwrap().settings.minimize_to_tray;
                    if min_to_tray {
                        ShowWindow(hwnd, SW_HIDE);
                        return 0;
                    }
                    let mut st = (*STATE).lock().unwrap();
                    stop_tunnel(&mut st);
                }
                DestroyWindow(hwnd);
                0
            }
            WM_TRAYICON => {
                let ev = lparam as u32;
                if ev == WM_RBUTTONUP {
                    show_tray_menu(hwnd);
                } else if ev == WM_LBUTTONDBLCLK || ev == WM_LBUTTONUP {
                    show_main_window(hwnd);
                }
                0
            }
            WM_COMMAND => {
                let id = wparam & 0xffff;
                let code = ((wparam >> 16) & 0xffff) as u32;
                match id {
                    ID_PROFILE_CB if code == CBN_SELCHANGE => {
                        if !STATE.is_null() {
                            let mut st = (*STATE).lock().unwrap();
                            let sel = SendMessageW(st.hwnd_profile, CB_GETCURSEL, 0, 0);
                            if sel >= 0 {
                                st.settings.profile_index = sel as u32;
                                settings::save(&st.settings);
                            }
                        }
                    }
                    ID_KS_CHK => {
                        if !STATE.is_null() {
                            let mut st = (*STATE).lock().unwrap();
                            let checked = SendMessageW(st.hwnd_ks, BM_GETCHECK, 0, 0) != 0;
                            st.settings.killswitch = checked;
                            settings::save(&st.settings);
                        }
                    }
                    ID_MIN_CHK => {
                        if !STATE.is_null() {
                            let mut st = (*STATE).lock().unwrap();
                            let checked = SendMessageW(st.hwnd_min, BM_GETCHECK, 0, 0) != 0;
                            st.settings.minimize_to_tray = checked;
                            settings::save(&st.settings);
                        }
                    }
                    ID_BTN_CONNECT => {
                        let active = if !STATE.is_null() {
                            let st = (*STATE).lock().unwrap();
                            st.connected || st.connecting
                        } else {
                            false
                        };
                        if active {
                            if !STATE.is_null() {
                                let mut st = (*STATE).lock().unwrap();
                                stop_tunnel(&mut st);
                            }
                            refresh_ui(hwnd);
                        } else {
                            start_connect();
                        }
                    }
                    ID_BTN_LOGIN => start_oauth_login(),
                    ID_BTN_HIDE => {
                        ShowWindow(hwnd, SW_HIDE);
                    }
                    IDM_OPEN => show_main_window(hwnd),
                    IDM_CONNECT => start_connect(),
                    IDM_DISCONNECT => {
                        if !STATE.is_null() {
                            let mut st = (*STATE).lock().unwrap();
                            stop_tunnel(&mut st);
                        }
                        refresh_ui(hwnd);
                    }
                    IDM_KILLSWITCH => {
                        if !STATE.is_null() {
                            let mut st = (*STATE).lock().unwrap();
                            st.settings.killswitch = !st.settings.killswitch;
                            settings::save(&st.settings);
                        }
                        refresh_ui(hwnd);
                    }
                    IDM_RESET_FW => {
                        crate::firewall::disable_killswitch();
                        post_status("Firewall reset to default.".to_string(), false, false);
                    }
                    IDM_EXIT => {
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
        let saved = settings::load();
        let class_name = wide("NordLiteMainGuiClass");
        let hinst = unsafe { GetModuleHandleW(null()) };

        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: unsafe { LoadIconW(null_mut(), IDI_SHIELD) },
            hCursor: null_mut(),
            hbrBackground: (COLOR_BTNFACE + 1) as HBRUSH,
            lpszMenuName: null(),
            lpszClassName: class_name.as_ptr(),
        };

        unsafe {
            RegisterClassW(&wc);
            let style = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_VISIBLE;
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                wide("nordlite — Just a NordVPN Client").as_ptr(),
                style,
                200,
                200,
                340,
                245,
                null_mut(),
                null_mut(),
                hinst,
                null(),
            );
            if hwnd.is_null() {
                return Err("CreateWindowExW failed for main window".to_string());
            }

            let font = GetStockObject(DEFAULT_GUI_FONT) as isize;

            let hwnd_status = make_ctrl(
                "STATIC",
                "Status: Disconnected",
                WS_CHILD | WS_VISIBLE,
                16,
                14,
                295,
                22,
                hwnd,
                ID_STATUS_LBL,
                font,
            );
            let _ = make_ctrl(
                "STATIC",
                "Location:",
                WS_CHILD | WS_VISIBLE,
                16,
                46,
                65,
                20,
                hwnd,
                0,
                font,
            );
            let hwnd_profile = make_ctrl(
                "COMBOBOX",
                "",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | (CBS_DROPDOWNLIST as u32),
                85,
                42,
                225,
                160,
                hwnd,
                ID_PROFILE_CB,
                font,
            );
            for (label, _, _) in PROFILES {
                let lw = wide(label);
                SendMessageW(hwnd_profile, CB_ADDSTRING, 0, lw.as_ptr() as LPARAM);
            }
            SendMessageW(hwnd_profile, CB_SETCURSEL, saved.profile_index as WPARAM, 0);

            let hwnd_ks = make_ctrl(
                "BUTTON",
                "Kill Switch + IPv6 Block",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_AUTOCHECKBOX as u32),
                16,
                80,
                290,
                22,
                hwnd,
                ID_KS_CHK,
                font,
            );
            let hwnd_min = make_ctrl(
                "BUTTON",
                "Minimize / close to system tray",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_AUTOCHECKBOX as u32),
                16,
                106,
                290,
                22,
                hwnd,
                ID_MIN_CHK,
                font,
            );
            let hwnd_connect = make_ctrl(
                "BUTTON",
                "Connect",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_PUSHBUTTON as u32),
                16,
                145,
                110,
                32,
                hwnd,
                ID_BTN_CONNECT,
                font,
            );
            let _ = make_ctrl(
                "BUTTON",
                "Login (OAuth)",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_PUSHBUTTON as u32),
                134,
                145,
                95,
                32,
                hwnd,
                ID_BTN_LOGIN,
                font,
            );
            let _ = make_ctrl(
                "BUTTON",
                "Hide",
                WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_PUSHBUTTON as u32),
                237,
                145,
                73,
                32,
                hwnd,
                ID_BTN_HIDE,
                font,
            );

            let state = Box::new(Mutex::new(AppState {
                settings: saved,
                status_text: "Status: Disconnected".to_string(),
                connected: false,
                connecting: false,
                stop_flag: Arc::new(AtomicBool::new(false)),
                worker: None,
                hwnd_status,
                hwnd_profile,
                hwnd_ks,
                hwnd_min,
                hwnd_connect,
            }));
            STATE = Box::into_raw(state);
            MAIN_HWND = hwnd;
            set_tip(hwnd, NIM_ADD, "nordlite — Disconnected");
            refresh_ui(hwnd);

            let mut msg: MSG = core::mem::zeroed();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            if !STATE.is_null() {
                drop(Box::from_raw(STATE));
                STATE = null_mut();
            }
            MAIN_HWND = null_mut();
        }
        Ok(())
    }
}

#[cfg(windows)]
pub use win::run_tray;

#[cfg(not(windows))]
pub fn run_tray() -> Result<(), String> {
    Err("GUI is only available on Windows".to_string())
}
