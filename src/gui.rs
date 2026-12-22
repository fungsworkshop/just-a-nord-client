//! 100% native Win32 GUI application: zero console, zero subprocesses, zero idle threads.

use crate::cred_store;
use crate::nord_api::{self, OAuthSession};
use crate::oauth_cb::{self, COPYDATA_OAUTH_MAGIC, MAIN_WND_CLASS};
use crate::settings::{self, Settings};
use crate::wg::ActiveTunnel;
use crate::winhttp::WinHttpClient;
use core::mem::{size_of, zeroed};
use core::ptr::{null, null_mut};
use core::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use windows_sys::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontIndirectW, DeleteObject, GetStockObject, GetSysColorBrush, SetBkMode, COLOR_BTNFACE,
    DEFAULT_GUI_FONT, HBRUSH, HDC, HGDIOBJ, TRANSPARENT,
};
use windows_sys::Win32::System::DataExchange::COPYDATASTRUCT;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, SetProcessWorkingSetSize};
use windows_sys::Win32::UI::Controls::{InitCommonControlsEx, ICC_STANDARD_CLASSES, INITCOMMONCONTROLSEX};
use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRectEx, AppendMenuW, ChangeWindowMessageFilterEx, CreatePopupMenu, CreateWindowExW,
    DefWindowProcW, DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW,
    GetSystemMetrics, GetWindowLongPtrW, GetWindowTextLengthW, GetWindowTextW, IsDialogMessageW,
    IsWindowVisible, KillTimer, LoadCursorW, LoadIconW, PostMessageW, PostQuitMessage,
    RegisterClassW, SendMessageW, SetForegroundWindow, SetTimer, SetWindowLongPtrW, SetWindowTextW,
    ShowWindow, SystemParametersInfoW, TrackPopupMenu, TranslateMessage, BM_GETCHECK, BM_SETCHECK,
    BS_AUTOCHECKBOX, BS_DEFPUSHBUTTON, BS_PUSHBUTTON, CB_ADDSTRING, CB_GETCURSEL, CB_SETCURSEL,
    CBN_SELCHANGE, CBS_DROPDOWNLIST, ES_AUTOHSCROLL, ES_LEFT, ES_PASSWORD, GWLP_USERDATA, IDCANCEL,
    IDC_ARROW, IDI_SHIELD, IDOK, MF_CHECKED, MF_GRAYED, MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG,
    MSGFLT_ALLOW, NONCLIENTMETRICSW, SIZE_MINIMIZED, SM_CXSCREEN, SM_CYSCREEN,
    SPI_GETNONCLIENTMETRICS, SW_HIDE, SW_RESTORE, SW_SHOW, SW_SHOWNORMAL, TPM_BOTTOMALIGN,
    TPM_LEFTALIGN, TPM_RIGHTBUTTON, WM_APP, WM_CLOSE, WM_COMMAND, WM_COPYDATA, WM_CTLCOLORSTATIC,
    WM_DESTROY, WM_ENDSESSION, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_QUERYENDSESSION, WM_RBUTTONUP,
    WM_SETFONT, WM_SIZE, WM_TIMER, WNDCLASSW, WS_CAPTION, WS_CHILD, WS_EX_CLIENTEDGE,
    WS_EX_DLGMODALFRAME, WS_MINIMIZEBOX, WS_POPUP, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

pub const WM_SHOW_EXISTING: u32 = WM_APP + 10;

const WM_TRAYICON: u32 = WM_APP + 1;
const WM_CONNECT_DONE: u32 = WM_APP + 2;
const WM_OAUTH_READY: u32 = WM_APP + 3;
const WM_LOGIN_DONE: u32 = WM_APP + 4;

const TIMER_STATS_ID: usize = 1;
const TIMER_STATS_MS: u32 = 2000;

const ID_STATUS_LBL: usize = 10;
const ID_STATS_LBL: usize = 11;
const ID_ACCOUNT_LBL: usize = 12;
const ID_PROFILE_CB: usize = 13;
const ID_KS_CHK: usize = 14;
const ID_MIN_CHK: usize = 15;
const ID_AUTO_CHK: usize = 16;
const ID_BTN_CONNECT: usize = 17;
const ID_BTN_OAUTH: usize = 18;
const ID_BTN_TOKEN: usize = 19;
const ID_BTN_LOGOUT: usize = 20;

const IDM_OPEN: usize = 200;
const IDM_STATUS: usize = 201;
const IDM_CONNECT: usize = 202;
const IDM_DISCONNECT: usize = 203;
const IDM_KILLSWITCH: usize = 204;
const IDM_EXIT: usize = 299;

const DLG_CLASS: &str = "NordLiteInputDialog";
const ID_DLG_EDIT: usize = 301;

const PROFILES: &[(&str, bool, Option<&str>)] = &[
    ("Dedicated IP", true, None),
    ("Fastest (Auto)", false, None),
    ("Taiwan (tw)", false, Some("tw")),
    ("Japan (jp)", false, Some("jp")),
    ("Hong Kong (hk)", false, Some("hk")),
    ("Singapore (sg)", false, Some("sg")),
    ("United States (us)", false, Some("us")),
    ("United Kingdom (gb)", false, Some("gb")),
    ("Germany (de)", false, Some("de")),
    ("Netherlands (nl)", false, Some("nl")),
    ("Canada (ca)", false, Some("ca")),
    ("Australia (au)", false, Some("au")),
];

struct AppState {
    settings: Settings,
    status_text: String,
    stats_text: String,
    signed_in: bool,
    connecting: bool,
    exiting: bool,
    cancel_flag: Arc<AtomicBool>,
    tunnel: Option<ActiveTunnel>,
    pending_oauth: Option<OAuthSession>,
    custom_font: HGDIOBJ,
    font: HGDIOBJ,
    hwnd: HWND,
    hwnd_status: HWND,
    hwnd_stats: HWND,
    hwnd_account: HWND,
    hwnd_profile: HWND,
    hwnd_ks: HWND,
    hwnd_min: HWND,
    hwnd_auto: HWND,
    hwnd_connect: HWND,
    hwnd_oauth: HWND,
    hwnd_token: HWND,
    hwnd_logout: HWND,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

fn scale(px: i32, dpi: u32) -> i32 {
    (((px as i64) * (dpi as i64) + 48) / 96) as i32
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{} KB", bytes / 1024)
    } else {
        format!("{bytes} B")
    }
}

fn get_state<'a>(hwnd: HWND) -> Option<&'a mut AppState> {
    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut AppState;
    if ptr.is_null() {
        None
    } else {
        Some(unsafe { &mut *ptr })
    }
}

fn set_text(hwnd: HWND, text: &str) {
    let w = wide(text);
    unsafe {
        SetWindowTextW(hwnd, w.as_ptr());
    }
}

fn set_tray_tip(hwnd: HWND, msg_id: u32, tip: &str) {
    let mut nid: NOTIFYICONDATAW = unsafe { zeroed() };
    nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_TRAYICON;
    nid.hIcon = unsafe { LoadIconW(null_mut(), IDI_SHIELD) };
    for (i, ch) in tip.encode_utf16().take(127).enumerate() {
        nid.szTip[i] = ch;
    }
    unsafe {
        Shell_NotifyIconW(msg_id, &nid);
    }
}

fn update_stats_timer(st: &AppState) {
    unsafe {
        let visible = IsWindowVisible(st.hwnd) != 0;
        if st.tunnel.is_some() && visible {
            SetTimer(st.hwnd, TIMER_STATS_ID, TIMER_STATS_MS, None);
        } else {
            KillTimer(st.hwnd, TIMER_STATS_ID);
        }
    }
}

fn refresh_stats(st: &mut AppState) {
    if let Some(tunnel) = st.tunnel.as_ref() {
        match tunnel.stats() {
            Ok(stats) => {
                let hs = if stats.handshake_ok { "OK" } else { "Pending" };
                let mut text = format!(
                    "Handshake: {hs}  |  RX: {}  |  TX: {}",
                    format_bytes(stats.rx_bytes),
                    format_bytes(stats.tx_bytes)
                );
                if !stats.handshake_ok {
                    if let Some(log) = crate::wg::last_driver_log() {
                        let short: String = log.chars().take(90).collect();
                        text.push_str(&format!("  |  {short}"));
                    } else if let Some(path) = crate::wg::driver_log_path() {
                        text.push_str(&format!("  |  log: {}", path.display()));
                    }
                }
                st.stats_text = text;
            }
            Err(code) => {
                st.stats_text = format!("Handshake: Pending (stats err {code})");
            }
        }
    } else {
        st.stats_text = "Idle".to_string();
    }
    set_text(st.hwnd_stats, &st.stats_text);
}

fn refresh_ui(st: &AppState) {
    set_text(st.hwnd_status, &st.status_text);
    set_text(st.hwnd_stats, &st.stats_text);
    set_text(
        st.hwnd_account,
        &format!(
            "Account: {}  |  v{}",
            if st.signed_in { "Signed in" } else { "Not signed in" },
            env!("CARGO_PKG_VERSION")
        ),
    );

    let btn_label = if st.connecting {
        "Cancel"
    } else if st.tunnel.is_some() {
        "Disconnect"
    } else {
        "Connect"
    };
    set_text(st.hwnd_connect, btn_label);

    set_text(
        st.hwnd_token,
        if st.pending_oauth.is_some() {
            "Paste Callback"
        } else {
            "Access Token"
        },
    );

    unsafe {
        EnableWindow(st.hwnd_profile, i32::from(!st.connecting && st.tunnel.is_none()));
        EnableWindow(st.hwnd_ks, i32::from(!st.connecting && st.tunnel.is_none()));
        EnableWindow(st.hwnd_connect, i32::from(st.signed_in || st.connecting || st.tunnel.is_some()));
        EnableWindow(st.hwnd_oauth, i32::from(!st.connecting));
        EnableWindow(st.hwnd_logout, i32::from(st.signed_in && !st.connecting && st.tunnel.is_none()));

        SendMessageW(st.hwnd_ks, BM_SETCHECK, usize::from(st.settings.killswitch), 0);
        SendMessageW(st.hwnd_min, BM_SETCHECK, usize::from(st.settings.minimize_to_tray), 0);
        SendMessageW(st.hwnd_auto, BM_SETCHECK, usize::from(st.settings.auto_connect), 0);
    }

    let tip = format!("nordlite — {}", st.status_text);
    set_tray_tip(st.hwnd, NIM_MODIFY, &tip);
}

fn trim_working_set() {
    unsafe {
        SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX);
    }
}

fn hide_to_tray(st: &AppState) {
    unsafe {
        KillTimer(st.hwnd, TIMER_STATS_ID);
        ShowWindow(st.hwnd, SW_HIDE);
    }
    trim_working_set();
}

fn restore_window(st: &mut AppState) {
    unsafe {
        ShowWindow(st.hwnd, SW_RESTORE);
        ShowWindow(st.hwnd, SW_SHOW);
        SetForegroundWindow(st.hwnd);
    }
    refresh_stats(st);
    update_stats_timer(st);
}

fn start_connect(st: &mut AppState) {
    if st.connecting || st.tunnel.is_some() {
        return;
    }
    if !st.signed_in {
        st.status_text = "Sign in first (OAuth Login or Access Token).".to_string();
        refresh_ui(st);
        return;
    }

    let flag = Arc::new(AtomicBool::new(false));
    st.cancel_flag = flag.clone();
    st.connecting = true;
    st.status_text = "Connecting...".to_string();
    st.stats_text = "Resolving server and opening tunnel...".to_string();
    refresh_ui(st);

    let (_, dedicated, country) = PROFILES
        .get(st.settings.profile_index as usize)
        .copied()
        .unwrap_or(PROFILES[0]);
    let ks = st.settings.killswitch;
    let hwnd_raw = st.hwnd as usize;

    std::thread::spawn(move || {
        let http = WinHttpClient;
        let result = (|| -> Result<ActiveTunnel, String> {
            let priv_key = cred_store::load(cred_store::TARGET_PRIVATE_KEY)?;
            let server = if dedicated {
                let token = cred_store::load(cred_store::TARGET_TOKEN)?;
                let dips = nord_api::fetch_dedicated_ip_services(&http, &token)?;
                let first = dips.first().ok_or("No Dedicated IP found on this account.")?;
                nord_api::fetch_server_by_id(&http, first.server_id)?
            } else {
                nord_api::fetch_recommended_server(&http, country)?
            };
            ActiveTunnel::connect(&priv_key, server, ks, &flag)
        })();
        let boxed = Box::into_raw(Box::new(result));
        unsafe {
            if PostMessageW(hwnd_raw as HWND, WM_CONNECT_DONE, 0, boxed as LPARAM) == 0 {
                drop(Box::from_raw(boxed));
            }
        }
    });
}

fn disconnect_or_cancel(st: &mut AppState) {
    if st.connecting {
        st.cancel_flag.store(true, Ordering::SeqCst);
        st.status_text = "Cancelling...".to_string();
        refresh_ui(st);
        return;
    }
    if st.tunnel.take().is_some() {
        st.status_text = "Disconnected".to_string();
        refresh_stats(st);
        update_stats_timer(st);
        refresh_ui(st);
    }
}

fn start_oauth_flow(st: &mut AppState) {
    st.status_text = "Starting OAuth sign-in...".to_string();
    refresh_ui(st);

    let hwnd_raw = st.hwnd as usize;
    std::thread::spawn(move || {
        let http = WinHttpClient;
        let res = nord_api::oauth_start(&http);
        let boxed = Box::into_raw(Box::new(res));
        unsafe {
            if PostMessageW(hwnd_raw as HWND, WM_OAUTH_READY, 0, boxed as LPARAM) == 0 {
                drop(Box::from_raw(boxed));
            }
        }
    });
}

fn finish_oauth_with_input(st: &mut AppState, callback_input: String) {
    let Some(session) = st.pending_oauth.take() else {
        return;
    };
    oauth_cb::unregister_handler();
    st.status_text = "Exchanging OAuth token...".to_string();
    refresh_ui(st);

    let hwnd_raw = st.hwnd as usize;
    std::thread::spawn(move || {
        let http = WinHttpClient;
        let res = (|| -> Result<(), String> {
            let token = nord_api::oauth_exchange(&http, &session, &callback_input)?;
            let priv_key = nord_api::fetch_nordlynx_private_key(&http, &token)?;
            cred_store::save(cred_store::TARGET_TOKEN, &token)?;
            cred_store::save(cred_store::TARGET_PRIVATE_KEY, &priv_key)?;
            Ok(())
        })();
        let boxed = Box::into_raw(Box::new(res));
        unsafe {
            if PostMessageW(hwnd_raw as HWND, WM_LOGIN_DONE, 0, boxed as LPARAM) == 0 {
                drop(Box::from_raw(boxed));
            }
        }
    });
}

fn start_token_login(st: &mut AppState, token: String) {
    st.status_text = "Validating Access Token...".to_string();
    refresh_ui(st);

    let hwnd_raw = st.hwnd as usize;
    std::thread::spawn(move || {
        let http = WinHttpClient;
        let res = (|| -> Result<(), String> {
            let priv_key = nord_api::fetch_nordlynx_private_key(&http, &token)?;
            cred_store::save(cred_store::TARGET_TOKEN, &token)?;
            cred_store::save(cred_store::TARGET_PRIVATE_KEY, &priv_key)?;
            Ok(())
        })();
        let boxed = Box::into_raw(Box::new(res));
        unsafe {
            if PostMessageW(hwnd_raw as HWND, WM_LOGIN_DONE, 0, boxed as LPARAM) == 0 {
                drop(Box::from_raw(boxed));
            }
        }
    });
}

fn open_url_in_browser(hwnd: HWND, url: &str) {
    let op = wide("open");
    let target = wide(url);
    unsafe {
        ShellExecuteW(hwnd, op.as_ptr(), target.as_ptr(), null(), null(), SW_SHOWNORMAL);
    }
}

fn show_tray_menu(st: &AppState) {
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return;
        }
        let open_w = wide("Open nordlite");
        AppendMenuW(menu, MF_STRING, IDM_OPEN, open_w.as_ptr());
        let status_w = wide(&st.status_text);
        AppendMenuW(menu, MF_STRING | MF_GRAYED, IDM_STATUS, status_w.as_ptr());
        AppendMenuW(menu, MF_SEPARATOR, 0, null());

        if st.tunnel.is_some() || st.connecting {
            let w = wide(if st.connecting { "Cancel" } else { "Disconnect" });
            AppendMenuW(menu, MF_STRING, IDM_DISCONNECT, w.as_ptr());
        } else {
            let w = wide("Connect");
            let flags = MF_STRING | if st.signed_in { 0 } else { MF_GRAYED };
            AppendMenuW(menu, flags, IDM_CONNECT, w.as_ptr());
        }

        let ks_flags = MF_STRING
            | if st.settings.killswitch {
                MF_CHECKED
            } else {
                MF_UNCHECKED
            }
            | if st.tunnel.is_some() || st.connecting {
                MF_GRAYED
            } else {
                0
            };
        let ks_w = wide("Kill Switch + IPv6 Block");
        AppendMenuW(menu, ks_flags, IDM_KILLSWITCH, ks_w.as_ptr());

        AppendMenuW(menu, MF_SEPARATOR, 0, null());
        let exit_w = wide("Exit");
        AppendMenuW(menu, MF_STRING, IDM_EXIT, exit_w.as_ptr());

        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        SetForegroundWindow(st.hwnd);
        TrackPopupMenu(
            menu,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON,
            pt.x,
            pt.y,
            0,
            st.hwnd,
            null(),
        );
        DestroyMenu(menu);
    }
}

struct InputDialogState {
    hwnd_edit: HWND,
    result: Option<String>,
    done: bool,
}

unsafe extern "system" fn dlg_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CTLCOLORSTATIC => {
            SetBkMode(wparam as HDC, TRANSPARENT as i32);
            GetSysColorBrush(COLOR_BTNFACE) as LRESULT
        }
        WM_COMMAND => {
            let id = (wparam & 0xffff) as i32;
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut InputDialogState;
            if !ptr.is_null() {
                let ds = &mut *ptr;
                if id == IDOK {
                    let len = GetWindowTextLengthW(ds.hwnd_edit);
                    if len > 0 {
                        let mut buf = vec![0u16; (len + 1) as usize];
                        let copied = GetWindowTextW(ds.hwnd_edit, buf.as_mut_ptr(), len + 1);
                        if copied > 0 {
                            let s = String::from_utf16_lossy(&buf[..copied as usize])
                                .trim()
                                .to_string();
                            if !s.is_empty() {
                                ds.result = Some(s);
                            }
                        }
                    }
                    ds.done = true;
                    return 0;
                } else if id == IDCANCEL {
                    ds.done = true;
                    return 0;
                }
            }
            0
        }
        WM_CLOSE => {
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut InputDialogState;
            if !ptr.is_null() {
                (*ptr).done = true;
            }
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn prompt_input_dialog(
    owner: HWND,
    title: &str,
    prompt: &str,
    password: bool,
    font: HGDIOBJ,
) -> Option<String> {
    let hinst: HINSTANCE = GetModuleHandleW(null());
    let cls_w = wide(DLG_CLASS);
    let wc = WNDCLASSW {
        style: 0,
        lpfnWndProc: Some(dlg_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinst,
        hIcon: LoadIconW(null_mut(), IDI_SHIELD),
        hCursor: LoadCursorW(null_mut(), IDC_ARROW),
        hbrBackground: (COLOR_BTNFACE + 1) as HBRUSH,
        lpszMenuName: null(),
        lpszClassName: cls_w.as_ptr(),
    };
    RegisterClassW(&wc);

    let dpi = GetDpiForWindow(owner).max(96);
    let cw = scale(380, dpi);
    let ch = scale(128, dpi);
    let style = WS_POPUP | WS_CAPTION | WS_SYSMENU;
    let ex_style = WS_EX_DLGMODALFRAME;
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: cw,
        bottom: ch,
    };
    AdjustWindowRectEx(&mut rect, style, 0, ex_style);
    let ww = rect.right - rect.left;
    let wh = rect.bottom - rect.top;
    let x = (GetSystemMetrics(SM_CXSCREEN) - ww) / 2;
    let y = (GetSystemMetrics(SM_CYSCREEN) - wh) / 2;

    let dlg = CreateWindowExW(
        ex_style,
        cls_w.as_ptr(),
        wide(title).as_ptr(),
        style,
        x,
        y,
        ww,
        wh,
        owner,
        null_mut(),
        hinst,
        null(),
    );
    if dlg.is_null() {
        return None;
    }

    let _lbl = make_ctrl(
        "STATIC",
        prompt,
        0,
        WS_CHILD | WS_VISIBLE,
        scale(14, dpi),
        scale(14, dpi),
        cw - scale(28, dpi),
        scale(22, dpi),
        dlg,
        0,
        font,
    );

    let edit_style = WS_CHILD
        | WS_VISIBLE
        | WS_TABSTOP
        | (ES_LEFT as u32)
        | (ES_AUTOHSCROLL as u32)
        | if password { ES_PASSWORD as u32 } else { 0 };
    let hwnd_edit = make_ctrl(
        "EDIT",
        "",
        WS_EX_CLIENTEDGE,
        edit_style,
        scale(14, dpi),
        scale(40, dpi),
        cw - scale(28, dpi),
        scale(26, dpi),
        dlg,
        ID_DLG_EDIT,
        font,
    );

    let _ok = make_ctrl(
        "BUTTON",
        "OK",
        0,
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_DEFPUSHBUTTON as u32),
        cw - scale(186, dpi),
        scale(82, dpi),
        scale(82, dpi),
        scale(28, dpi),
        dlg,
        IDOK as usize,
        font,
    );
    let _cancel = make_ctrl(
        "BUTTON",
        "Cancel",
        0,
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_PUSHBUTTON as u32),
        cw - scale(96, dpi),
        scale(82, dpi),
        scale(82, dpi),
        scale(28, dpi),
        dlg,
        IDCANCEL as usize,
        font,
    );

    let mut ds = InputDialogState {
        hwnd_edit,
        result: None,
        done: false,
    };
    SetWindowLongPtrW(dlg, GWLP_USERDATA, (&mut ds as *mut InputDialogState) as isize);

    EnableWindow(owner, 0);
    ShowWindow(dlg, SW_SHOW);
    SetFocus(hwnd_edit);

    let mut msg: MSG = zeroed();
    while !ds.done && GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
        if IsDialogMessageW(dlg, &msg) == 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    EnableWindow(owner, 1);
    SetForegroundWindow(owner);
    SetWindowLongPtrW(dlg, GWLP_USERDATA, 0);
    DestroyWindow(dlg);
    ds.result
}

unsafe fn make_ctrl(
    class: &str,
    text: &str,
    ex_style: u32,
    style: u32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    parent: HWND,
    id: usize,
    font: HGDIOBJ,
) -> HWND {
    let cls_w = wide(class);
    let txt_w = wide(text);
    let hinst = GetModuleHandleW(null());
    let hwnd = CreateWindowExW(
        ex_style,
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

fn shutdown_and_destroy(st: &mut AppState) {
    if st.exiting {
        return;
    }
    st.exiting = true;
    st.cancel_flag.store(true, Ordering::SeqCst);
    if st.pending_oauth.take().is_some() {
        oauth_cb::unregister_handler();
    }
    st.tunnel = None;
    unsafe {
        KillTimer(st.hwnd, TIMER_STATS_ID);
        DestroyWindow(st.hwnd);
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CTLCOLORSTATIC => {
            SetBkMode(wparam as HDC, TRANSPARENT as i32);
            GetSysColorBrush(COLOR_BTNFACE) as LRESULT
        }
        WM_TIMER => {
            if wparam == TIMER_STATS_ID {
                if let Some(st) = get_state(hwnd) {
                    refresh_stats(st);
                }
            }
            0
        }
        WM_SHOW_EXISTING => {
            if let Some(st) = get_state(hwnd) {
                restore_window(st);
            }
            0
        }
        WM_COPYDATA => {
            let cds = lparam as *const COPYDATASTRUCT;
            if !cds.is_null() {
                let cds_ref = &*cds;
                if cds_ref.dwData == COPYDATA_OAUTH_MAGIC
                    && !cds_ref.lpData.is_null()
                    && cds_ref.cbData > 0
                {
                    let bytes =
                        core::slice::from_raw_parts(cds_ref.lpData as *const u8, cds_ref.cbData as usize);
                    let url = String::from_utf8_lossy(bytes).into_owned();
                    if let Some(st) = get_state(hwnd) {
                        if st.pending_oauth.is_some() {
                            finish_oauth_with_input(st, url);
                        }
                    }
                    return 1;
                }
            }
            0
        }
        WM_CONNECT_DONE => {
            let res = *Box::from_raw(lparam as *mut Result<ActiveTunnel, String>);
            if let Some(st) = get_state(hwnd) {
                st.connecting = false;
                if st.exiting {
                    drop(res);
                    return 0;
                }
                match res {
                    Ok(tunnel) => {
                        let srv = tunnel.server();
                        st.status_text = format!(
                            "Connected: {} ({}, load {}%)",
                            srv.hostname, srv.station, srv.load
                        );
                        st.tunnel = Some(tunnel);
                        refresh_stats(st);
                        update_stats_timer(st);
                    }
                    Err(e) => {
                        let mut msg = if e == "Cancelled" {
                            "Disconnected".to_string()
                        } else {
                            format!("Error: {e}")
                        };
                        if e != "Cancelled" {
                            if let Some(p) = crate::wg::driver_log_path() {
                                if p.exists() {
                                    msg.push_str(&format!("  (log: {})", p.display()));
                                }
                            }
                        }
                        st.status_text = msg;
                        st.stats_text = "Idle".to_string();
                        update_stats_timer(st);
                    }
                }
                refresh_ui(st);
            }
            0
        }
        WM_OAUTH_READY => {
            let res = *Box::from_raw(lparam as *mut Result<OAuthSession, String>);
            if let Some(st) = get_state(hwnd) {
                match res {
                    Ok(session) => {
                        let redirect = session.redirect_uri.clone();
                        let reg_ok = oauth_cb::register_handler().is_ok();
                        st.pending_oauth = Some(session);
                        st.status_text = if reg_ok {
                            "Waiting for browser sign-in (or Paste Callback)...".to_string()
                        } else {
                            "Sign in, then click Paste Callback.".to_string()
                        };
                        refresh_ui(st);
                        open_url_in_browser(hwnd, &redirect);
                    }
                    Err(e) => {
                        st.status_text = format!("OAuth error: {e}");
                        refresh_ui(st);
                    }
                }
            }
            0
        }
        WM_LOGIN_DONE => {
            let res = *Box::from_raw(lparam as *mut Result<(), String>);
            if let Some(st) = get_state(hwnd) {
                match res {
                    Ok(()) => {
                        st.signed_in = true;
                        st.status_text = "Signed in. Ready to connect.".to_string();
                    }
                    Err(e) => {
                        st.status_text = format!("Login failed: {e}");
                    }
                }
                refresh_ui(st);
            }
            0
        }
        WM_SIZE => {
            if wparam == SIZE_MINIMIZED as usize {
                if let Some(st) = get_state(hwnd) {
                    if st.settings.minimize_to_tray {
                        hide_to_tray(st);
                        return 0;
                    }
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_CLOSE => {
            if let Some(st) = get_state(hwnd) {
                if st.settings.minimize_to_tray {
                    hide_to_tray(st);
                    return 0;
                }
                shutdown_and_destroy(st);
            } else {
                DestroyWindow(hwnd);
            }
            0
        }
        WM_QUERYENDSESSION => 1,
        WM_ENDSESSION => {
            if wparam != 0 {
                if let Some(st) = get_state(hwnd) {
                    st.exiting = true;
                    if st.pending_oauth.take().is_some() {
                        oauth_cb::unregister_handler();
                    }
                    st.tunnel = None;
                }
            }
            0
        }
        WM_TRAYICON => {
            let ev = lparam as u32;
            if let Some(st) = get_state(hwnd) {
                if ev == WM_RBUTTONUP {
                    show_tray_menu(st);
                } else if ev == WM_LBUTTONDBLCLK || ev == WM_LBUTTONUP {
                    restore_window(st);
                }
            }
            0
        }
        WM_COMMAND => {
            let id = wparam & 0xffff;
            let code = ((wparam >> 16) & 0xffff) as u32;
            if let Some(st) = get_state(hwnd) {
                match id {
                    ID_PROFILE_CB if code == CBN_SELCHANGE => {
                        let sel = SendMessageW(st.hwnd_profile, CB_GETCURSEL, 0, 0);
                        if sel >= 0 && (sel as usize) < PROFILES.len() {
                            st.settings.profile_index = sel as u32;
                            settings::save(&st.settings);
                        }
                    }
                    ID_KS_CHK => {
                        st.settings.killswitch = SendMessageW(st.hwnd_ks, BM_GETCHECK, 0, 0) != 0;
                        settings::save(&st.settings);
                    }
                    ID_MIN_CHK => {
                        st.settings.minimize_to_tray =
                            SendMessageW(st.hwnd_min, BM_GETCHECK, 0, 0) != 0;
                        settings::save(&st.settings);
                    }
                    ID_AUTO_CHK => {
                        st.settings.auto_connect =
                            SendMessageW(st.hwnd_auto, BM_GETCHECK, 0, 0) != 0;
                        settings::save(&st.settings);
                    }
                    ID_BTN_CONNECT => {
                        if st.connecting || st.tunnel.is_some() {
                            disconnect_or_cancel(st);
                        } else {
                            start_connect(st);
                        }
                    }
                    ID_BTN_OAUTH => start_oauth_flow(st),
                    ID_BTN_TOKEN => {
                        let font = st.font;
                        if st.pending_oauth.is_some() {
                            if let Some(cb) = prompt_input_dialog(
                                hwnd,
                                "Paste OAuth Callback",
                                "Paste nordvpn:// callback URL or exchange_token:",
                                false,
                                font,
                            ) {
                                finish_oauth_with_input(st, cb);
                            }
                        } else if let Some(tok) = prompt_input_dialog(
                            hwnd,
                            "NordVPN Access Token",
                            "Enter your NordVPN Access Token:",
                            true,
                            font,
                        ) {
                            start_token_login(st, tok);
                        }
                    }
                    ID_BTN_LOGOUT => {
                        cred_store::delete(cred_store::TARGET_TOKEN);
                        cred_store::delete(cred_store::TARGET_PRIVATE_KEY);
                        oauth_cb::unregister_handler();
                        st.pending_oauth = None;
                        st.signed_in = false;
                        st.status_text = "Signed out.".to_string();
                        refresh_ui(st);
                    }
                    IDM_OPEN => restore_window(st),
                    IDM_CONNECT => start_connect(st),
                    IDM_DISCONNECT => disconnect_or_cancel(st),
                    IDM_KILLSWITCH => {
                        st.settings.killswitch = !st.settings.killswitch;
                        settings::save(&st.settings);
                        refresh_ui(st);
                    }
                    IDM_EXIT => shutdown_and_destroy(st),
                    _ => {}
                }
            }
            0
        }
        WM_DESTROY => {
            KillTimer(hwnd, TIMER_STATS_ID);
            let mut nid: NOTIFYICONDATAW = zeroed();
            nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = 1;
            Shell_NotifyIconW(NIM_DELETE, &nid);

            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            if !ptr.is_null() {
                let mut st = Box::from_raw(ptr);
                if st.pending_oauth.take().is_some() {
                    oauth_cb::unregister_handler();
                }
                st.tunnel = None;
                if !st.custom_font.is_null() {
                    DeleteObject(st.custom_font);
                }
            }
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn create_ui_font() -> (HGDIOBJ, HGDIOBJ) {
    let mut ncm: NONCLIENTMETRICSW = zeroed();
    ncm.cbSize = size_of::<NONCLIENTMETRICSW>() as u32;
    if SystemParametersInfoW(
        SPI_GETNONCLIENTMETRICS,
        ncm.cbSize,
        (&mut ncm as *mut NONCLIENTMETRICSW).cast(),
        0,
    ) != 0
    {
        let hfont = CreateFontIndirectW(&ncm.lfMessageFont);
        if !hfont.is_null() {
            return (hfont, hfont);
        }
    }
    (null_mut(), GetStockObject(DEFAULT_GUI_FONT))
}

pub fn run() -> Result<(), String> {
    crate::wg::log_app_note(&format!(
        "app started, nordlite {}, exe={:?}, LOCALAPPDATA={:?}",
        env!("CARGO_PKG_VERSION"),
        std::env::current_exe().ok(),
        std::env::var("LOCALAPPDATA").ok()
    ));
    let saved = settings::load(PROFILES.len() as u32);
    let signed_in = cred_store::has_credentials();
    let cls_w = wide(MAIN_WND_CLASS);

    unsafe {
        let icc = INITCOMMONCONTROLSEX {
            dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_STANDARD_CLASSES,
        };
        InitCommonControlsEx(&icc);

        let hinst = GetModuleHandleW(null());
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: LoadIconW(null_mut(), IDI_SHIELD),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: (COLOR_BTNFACE + 1) as HBRUSH,
            lpszMenuName: null(),
            lpszClassName: cls_w.as_ptr(),
        };
        RegisterClassW(&wc);

        let style = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        let hwnd = CreateWindowExW(
            0,
            cls_w.as_ptr(),
            wide(&format!(
                "nordlite {} — Just a NordVPN Client",
                env!("CARGO_PKG_VERSION")
            ))
            .as_ptr(),
            style,
            200,
            200,
            380,
            325,
            null_mut(),
            null_mut(),
            hinst,
            null(),
        );
        if hwnd.is_null() {
            return Err("Failed to create main window.".to_string());
        }

        // Allow unelevated --oauth-callback and second-instance focus messages through UIPI.
        ChangeWindowMessageFilterEx(hwnd, WM_COPYDATA, MSGFLT_ALLOW, null_mut());
        ChangeWindowMessageFilterEx(hwnd, WM_SHOW_EXISTING, MSGFLT_ALLOW, null_mut());

        // Size & center window for actual monitor DPI.
        let dpi = GetDpiForWindow(hwnd).max(96);
        let cw = scale(380, dpi);
        let ch = scale(292, dpi);
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: cw,
            bottom: ch,
        };
        AdjustWindowRectEx(&mut rect, style, 0, 0);
        let ww = rect.right - rect.left;
        let wh = rect.bottom - rect.top;
        let wx = (GetSystemMetrics(SM_CXSCREEN) - ww) / 2;
        let wy = (GetSystemMetrics(SM_CYSCREEN) - wh) / 2;
        windows_sys::Win32::UI::WindowsAndMessaging::SetWindowPos(
            hwnd,
            null_mut(),
            wx,
            wy,
            ww,
            wh,
            windows_sys::Win32::UI::WindowsAndMessaging::SWP_NOZORDER,
        );

        let (custom_font, font) = create_ui_font();
        let pad = scale(16, dpi);
        let inner_w = cw - pad * 2;

        let hwnd_status = make_ctrl(
            "STATIC",
            "Disconnected",
            0,
            WS_CHILD | WS_VISIBLE,
            pad,
            scale(14, dpi),
            inner_w,
            scale(20, dpi),
            hwnd,
            ID_STATUS_LBL,
            font,
        );
        let hwnd_stats = make_ctrl(
            "STATIC",
            "Idle",
            0,
            WS_CHILD | WS_VISIBLE,
            pad,
            scale(36, dpi),
            inner_w,
            scale(18, dpi),
            hwnd,
            ID_STATS_LBL,
            font,
        );
        let hwnd_account = make_ctrl(
            "STATIC",
            "Account",
            0,
            WS_CHILD | WS_VISIBLE,
            pad,
            scale(60, dpi),
            inner_w,
            scale(18, dpi),
            hwnd,
            ID_ACCOUNT_LBL,
            font,
        );

        let _loc_lbl = make_ctrl(
            "STATIC",
            "Location:",
            0,
            WS_CHILD | WS_VISIBLE,
            pad,
            scale(92, dpi),
            scale(64, dpi),
            scale(20, dpi),
            hwnd,
            0,
            font,
        );
        let hwnd_profile = make_ctrl(
            "COMBOBOX",
            "",
            0,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | (CBS_DROPDOWNLIST as u32),
            pad + scale(70, dpi),
            scale(88, dpi),
            inner_w - scale(70, dpi),
            scale(220, dpi),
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
            "Kill Switch + IPv6 Leak Block (WFP)",
            0,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_AUTOCHECKBOX as u32),
            pad,
            scale(126, dpi),
            inner_w,
            scale(22, dpi),
            hwnd,
            ID_KS_CHK,
            font,
        );
        let hwnd_min = make_ctrl(
            "BUTTON",
            "Minimize / close to system tray",
            0,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_AUTOCHECKBOX as u32),
            pad,
            scale(152, dpi),
            inner_w,
            scale(22, dpi),
            hwnd,
            ID_MIN_CHK,
            font,
        );
        let hwnd_auto = make_ctrl(
            "BUTTON",
            "Auto-connect on launch",
            0,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_AUTOCHECKBOX as u32),
            pad,
            scale(178, dpi),
            inner_w,
            scale(22, dpi),
            hwnd,
            ID_AUTO_CHK,
            font,
        );

        let hwnd_connect = make_ctrl(
            "BUTTON",
            "Connect",
            0,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_DEFPUSHBUTTON as u32),
            pad,
            scale(212, dpi),
            inner_w,
            scale(32, dpi),
            hwnd,
            ID_BTN_CONNECT,
            font,
        );

        let gap = scale(8, dpi);
        let btn_w = (inner_w - gap * 2) / 3;
        let row_y = scale(252, dpi);
        let hwnd_oauth = make_ctrl(
            "BUTTON",
            "OAuth Login",
            0,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_PUSHBUTTON as u32),
            pad,
            row_y,
            btn_w,
            scale(28, dpi),
            hwnd,
            ID_BTN_OAUTH,
            font,
        );
        let hwnd_token = make_ctrl(
            "BUTTON",
            "Access Token",
            0,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_PUSHBUTTON as u32),
            pad + btn_w + gap,
            row_y,
            btn_w,
            scale(28, dpi),
            hwnd,
            ID_BTN_TOKEN,
            font,
        );
        let hwnd_logout = make_ctrl(
            "BUTTON",
            "Logout",
            0,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_PUSHBUTTON as u32),
            pad + (btn_w + gap) * 2,
            row_y,
            inner_w - (btn_w + gap) * 2,
            scale(28, dpi),
            hwnd,
            ID_BTN_LOGOUT,
            font,
        );

        let auto_connect = saved.auto_connect && signed_in;
        let state = Box::new(AppState {
            settings: saved,
            status_text: if signed_in {
                "Disconnected".to_string()
            } else {
                "Sign in to get started.".to_string()
            },
            stats_text: "Idle".to_string(),
            signed_in,
            connecting: false,
            exiting: false,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            tunnel: None,
            pending_oauth: None,
            custom_font,
            font,
            hwnd,
            hwnd_status,
            hwnd_stats,
            hwnd_account,
            hwnd_profile,
            hwnd_ks,
            hwnd_min,
            hwnd_auto,
            hwnd_connect,
            hwnd_oauth,
            hwnd_token,
            hwnd_logout,
        });
        let state_ptr = Box::into_raw(state);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);

        set_tray_tip(hwnd, NIM_ADD, "nordlite — Disconnected");
        refresh_ui(&*state_ptr);
        ShowWindow(hwnd, SW_SHOW);

        if auto_connect {
            start_connect(&mut *state_ptr);
        }

        let mut msg: MSG = zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    Ok(())
}
