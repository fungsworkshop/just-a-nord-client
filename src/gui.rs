//! 100% native Win32 GUI application: zero console, zero subprocesses, zero idle threads.

use crate::cred_store;
use crate::nord_api::{self, OAuthSession};
use crate::oauth_cb::{self, COPYDATA_OAUTH_MAGIC, MAIN_WND_CLASS};
use crate::settings::{self, Settings};
use crate::wg::ActiveTunnel;
use crate::winhttp::{self, WinHttpClient};
use core::mem::{size_of, zeroed};
use core::ptr::{null, null_mut};
use core::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use windows_sys::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontIndirectW, CreatePen, CreateSolidBrush, DeleteObject, DrawFocusRect,
    DrawTextW, Ellipse, EndPaint, FillRect, GetStockObject, GetSysColorBrush, InvalidateRect,
    LineTo, MoveToEx, RoundRect, SelectObject, SetBkColor, SetBkMode, SetTextColor,
    COLOR_BTNFACE, DEFAULT_GUI_FONT, DT_CENTER, DT_SINGLELINE, DT_VCENTER, FW_SEMIBOLD, HBRUSH,
    HDC, HGDIOBJ, NULL_PEN, OPAQUE, PAINTSTRUCT, PS_SOLID, TRANSPARENT,
};
use windows_sys::Win32::System::DataExchange::COPYDATASTRUCT;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, SetProcessWorkingSetSize};
use windows_sys::Win32::UI::Controls::{
    InitCommonControlsEx, DRAWITEMSTRUCT, ICC_STANDARD_CLASSES, INITCOMMONCONTROLSEX,
    ODS_DISABLED, ODS_FOCUS, ODS_SELECTED,
};
use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRectEx, AppendMenuW, ChangeWindowMessageFilterEx, CreateIconFromResourceEx,
    CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyMenu, DestroyWindow,
    DispatchMessageW, GetCursorPos, GetMessageW, GetSystemMetrics, GetWindowLongPtrW,
    GetWindowTextLengthW, GetWindowTextW, IsDialogMessageW, IsWindowVisible, KillTimer,
    LoadCursorW, LoadIconW, PostMessageW, PostQuitMessage, RegisterClassW, SendMessageW,
    SetForegroundWindow, SetTimer, SetWindowLongPtrW, SetWindowPos, SetWindowTextW, ShowWindow,
    SystemParametersInfoW, TrackPopupMenu, TranslateMessage, BM_GETCHECK, BM_SETCHECK,
    BS_AUTOCHECKBOX, BS_DEFPUSHBUTTON, BS_OWNERDRAW, BS_PUSHBUTTON, CB_ADDSTRING, CB_GETCURSEL,
    CB_SETCURSEL, CBN_SELCHANGE, CBS_DROPDOWNLIST, CS_HREDRAW, CS_VREDRAW,
    ES_AUTOHSCROLL, ES_LEFT, ES_PASSWORD, GWLP_USERDATA, HICON, ICON_BIG, ICON_SMALL, IDCANCEL,
    IDC_ARROW, IDI_SHIELD, IDOK, MF_CHECKED, MF_GRAYED, MF_SEPARATOR, MF_STRING, MF_UNCHECKED,
    MSG, MSGFLT_ALLOW, NONCLIENTMETRICSW, SIZE_MINIMIZED, SM_CXSCREEN, SM_CYSCREEN,
    SPI_GETNONCLIENTMETRICS, SWP_NOZORDER, SW_HIDE, SW_RESTORE, SW_SHOW, SW_SHOWNORMAL,
    TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RIGHTBUTTON, WM_APP, WM_CLOSE, WM_COMMAND, WM_COPYDATA,
    WM_CTLCOLORBTN, WM_CTLCOLORSTATIC, WM_DESTROY, WM_DRAWITEM, WM_ENDSESSION, WM_LBUTTONDBLCLK,
    WM_LBUTTONUP, WM_PAINT, WM_QUERYENDSESSION, WM_RBUTTONUP, WM_SETFONT, WM_SETICON, WM_SIZE,
    WM_TIMER, WNDCLASSW, WS_CAPTION, WS_CHILD, WS_CLIPCHILDREN, WS_EX_CLIENTEDGE,
    WS_EX_DLGMODALFRAME, WS_MINIMIZEBOX, WS_POPUP, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

pub const WM_SHOW_EXISTING: u32 = WM_APP + 10;

const WM_TRAYICON: u32 = WM_APP + 1;
const WM_CONNECT_DONE: u32 = WM_APP + 2;
const WM_OAUTH_READY: u32 = WM_APP + 3;
const WM_LOGIN_DONE: u32 = WM_APP + 4;
const WM_IP_DONE: u32 = WM_APP + 5;

const TIMER_STATS_ID: usize = 1;
const TIMER_STATS_MS: u32 = 2000;

const SS_RIGHT_FLAG: u32 = 0x0000_0002;
const SS_NOPREFIX_FLAG: u32 = 0x0000_0080;
const SS_CENTERIMAGE_FLAG: u32 = 0x0000_0200;
const SS_ENDELLIPSIS_FLAG: u32 = 0x0000_4000;

const APP_NAME: &str = "Just a Nord Client";

const ICON_PNG_16: &[u8] = include_bytes!("../resources/icon_16.png");
const ICON_PNG_32: &[u8] = include_bytes!("../resources/icon_32.png");

const ID_STATUS_TITLE: usize = 9;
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
const ID_VERSION_LBL: usize = 21;
const ID_IP_LBL: usize = 22;
const ID_IP_VAL: usize = 23;
const ID_BTN_IP_REFRESH: usize = 24;
const ID_IP_CITY: usize = 25;
const ID_CITY_LBL: usize = 26;
const ID_STARTUP_CHK: usize = 27;

const IDM_OPEN: usize = 200;
const IDM_STATUS: usize = 201;
const IDM_CONNECT: usize = 202;
const IDM_DISCONNECT: usize = 203;
const IDM_KILLSWITCH: usize = 204;
const IDM_EXIT: usize = 299;

const DLG_CLASS: &str = "JustANordClientInputDialog";
const ID_DLG_EDIT: usize = 301;

const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

// NordVPN brand blue color palette
const CLR_BRAND: u32 = rgb(0x46, 0x87, 0xFF);
const CLR_BRAND_PRESSED: u32 = rgb(0x2F, 0x6F, 0xEB);
const CLR_DANGER: u32 = rgb(0xDC, 0x26, 0x26);
const CLR_DANGER_PRESSED: u32 = rgb(0xB9, 0x1C, 0x1C);
const CLR_CANCEL: u32 = rgb(0x47, 0x55, 0x69);
const CLR_CANCEL_PRESSED: u32 = rgb(0x33, 0x41, 0x55);
const CLR_WHITE: u32 = rgb(255, 255, 255);
const CLR_BG: u32 = rgb(245, 246, 249);
const CLR_CARD: u32 = rgb(255, 255, 255);
const CLR_BORDER: u32 = rgb(220, 225, 234);
const CLR_DIVIDER: u32 = rgb(235, 239, 245);
const CLR_TEXT: u32 = rgb(20, 24, 33);
const CLR_MUTED: u32 = rgb(94, 104, 120);
const CLR_BTN_DISABLED: u32 = rgb(206, 214, 226);
const CLR_TEXT_DISABLED: u32 = rgb(120, 130, 145);

const CLR_DOT_IDLE: u32 = rgb(148, 163, 184);
const CLR_DOT_OK: u32 = rgb(22, 163, 74);
const CLR_DOT_WARN: u32 = rgb(217, 119, 6);
const CLR_DOT_ERR: u32 = rgb(220, 38, 38);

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

fn display_version() -> &'static str {
    let raw = env!("CARGO_PKG_VERSION");
    raw.strip_suffix(".0").unwrap_or(raw)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DotState {
    Idle,
    Connecting,
    Connected,
    Error,
}

struct IpResult {
    gen: u64,
    ip: Result<winhttp::PublicIpInfo, String>,
}

struct AppIcons {
    small: HICON,
    big: HICON,
    own_small: bool,
    own_big: bool,
}

struct AppLayout {
    dpi: u32,
    card_rect: RECT,
    settings_card_rect: RECT,
    card_div_y: i32,
    footer_div_y: i32,
    dot_rect: RECT,
}

struct AppState {
    settings: Settings,
    status_title: String,
    status_detail: String,
    stats_text: String,
    ip_text: String,
    ip_place: String,
    ip_checking: bool,
    ip_req_gen: u64,
    dot_state: DotState,
    signed_in: bool,
    connecting: bool,
    exiting: bool,
    cancel_flag: Arc<AtomicBool>,
    tunnel: Option<ActiveTunnel>,
    pending_oauth: Option<OAuthSession>,
    layout: AppLayout,
    icons: AppIcons,
    custom_fonts: Vec<HGDIOBJ>,
    font: HGDIOBJ,
    font_btn: HGDIOBJ,
    brush_bg: HBRUSH,
    brush_card: HBRUSH,
    footer_pad: i32,
    footer_row_y: i32,
    footer_gap: i32,
    footer_btn_h: i32,
    hwnd: HWND,
    hwnd_version: HWND,
    hwnd_status_title: HWND,
    hwnd_status: HWND,
    hwnd_ip_lbl: HWND,
    hwnd_ip: HWND,
    hwnd_ip_city: HWND,
    hwnd_city_lbl: HWND,
    hwnd_ip_refresh: HWND,
    hwnd_stats: HWND,
    hwnd_account: HWND,
    hwnd_loc_lbl: HWND,
    hwnd_profile: HWND,
    hwnd_ks: HWND,
    hwnd_min: HWND,
    hwnd_auto: HWND,
    hwnd_startup: HWND,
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

unsafe fn load_png_icon(bytes: &[u8], size: i32) -> (HICON, bool) {
    let icon = CreateIconFromResourceEx(
        bytes.as_ptr(),
        bytes.len() as u32,
        1,
        0x0003_0000,
        size,
        size,
        0,
    );
    if !icon.is_null() {
        (icon, true)
    } else {
        (LoadIconW(null_mut(), IDI_SHIELD), false)
    }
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

fn set_dot_state(st: &mut AppState, next: DotState) {
    if st.dot_state != next {
        st.dot_state = next;
        let accent = RECT {
            left: st.layout.card_rect.left,
            top: st.layout.card_rect.top,
            right: st.layout.card_rect.right,
            bottom: st.layout.card_rect.top + scale(6, st.layout.dpi),
        };
        unsafe {
            InvalidateRect(st.hwnd, &st.layout.dot_rect, 0);
            InvalidateRect(st.hwnd, &accent, 0);
            InvalidateRect(st.hwnd_status_title, null(), 1);
        }
    }
}

fn set_tray_tip(hwnd: HWND, hicon: HICON, msg_id: u32, tip: &str) {
    let mut nid: NOTIFYICONDATAW = unsafe { zeroed() };
    nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_TRAYICON;
    nid.hIcon = hicon;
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
                    "Handshake: {hs}  \u{00B7}  RX: {}  \u{00B7}  TX: {}",
                    format_bytes(stats.rx_bytes),
                    format_bytes(stats.tx_bytes)
                );
                if !stats.handshake_ok {
                    if let Some(log) = crate::wg::last_driver_log() {
                        let short: String = log.chars().take(60).collect();
                        text.push_str(&format!("  \u{00B7}  {short}"));
                    }
                    set_dot_state(st, DotState::Connecting);
                } else {
                    set_dot_state(st, DotState::Connected);
                }
                st.stats_text = text;
            }
            Err(code) => {
                st.stats_text = format!("Handshake: Pending (stats err {code})");
                set_dot_state(st, DotState::Connecting);
            }
        }
    } else {
        st.stats_text = "Idle".to_string();
    }
    set_text(st.hwnd_stats, &st.stats_text);
}

fn refresh_ui(st: &AppState) {
    set_text(st.hwnd_status_title, &st.status_title);
    set_text(st.hwnd_status, &st.status_detail);
    set_text(st.hwnd_ip, &st.ip_text);
    set_text(st.hwnd_ip_city, &st.ip_place);
    set_text(st.hwnd_stats, &st.stats_text);
    set_text(
        st.hwnd_account,
        &format!(
            "Account: {}",
            if st.signed_in {
                "Signed in"
            } else {
                "Not signed in"
            }
        ),
    );

    set_text(
        st.hwnd_token,
        if st.pending_oauth.is_some() {
            "Paste Callback"
        } else {
            "Access Token"
        },
    );

    unsafe {
        // Balanced footer bar:
        // - Signed in: "Account: Signed in" on the left + right-aligned "Sign out" button.
        // - Signed out: two equal 50/50 full-width buttons ("OAuth Login" | "Access Token").
        let inner_w = st.layout.card_rect.right - st.layout.card_rect.left;
        if st.signed_in {
            ShowWindow(st.hwnd_oauth, SW_HIDE);
            ShowWindow(st.hwnd_token, SW_HIDE);
            ShowWindow(st.hwnd_account, SW_SHOW);
            let out_w = scale(96, st.layout.dpi);
            SetWindowPos(
                st.hwnd_logout,
                null_mut(),
                st.footer_pad + inner_w - out_w,
                st.footer_row_y,
                out_w,
                st.footer_btn_h,
                SWP_NOZORDER,
            );
            ShowWindow(st.hwnd_logout, SW_SHOW);
        } else {
            ShowWindow(st.hwnd_logout, SW_HIDE);
            ShowWindow(st.hwnd_account, SW_HIDE);
            let half_w = (inner_w - st.footer_gap) / 2;
            SetWindowPos(
                st.hwnd_oauth,
                null_mut(),
                st.footer_pad,
                st.footer_row_y,
                half_w,
                st.footer_btn_h,
                SWP_NOZORDER,
            );
            SetWindowPos(
                st.hwnd_token,
                null_mut(),
                st.footer_pad + half_w + st.footer_gap,
                st.footer_row_y,
                inner_w - half_w - st.footer_gap,
                st.footer_btn_h,
                SWP_NOZORDER,
            );
            ShowWindow(st.hwnd_oauth, SW_SHOW);
            ShowWindow(st.hwnd_token, SW_SHOW);
        }

        EnableWindow(st.hwnd_ip_refresh, i32::from(!st.ip_checking));
        EnableWindow(
            st.hwnd_profile,
            i32::from(!st.connecting && st.tunnel.is_none()),
        );
        EnableWindow(
            st.hwnd_ks,
            i32::from(!st.connecting && st.tunnel.is_none()),
        );
        EnableWindow(
            st.hwnd_connect,
            i32::from(st.signed_in || st.connecting || st.tunnel.is_some()),
        );
        EnableWindow(st.hwnd_oauth, i32::from(!st.connecting));
        EnableWindow(
            st.hwnd_logout,
            i32::from(st.signed_in && !st.connecting && st.tunnel.is_none()),
        );
        InvalidateRect(st.hwnd_connect, null(), 0);

        SendMessageW(st.hwnd_ks, BM_SETCHECK, usize::from(st.settings.killswitch), 0);
        SendMessageW(
            st.hwnd_min,
            BM_SETCHECK,
            usize::from(st.settings.minimize_to_tray),
            0,
        );
        SendMessageW(
            st.hwnd_auto,
            BM_SETCHECK,
            usize::from(st.settings.auto_connect),
            0,
        );
        SendMessageW(
            st.hwnd_startup,
            BM_SETCHECK,
            usize::from(st.settings.run_at_startup),
            0,
        );
    }

    let tip = if let Some(tunnel) = st.tunnel.as_ref() {
        format!("{APP_NAME} \u{2014} {} ({})", st.status_title, tunnel.server().hostname)
    } else {
        format!("{APP_NAME} \u{2014} {}", st.status_title)
    };
    set_tray_tip(st.hwnd, st.icons.small, NIM_MODIFY, &tip);
}

fn start_ip_check(st: &mut AppState, delay_ms: u64, retry_once: bool) {
    st.ip_req_gen = st.ip_req_gen.wrapping_add(1);
    let gen = st.ip_req_gen;
    st.ip_checking = true;
    st.ip_text = "Checking...".to_string();
    st.ip_place.clear();
    set_text(st.hwnd_ip, &st.ip_text);
    set_text(st.hwnd_ip_city, &st.ip_place);
    unsafe {
        EnableWindow(st.hwnd_ip_refresh, 0);
    }

    let hwnd_raw = st.hwnd as usize;
    std::thread::spawn(move || {
        if delay_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(delay_ms));
        }
        let mut ip = winhttp::fetch_public_ip_info();
        if ip.is_err() && retry_once {
            std::thread::sleep(std::time::Duration::from_millis(800));
            ip = winhttp::fetch_public_ip_info();
        }
        let boxed = Box::into_raw(Box::new(IpResult { gen, ip }));
        unsafe {
            if PostMessageW(hwnd_raw as HWND, WM_IP_DONE, 0, boxed as LPARAM) == 0 {
                drop(Box::from_raw(boxed));
            }
        }
    });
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
        st.status_title = "Sign in required".to_string();
        st.status_detail = "Click OAuth Login or Access Token first.".to_string();
        set_dot_state(st, DotState::Idle);
        refresh_ui(st);
        return;
    }

    let flag = Arc::new(AtomicBool::new(false));
    st.cancel_flag = flag.clone();
    st.connecting = true;
    st.status_title = "Connecting...".to_string();
    st.status_detail = "Resolving server and opening tunnel...".to_string();
    st.stats_text = "Waiting for handshake...".to_string();
    set_dot_state(st, DotState::Connecting);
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
        st.status_title = "Cancelling...".to_string();
        st.status_detail = "Tearing down tunnel...".to_string();
        set_dot_state(st, DotState::Connecting);
        refresh_ui(st);
        return;
    }
    if st.tunnel.take().is_some() {
        st.status_title = "Disconnected".to_string();
        st.status_detail = "Ready to connect.".to_string();
        set_dot_state(st, DotState::Idle);
        refresh_stats(st);
        update_stats_timer(st);
        refresh_ui(st);
        start_ip_check(st, 450, true);
    }
}

fn start_oauth_flow(st: &mut AppState) {
    st.status_title = "Signing in...".to_string();
    st.status_detail = "Starting OAuth sign-in...".to_string();
    set_dot_state(st, DotState::Connecting);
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
    st.status_title = "Signing in...".to_string();
    st.status_detail = "Exchanging OAuth token...".to_string();
    set_dot_state(st, DotState::Connecting);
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

fn start_token_login(st: &mut AppState, raw_input: String) {
    let token = match nord_api::extract_access_token(&raw_input) {
        Ok(tok) => tok,
        Err(err) => {
            st.status_title = "Login failed".to_string();
            st.status_detail = err;
            set_dot_state(st, DotState::Error);
            refresh_ui(st);
            return;
        }
    };

    st.status_title = "Signing in...".to_string();
    st.status_detail = "Validating Access Token...".to_string();
    set_dot_state(st, DotState::Connecting);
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
        let open_w = wide(&format!("Open {APP_NAME}"));
        AppendMenuW(menu, MF_STRING, IDM_OPEN, open_w.as_ptr());
        let status_label = if let Some(t) = st.tunnel.as_ref() {
            format!("{} ({})", st.status_title, t.server().hostname)
        } else {
            st.status_title.clone()
        };
        let status_w = wide(&status_label);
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
    hicon: HICON,
) -> Option<String> {
    let hinst: HINSTANCE = GetModuleHandleW(null());
    let cls_w = wide(DLG_CLASS);
    let wc = WNDCLASSW {
        style: 0,
        lpfnWndProc: Some(dlg_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinst,
        hIcon: hicon,
        hCursor: LoadCursorW(null_mut(), IDC_ARROW),
        hbrBackground: (COLOR_BTNFACE + 1) as HBRUSH,
        lpszMenuName: null(),
        lpszClassName: cls_w.as_ptr(),
    };
    RegisterClassW(&wc);

    let dpi = GetDpiForWindow(owner).max(96);
    let cw = scale(400, dpi);
    let ch = scale(130, dpi);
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
    SendMessageW(dlg, WM_SETICON, ICON_SMALL as WPARAM, hicon as LPARAM);

    let _lbl = make_ctrl(
        "STATIC",
        prompt,
        0,
        WS_CHILD | WS_VISIBLE | SS_NOPREFIX_FLAG,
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
        scale(84, dpi),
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
        scale(84, dpi),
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

fn dot_color_for(state: DotState) -> u32 {
    match state {
        DotState::Idle => CLR_DOT_IDLE,
        DotState::Connecting => CLR_DOT_WARN,
        DotState::Connected => CLR_DOT_OK,
        DotState::Error => CLR_DOT_ERR,
    }
}

unsafe fn draw_connect_button(dis: &DRAWITEMSTRUCT, st: &AppState) {
    let hdc = dis.hDC;
    let rc = dis.rcItem;
    let disabled = (dis.itemState & ODS_DISABLED) != 0;
    let pressed = (dis.itemState & ODS_SELECTED) != 0;
    let focused = (dis.itemState & ODS_FOCUS) != 0;
    FillRect(hdc, &rc, st.brush_bg);

    let (bg_color, fg_color, border_color) = if disabled {
        (CLR_BTN_DISABLED, CLR_TEXT_DISABLED, CLR_BTN_DISABLED)
    } else if st.connecting {
        let bg = if pressed { CLR_CANCEL_PRESSED } else { CLR_CANCEL };
        (bg, CLR_WHITE, bg)
    } else if st.tunnel.is_some() {
        let bg = if pressed { CLR_DANGER_PRESSED } else { CLR_DANGER };
        (bg, CLR_WHITE, bg)
    } else {
        let bg = if pressed { CLR_BRAND_PRESSED } else { CLR_BRAND };
        (bg, CLR_WHITE, bg)
    };

    let pen = CreatePen(PS_SOLID as i32, 1, border_color);
    let brush = CreateSolidBrush(bg_color);
    let old_pen = SelectObject(hdc, pen);
    let old_brush = SelectObject(hdc, brush);
    let r = scale(6, st.layout.dpi);
    RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, r, r);

    let label = if st.connecting {
        "Cancel"
    } else if st.tunnel.is_some() {
        "Disconnect"
    } else {
        "Connect"
    };
    let mut w = wide(label);
    let old_font = SelectObject(hdc, st.font_btn);
    SetBkMode(hdc, TRANSPARENT as i32);
    SetTextColor(hdc, fg_color);
    let mut text_rc = rc;
    DrawTextW(
        hdc,
        w.as_mut_ptr(),
        (w.len() - 1) as i32,
        &mut text_rc,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );

    if focused && !disabled {
        let pad = scale(3, st.layout.dpi);
        let focus_rc = RECT {
            left: rc.left + pad,
            top: rc.top + pad,
            right: rc.right - pad,
            bottom: rc.bottom - pad,
        };
        DrawFocusRect(hdc, &focus_rc);
    }

    SelectObject(hdc, old_font);
    SelectObject(hdc, old_brush);
    SelectObject(hdc, old_pen);
    DeleteObject(brush);
    DeleteObject(pen);
}

unsafe fn paint_main_window(hwnd: HWND, st: &AppState) {
    let mut ps: PAINTSTRUCT = zeroed();
    let hdc = BeginPaint(hwnd, &mut ps);
    if hdc.is_null() {
        return;
    }

    FillRect(hdc, &ps.rcPaint, st.brush_bg);

    let dpi = st.layout.dpi;

    // Rounded white status card with crisp 1px border.
    let c = st.layout.card_rect;
    let radius = scale(8, dpi);
    let border_pen = CreatePen(PS_SOLID as i32, 1, CLR_BORDER);
    let old_pen = SelectObject(hdc, border_pen);
    let old_brush = SelectObject(hdc, st.brush_card);
    RoundRect(hdc, c.left, c.top, c.right, c.bottom, radius, radius);

    // Thin top accent bar (NordVPN blue when idle, status color when active/error).
    let accent_color = if st.dot_state == DotState::Idle {
        CLR_BRAND
    } else {
        dot_color_for(st.dot_state)
    };
    let accent_brush = CreateSolidBrush(accent_color);
    let accent_rc = RECT {
        left: c.left + scale(6, dpi),
        top: c.top + 1,
        right: c.right - scale(6, dpi),
        bottom: c.top + scale(4, dpi),
    };
    FillRect(hdc, &accent_rc, accent_brush);
    DeleteObject(accent_brush);

    // Subtle divider inside status card separating server line and Public IP row.
    let div_pen = CreatePen(PS_SOLID as i32, 1, CLR_DIVIDER);
    SelectObject(hdc, div_pen);
    let inset = scale(14, dpi);
    MoveToEx(hdc, c.left + inset, st.layout.card_div_y, null_mut());
    LineTo(hdc, c.right - inset, st.layout.card_div_y);

    // Second rounded white card for Location + Options.
    let sc = st.layout.settings_card_rect;
    SelectObject(hdc, border_pen);
    SelectObject(hdc, st.brush_card);
    RoundRect(hdc, sc.left, sc.top, sc.right, sc.bottom, radius, radius);

    // Subtle divider above account footer.
    MoveToEx(hdc, c.left, st.layout.footer_div_y, null_mut());
    LineTo(hdc, c.right, st.layout.footer_div_y);

    // Colored status indicator dot.
    let dot_brush = CreateSolidBrush(dot_color_for(st.dot_state));
    SelectObject(hdc, GetStockObject(NULL_PEN));
    SelectObject(hdc, dot_brush);
    let d = st.layout.dot_rect;
    Ellipse(hdc, d.left, d.top, d.right, d.bottom);

    SelectObject(hdc, old_brush);
    SelectObject(hdc, old_pen);
    DeleteObject(dot_brush);
    DeleteObject(div_pen);
    DeleteObject(border_pen);

    EndPaint(hwnd, &ps);
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_PAINT => {
            if let Some(st) = get_state(hwnd) {
                paint_main_window(hwnd, st);
                return 0;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_DRAWITEM => {
            let dis_ptr = lparam as *const DRAWITEMSTRUCT;
            if !dis_ptr.is_null() && wparam == ID_BTN_CONNECT {
                if let Some(st) = get_state(hwnd) {
                    draw_connect_button(&*dis_ptr, st);
                    return 1;
                }
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_CTLCOLORSTATIC => {
            let hdc = wparam as HDC;
            let ctrl = lparam as HWND;
            if let Some(st) = get_state(hwnd) {
                let in_card = ctrl == st.hwnd_status_title
                    || ctrl == st.hwnd_version
                    || ctrl == st.hwnd_status
                    || ctrl == st.hwnd_ip_lbl
                    || ctrl == st.hwnd_ip
                    || ctrl == st.hwnd_ip_city
                    || ctrl == st.hwnd_city_lbl
                    || ctrl == st.hwnd_stats
                    || ctrl == st.hwnd_loc_lbl
                    || ctrl == st.hwnd_ks
                    || ctrl == st.hwnd_min
                    || ctrl == st.hwnd_auto
                    || ctrl == st.hwnd_startup;
                SetBkMode(hdc, OPAQUE as i32);
                if in_card {
                    SetBkColor(hdc, CLR_CARD);
                    let color = if ctrl == st.hwnd_status_title {
                        if st.dot_state == DotState::Error {
                            CLR_DOT_ERR
                        } else {
                            CLR_TEXT
                        }
                    } else if ctrl == st.hwnd_ip {
                        CLR_BRAND_PRESSED
                    } else if ctrl == st.hwnd_ip_city
                        || ctrl == st.hwnd_loc_lbl
                        || ctrl == st.hwnd_ks
                        || ctrl == st.hwnd_min
                        || ctrl == st.hwnd_auto
                        || ctrl == st.hwnd_startup
                    {
                        CLR_TEXT
                    } else {
                        CLR_MUTED
                    };
                    SetTextColor(hdc, color);
                    return st.brush_card as LRESULT;
                }
                SetBkColor(hdc, CLR_BG);
                let color = if ctrl == st.hwnd_account {
                    CLR_MUTED
                } else {
                    CLR_TEXT
                };
                SetTextColor(hdc, color);
                return st.brush_bg as LRESULT;
            }
            SetBkMode(hdc, TRANSPARENT as i32);
            GetSysColorBrush(COLOR_BTNFACE) as LRESULT
        }
        WM_CTLCOLORBTN => {
            let ctrl = lparam as HWND;
            if let Some(st) = get_state(hwnd) {
                if ctrl == st.hwnd_ip_refresh {
                    return st.brush_card as LRESULT;
                }
                return st.brush_bg as LRESULT;
            }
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
                    let bytes = core::slice::from_raw_parts(
                        cds_ref.lpData as *const u8,
                        cds_ref.cbData as usize,
                    );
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
                        st.status_title = "Connected".to_string();
                        st.status_detail = format!(
                            "{}  \u{00B7}  {}  \u{00B7}  load {}%",
                            srv.hostname, srv.station, srv.load
                        );
                        st.tunnel = Some(tunnel);
                        refresh_stats(st);
                        update_stats_timer(st);
                        refresh_ui(st);
                        start_ip_check(st, 350, true);
                    }
                    Err(e) => {
                        if e == "Cancelled" {
                            st.status_title = "Disconnected".to_string();
                            st.status_detail = "Ready to connect.".to_string();
                            set_dot_state(st, DotState::Idle);
                        } else if e.contains("HTTP 401") || e.contains("HTTP 403") {
                            // Expired / revoked NordVPN session: drop stale credentials so the
                            // sign-in buttons come back instead of retrying with a dead token.
                            cred_store::delete(cred_store::TARGET_TOKEN);
                            cred_store::delete(cred_store::TARGET_PRIVATE_KEY);
                            oauth_cb::unregister_handler();
                            st.pending_oauth = None;
                            st.signed_in = false;
                            st.status_title = "Session expired".to_string();
                            st.status_detail = "Sign in again to continue.".to_string();
                            set_dot_state(st, DotState::Error);
                        } else {
                            let mut msg = e;
                            // Handshake/WireGuard failures benefit from the on-disk driver log.
                            if msg.contains("handshake") || msg.contains("WireGuard") {
                                if let Some(p) = crate::wg::driver_log_path() {
                                    if p.exists() {
                                        msg.push_str(&format!("  (log: {})", p.display()));
                                    }
                                }
                            }
                            st.status_title = "Connection failed".to_string();
                            st.status_detail = msg;
                            set_dot_state(st, DotState::Error);
                        }
                        st.stats_text = "Idle".to_string();
                        update_stats_timer(st);
                        refresh_ui(st);
                        start_ip_check(st, 300, false);
                    }
                }
            }
            0
        }
        WM_IP_DONE => {
            let res = *Box::from_raw(lparam as *mut IpResult);
            if let Some(st) = get_state(hwnd) {
                if res.gen == st.ip_req_gen {
                    st.ip_checking = false;
                    match &res.ip {
                        Ok(info) => {
                            st.ip_text = info.ip.clone();
                            st.ip_place = if !info.city.is_empty() && !info.country.is_empty() {
                                format!("{}, {}", info.city, info.country)
                            } else if !info.city.is_empty() {
                                info.city.clone()
                            } else {
                                info.country.clone()
                            };
                        }
                        Err(_) => {
                            st.ip_text = "Unavailable".to_string();
                            st.ip_place.clear();
                        }
                    }
                    set_text(st.hwnd_ip, &st.ip_text);
                    set_text(st.hwnd_ip_city, &st.ip_place);
                    EnableWindow(st.hwnd_ip_refresh, 1);
                }
            }
            0
        }
        WM_OAUTH_READY => {
            let res = *Box::from_raw(lparam as *mut Result<OAuthSession, String>);
            if let Some(st) = get_state(hwnd) {
                match res {
                    Ok(session) => {
                        let redirect = session.redirect_uri.clone();
                        let reg_res = oauth_cb::register_handler();
                        st.pending_oauth = Some(session);
                        st.status_title = "Signing in...".to_string();
                        st.status_detail = match &reg_res {
                            Ok(cmd) => {
                                crate::wg::log_app_note(&format!("oauth handler registered: {cmd}"));
                                "Waiting for browser sign-in (or Paste Callback)...".to_string()
                            }
                            Err(err) => {
                                crate::wg::log_app_note(&format!(
                                    "oauth handler register FAILED: {err}"
                                ));
                                format!("Auto-callback unavailable ({err}). Use Paste Callback.")
                            }
                        };
                        set_dot_state(st, DotState::Connecting);
                        refresh_ui(st);
                        open_url_in_browser(hwnd, &redirect);
                    }
                    Err(e) => {
                        st.status_title = "OAuth failed".to_string();
                        st.status_detail = e;
                        set_dot_state(st, DotState::Error);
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
                        st.status_title = "Disconnected".to_string();
                        st.status_detail = "Signed in. Ready to connect.".to_string();
                        set_dot_state(st, DotState::Idle);
                    }
                    Err(e) => {
                        st.status_title = "Login failed".to_string();
                        st.status_detail = e;
                        set_dot_state(st, DotState::Error);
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
                    ID_STARTUP_CHK => {
                        let want = SendMessageW(st.hwnd_startup, BM_GETCHECK, 0, 0) != 0;
                        match settings::set_startup_enabled(want) {
                            Ok(()) => st.settings.run_at_startup = want,
                            Err(err) => {
                                st.settings.run_at_startup = settings::is_startup_enabled();
                                st.status_detail = err;
                                refresh_ui(st);
                            }
                        }
                    }
                    ID_BTN_IP_REFRESH => {
                        start_ip_check(st, 0, false);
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
                        let icon = st.icons.small;
                        if st.pending_oauth.is_some() {
                            if let Some(cb) = prompt_input_dialog(
                                hwnd,
                                "Paste OAuth Callback",
                                "Paste nordvpn:// callback URL or exchange_token:",
                                false,
                                font,
                                icon,
                            ) {
                                finish_oauth_with_input(st, cb);
                            }
                        } else if let Some(tok) = prompt_input_dialog(
                            hwnd,
                            "NordVPN Access Token",
                            "Enter Access Token or paste URL containing token:",
                            true,
                            font,
                            icon,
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
                        st.status_title = "Signed out".to_string();
                        st.status_detail = "Sign in to get started.".to_string();
                        set_dot_state(st, DotState::Idle);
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
                if st.icons.own_big {
                    DestroyIcon(st.icons.big);
                }
                if st.icons.own_small {
                    DestroyIcon(st.icons.small);
                }
                for hf in st.custom_fonts.drain(..) {
                    if !hf.is_null() {
                        DeleteObject(hf);
                    }
                }
                if !st.brush_card.is_null() {
                    DeleteObject(st.brush_card);
                }
                if !st.brush_bg.is_null() {
                    DeleteObject(st.brush_bg);
                }
            }
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

struct UiFonts {
    regular: HGDIOBJ,
    title: HGDIOBJ,
    ip: HGDIOBJ,
    btn: HGDIOBJ,
    small: HGDIOBJ,
    owned: Vec<HGDIOBJ>,
}

unsafe fn create_ui_fonts() -> UiFonts {
    let mut ncm: NONCLIENTMETRICSW = zeroed();
    ncm.cbSize = size_of::<NONCLIENTMETRICSW>() as u32;
    if SystemParametersInfoW(
        SPI_GETNONCLIENTMETRICS,
        ncm.cbSize,
        (&mut ncm as *mut NONCLIENTMETRICSW).cast(),
        0,
    ) != 0
    {
        let mut owned = Vec::with_capacity(5);
        let base_lf = ncm.lfMessageFont;
        let regular = CreateFontIndirectW(&base_lf);
        if !regular.is_null() {
            owned.push(regular);

            let mut title_lf = base_lf;
            title_lf.lfHeight = ((base_lf.lfHeight as f32) * 1.18).round() as i32;
            title_lf.lfWeight = FW_SEMIBOLD as i32;
            let title = CreateFontIndirectW(&title_lf);
            let title_h = if !title.is_null() {
                owned.push(title);
                title
            } else {
                regular
            };

            let mut ip_lf = base_lf;
            ip_lf.lfHeight = ((base_lf.lfHeight as f32) * 1.02).round() as i32;
            ip_lf.lfWeight = FW_SEMIBOLD as i32;
            let ip = CreateFontIndirectW(&ip_lf);
            let ip_h = if !ip.is_null() {
                owned.push(ip);
                ip
            } else {
                regular
            };

            let mut btn_lf = base_lf;
            btn_lf.lfHeight = ((base_lf.lfHeight as f32) * 1.05).round() as i32;
            btn_lf.lfWeight = FW_SEMIBOLD as i32;
            let btn = CreateFontIndirectW(&btn_lf);
            let btn_h = if !btn.is_null() {
                owned.push(btn);
                btn
            } else {
                regular
            };

            let mut small_lf = base_lf;
            small_lf.lfHeight = ((base_lf.lfHeight as f32) * 0.92).round() as i32;
            let small = CreateFontIndirectW(&small_lf);
            let small_h = if !small.is_null() {
                owned.push(small);
                small
            } else {
                regular
            };

            return UiFonts {
                regular,
                title: title_h,
                ip: ip_h,
                btn: btn_h,
                small: small_h,
                owned,
            };
        }
    }
    let fallback = GetStockObject(DEFAULT_GUI_FONT);
    UiFonts {
        regular: fallback,
        title: fallback,
        ip: fallback,
        btn: fallback,
        small: fallback,
        owned: Vec::new(),
    }
}

pub fn run() -> Result<(), String> {
    let ver = display_version();
    crate::wg::log_app_note(&format!(
        "app started, {APP_NAME} v{ver}, exe={:?}, LOCALAPPDATA={:?}",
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

        let (small_icon, own_small) = load_png_icon(ICON_PNG_16, 16);
        let (big_icon, own_big) = load_png_icon(ICON_PNG_32, 32);

        let brush_bg = CreateSolidBrush(CLR_BG);
        let brush_card = CreateSolidBrush(CLR_CARD);

        let hinst = GetModuleHandleW(null());
        let wc = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: big_icon,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: brush_bg,
            lpszMenuName: null(),
            lpszClassName: cls_w.as_ptr(),
        };
        RegisterClassW(&wc);

        let style = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
        let hwnd = CreateWindowExW(
            0,
            cls_w.as_ptr(),
            wide(APP_NAME).as_ptr(),
            style,
            200,
            200,
            420,
            450,
            null_mut(),
            null_mut(),
            hinst,
            null(),
        );
        if hwnd.is_null() {
            if own_big {
                DestroyIcon(big_icon);
            }
            if own_small {
                DestroyIcon(small_icon);
            }
            DeleteObject(brush_card);
            DeleteObject(brush_bg);
            return Err("Failed to create main window.".to_string());
        }

        SendMessageW(hwnd, WM_SETICON, ICON_SMALL as WPARAM, small_icon as LPARAM);
        SendMessageW(hwnd, WM_SETICON, ICON_BIG as WPARAM, big_icon as LPARAM);

        // Allow unelevated --oauth-callback and second-instance focus messages through UIPI.
        ChangeWindowMessageFilterEx(hwnd, WM_COPYDATA, MSGFLT_ALLOW, null_mut());
        ChangeWindowMessageFilterEx(hwnd, WM_SHOW_EXISTING, MSGFLT_ALLOW, null_mut());

        // Size & center window for actual monitor DPI.
        let dpi = GetDpiForWindow(hwnd).max(96);
        let cw = scale(420, dpi);
        let ch = scale(450, dpi);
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
        SetWindowPos(hwnd, null_mut(), wx, wy, ww, wh, SWP_NOZORDER);

        let fonts = create_ui_fonts();
        let pad = scale(16, dpi);
        let inner_w = cw - pad * 2;

        // Card 1: Status card geometry.
        let card_y = scale(14, dpi);
        let card_h = scale(148, dpi);
        let card_rect = RECT {
            left: pad,
            top: card_y,
            right: pad + inner_w,
            bottom: card_y + card_h,
        };
        let cpad = scale(14, dpi);
        let cx = card_rect.left + cpad;
        let c_inner_w = inner_w - cpad * 2;
        let card_div_y = card_y + scale(61, dpi);
        let dot_d = scale(10, dpi);
        let dot_rect = RECT {
            left: cx,
            top: card_y + scale(19, dpi),
            right: cx + dot_d,
            bottom: card_y + scale(19, dpi) + dot_d,
        };

        // Card 2: Settings card geometry.
        let scard_y = scale(174, dpi);
        let scard_h = scale(152, dpi);
        let settings_card_rect = RECT {
            left: pad,
            top: scard_y,
            right: pad + inner_w,
            bottom: scard_y + scard_h,
        };
        let footer_div_y = scale(394, dpi);

        let layout = AppLayout {
            dpi,
            card_rect,
            settings_card_rect,
            card_div_y,
            footer_div_y,
            dot_rect,
        };

        // Inside status card (single version label top-right).
        let ver_w = scale(56, dpi);
        let title_x = dot_rect.right + scale(8, dpi);
        let hwnd_status_title = make_ctrl(
            "STATIC",
            "Disconnected",
            0,
            WS_CHILD | WS_VISIBLE | SS_NOPREFIX_FLAG | SS_ENDELLIPSIS_FLAG,
            title_x,
            card_y + scale(13, dpi),
            card_rect.right - cpad - ver_w - title_x - scale(4, dpi),
            scale(23, dpi),
            hwnd,
            ID_STATUS_TITLE,
            fonts.title,
        );
        let hwnd_version = make_ctrl(
            "STATIC",
            &format!("v{ver}"),
            0,
            WS_CHILD | WS_VISIBLE | SS_RIGHT_FLAG | SS_NOPREFIX_FLAG,
            card_rect.right - cpad - ver_w,
            card_y + scale(16, dpi),
            ver_w,
            scale(18, dpi),
            hwnd,
            ID_VERSION_LBL,
            fonts.small,
        );
        let hwnd_status = make_ctrl(
            "STATIC",
            "Ready to connect.",
            0,
            WS_CHILD | WS_VISIBLE | SS_NOPREFIX_FLAG | SS_ENDELLIPSIS_FLAG,
            cx,
            card_y + scale(37, dpi),
            c_inner_w,
            scale(18, dpi),
            hwnd,
            ID_STATUS_LBL,
            fonts.small,
        );

        let ip_lbl_w = scale(92, dpi);
        let ref_w = scale(60, dpi);
        let ip_row_y = card_y + scale(69, dpi);
        let hwnd_ip_lbl = make_ctrl(
            "STATIC",
            "Public IP",
            0,
            WS_CHILD | WS_VISIBLE | SS_NOPREFIX_FLAG | SS_CENTERIMAGE_FLAG,
            cx,
            ip_row_y,
            ip_lbl_w,
            scale(24, dpi),
            hwnd,
            ID_IP_LBL,
            fonts.small,
        );
        let hwnd_ip = make_ctrl(
            "STATIC",
            "Checking...",
            0,
            WS_CHILD | WS_VISIBLE | SS_NOPREFIX_FLAG | SS_CENTERIMAGE_FLAG | SS_ENDELLIPSIS_FLAG,
            cx + ip_lbl_w + scale(2, dpi),
            ip_row_y,
            c_inner_w - ip_lbl_w - ref_w - scale(6, dpi),
            scale(24, dpi),
            hwnd,
            ID_IP_VAL,
            fonts.ip,
        );
        let city_lbl_w = scale(92, dpi);
        let hwnd_city_lbl = make_ctrl(
            "STATIC",
            "City / Country",
            0,
            WS_CHILD | WS_VISIBLE | SS_NOPREFIX_FLAG | SS_CENTERIMAGE_FLAG,
            cx,
            card_y + scale(96, dpi),
            city_lbl_w,
            scale(18, dpi),
            hwnd,
            ID_CITY_LBL,
            fonts.small,
        );
        let hwnd_ip_city = make_ctrl(
            "STATIC",
            "",
            0,
            WS_CHILD | WS_VISIBLE | SS_NOPREFIX_FLAG | SS_ENDELLIPSIS_FLAG,
            cx + city_lbl_w + scale(2, dpi),
            card_y + scale(96, dpi),
            c_inner_w - city_lbl_w - scale(2, dpi),
            scale(18, dpi),
            hwnd,
            ID_IP_CITY,
            fonts.regular,
        );
        let hwnd_ip_refresh = make_ctrl(
            "BUTTON",
            "Refresh",
            0,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_PUSHBUTTON as u32),
            card_rect.right - cpad - ref_w,
            ip_row_y + scale(1, dpi),
            ref_w,
            scale(22, dpi),
            hwnd,
            ID_BTN_IP_REFRESH,
            fonts.small,
        );
        let hwnd_stats = make_ctrl(
            "STATIC",
            "Idle",
            0,
            WS_CHILD | WS_VISIBLE | SS_NOPREFIX_FLAG | SS_ENDELLIPSIS_FLAG,
            cx,
            card_y + scale(119, dpi),
            c_inner_w,
            scale(18, dpi),
            hwnd,
            ID_STATS_LBL,
            fonts.small,
        );

        // Card 2: Location & options.
        let loc_y = scard_y + scale(14, dpi);
        let loc_lbl_w = scale(64, dpi);
        let hwnd_loc_lbl = make_ctrl(
            "STATIC",
            "Location",
            0,
            WS_CHILD | WS_VISIBLE | SS_NOPREFIX_FLAG | SS_CENTERIMAGE_FLAG,
            cx,
            loc_y,
            loc_lbl_w,
            scale(24, dpi),
            hwnd,
            0,
            fonts.regular,
        );
        let hwnd_profile = make_ctrl(
            "COMBOBOX",
            "",
            0,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | (CBS_DROPDOWNLIST as u32),
            cx + loc_lbl_w + scale(6, dpi),
            loc_y,
            c_inner_w - loc_lbl_w - scale(6, dpi),
            scale(220, dpi),
            hwnd,
            ID_PROFILE_CB,
            fonts.regular,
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
            cx,
            scard_y + scale(48, dpi),
            c_inner_w,
            scale(22, dpi),
            hwnd,
            ID_KS_CHK,
            fonts.regular,
        );
        let hwnd_min = make_ctrl(
            "BUTTON",
            "Minimize / close to system tray",
            0,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_AUTOCHECKBOX as u32),
            cx,
            scard_y + scale(72, dpi),
            c_inner_w,
            scale(22, dpi),
            hwnd,
            ID_MIN_CHK,
            fonts.regular,
        );
        let hwnd_auto = make_ctrl(
            "BUTTON",
            "Auto-connect on launch",
            0,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_AUTOCHECKBOX as u32),
            cx,
            scard_y + scale(96, dpi),
            c_inner_w,
            scale(22, dpi),
            hwnd,
            ID_AUTO_CHK,
            fonts.regular,
        );
        let hwnd_startup = make_ctrl(
            "BUTTON",
            "Run at Windows startup",
            0,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_AUTOCHECKBOX as u32),
            cx,
            scard_y + scale(120, dpi),
            c_inner_w,
            scale(22, dpi),
            hwnd,
            ID_STARTUP_CHK,
            fonts.regular,
        );

        let hwnd_connect = make_ctrl(
            "BUTTON",
            "Connect",
            0,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_OWNERDRAW as u32),
            pad,
            scale(340, dpi),
            inner_w,
            scale(40, dpi),
            hwnd,
            ID_BTN_CONNECT,
            fonts.btn,
        );

        // Balanced footer bar.
        let gap = scale(8, dpi);
        let row_y = scale(406, dpi);
        let btn_w = (inner_w - gap) / 2;
        let hwnd_account = make_ctrl(
            "STATIC",
            "Account: Signed in",
            0,
            WS_CHILD | WS_VISIBLE | SS_NOPREFIX_FLAG | SS_CENTERIMAGE_FLAG,
            pad,
            row_y,
            inner_w - scale(108, dpi),
            scale(28, dpi),
            hwnd,
            ID_ACCOUNT_LBL,
            fonts.small,
        );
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
            fonts.regular,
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
            fonts.regular,
        );
        let hwnd_logout = make_ctrl(
            "BUTTON",
            "Sign out",
            0,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | (BS_PUSHBUTTON as u32),
            pad + (btn_w + gap) * 2,
            row_y,
            inner_w - (btn_w + gap) * 2,
            scale(28, dpi),
            hwnd,
            ID_BTN_LOGOUT,
            fonts.regular,
        );

        let auto_connect = saved.auto_connect && signed_in;
        let state = Box::new(AppState {
            settings: saved,
            status_title: "Disconnected".to_string(),
            status_detail: if signed_in {
                "Ready to connect.".to_string()
            } else {
                "Sign in to get started.".to_string()
            },
            stats_text: "Idle".to_string(),
            ip_text: "\u{2014}".to_string(),
            ip_place: String::new(),
            ip_checking: false,
            ip_req_gen: 0,
            dot_state: DotState::Idle,
            signed_in,
            connecting: false,
            exiting: false,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            tunnel: None,
            pending_oauth: None,
            layout,
            icons: AppIcons {
                small: small_icon,
                big: big_icon,
                own_small,
                own_big,
            },
            custom_fonts: fonts.owned,
            font: fonts.regular,
            font_btn: fonts.btn,
            brush_bg,
            brush_card,
            footer_pad: pad,
            footer_row_y: row_y,
            footer_gap: gap,
            footer_btn_h: scale(28, dpi),
            hwnd,
            hwnd_version,
            hwnd_status_title,
            hwnd_status,
            hwnd_ip_lbl,
            hwnd_ip,
            hwnd_ip_city,
            hwnd_city_lbl,
            hwnd_ip_refresh,
            hwnd_stats,
            hwnd_account,
            hwnd_loc_lbl,
            hwnd_profile,
            hwnd_ks,
            hwnd_min,
            hwnd_auto,
            hwnd_startup,
            hwnd_connect,
            hwnd_oauth,
            hwnd_token,
            hwnd_logout,
        });
        let state_ptr = Box::into_raw(state);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);

        set_tray_tip(
            hwnd,
            small_icon,
            NIM_ADD,
            &format!("{APP_NAME} \u{2014} Disconnected"),
        );
        refresh_ui(&*state_ptr);
        ShowWindow(hwnd, SW_SHOW);

        if auto_connect {
            start_connect(&mut *state_ptr);
        } else {
            start_ip_check(&mut *state_ptr, 0, false);
        }

        let mut msg: MSG = zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    Ok(())
}
