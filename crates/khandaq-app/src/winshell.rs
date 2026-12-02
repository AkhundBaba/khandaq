//! Windows-only window plumbing for the custom frame and for single instance.
//!
//! **Snap Layouts.** The main window has no OS title bar (`decorations(false)`);
//! the page draws the caption buttons in its 52 px top bar. Windows 11 opens
//! its Snap Layouts flyout only when the top-level window answers
//! `WM_NCHITTEST` with `HTMAXBUTTON`, but WebView2 covers the whole client
//! area and answers hit tests itself. So a small child window without a
//! redirection surface (it draws nothing; the page's button shows through)
//! sits over the page's maximise button, above the webview, and answers
//! `HTMAXBUTTON` itself, as Windows Terminal's caption does. Clicks on that
//! spot then arrive as non-client messages and are handled here (maximise or
//! restore); hover and press are passed to the page as `kq:caption` events so
//! the button still looks right.
//!
//! **Single instance.** A second `khandaq-app.exe` (a toast click, the tray's
//! left click, the Start menu) hands its arguments to the running one with
//! `WM_COPYDATA` and exits. The running window is found by a window property.

use std::sync::OnceLock;

use tauri::{AppHandle, Emitter};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::ScreenToClient;
use windows::Win32::System::DataExchange::COPYDATASTRUCT;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::GetDpiForWindow;
use windows::Win32::UI::Input::KeyboardAndMouse::{TME_LEAVE, TME_NONCLIENT, TRACKMOUSEEVENT, TrackMouseEvent};
use windows::Win32::UI::Shell::{DefSubclassProc, SetWindowSubclass};
use windows::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, CreateWindowExW, DefWindowProcW, EnumWindows, GetClientRect, GetParent, GetPropW, GetWindowThreadProcessId,
    HTMAXBUTTON, HWND_TOP, IsZoomed, RegisterClassW, SMTO_ABORTIFHUNG, SW_MAXIMIZE, SW_RESTORE, SWP_NOACTIVATE, SendMessageTimeoutW,
    SetPropW, SetWindowPos, ShowWindow, WM_COPYDATA, WM_ERASEBKGND, WM_NCHITTEST, WM_NCLBUTTONDBLCLK, WM_NCLBUTTONDOWN, WM_NCLBUTTONUP,
    WM_NCMOUSELEAVE, WM_NCMOUSEMOVE, WM_SIZE, WNDCLASSW, WS_CHILD, WS_CLIPSIBLINGS, WS_EX_NOACTIVATE, WS_EX_NOREDIRECTIONBITMAP,
    WS_VISIBLE,
};
use windows::core::{BOOL, HSTRING, w};

/// Page caption buttons: 46 x 32 CSS px each, minimise, maximise, close,
/// from the physical right edge.
const BUTTON_W: i32 = 46;
const BUTTON_H: i32 = 32;
const COPYDATA_ARGS: usize = 0x4B51_4152; // "KQAR"
/// Whether this process runs with an elevated (administrator) token.
///
/// An elevated start is its own instance: an elevated sender can reach a
/// normal window but not the other way round (UIPI blocks `WM_COPYDATA`
/// upwards), and WebView2 will not share one user-data folder between the two
/// levels. Handing an elevated start over to the running normal window made
/// "Run as administrator" do nothing.
pub fn is_elevated() -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    static ELEVATED: OnceLock<bool> = OnceLock::new();
    *ELEVATED.get_or_init(|| {
        let mut token = HANDLE::default();
        // SAFETY: querying our own token; the handle is closed before returning.
        unsafe {
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
                return false;
            }
            let mut info = TOKEN_ELEVATION::default();
            let mut len = 0u32;
            let ok =
                GetTokenInformation(token, TokenElevation, Some((&raw mut info).cast()), size_of::<TOKEN_ELEVATION>() as u32, &mut len)
                    .is_ok();
            let _ = CloseHandle(token);
            ok && info.TokenIsElevated != 0
        }
    })
}

/// WebView2 cannot share one user-data folder between an elevated and a
/// normal process, so an administrator start gets its own (`None` otherwise:
/// the default folder).
pub fn admin_webview_dir() -> Option<std::path::PathBuf> {
    is_elevated().then(|| {
        let base = std::env::var_os("LOCALAPPDATA").map(std::path::PathBuf::from).unwrap_or_else(std::env::temp_dir);
        base.join("org.alkhandaq.app").join("EBWebView-admin")
    })
}

fn prop(demo: bool) -> windows::core::PCWSTR {
    match (demo, is_elevated()) {
        (false, false) => w!("AlKhandaqMain"),
        (true, false) => w!("AlKhandaqMainDemo"),
        (false, true) => w!("AlKhandaqMainAdmin"),
        (true, true) => w!("AlKhandaqMainDemoAdmin"),
    }
}

static APP: OnceLock<AppHandle> = OnceLock::new();
static OVERLAY: OnceLock<isize> = OnceLock::new();
/// Called with the arguments another instance handed over.
type OnArgs = Box<dyn Fn(&AppHandle, Vec<String>) + Send + Sync>;
static ON_ARGS: OnceLock<OnArgs> = OnceLock::new();

fn scale(hwnd: HWND) -> i32 {
    // SAFETY: plain query on our own window.
    let dpi = unsafe { GetDpiForWindow(hwnd) };
    if dpi == 0 { 96 } else { dpi as i32 }
}

/// The maximise button's rectangle in client pixels.
fn max_button(hwnd: HWND) -> RECT {
    let mut client = RECT::default();
    // SAFETY: valid window and out pointer.
    let _ = unsafe { GetClientRect(hwnd, &mut client) };
    let dpi = scale(hwnd);
    let px = |css: i32| css * dpi / 96;
    RECT { left: client.right - px(2 * BUTTON_W), right: client.right - px(BUTTON_W), top: 0, bottom: px(BUTTON_H) }
}

fn caption(state: &str) {
    if let Some(app) = APP.get() {
        let _ = app.emit("kq:caption", state);
    }
}

/// Hover, press and click on the maximise button, as non-client messages to
/// `hwnd` (tracking) about the top-level window `top`.
fn max_button_mouse(hwnd: HWND, top: HWND, msg: u32, wp: WPARAM) -> Option<LRESULT> {
    match msg {
        WM_NCMOUSEMOVE if wp.0 == HTMAXBUTTON as usize => {
            let mut tme = TRACKMOUSEEVENT {
                cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                dwFlags: TME_LEAVE | TME_NONCLIENT,
                hwndTrack: hwnd,
                dwHoverTime: 0,
            };
            // SAFETY: valid struct for our window.
            let _ = unsafe { TrackMouseEvent(&mut tme) };
            caption("hover");
            Some(LRESULT(0))
        }
        WM_NCMOUSELEAVE => {
            caption("leave");
            None
        }
        WM_NCLBUTTONDOWN | WM_NCLBUTTONDBLCLK if wp.0 == HTMAXBUTTON as usize => {
            caption("press");
            Some(LRESULT(0))
        }
        WM_NCLBUTTONUP if wp.0 == HTMAXBUTTON as usize => {
            caption("hover");
            // SAFETY: our own window.
            unsafe {
                let _ = ShowWindow(top, if IsZoomed(top).as_bool() { SW_RESTORE } else { SW_MAXIMIZE });
            }
            Some(LRESULT(0))
        }
        _ => None,
    }
}

unsafe extern "system" fn main_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM, _id: usize, _data: usize) -> LRESULT {
    match msg {
        WM_NCHITTEST => {
            let mut pt = POINT { x: (lp.0 & 0xffff) as i16 as i32, y: ((lp.0 >> 16) & 0xffff) as i16 as i32 };
            // SAFETY: valid window and point.
            let _ = unsafe { ScreenToClient(hwnd, &mut pt) };
            let r = max_button(hwnd);
            // The top few pixels stay the resize edge while restored.
            let edge = if unsafe { IsZoomed(hwnd) }.as_bool() { 0 } else { 4 * scale(hwnd) / 96 };
            if pt.x >= r.left && pt.x < r.right && pt.y >= edge && pt.y < r.bottom {
                return LRESULT(HTMAXBUTTON as isize);
            }
        }
        WM_NCMOUSEMOVE | WM_NCMOUSELEAVE | WM_NCLBUTTONDOWN | WM_NCLBUTTONDBLCLK | WM_NCLBUTTONUP => {
            if let Some(done) = max_button_mouse(hwnd, hwnd, msg, wp) {
                return done;
            }
        }
        WM_SIZE => place_overlay(hwnd),
        WM_COPYDATA => {
            // SAFETY: the sender passes a COPYDATASTRUCT that lives for this call.
            let cds = unsafe { &*(lp.0 as *const COPYDATASTRUCT) };
            if cds.dwData == COPYDATA_ARGS && !cds.lpData.is_null() && cds.cbData % 2 == 0 && cds.cbData <= 8192 {
                // SAFETY: cbData bytes of UTF-16 at lpData, checked above.
                let units = unsafe { std::slice::from_raw_parts(cds.lpData as *const u16, cds.cbData as usize / 2) };
                let args: Vec<String> = String::from_utf16_lossy(units).split('\n').map(str::to_owned).collect();
                if let (Some(app), Some(on_args)) = (APP.get(), ON_ARGS.get()) {
                    on_args(app, args);
                }
                return LRESULT(1);
            }
        }
        _ => {}
    }
    // SAFETY: forwarding to the next procedure in the chain.
    unsafe { DefSubclassProc(hwnd, msg, wp, lp) }
}

unsafe extern "system" fn overlay_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        // The whole overlay is the maximise button: Snap Layouts open here.
        WM_NCHITTEST => return LRESULT(HTMAXBUTTON as isize),
        WM_ERASEBKGND => return LRESULT(1),
        WM_NCMOUSEMOVE | WM_NCMOUSELEAVE | WM_NCLBUTTONDOWN | WM_NCLBUTTONDBLCLK | WM_NCLBUTTONUP => {
            // SAFETY: the overlay's parent is the main window.
            if let Ok(top) = unsafe { GetParent(hwnd) }
                && let Some(done) = max_button_mouse(hwnd, top, msg, wp)
            {
                return done;
            }
        }
        _ => {}
    }
    // SAFETY: default handling.
    unsafe { DefWindowProcW(hwnd, msg, wp, lp) }
}

fn place_overlay(parent: HWND) {
    let Some(&overlay) = OVERLAY.get() else { return };
    let r = max_button(parent);
    // SAFETY: both windows are ours; keeps the overlay above the webview.
    let _ = unsafe { SetWindowPos(HWND(overlay as _), Some(HWND_TOP), r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOACTIVATE) };
}

/// Hooks the main window: Snap Layouts on the page's maximise button, and
/// arguments from later instances (handed to `on_args`).
pub fn install(
    app: &AppHandle,
    hwnd: HWND,
    frameless: bool,
    demo: bool,
    on_args: impl Fn(&AppHandle, Vec<String>) + Send + Sync + 'static,
) {
    let _ = APP.set(app.clone());
    let _ = ON_ARGS.set(Box::new(on_args));
    // SAFETY: our own window; the subclass lives as long as the window.
    unsafe {
        let _ = SetPropW(hwnd, prop(demo), Some(windows::Win32::Foundation::HANDLE(1 as _)));
        let _ = SetWindowSubclass(hwnd, Some(main_proc), 1, 0);
    }
    if !frameless {
        return;
    }
    // SAFETY: registering a class and creating a child window of our own.
    unsafe {
        let Ok(module) = GetModuleHandleW(None) else { return };
        let class = WNDCLASSW {
            lpfnWndProc: Some(overlay_proc),
            hInstance: module.into(),
            lpszClassName: w!("AlKhandaqCaption"),
            ..Default::default()
        };
        RegisterClassW(&class);
        // No redirection bitmap: the window draws nothing, so the page's
        // button shows through it.
        let overlay = CreateWindowExW(
            WS_EX_NOREDIRECTIONBITMAP | WS_EX_NOACTIVATE,
            w!("AlKhandaqCaption"),
            w!(""),
            WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
            0,
            0,
            1,
            1,
            Some(hwnd),
            None,
            Some(module.into()),
            None,
        );
        match overlay {
            Ok(overlay) => {
                let _ = OVERLAY.set(overlay.0 as isize);
            }
            Err(e) => {
                tracing::warn!("no Snap Layouts on the maximise button: {e}");
                return;
            }
        }
    }
    place_overlay(hwnd);
}

/// What `find_main` looks for and where it puts the window.
struct Search {
    demo: bool,
    found: HWND,
}

unsafe extern "system" fn find_main(hwnd: HWND, out: LPARAM) -> BOOL {
    // SAFETY: reading a property; `out` points at the caller's Search.
    unsafe {
        let search = &mut *(out.0 as *mut Search);
        if !GetPropW(hwnd, prop(search.demo)).is_invalid() {
            search.found = hwnd;
            return BOOL(0);
        }
    }
    BOOL(1)
}

/// Hands `args` to a running instance's main window. False when there is none.
pub fn forward(args: &[String], demo: bool) -> bool {
    let mut search = Search { demo, found: HWND::default() };
    // SAFETY: the callback writes through the pointer we pass, during this call.
    let _ = unsafe { EnumWindows(Some(find_main), LPARAM(&mut search as *mut Search as isize)) };
    let target = search.found;
    if target.is_invalid() {
        return false;
    }
    let text: Vec<u16> = args.join("\n").encode_utf16().collect();
    let cds = COPYDATASTRUCT { dwData: COPYDATA_ARGS, cbData: (text.len() * 2) as u32, lpData: text.as_ptr() as *mut _ };
    // SAFETY: plain calls; `cds` and `text` outlive the synchronous send.
    unsafe {
        let mut pid = 0;
        GetWindowThreadProcessId(target, Some(&mut pid));
        // We were just started by the person: let the running app come forward.
        let _ = AllowSetForegroundWindow(pid);
        let mut result = 0;
        SendMessageTimeoutW(
            target,
            WM_COPYDATA,
            WPARAM(0),
            LPARAM(&cds as *const COPYDATASTRUCT as isize),
            SMTO_ABORTIFHUNG,
            5000,
            Some(&mut result),
        )
        .0 != 0
    }
}

/// True if another app instance holds the lock. The lock lives as long as the process.
pub fn already_running(demo: bool) -> bool {
    use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
    use windows::Win32::System::Threading::CreateMutexW;
    let name = HSTRING::from(match (demo, is_elevated()) {
        (false, false) => r"Local\AlKhandaqApp",
        (true, false) => r"Local\AlKhandaqAppDemo",
        (false, true) => r"Local\AlKhandaqAppAdmin",
        (true, true) => r"Local\AlKhandaqAppDemoAdmin",
    });
    // SAFETY: creating a named mutex; the handle is leaked on purpose.
    match unsafe { CreateMutexW(None, true, &name) } {
        Ok(_) => (unsafe { GetLastError() }) == ERROR_ALREADY_EXISTS,
        Err(_) => false,
    }
}
