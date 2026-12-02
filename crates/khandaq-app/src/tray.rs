//! Tray icon (16 px state icons from the logo kit, matched to the taskbar
//! theme), its menu, and the flyout window shown on left click (Windows).
//! On Linux the indicator shows the menu only, as the Ubuntu board draws it.
//! On macOS the menu-bar item is the black logo symbol as a template image
//! (macOS tints it for light and dark menu bars, so it cannot carry colour),
//! with "▲" beside it while the Mac is at risk or critical; a click shows the menu.

use std::sync::Arc;

use khandaq_core::ipc::{Request, StatusData};
use khandaq_core::score::Verdict;
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, PhysicalPosition, WebviewUrl, WebviewWindowBuilder, WindowEvent, Wry};

use crate::Shared;
use crate::format::{self, Strings, TrayState};

pub const FLYOUT: &str = "flyout";
const TRAY_ID: &str = "kq";
const FLYOUT_SIZE: (f64, f64) = (400.0, 500.0);

fn icon_bytes(name: &str) -> &'static [u8] {
    match name {
        "tray-safe-dark.ico" => include_bytes!("../icons/tray/tray-safe-dark.ico"),
        "tray-safe-light.ico" => include_bytes!("../icons/tray/tray-safe-light.ico"),
        "tray-at-risk-dark.ico" => include_bytes!("../icons/tray/tray-at-risk-dark.ico"),
        "tray-at-risk-light.ico" => include_bytes!("../icons/tray/tray-at-risk-light.ico"),
        "tray-critical-dark.ico" => include_bytes!("../icons/tray/tray-critical-dark.ico"),
        "tray-critical-light.ico" => include_bytes!("../icons/tray/tray-critical-light.ico"),
        "tray-offline-light.ico" => include_bytes!("../icons/tray/tray-offline-light.ico"),
        _ => include_bytes!("../icons/tray/tray-offline-dark.ico"),
    }
}

/// Whether the taskbar is dark, so the tray needs the light-ink icon.
#[cfg(windows)]
fn dark_taskbar() -> bool {
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
        .and_then(|k| k.get_value::<u32, _>("SystemUsesLightTheme"))
        .map(|light| light == 0)
        .unwrap_or(true)
}

/// GNOME's top bar is dark in both of Ubuntu's themes.
#[cfg(not(windows))]
fn dark_taskbar() -> bool {
    true
}

/// The icon for `state`, and whether it is a macOS template image.
fn tray_icon(state: TrayState) -> tauri::Result<(Image<'static>, bool)> {
    if cfg!(target_os = "macos") {
        return Ok((Image::from_bytes(include_bytes!("../icons/tray/tray-macos-template.png"))?, true));
    }
    Ok((Image::from_bytes(icon_bytes(&state.icon_name(dark_taskbar())))?, false))
}

/// Text beside the macOS menu-bar icon: the state marker when something needs attention.
fn menu_bar_title(state: TrayState) -> Option<&'static str> {
    match state {
        TrayState::AtRisk | TrayState::Critical if cfg!(target_os = "macos") => Some(glyph(TrayState::AtRisk)),
        _ => None,
    }
}

struct View {
    state: TrayState,
    score: Option<u8>,
    problems: usize,
    checked: Option<String>,
}

fn view(shared: &Shared, strings: &Strings) -> View {
    let snapshot = shared.snapshot.lock().expect("snapshot lock").clone();
    let status: Option<StatusData> = snapshot.status.and_then(|v| serde_json::from_value(v).ok());
    let report = status.and_then(|s| s.report);
    let verdict: Option<Verdict> = report.as_ref().map(|r| r.score.verdict);
    View {
        state: TrayState::from(snapshot.online, verdict),
        score: report.as_ref().map(|r| r.score.value),
        problems: report.as_ref().map_or(0, |r| r.score.failed + r.score.warnings),
        checked: report.as_ref().map(|r| checked_line(strings, r.started_at, r.duration_ms)),
    }
}

/// "Checked 10:42 · 7.0 s", or "▲ Last report 3 h ago" once the report is stale.
fn checked_line(strings: &Strings, at: khandaq_time::UtcTimestamp, took_ms: u64) -> String {
    let age = (khandaq_time::UtcTimestamp::now() - at).num_seconds();
    if age > format::STALE_AFTER_SECS {
        return format!("▲ {}", strings.t("topbar.stale", &[("ago", format::ago(strings, age))]));
    }
    let time = if age < 12 * 3600 { format::clock(at) } else { format!("{} {}", format::date(at), format::clock(at)) };
    strings.t("topbar.checked", &[("time", time), ("took", format::duration_ms(took_ms))])
}

fn glyph(state: TrayState) -> &'static str {
    match state {
        TrayState::Safe => "●",
        TrayState::AtRisk => "▲",
        TrayState::Critical => "⬤",
        TrayState::Incomplete | TrayState::Offline => "○",
    }
}

fn menu(app: &AppHandle, strings: &Strings, v: &View) -> tauri::Result<Menu<Wry>> {
    let verdict = strings.t(&format!("verdict.{}", v.state.key()), &[]);
    let head = match v.score {
        Some(score) if v.state != TrayState::Offline => format!("{} {verdict} · {score} / 100", glyph(v.state)),
        _ => format!("{} {verdict}", glyph(v.state)),
    };
    let menu = Menu::new(app)?;
    menu.append(&MenuItem::with_id(app, "head", head, false, None::<&str>)?)?;
    if v.problems > 0 && v.state != TrayState::Offline {
        let label = strings.t("tray.problems", &[("n", v.problems.to_string())]);
        menu.append(&MenuItem::with_id(app, "findings", label, true, None::<&str>)?)?;
    }
    menu.append(&PredefinedMenuItem::separator(app)?)?;
    menu.append(&MenuItem::with_id(app, "open", strings.t("tray.open", &[]), true, None::<&str>)?)?;
    menu.append(&MenuItem::with_id(app, "scan", strings.t("action.scan_now", &[]), v.state != TrayState::Offline, None::<&str>)?)?;
    menu.append(&PredefinedMenuItem::separator(app)?)?;
    if let Some(label) = &v.checked {
        menu.append(&MenuItem::with_id(app, "checked", label, false, None::<&str>)?)?;
    }
    menu.append(&MenuItem::with_id(app, "about", strings.t("tray.about", &[]), true, None::<&str>)?)?;
    menu.append(&MenuItem::with_id(app, "quit", strings.t("tray.quit", &[]), true, None::<&str>)?)?;
    Ok(menu)
}

pub fn build(app: &AppHandle, shared: &Arc<Shared>) -> tauri::Result<()> {
    let strings = Strings::load(*shared.lang.lock().expect("lang lock"));
    let v = view(shared, &strings);
    let (icon, template) = tray_icon(v.state)?;
    let scan_shared = Arc::clone(shared);
    let mut builder = TrayIconBuilder::with_id(TRAY_ID).icon(icon).icon_as_template(template);
    if let Some(title) = menu_bar_title(v.state) {
        builder = builder.title(title);
    }
    builder
        .tooltip(format::tooltip(&strings, v.state, v.score))
        .menu(&menu(app, &strings, &v)?)
        .show_menu_on_left_click(cfg!(not(windows)))
        .on_menu_event(move |app, event| match event.id().as_ref() {
            "open" => crate::open_main(app, None),
            "findings" => crate::open_main(app, Some("findings")),
            "about" => crate::open_main(app, Some("about")),
            "scan" => {
                let shared = Arc::clone(&scan_shared);
                std::thread::spawn(move || {
                    let _ = shared.backend.call(Request::ScanNow { only: None });
                    shared.wake();
                });
            }
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            // The flyout is Windows' left-click view; macOS shows the menu on
            // that click instead (Linux sends no click events, so this never fires there).
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, rect, .. } = event
                && !cfg!(target_os = "macos")
            {
                let app = tray.app_handle();
                let scale = app.get_webview_window(FLYOUT).and_then(|w| w.scale_factor().ok()).unwrap_or(1.0);
                toggle_flyout(app, rect.position.to_physical(scale), rect.size.to_physical(scale));
            }
        })
        .build(app)?;
    Ok(())
}

/// Refreshes icon, tooltip and menu from the current snapshot and language.
pub fn update(app: &AppHandle, shared: &Shared) {
    let Some(tray) = app.tray_by_id(TRAY_ID) else { return };
    let strings = Strings::load(*shared.lang.lock().expect("lang lock"));
    let v = view(shared, &strings);
    // The Mac template is constant. Replacing it clears template rendering
    // before set_icon_as_template restores it, producing a flash on each poll.
    if !cfg!(target_os = "macos")
        && let Ok((icon, template)) = tray_icon(v.state)
    {
        let _ = tray.set_icon(Some(icon));
        let _ = tray.set_icon_as_template(template);
    }
    if cfg!(target_os = "macos") {
        let _ = tray.set_title(menu_bar_title(v.state));
    }
    let _ = tray.set_tooltip(Some(format::tooltip(&strings, v.state, v.score)));
    if let Ok(menu) = menu(app, &strings, &v) {
        let _ = tray.set_menu(Some(menu));
    }
}

/// The flyout: frameless and transparent, so the page's rounded panel is
/// the window's visible shape.
pub fn build_flyout(app: &AppHandle) -> tauri::Result<()> {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut builder = WebviewWindowBuilder::new(app, FLYOUT, WebviewUrl::App("tray.html".into()));
    #[cfg(windows)]
    if let Some(dir) = crate::winshell::admin_webview_dir() {
        builder = builder.data_directory(dir);
    }
    let window = builder
        .title("Al-Khandaq")
        .inner_size(FLYOUT_SIZE.0, FLYOUT_SIZE.1)
        .resizable(false)
        .decorations(false)
        .transparent(true)
        .shadow(false)
        .skip_taskbar(true)
        .always_on_top(true)
        .visible(false)
        .build()?;
    let w = window.clone();
    window.on_window_event(move |event| {
        if let WindowEvent::Focused(false) = event {
            let _ = w.hide();
        }
    });
    Ok(())
}

/// Shows the flyout over a tray icon at `x,y,w,h` (physical pixels), as
/// khandaq-tray passes it with `--flyout`.
pub fn show_flyout_at(app: &AppHandle, rect: &str) {
    let v: Vec<f64> = rect.split(',').filter_map(|n| n.trim().parse().ok()).collect();
    if let [x, y, w, h] = v[..] {
        toggle_flyout(app, PhysicalPosition::new(x, y), tauri::PhysicalSize::new(w, h));
    }
}

/// Shows the flyout just above the tray icon (or below it when the taskbar is at the top).
fn toggle_flyout(app: &AppHandle, icon_pos: PhysicalPosition<f64>, icon_size: tauri::PhysicalSize<f64>) {
    let Some(window) = app.get_webview_window(FLYOUT) else { return };
    if window.is_visible().unwrap_or(false) {
        let _ = window.hide();
        return;
    }
    let scale = window.scale_factor().unwrap_or(1.0);
    let (w, h) = (FLYOUT_SIZE.0 * scale, FLYOUT_SIZE.1 * scale);
    let gap = 8.0 * scale;
    let mut x = icon_pos.x + icon_size.width / 2.0 - w / 2.0;
    let mut y = icon_pos.y - h - gap;
    if let Ok(Some(monitor)) = app.monitor_from_point(icon_pos.x, icon_pos.y) {
        let area = monitor.work_area();
        let (left, top) = (area.position.x as f64, area.position.y as f64);
        let (right, bottom) = (left + area.size.width as f64, top + area.size.height as f64);
        if y < top {
            y = icon_pos.y + icon_size.height + gap;
        }
        x = x.clamp(left + gap, (right - w - gap).max(left));
        y = y.clamp(top + gap, (bottom - h - gap).max(top));
    }
    let _ = window.set_position(PhysicalPosition::new(x, y));
    let _ = window.show();
    let _ = window.set_focus();
}
