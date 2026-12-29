//! `khandaq-tray`: per-user tray icon and notifier for the Al-Khandaq agent.
//!
//! The agent runs as a system service and cannot show UI, so this small
//! process runs in each user's session and polls the agent over local IPC.
//!
//! - Windows: tray icon coloured by verdict, menu and toasts; started by the
//!   HKCU Run key.
//! - Linux: desktop notifications and a StatusNotifierItem tray icon with
//!   the same menu, both over D-Bus; started by XDG autostart. See `linux/`.
//!
//! Flags: `--install-autostart`, `--uninstall-autostart`; on Linux also
//! `--open-report` and `--scan-now`.

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
// macOS has no khandaq-tray (the desktop app raises the alerts, see
// khandaq-app/src/alerts.rs); the binary is only a stub there.
#![cfg_attr(target_os = "macos", allow(dead_code, unused_imports))]

mod autostart;
mod client;
#[cfg(any(windows, target_os = "linux"))]
mod icon;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod toast;

// Shared with the desktop app (see lib.rs); `crate::i18n` and `crate::notify` resolve through these.
use khandaq_tray::{i18n, notify, report_html};

use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use khandaq_core::Report;

use crate::i18n::Lang;
use crate::notify::NotifyState;

/// `%LOCALAPPDATA%\Al-Khandaq`: tray log, toast state, rendered report.
#[cfg(windows)]
fn user_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir).join("Al-Khandaq")
}

/// `$XDG_STATE_HOME/khandaq` (default `~/.local/state/khandaq`): log,
/// notification state, rendered report.
#[cfg(not(windows))]
fn user_dir() -> PathBuf {
    std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("state")))
        .unwrap_or_else(std::env::temp_dir)
        .join("khandaq")
}

fn init_logging(dir: &Path) -> Option<tracing_appender::non_blocking::WorkerGuard> {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    let appender = tracing_appender::rolling::RollingFileAppender::builder()
        .rotation(tracing_appender::rolling::Rotation::DAILY)
        .filename_prefix("tray")
        .filename_suffix("log")
        .max_log_files(7)
        .build(dir.join("logs"))
        .ok()?;
    let (writer, guard) = tracing_appender::non_blocking(appender);
    let filter = tracing_subscriber::EnvFilter::try_from_env("KHANDAQ_LOG").unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::registry().with(filter).with(tracing_subscriber::fmt::layer().with_writer(writer).with_ansi(false)).init();
    Some(guard)
}

fn notify_state_path() -> PathBuf {
    user_dir().join("tray-state.json")
}

fn load_notify_state() -> NotifyState {
    std::fs::read_to_string(notify_state_path()).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn save_notify_state(state: &NotifyState) {
    let path = notify_state_path();
    let tmp = path.with_extension("json.tmp");
    let written = serde_json::to_vec(state)
        .map_err(io::Error::from)
        .and_then(|json| std::fs::write(&tmp, json))
        .and_then(|()| std::fs::rename(&tmp, &path));
    if let Err(e) = written {
        tracing::warn!(error = %e, "could not save notification state");
    }
}

/// The person's notification settings (`notify.json`, written by the desktop
/// app), re-read on every poll like the language.
/// The organisation's notification level, if managed, wins.
fn notify_prefs() -> khandaq_core::notify_prefs::NotifyPrefs {
    let mut prefs = std::fs::read_to_string(user_dir().join(khandaq_core::notify_prefs::FILE_NAME))
        .map(|s| khandaq_core::notify_prefs::NotifyPrefs::parse(&s))
        .unwrap_or_default();
    khandaq_core::managed::current().notifications.apply(&mut prefs);
    prefs
}

/// What `notify::decide` needs about now, the language and the settings.
fn notify_context(lang: Lang) -> notify::Context {
    let prefs = notify_prefs();
    let now = khandaq_time::Zoned::now();
    notify::Context {
        now: khandaq_time::UtcTimestamp::now(),
        today: now.date(),
        clock: now.strftime("%H:%M").to_string(),
        lang,
        level: prefs.level,
        holding: prefs.holding(khandaq_time::UtcTimestamp::now(), now.time()),
    }
}

/// The UI language, re-read from the user dir's `language` file each call.
fn current_lang() -> Lang {
    i18n::current(&user_dir())
}

/// Renders `report` to `last-report.html` in the user dir and returns its path.
fn write_report(report: &Report, lang: Lang) -> io::Result<PathBuf> {
    let path = user_dir().join("last-report.html");
    std::fs::write(&path, report_html::render(report, lang))?;
    Ok(path)
}

#[cfg(windows)]
fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("--install-autostart") => cli_result(autostart::install(), "autostart registered"),
        Some("--uninstall-autostart") => cli_result(autostart::uninstall(), "autostart removed"),
        Some("--test-toast") => cli_result(app::test_toast(), "test notification shown"),
        Some(other) => {
            eprintln!("unknown argument {other}; expected --install-autostart, --uninstall-autostart or --test-toast");
            ExitCode::from(2)
        }
        None => app::run(),
    }
}

fn cli_result(r: std::io::Result<()>, ok: &str) -> ExitCode {
    match r {
        Ok(()) => {
            println!("{ok}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("--install-autostart") => cli_result(autostart::install(), "autostart registered (~/.config/autostart/khandaq-tray.desktop)"),
        Some("--uninstall-autostart") => cli_result(autostart::uninstall(), "autostart removed"),
        Some("--open-report") => cli_result(linux::open_report_now(), "report opened"),
        Some("--scan-now") => cli_result(client::scan_now(), "scan requested"),
        Some(other) => {
            eprintln!("unknown argument {other}; expected --install-autostart, --uninstall-autostart, --open-report or --scan-now");
            ExitCode::from(2)
        }
        None => linux::run(),
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
fn main() -> ExitCode {
    eprintln!("khandaq-tray runs on Windows and Linux only");
    ExitCode::FAILURE
}

#[cfg(windows)]
mod app {
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
    use std::time::Duration;

    use khandaq_core::Report;
    use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
    use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
    use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows::Win32::System::Threading::CreateMutexW;
    use windows::Win32::UI::HiDpi::{DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext};
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, GetMessageW, GetSystemMetrics, MSG, PostQuitMessage, SM_CXSMICON, SW_SHOWNORMAL, SetTimer, TranslateMessage,
    };
    use windows::core::{HSTRING, w};
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;

    use crate::client;
    use crate::i18n::{Lang, t, tf};
    use crate::icon::{self, Light};
    use crate::notify::{self, NotifyState};
    use crate::toast;

    const POLL: Duration = Duration::from_secs(30);
    const POLL_WHILE_SCANNING: Duration = Duration::from_secs(3);

    enum WorkerCmd {
        ScanNow,
    }

    /// Why a poll got no status.
    enum Unreachable {
        Offline(String),
        /// Something answers, but it is not the agent service: show nothing it sent.
        Unverified(String),
    }

    type Poll = Result<client::Status, Unreachable>;

    /// The taskbar's theme (not the apps' one); without the value (older Windows 10) it is dark.
    fn dark_taskbar() -> bool {
        RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
            .and_then(|k| k.get_value::<u32, _>("SystemUsesLightTheme"))
            .map_or(true, |v| v == 0)
    }

    pub fn run() -> ExitCode {
        // Setup run by the service starts a tray in the service's own session,
        // where nobody can see it; the agent starts one on each desktop.
        let mut session = u32::MAX;
        if unsafe { ProcessIdToSessionId(std::process::id(), &mut session) }.is_ok() && session == 0 {
            return ExitCode::SUCCESS;
        }
        // One tray per user session.
        let _mutex = match unsafe { CreateMutexW(None, true, w!("Local\\KhandaqTray")) } {
            Ok(_) if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS => return ExitCode::SUCCESS,
            Ok(h) => h,
            Err(_) => return ExitCode::FAILURE,
        };
        // So the icon size below is the real one at 125-300 % scaling, not a stretched 16 px.
        let _ = unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
        let dir = super::user_dir();
        let _ = std::fs::create_dir_all(&dir);
        let _log_guard = super::init_logging(&dir);
        if let Err(e) = toast::register(&dir, desktop_app().as_deref()) {
            tracing::warn!(error = %e, "could not register the toast identity");
        }

        match Tray::new() {
            Ok(tray) => tray.event_loop(),
            Err(e) => {
                tracing::error!(error = %e, "could not create tray icon");
                ExitCode::FAILURE
            }
        }
    }

    struct Tray {
        icon: TrayIcon,
        /// Small-icon size at the system DPI; shortcut: read once, so a DPI change shows a scaled icon until the next sign-in.
        icon_size: u32,
        light: Light,
        dark_taskbar: bool,
        status_item: MenuItem,
        counts_item: MenuItem,
        scan_item: MenuItem,
        open_item: MenuItem,
        /// Present only when `khandaq-app.exe` sits next to this executable,
        /// as are the "Open Al-Khandaq" item and the flyout on left click.
        about_item: Option<(MenuItem, PathBuf)>,
        app_item: Option<MenuItem>,
        app: Option<PathBuf>,
        quit_item: MenuItem,
        lang: Lang,
        last_report: Option<Report>,
        notify_state: NotifyState,
        /// The agent's reachability, for "Protection is not running".
        silence: notify::Silence,
        worker: Sender<WorkerCmd>,
        polls: Receiver<Poll>,
    }

    impl Tray {
        fn new() -> Result<Self, Box<dyn std::error::Error>> {
            let lang = super::current_lang();
            let status_item = MenuItem::new(t(lang, "tray.connecting"), false, None);
            let counts_item = MenuItem::new("", false, None);
            let scan_item = MenuItem::new(t(lang, "action.scan_now"), false, None);
            let open_item = MenuItem::new(t(lang, "tray.open_report"), false, None);
            let app = desktop_app();
            let about_item = app.clone().map(|exe| (MenuItem::new(t(lang, "tray.about"), true, None), exe));
            let app_item = app.as_ref().map(|_| MenuItem::new(t(lang, "tray.open_app"), true, None));
            let quit_item = MenuItem::new(t(lang, "tray.quit"), true, None);
            let menu = Menu::new();
            if let Some(item) = &app_item {
                menu.append_items(&[item, &PredefinedMenuItem::separator()])?;
            }
            menu.append_items(&[
                &status_item,
                &counts_item,
                &PredefinedMenuItem::separator(),
                &scan_item,
                &open_item,
                &PredefinedMenuItem::separator(),
            ])?;
            if let Some((item, _)) = &about_item {
                menu.append(item)?;
            }
            menu.append(&quit_item)?;

            let icon_size = u32::try_from(unsafe { GetSystemMetrics(SM_CXSMICON) }).unwrap_or(16).clamp(16, 64);
            let dark = dark_taskbar();
            let icon = TrayIconBuilder::new()
                .with_menu(Box::new(menu))
                // With the desktop app, left click opens its flyout; the menu stays on right click.
                .with_menu_on_left_click(app.is_none())
                .with_tooltip(t(lang, "tray.tooltip_connecting"))
                .with_icon(Icon::from_rgba(icon::rgba(Light::Grey, icon_size, dark), icon_size, icon_size)?)
                .build()?;

            let notify_state = super::load_notify_state();

            let (cmd_tx, cmd_rx) = mpsc::channel();
            let (poll_tx, poll_rx) = mpsc::channel();
            std::thread::spawn(move || worker(cmd_rx, poll_tx));

            Ok(Self {
                icon,
                icon_size,
                light: Light::Grey,
                dark_taskbar: dark,
                status_item,
                counts_item,
                scan_item,
                open_item,
                about_item,
                app_item,
                app,
                quit_item,
                lang,
                last_report: None,
                notify_state,
                silence: notify::Silence::default(),
                worker: cmd_tx,
                polls: poll_rx,
            })
        }

        fn event_loop(mut self) -> ExitCode {
            // A thread timer wakes GetMessageW once a second to drain the
            // menu and worker channels.
            unsafe { SetTimer(None, 0, 1000, None) };
            let mut msg = MSG::default();
            while unsafe { GetMessageW(&mut msg, None, 0, 0) }.as_bool() {
                unsafe {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                while let Ok(ev) = MenuEvent::receiver().try_recv() {
                    if ev.id == *self.scan_item.id() {
                        let _ = self.worker.send(WorkerCmd::ScanNow);
                        self.status_item.set_text(t(self.lang, "tray.scan_requested"));
                    } else if ev.id == *self.open_item.id() {
                        self.open_report();
                    } else if let Some((item, exe)) = &self.about_item
                        && ev.id == *item.id()
                    {
                        open_about(exe);
                    } else if let Some(item) = &self.app_item
                        && ev.id == *item.id()
                    {
                        self.launch_app(&[]);
                    } else if ev.id == *self.counts_item.id() {
                        // Only enabled while the service is down: the app's
                        // overview has the "Start protection" button.
                        self.launch_app(&["alkhandaq:overview"]);
                    } else if ev.id == *self.quit_item.id() {
                        unsafe { PostQuitMessage(0) };
                    }
                }
                while let Ok(ev) = TrayIconEvent::receiver().try_recv() {
                    if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, rect, .. } = ev {
                        // The app places its flyout over the icon: x,y,w,h in physical pixels.
                        let at = format!("{},{},{},{}", rect.position.x as i32, rect.position.y as i32, rect.size.width, rect.size.height);
                        self.launch_app(&["--flyout", &at]);
                    }
                }
                while let Ok(poll) = self.polls.try_recv() {
                    self.apply(poll);
                }
            }
            ExitCode::SUCCESS
        }

        /// Shows `light`; also follows a taskbar theme change, as this runs on every poll.
        fn set_light(&mut self, light: Light) {
            let dark = dark_taskbar();
            if (light, dark) != (self.light, self.dark_taskbar) {
                let size = self.icon_size;
                let set = Icon::from_rgba(icon::rgba(light, size, dark), size, size)
                    .map_err(|e| e.to_string())
                    .and_then(|i| self.icon.set_icon(Some(i)).map_err(|e| e.to_string()));
                if let Err(e) = set {
                    tracing::warn!(error = %e, "could not update tray icon");
                }
                self.light = light;
                self.dark_taskbar = dark;
            }
        }

        /// Re-reads the language and relabels the fixed menu items if it changed.
        fn refresh_lang(&mut self) {
            let lang = super::current_lang();
            if lang == self.lang {
                return;
            }
            self.lang = lang;
            self.scan_item.set_text(t(lang, "action.scan_now"));
            self.open_item.set_text(t(lang, "tray.open_report"));
            if let Some((item, _)) = &self.about_item {
                item.set_text(t(lang, "tray.about"));
            }
            if let Some(item) = &self.app_item {
                item.set_text(t(lang, "tray.open_app"));
            }
            self.quit_item.set_text(t(lang, "tray.quit"));
        }

        fn apply(&mut self, poll: Poll) {
            self.refresh_lang();
            let lang = self.lang;
            let status = match poll {
                Ok(s) => s,
                Err(Unreachable::Unverified(e)) => {
                    tracing::warn!(error = %e, "refusing an unverified agent");
                    self.set_light(Light::Red);
                    let _ = self.icon.set_tooltip(Some(t(lang, "tray.unverified")));
                    self.status_item.set_text(t(lang, "tray.unverified"));
                    self.counts_item.set_text(t(lang, "tray.unverified_hint"));
                    self.counts_item.set_enabled(false);
                    self.scan_item.set_enabled(false);
                    return;
                }
                Err(Unreachable::Offline(e)) => {
                    tracing::debug!(error = %e, "agent unreachable");
                    if let Some(ev) = self.silence.observe(false, std::time::Instant::now(), notify::silent_after()) {
                        tracing::warn!(?ev, "agent silent: protection is not running");
                        if let Err(e) = toast::show(&notify::silence_toast(ev, lang), lang) {
                            tracing::warn!(error = %e, "could not show the protection toast");
                        }
                    }
                    self.set_light(if self.silence.alerted() { Light::Red } else { Light::Grey });
                    let _ = self.icon.set_tooltip(Some(t(lang, "tray.tooltip_offline")));
                    self.status_item.set_text(t(lang, "tray.offline"));
                    self.counts_item.set_text(t(lang, "tray.start_service"));
                    self.counts_item.set_enabled(self.app.is_some());
                    self.scan_item.set_enabled(false);
                    return;
                }
            };
            self.counts_item.set_enabled(false);
            if let Some(ev) = self.silence.observe(true, std::time::Instant::now(), notify::silent_after()) {
                tracing::info!("agent reachable again");
                if let Err(e) = toast::show(&notify::silence_toast(ev, lang), lang) {
                    tracing::warn!(error = %e, "could not show the protection toast");
                }
            }
            self.scan_item.set_enabled(!status.scanning);
            let Some(report) = status.report else {
                self.set_light(Light::Grey);
                let _ = self.icon.set_tooltip(Some(t(lang, "tray.tooltip_first_scan")));
                self.status_item.set_text(t(lang, "tray.first_scan"));
                self.counts_item.set_text("");
                return;
            };

            let s = &report.score;
            let verdict = t(lang, khandaq_tray::report_html::verdict_key(s.verdict));
            self.set_light(Light::for_verdict(Some(s.verdict)));
            let _ = self.icon.set_tooltip(Some(tf(lang, "tray.tooltip", &[("verdict", &verdict), ("score", &s.value)])));
            let status_key = if status.scanning { "tray.status_scanning" } else { "tray.status" };
            let mut status_line = tf(lang, status_key, &[("score", &s.value), ("verdict", &verdict)]);
            if s.accepted > 0 {
                status_line = format!("{status_line} · {}", tf(lang, "tray.accepted", &[("n", &s.accepted)]));
            }
            self.status_item.set_text(status_line);
            self.counts_item.set_text(tf(
                lang,
                "tray.counts",
                &[("failed", &s.failed), ("warnings", &s.warnings), ("passed", &s.passed), ("unknown", &s.unknown)],
            ));
            self.open_item.set_enabled(true);

            let before = self.notify_state.clone();
            let toast = notify::decide(&mut self.notify_state, &report, &status.events, &super::notify_context(lang));
            if let Some(t) = toast {
                tracing::info!(title = %t.title, body = %t.body, "toast");
                if let Err(e) = toast::show(&t, lang) {
                    tracing::warn!(error = %e, "could not show toast");
                }
            }
            if self.notify_state != before {
                super::save_notify_state(&self.notify_state);
            }
            self.last_report = Some(report);
        }

        /// Starts the desktop app, or hands `args` to the running one.
        fn launch_app(&self, args: &[&str]) {
            let Some(exe) = &self.app else { return };
            if let Err(e) = std::process::Command::new(exe).args(args).spawn() {
                tracing::warn!(error = %e, exe = %exe.display(), "could not open the desktop app");
            }
        }

        fn open_report(&self) {
            let Some(report) = &self.last_report else { return };
            let path = match super::write_report(report, self.lang) {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(error = %e, "could not write report");
                    return;
                }
            };
            let path = HSTRING::from(path.as_os_str());
            unsafe { ShellExecuteW(None, w!("open"), &path, None, None, SW_SHOWNORMAL) };
        }
    }

    /// Shows a sample toast (Settings, "Send a test notification"), so the
    /// person can see that notifications reach them and how they look.
    pub fn test_toast() -> std::io::Result<()> {
        let dir = super::user_dir();
        std::fs::create_dir_all(&dir)?;
        toast::register(&dir, desktop_app().as_deref())?;
        let lang = super::current_lang();
        let msg = notify::ToastMsg {
            title: t(lang, "notify.test_title").into(),
            body: t(lang, "notify.test_body").into(),
            kind: notify::Kind::Warning,
            launch: "alkhandaq:settings".into(),
            buttons: vec![(t(lang, "notify.details").into(), "alkhandaq:settings".into())],
        };
        toast::show(&msg, lang).map_err(std::io::Error::other)
    }

    /// `khandaq-app.exe` next to this executable, if installed.
    fn desktop_app() -> Option<PathBuf> {
        let exe = std::env::current_exe().ok()?.parent()?.join("khandaq-app.exe");
        exe.is_file().then_some(exe)
    }

    /// Opens the desktop app on its About screen.
    fn open_about(exe: &Path) {
        if let Err(e) = std::process::Command::new(exe).args(["--section", "about"]).spawn() {
            tracing::warn!(error = %e, exe = %exe.display(), "could not open the desktop app");
        }
    }

    /// A game, a full-screen app or a presentation in this session.
    fn fullscreen_app_running() -> bool {
        use windows::Win32::UI::Shell::{QUNS_BUSY, QUNS_PRESENTATION_MODE, QUNS_RUNNING_D3D_FULL_SCREEN, SHQueryUserNotificationState};
        unsafe { SHQueryUserNotificationState() }
            .is_ok_and(|s| [QUNS_BUSY, QUNS_RUNNING_D3D_FULL_SCREEN, QUNS_PRESENTATION_MODE].contains(&s))
    }

    /// How often the tray tells the agent it runs (`Request::TrayAlive`).
    const ALIVE_EVERY: Duration = Duration::from_secs(60);

    /// Polls the agent off the UI thread so a slow pipe never freezes the menu.
    fn worker(commands: Receiver<WorkerCmd>, polls: Sender<Poll>) {
        let mut alive_at: Option<std::time::Instant> = None;
        loop {
            // About once a minute, also while scanning (polls are then every 3 s).
            if alive_at.is_none_or(|t| t.elapsed() >= ALIVE_EVERY) {
                alive_at = Some(std::time::Instant::now());
                let muted = crate::notify_prefs().mutes_important(khandaq_time::UtcTimestamp::now());
                if let Err(e) = client::tray_alive(muted) {
                    tracing::debug!(error = %e, "could not tell the agent the tray is running");
                }
            }
            if fullscreen_app_running()
                && let Err(e) = client::report_fullscreen()
            {
                tracing::debug!(error = %e, "could not report a full-screen app");
            }
            let poll = client::status().map_err(|e| {
                if client::is_unverified(&e) { Unreachable::Unverified(e.to_string()) } else { Unreachable::Offline(e.to_string()) }
            });
            let wait = if matches!(&poll, Ok(s) if s.scanning) { POLL_WHILE_SCANNING } else { POLL };
            if polls.send(poll).is_err() {
                return;
            }
            match commands.recv_timeout(wait) {
                Ok(WorkerCmd::ScanNow) => {
                    if let Err(e) = client::scan_now() {
                        tracing::warn!(error = %e, "scan-now failed");
                    }
                    // Give the agent a moment to flip its scanning flag.
                    std::thread::sleep(Duration::from_millis(500));
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }
}
