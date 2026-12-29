//! Linux desktop notifier and tray icon: polls the agent, raises
//! freedesktop.org notifications over D-Bus (`notify-rust`) with the same
//! de-duplication as the Windows toasts (`notify::decide`), and shows a
//! StatusNotifierItem with the Windows tray's menu ([`tray`]).
//!
//! The icon needs a host (Ubuntu's AppIndicator extension, KDE, Xfce, …);
//! without one the notifications still work. A click opens in the app what the
//! notification names; without the app they offer "Open report" (rendered
//! HTML, opened with `xdg-open`). `khandaq-tray --open-report`
//! / `--scan-now` work from a terminal or a launcher.

mod tray;

use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use khandaq_core::Report;
use notify_rust::{Notification, Timeout, Urgency};

use crate::client;
use crate::i18n::{Lang, t};
use crate::notify::{self, ToastMsg};
use tray::{MenuAction, Seen, Tray};

const POLL: Duration = Duration::from_secs(30);
const POLL_WHILE_SCANNING: Duration = Duration::from_secs(3);
const APP_NAME: &str = "Al-Khandaq";
const OPEN_ACTION: &str = "open-report";

pub fn run() -> ExitCode {
    let dir = super::user_dir();
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("cannot create {}: {e}", dir.display());
        return ExitCode::FAILURE;
    }
    // One notifier per user; the lock is released when the process exits.
    let _lock = match single_instance(&dir) {
        Ok(Some(f)) => f,
        Ok(None) => return ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("cannot take the instance lock: {e}");
            return ExitCode::FAILURE;
        }
    };
    let _log_guard = super::init_logging(&dir);
    tracing::info!("notifier started");

    let mut state = super::load_notify_state();
    let mut reachable = None;
    let mut silence = notify::Silence::default();
    let app = desktop_app();
    let (actions, clicks) = mpsc::channel();
    let mut icon = match Tray::start(tray::view(super::current_lang(), &Seen::Connecting, app.is_some(), false), app.is_some(), actions) {
        Ok(t) => Some(t),
        Err(e) => {
            tracing::warn!(error = %e, "no tray icon (no session bus?); notifications only");
            None
        }
    };
    let mut last_report: Option<Report> = None;
    let mut scan_requested = false;
    loop {
        restart_if_replaced();
        let polled = client::status();
        if let Some(ev) = silence.observe(polled.is_ok(), std::time::Instant::now(), notify::silent_after()) {
            tracing::warn!(?ev, "agent silent / back");
            let lang = super::current_lang();
            show(&notify::silence_toast(ev, lang), None, app.clone(), lang);
        }
        let lang = super::current_lang();
        let (wait, seen_scanning) = match polled {
            Ok(status) => {
                if reachable != Some(true) {
                    tracing::info!("connected to the agent");
                    reachable = Some(true);
                }
                if let Some(report) = status.report {
                    let before = state.clone();
                    if let Some(msg) = notify::decide(&mut state, &report, &status.events, &super::notify_context(lang)) {
                        show(&msg, Some(report.clone()), app.clone(), lang);
                    }
                    if state != before {
                        super::save_notify_state(&state);
                    }
                    last_report = Some(report);
                } else {
                    last_report = None;
                }
                if let Some(t) = icon.as_mut() {
                    let seen = match &last_report {
                        Some(report) => Seen::Report { report, scanning: status.scanning },
                        None => Seen::FirstScan,
                    };
                    t.show(tray::view(lang, &seen, app.is_some(), scan_requested && !status.scanning));
                }
                (if status.scanning { POLL_WHILE_SCANNING } else { POLL }, status.scanning)
            }
            Err(e) => {
                if reachable != Some(false) {
                    tracing::warn!(error = %e, socket = ?socket_hint(&e), "agent unreachable");
                    reachable = Some(false);
                }
                let seen = if client::is_unverified(&e) { Seen::Unverified } else { Seen::Offline { alerted: silence.alerted() } };
                if let Some(t) = icon.as_mut() {
                    t.show(tray::view(lang, &seen, app.is_some(), false));
                }
                (POLL, false)
            }
        };
        if seen_scanning {
            scan_requested = false;
        }
        // Menu clicks wake the loop at once; the next poll shows their effect.
        match clicks.recv_timeout(wait) {
            Ok(MenuAction::ScanNow) => match client::scan_now() {
                Ok(()) => {
                    scan_requested = true;
                    // Give the agent a moment to flip its scanning flag.
                    std::thread::sleep(Duration::from_millis(500));
                }
                Err(e) => tracing::warn!(error = %e, "scan-now failed"),
            },
            Ok(MenuAction::OpenReport) => {
                if let Some(report) = &last_report {
                    open(report, lang);
                }
            }
            Ok(MenuAction::OpenApp) => launch_app(app.as_deref(), &[]),
            Ok(MenuAction::StartService) => launch_app(app.as_deref(), &["alkhandaq:overview"]),
            Ok(MenuAction::About) => launch_app(app.as_deref(), &["--section", "about"]),
            Ok(MenuAction::Quit) => {
                tracing::info!("quit from the tray menu");
                return ExitCode::SUCCESS;
            }
            Err(RecvTimeoutError::Timeout) => {}
            // No tray: nothing sends clicks.
            Err(RecvTimeoutError::Disconnected) => std::thread::sleep(wait),
        }
    }
}

/// After a package upgrade: the new version in this process's place. `exec`
/// closes the instance lock and the bus connection with it.
fn restart_if_replaced() {
    use std::os::unix::process::CommandExt;
    if let Some(exe) = khandaq_core::selfupdate::replaced_exe() {
        tracing::info!(exe = %exe.display(), "upgraded: starting the new version");
        let e = std::process::Command::new(exe).exec();
        tracing::warn!(error = %e, "could not start the new version");
    }
}

/// The desktop app next to this binary (`/usr/bin/khandaq-app`), if installed.
fn desktop_app() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?.parent()?.join("khandaq-app");
    exe.is_file().then_some(exe)
}

/// Starts the desktop app, or hands `args` to the running one (it is single-instance).
fn launch_app(app: Option<&Path>, args: &[&str]) {
    let Some(exe) = app else { return };
    match std::process::Command::new(exe).args(args).spawn() {
        // Reaped off the loop, so a long-running app leaves no zombie behind.
        Ok(mut child) => drop(std::thread::spawn(move || child.wait())),
        Err(e) => tracing::warn!(error = %e, exe = %exe.display(), "could not open the desktop app"),
    }
}

/// Explains the usual reason a desktop user cannot reach the agent.
fn socket_hint(e: &io::Error) -> Option<&'static str> {
    if client::is_unverified(e) {
        return Some("the socket is not served by root; refusing to use it");
    }
    match e.kind() {
        io::ErrorKind::PermissionDenied => Some("not in group khandaq (sudo usermod -aG khandaq $USER, then log in again)"),
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => Some("agent not running (systemctl status khandaq-agent)"),
        _ => None,
    }
}

/// Shows `msg`. With the app installed a click and its buttons open their
/// links there, as Windows toasts do; without it, `report` can be opened.
fn show(msg: &ToastMsg, report: Option<Report>, app: Option<PathBuf>, lang: Lang) {
    tracing::info!(title = %msg.title, body = %msg.body, "notification");
    let (urgency, icon) = match msg.kind {
        notify::Kind::Critical => (Urgency::Critical, "security-low"),
        notify::Kind::Warning | notify::Kind::Info => (Urgency::Normal, "security-medium"),
        notify::Kind::Safe => (Urgency::Low, "security-high"),
    };
    let mut shown = Notification::new();
    shown.appname(APP_NAME).summary(&msg.title).body(&msg.body).icon(icon).urgency(urgency).timeout(Timeout::Default);
    if app.is_some() {
        // "default" is the click on the notification itself.
        shown.action("default", t(lang, "tray.open_app"));
        for (label, link) in &msg.buttons {
            shown.action(link, label);
        }
    } else if report.is_some() {
        shown.action(OPEN_ACTION, t(lang, "notify.open_report"));
    }
    let launch = msg.launch.clone();
    match shown.show() {
        // Waiting for the click blocks, so it gets its own thread; the thread
        // ends when the notification is clicked, dismissed or expires.
        Ok(handle) => {
            std::thread::spawn(move || {
                handle.wait_for_action(|action| match (action, &report) {
                    ("default", _) => launch_app(app.as_deref(), &[&launch]),
                    (OPEN_ACTION, Some(report)) => open(report, lang),
                    (link, _) if link.starts_with("alkhandaq:") => launch_app(app.as_deref(), &[link]),
                    // "__closed": dismissed or expired.
                    _ => {}
                })
            });
        }
        Err(e) => tracing::warn!(error = %e, "could not show notification"),
    }
}

fn open(report: &Report, lang: Lang) {
    match super::write_report(report, lang).and_then(|p| xdg_open(&p)) {
        Ok(()) => {}
        Err(e) => tracing::warn!(error = %e, "could not open report"),
    }
}

fn xdg_open(path: &Path) -> io::Result<()> {
    let status = std::process::Command::new("xdg-open").arg(path).status()?;
    if status.success() { Ok(()) } else { Err(io::Error::other(format!("xdg-open failed ({status})"))) }
}

/// `--open-report`: asks the agent for the current report and opens it.
pub fn open_report_now() -> io::Result<()> {
    let report = client::status()?.report.ok_or_else(|| io::Error::other("the agent has no report yet (first scan still running)"))?;
    let dir = super::user_dir();
    std::fs::create_dir_all(&dir)?;
    xdg_open(&super::write_report(&report, super::current_lang())?)
}

/// Takes an exclusive `flock` on `notifier.lock` in `dir`. `Ok(None)` means
/// another notifier already holds it.
fn single_instance(dir: &Path) -> io::Result<Option<std::fs::File>> {
    let file = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("notifier.lock"))?;
    // SAFETY: flock on a descriptor we own.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(Some(file));
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EWOULDBLOCK) { Ok(None) } else { Err(err) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_instance_is_detected() {
        let dir = std::env::temp_dir().join(format!("khandaq-tray-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let first = single_instance(&dir).unwrap();
        assert!(first.is_some());
        assert!(single_instance(&dir).unwrap().is_none());
        drop(first);
        assert!(single_instance(&dir).unwrap().is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
