//! Al-Khandaq desktop app: a Tauri 2 shell around the agent's local API.
//!
//! The Rust side does three things and nothing else:
//! - forwards [`khandaq_core::ipc::Request`]s from the UI to the agent
//!   (or to the `--demo` fixture backend) — it never changes the machine itself;
//! - polls `status` every 5 s and pushes a [`Snapshot`] to the UI as the
//!   `kq:state` event when it changes;
//! - owns the tray icon, its menu and the flyout window.
//!
//! Flags: `--demo` serves `fixtures/status.json`; `--hidden` starts in the tray;
//! `--flyout x,y,w,h` shows the tray flyout over that icon rectangle (from
//! khandaq-tray); `--quit` ends a running app; an `alkhandaq:` link opens its
//! screen (see `links.rs`). On Windows a second start hands its arguments to
//! the running app and exits.
//! `--section <name>[/<lang>]` opens on a section (`firstrun` for the welcome
//! screen, `about`; lang `en`, `ps` or `fa-AF`), for screenshots and design review.
//!
//! `--approve <plan id>`, `--accept <json>`, `--unaccept <json>` and
//! `--licence <key>` run the elevated approval helper instead of the app (see
//! `elevate.rs`); so does `--service start`, which starts or repairs the agent
//! service (`service.rs`).

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(target_os = "macos")]
mod alerts;
mod client;
mod connections;
mod demo;
mod diagnostics;
mod elevate;
mod format;
mod links;
mod locale;
mod opener;
mod picker;
mod service;
mod theme;
mod tray;
#[cfg(unix)]
mod unixshell;
mod user_updates;
#[cfg(windows)]
mod winshell;

use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use khandaq_core::ipc::Request;
use khandaq_core::notify_prefs::NotifyPrefs;
use khandaq_time::UtcTimestamp;
use serde::Serialize;
use serde_json::Value;
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder, WindowEvent};

use crate::client::{Client, ClientError};
use crate::demo::Demo;
use crate::format::Lang;

const POLL: Duration = Duration::from_secs(5);
/// Faster polling while a scan or an action runs, so progress shows promptly.
const POLL_BUSY: Duration = Duration::from_secs(1);
pub const STATE_EVENT: &str = "kq:state";
pub const NAVIGATE_EVENT: &str = "kq:navigate";

pub enum Backend {
    Agent(Client),
    Demo(Box<Mutex<Demo>>),
}

impl Backend {
    pub fn call(&self, request: Request) -> Result<Value, ClientError> {
        match self {
            Backend::Agent(client) => client.call(&request),
            Backend::Demo(demo) => demo.lock().expect("demo lock").call(request),
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ErrorInfo {
    pub code: &'static str,
    pub message: String,
}

impl From<ClientError> for ErrorInfo {
    fn from(e: ClientError) -> Self {
        ErrorInfo { code: e.code(), message: e.to_string() }
    }
}

/// Everything the UI needs to draw the current state. `status` keeps the last
/// report seen while the agent is offline, so the UI can show it as stale.
#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    pub demo: bool,
    pub online: bool,
    pub error: Option<ErrorInfo>,
    /// `khandaq_core::ipc::StatusData`, passed through as JSON.
    pub status: Option<Value>,
    pub acceptances: Value,
    /// When `status` was last received from the agent.
    pub received_at: Option<UtcTimestamp>,
    pub polled_at: UtcTimestamp,
}

impl Snapshot {
    fn same_as(&self, other: &Snapshot) -> bool {
        self.online == other.online && self.error == other.error && self.status == other.status && self.acceptances == other.acceptances
    }

    fn busy(&self) -> bool {
        self.status.as_ref().is_some_and(|s| s["scanning"] == true || s["running_actions"].as_array().is_some_and(|a| !a.is_empty()))
    }
}

pub struct Shared {
    pub backend: Backend,
    pub snapshot: Mutex<Snapshot>,
    wake: Mutex<Sender<()>>,
    pub lang: Mutex<Lang>,
    pub user: String,
    pub host: String,
    /// The link to open once the page asks for it, and whether it has asked:
    /// from then on it hears `kq:navigate`.
    pending: Mutex<(Option<links::Target>, bool)>,
    /// Notification settings in demo mode, which never writes the real file.
    demo_prefs: Mutex<NotifyPrefs>,
}

impl Shared {
    pub fn wake(&self) {
        let _ = self.wake.lock().expect("wake lock").send(());
    }
}

type SharedState<'a> = State<'a, Arc<Shared>>;

/// `status`, or, when the last answer named its report, `status_if_changed`
/// with that name: the agent then leaves out an unchanged report (a few
/// hundred KB every poll) and the one already held is kept. An agent that
/// does not know the request gets a plain `status`.
fn poll_status(backend: &Backend, previous: &Snapshot) -> Result<Value, ClientError> {
    let held = previous.status.as_ref().filter(|_| previous.online);
    let Some((rev, report)) = held.and_then(|s| Some((s["report_rev"].as_str()?.to_string(), s["report"].clone()))) else {
        return backend.call(Request::Status);
    };
    match backend.call(Request::StatusIfChanged { report_rev: rev }) {
        Ok(mut status) => {
            if let Some(map) = status.as_object_mut()
                && map.remove("report_unchanged") == Some(Value::Bool(true))
            {
                map.insert("report".into(), report);
            }
            Ok(status)
        }
        Err(ClientError::Agent(_)) => backend.call(Request::Status),
        Err(e) => Err(e),
    }
}

fn poll_once(shared: &Shared) -> Snapshot {
    let previous = shared.snapshot.lock().expect("snapshot lock").clone();
    let now = UtcTimestamp::now();
    match poll_status(&shared.backend, &previous) {
        Ok(status) => {
            let acceptances = shared.backend.call(Request::ListAcceptances).unwrap_or(Value::Array(Vec::new()));
            Snapshot {
                demo: previous.demo,
                online: true,
                error: None,
                status: Some(status),
                acceptances,
                received_at: Some(now),
                polled_at: now,
            }
        }
        Err(e) => Snapshot { online: false, error: Some(e.into()), polled_at: now, ..previous },
    }
}

/// After a package upgrade this process still runs the old version, and
/// closing the window only hides it. Starts the new one in its place, hidden
/// if this one is. `exec` keeps the process and drops the single-instance
/// lock with every other open file, so the new version does not find itself
/// already running.
#[cfg(target_os = "linux")]
fn restart_if_replaced(app: &AppHandle) {
    use std::os::unix::process::CommandExt;
    let Some(exe) = khandaq_core::selfupdate::replaced_exe() else { return };
    // An approval is waiting for its password; the next poll tries again.
    let Ok(_idle) = elevate::ASKING.try_write() else { return };
    let hidden = app.get_webview_window("main").is_some_and(|w| !w.is_visible().unwrap_or(true));
    tracing::info!(exe = %exe.display(), hidden, "upgraded: starting the new version");
    let e = std::process::Command::new(exe).args(hidden.then_some("--hidden")).exec();
    tracing::warn!("could not start the new version: {e}");
}

fn poll_loop(app: AppHandle, shared: Arc<Shared>, wake: Receiver<()>) {
    loop {
        let next = poll_once(&shared);
        let changed = {
            let mut current = shared.snapshot.lock().expect("snapshot lock");
            let changed = !current.same_as(&next) || current.received_at.is_none();
            *current = next.clone();
            changed
        };
        if changed {
            let _ = app.emit(STATE_EVENT, &next);
            tray::update(&app, &shared);
        }
        // Every poll, not only changes: the silent-agent alert counts time.
        #[cfg(target_os = "macos")]
        if let Backend::Agent(_) = &shared.backend {
            alerts::on_poll(if next.online { next.status.as_ref() } else { None });
        }
        #[cfg(target_os = "linux")]
        if matches!(shared.backend, Backend::Agent(_)) && !next.busy() {
            restart_if_replaced(&app);
        }
        let wait = if next.busy() { POLL_BUSY } else { POLL };
        match wake.recv_timeout(wait) {
            Ok(()) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

#[derive(Serialize)]
struct AppInfo {
    demo: bool,
    version: &'static str,
    git_hash: &'static str,
    build_date: &'static str,
    /// The language to start in when the UI has none saved: the saved file, else the system's.
    lang: &'static str,
    /// Bahij TheSansArabic was built in (ui/fonts/licensed/); About credits it.
    licensed_fonts: bool,
    os: &'static str,
    user: String,
    host: String,
    endpoint: String,
    /// Ids `open_target` can open on this machine (see `opener`).
    open_targets: Vec<&'static str>,
}

#[tauri::command]
fn app_info(shared: SharedState<'_>) -> AppInfo {
    AppInfo {
        demo: matches!(shared.backend, Backend::Demo(_)),
        version: env!("CARGO_PKG_VERSION"),
        git_hash: env!("KHANDAQ_GIT_HASH"),
        build_date: env!("KHANDAQ_BUILD_DATE"),
        lang: shared.lang.lock().expect("lang lock").code(),
        licensed_fonts: env!("KHANDAQ_LICENSED_FONTS") == "1",
        os: std::env::consts::OS,
        user: shared.user.clone(),
        host: shared.host.clone(),
        endpoint: match &shared.backend {
            Backend::Agent(c) => c.endpoint().to_owned(),
            Backend::Demo(_) => "fixtures/status.json".to_owned(),
        },
        open_targets: opener::available(),
    }
}

#[tauri::command]
fn get_state(shared: SharedState<'_>) -> Snapshot {
    shared.snapshot.lock().expect("snapshot lock").clone()
}

/// Forwards one API request. Only well-formed [`Request`]s get through: the UI
/// cannot send anything the agent's protocol does not define.
#[tauri::command]
async fn agent(shared: SharedState<'_>, request: Request) -> Result<Value, ErrorInfo> {
    let refresh = matches!(
        request,
        Request::ScanNow { .. }
            | Request::ApplyAction { .. }
            | Request::CancelAction { .. }
            | Request::Accept(_)
            | Request::Unaccept { .. }
            | Request::InstallLicence { .. }
            | Request::SetUpdateSettings { .. }
            | Request::ScheduleRestart { .. }
            | Request::CancelRestart
    );
    let shared = Arc::clone(&shared);
    let result = tauri::async_runtime::spawn_blocking({
        let shared = Arc::clone(&shared);
        move || shared.backend.call(request)
    })
    .await
    .map_err(|e| ErrorInfo { code: "internal", message: e.to_string() })?;
    if refresh {
        shared.wake();
    }
    result.map_err(ErrorInfo::from)
}

/// Every place Al-Khandaq connects to (Settings → Privacy, first run): the
/// agent's list with this machine's states, or the registry built into the
/// app when the agent cannot answer. Read-only.
#[tauri::command]
async fn privacy_connections(shared: SharedState<'_>) -> Result<connections::Registry, ErrorInfo> {
    let shared = Arc::clone(&shared);
    let answer = tauri::async_runtime::spawn_blocking(move || shared.backend.call(Request::Connections))
        .await
        .map_err(|e| ErrorInfo { code: "internal", message: e.to_string() })?;
    Ok(connections::registry(answer))
}

#[tauri::command]
fn set_language(app: AppHandle, shared: SharedState<'_>, lang: String) {
    let lang = Lang::parse(&lang);
    *shared.lang.lock().expect("lang lock") = lang;
    // khandaq-tray reads the same file, so its menu and notifications follow.
    if !matches!(shared.backend, Backend::Demo(_)) {
        locale::save_language(lang);
    }
    tray::update(&app, &shared);
    let _ = app.emit("kq:language", lang.code());
}

/// Opens one of [`locale::LINKS`] by name, or `attack:<technique id>`, in the
/// default browser.
#[tauri::command]
fn open_url(target: String) -> Result<(), ErrorInfo> {
    let url = locale::link(&target)
        .map(str::to_owned)
        .or_else(|| target.strip_prefix("attack:").and_then(locale::attack_link))
        .ok_or_else(|| ErrorInfo { code: "internal", message: format!("no link {target:?}") })?;
    locale::open_in_browser(&url).map_err(|message| ErrorInfo { code: "internal", message })
}

/// Opens a settings page, console or restart from the fixed table in
/// `opener.rs`, by id only. Restarts need `confirmed`.
#[tauri::command]
async fn open_target(id: String, confirmed: Option<bool>) -> Result<(), ErrorInfo> {
    tauri::async_runtime::spawn_blocking(move || opener::open(&id, confirmed.unwrap_or(false)))
        .await
        .map_err(|e| ErrorInfo { code: "internal", message: e.to_string() })?
        .map_err(|message| ErrorInfo { code: if message == "declined" { "declined" } else { "internal" }, message })
}

/// Runs one change through the elevated helper; see `elevate.rs`.
#[tauri::command]
async fn elevate(shared: SharedState<'_>, kind: String, value: String) -> Result<(), ErrorInfo> {
    let change = elevate::Elevated::parse(&format!("--{kind}"), &value).map_err(|message| ErrorInfo { code: "internal", message })?;
    let outcome = tauri::async_runtime::spawn_blocking(move || elevate::spawn(&change))
        .await
        .map_err(|e| ErrorInfo { code: "internal", message: e.to_string() })?;
    shared.wake();
    match outcome {
        elevate::Outcome::Done => Ok(()),
        elevate::Outcome::Declined => Err(ErrorInfo { code: "declined", message: String::new() }),
        elevate::Outcome::Expired => Err(ErrorInfo { code: "expired", message: String::new() }),
        elevate::Outcome::Unreachable => Err(ErrorInfo { code: "unreachable", message: String::new() }),
        elevate::Outcome::Refused => Err(ErrorInfo { code: "refused", message: String::new() }),
        elevate::Outcome::Failed(message) => Err(ErrorInfo { code: "agent", message }),
        // Only `--service start` ends these ways; it has its own command.
        elevate::Outcome::Reinstall | elevate::Outcome::NotStarted => Err(ErrorInfo { code: "internal", message: String::new() }),
    }
}

/// What "Start protection" would do: `{kind, state}`, read without rights
/// (see `service.rs`). In demo mode: a stopped service, when the demo is offline.
#[tauri::command]
async fn service_check(shared: SharedState<'_>) -> Result<service::Check, ErrorInfo> {
    if let Backend::Demo(demo) = &shared.backend {
        let offline = demo.lock().expect("demo lock").offline;
        let state = if offline { service::State::Stopped } else { service::State::Running };
        return Ok(service::Check { kind: if offline { "start" } else { "restart" }, state });
    }
    tauri::async_runtime::spawn_blocking(service::check).await.map_err(|e| ErrorInfo { code: "internal", message: e.to_string() })
}

/// "Start protection": the elevated helper (`--service start`) starts or
/// repairs the service. Codes: `declined` (UAC / polkit refused),
/// `reinstall` (the agent program is gone), `not_started` (it started and
/// stopped again), `agent` (failed, with the reason).
#[tauri::command]
async fn start_service(shared: SharedState<'_>) -> Result<(), ErrorInfo> {
    let shared = shared.inner().clone();
    let outcome = tauri::async_runtime::spawn_blocking({
        let shared = Arc::clone(&shared);
        move || match &shared.backend {
            // Demo: a moment's work, then the service answers again.
            Backend::Demo(demo) => {
                thread::sleep(Duration::from_millis(1500));
                demo.lock().expect("demo lock").offline = false;
                elevate::Outcome::Done
            }
            Backend::Agent(_) => match service::check().kind {
                "reinstall" => elevate::Outcome::Reinstall,
                "manual" => elevate::Outcome::Failed("this computer's service manager cannot be driven from the app".into()),
                _ => elevate::spawn(&elevate::Elevated::StartService),
            },
        }
    })
    .await
    .map_err(|e| ErrorInfo { code: "internal", message: e.to_string() })?;
    shared.wake();
    let code = match outcome {
        elevate::Outcome::Done => return Ok(()),
        elevate::Outcome::Declined => "declined",
        elevate::Outcome::Reinstall => "reinstall",
        elevate::Outcome::NotStarted => "not_started",
        elevate::Outcome::Failed(message) => return Err(ErrorInfo { code: "agent", message }),
        other => return Err(ErrorInfo { code: "agent", message: format!("{other:?}") }),
    };
    Err(ErrorInfo { code, message: String::new() })
}

/// When the agent program itself is missing: the installer's repair
/// (Windows MSI, `msiexec /fa`, which asks for approval itself).
#[tauri::command]
async fn repair_install(shared: SharedState<'_>) -> Result<(), ErrorInfo> {
    if matches!(shared.backend, Backend::Demo(_)) {
        return Err(ErrorInfo { code: "agent", message: "not in demo mode".into() });
    }
    tauri::async_runtime::spawn_blocking(service::reinstall)
        .await
        .map_err(|e| ErrorInfo { code: "internal", message: e.to_string() })?
        .map_err(|message| ErrorInfo { code: "agent", message })
}

/// From `ui/js/theme.js`: the theme the page resolved. The window takes its
/// colour now (resizing shows no other colour), and the next start opens in it.
#[tauri::command]
fn set_window_theme(app: AppHandle, shared: SharedState<'_>, light: bool) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.set_background_color(Some(theme::background(light)));
    }
    if !matches!(shared.backend, Backend::Demo(_)) {
        theme::save(light);
    }
}

/// Settings → "Collect diagnostics": saves the agent's bundle in Downloads
/// and shows it in the file manager. Returns the saved file's path.
#[tauri::command]
async fn collect_diagnostics(shared: SharedState<'_>) -> Result<String, ErrorInfo> {
    let shared = shared.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let dir = diagnostics::downloads_dir();
        let path = match shared.backend.call(Request::CollectDiagnostics) {
            Ok(v) => {
                let bundle = serde_json::from_value(v).map_err(|e| ErrorInfo { code: "protocol", message: e.to_string() })?;
                diagnostics::save(&bundle, &dir).map_err(|message| ErrorInfo { code: "internal", message })?
            }
            Err(e) if e.code() == "needs_admin" => match elevate::spawn(&elevate::Elevated::Diagnostics(dir.clone())) {
                elevate::Outcome::Done => diagnostics::newest(&dir)
                    .ok_or_else(|| ErrorInfo { code: "internal", message: format!("no bundle appeared in {}", dir.display()) })?,
                elevate::Outcome::Declined => return Err(ErrorInfo { code: "declined", message: String::new() }),
                elevate::Outcome::Expired
                | elevate::Outcome::Unreachable
                | elevate::Outcome::Refused
                | elevate::Outcome::Reinstall
                | elevate::Outcome::NotStarted => {
                    return Err(ErrorInfo { code: "agent", message: "the approval helper could not finish".into() });
                }
                elevate::Outcome::Failed(message) => return Err(ErrorInfo { code: "agent", message }),
            },
            Err(e) => return Err(ErrorInfo { code: e.code(), message: e.to_string() }),
        };
        diagnostics::reveal(&path);
        Ok(path.display().to_string())
    })
    .await
    .map_err(|e| ErrorInfo { code: "internal", message: e.to_string() })?
}

/// History → "Export…": asks the agent for the compliance evidence report
/// (signed when `sign`) and saves it, with its `.sig.json`, in `folder`.
/// Never replaces a file. Returns the saved report's path.
#[tauri::command]
async fn export_report(
    shared: SharedState<'_>,
    format: khandaq_core::ipc::EvidenceFormat,
    sign: bool,
    folder: String,
) -> Result<String, ErrorInfo> {
    let shared = shared.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        use base64::Engine as _;
        let err = |code: &'static str, message: String| ErrorInfo { code, message };
        let v = shared.backend.call(Request::ComplianceReport { format, sign }).map_err(|e| err(e.code(), e.to_string()))?;
        let r: khandaq_core::ipc::ComplianceReport = serde_json::from_value(v).map_err(|e| err("protocol", e.to_string()))?;
        let bytes = base64::engine::general_purpose::STANDARD.decode(&r.content_base64).map_err(|e| err("protocol", e.to_string()))?;
        let dir = std::path::PathBuf::from(folder);
        // Only a plain name from the agent, never a path.
        let name = std::path::Path::new(&r.file_name)
            .file_name()
            .filter(|n| n.to_string_lossy().starts_with("AlKhandaq-evidence-"))
            .map(std::path::PathBuf::from)
            .ok_or_else(|| err("protocol", format!("unexpected file name {:?}", r.file_name)))?;
        let write = |path: &std::path::Path, data: &[u8]| {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .and_then(|mut f| std::io::Write::write_all(&mut f, data))
                .map_err(|e| err("internal", format!("cannot write {}: {e}", path.display())))
        };
        let path = dir.join(&name);
        write(&path, &bytes)?;
        if let Some(sig) = &r.signature {
            let json = serde_json::to_vec_pretty(sig).map_err(|e| err("internal", e.to_string()))?;
            write(&dir.join(format!("{}.sig.json", name.display())), &json)?;
        }
        diagnostics::reveal(&path);
        Ok(path.display().to_string())
    })
    .await
    .map_err(|e| ErrorInfo { code: "internal", message: e.to_string() })?
}

/// The link the app was started with, once.
/// The native file or folder dialog (`picker.rs`); `None` when cancelled.
#[tauri::command]
async fn pick_path(folder: Option<bool>) -> Result<Option<String>, ErrorInfo> {
    tauri::async_runtime::spawn_blocking(move || picker::pick(folder.unwrap_or(true)))
        .await
        .map_err(|e| ErrorInfo { code: "internal", message: e.to_string() })?
        .map_err(|message| ErrorInfo { code: "internal", message })
}

/// Opt-in breach check (Settings): Pwned Passwords k-anonymity range lookup.
/// The password is hashed in this process and only a 5-character prefix of
/// the hash is sent; it never reaches the agent, a log or the disk.
#[tauri::command]
async fn breach_password(password: String) -> Result<khandaq_software::breach::PasswordResult, ErrorInfo> {
    tauri::async_runtime::spawn_blocking(move || khandaq_software::breach::check_password(&password))
        .await
        .map_err(|e| ErrorInfo { code: "internal", message: e.to_string() })?
        .map_err(|message| ErrorInfo { code: "network", message })
}

/// Opt-in breach check: HIBP breached-account lookup with the person's own API key.
#[tauri::command]
async fn breach_account(email: String, api_key: String) -> Result<khandaq_software::breach::AccountResult, ErrorInfo> {
    tauri::async_runtime::spawn_blocking(move || khandaq_software::breach::check_account(&email, &api_key))
        .await
        .map_err(|e| ErrorInfo { code: "internal", message: e.to_string() })?
        .map_err(|message| ErrorInfo { code: "network", message })
}

#[tauri::command]
fn take_pending_link(shared: SharedState<'_>) -> Option<links::Target> {
    let mut pending = shared.pending.lock().expect("pending lock");
    pending.1 = true;
    pending.0.take()
}

#[tauri::command]
fn get_notify_prefs(shared: SharedState<'_>) -> NotifyPrefs {
    if matches!(shared.backend, Backend::Demo(_)) {
        return shared.demo_prefs.lock().expect("prefs lock").clone();
    }
    let mut prefs =
        locale::notify_prefs_file().and_then(|p| std::fs::read_to_string(p).ok()).map(|s| NotifyPrefs::parse(&s)).unwrap_or_default();
    // Managed by the organisation: the level shown (and locked) is theirs.
    khandaq_core::managed::current().notifications.apply(&mut prefs);
    prefs
}

/// Saves the notification settings where khandaq-tray reads them.
#[tauri::command]
fn set_notify_prefs(shared: SharedState<'_>, prefs: NotifyPrefs) -> Result<(), ErrorInfo> {
    if matches!(shared.backend, Backend::Demo(_)) {
        *shared.demo_prefs.lock().expect("prefs lock") = prefs;
        return Ok(());
    }
    let internal = |message: String| ErrorInfo { code: "internal", message };
    let path = locale::notify_prefs_file().ok_or_else(|| internal("no user folder".into()))?;
    let json = serde_json::to_vec_pretty(&prefs).map_err(|e| internal(e.to_string()))?;
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    std::fs::write(&path, json).map_err(|e| internal(e.to_string()))
}

/// Shows the main window, optionally where a link (`links.rs`, without its scheme) asks.
#[tauri::command]
fn show_main(app: AppHandle, section: Option<String>) {
    match section.and_then(|s| links::parse(&format!("alkhandaq:{s}"))) {
        Some(target) => navigate(&app, target),
        None => open_main(&app, None),
    }
}

#[tauri::command]
fn hide_flyout(app: AppHandle) {
    if let Some(w) = app.get_webview_window(tray::FLYOUT) {
        let _ = w.hide();
    }
}

pub fn open_main(app: &AppHandle, section: Option<&str>) {
    if let Some(w) = app.get_webview_window(tray::FLYOUT) {
        let _ = w.hide();
    }
    set_in_dock(app, true);
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        if let Some(section) = section {
            let _ = w.emit(NAVIGATE_EVENT, section);
        }
    }
}

/// Shows the main window on the screen a link names.
pub fn navigate(app: &AppHandle, target: links::Target) {
    open_main(app, None);
    let shared = app.state::<Arc<Shared>>();
    let mut pending = shared.pending.lock().expect("pending lock");
    if !pending.1 {
        // Clicked while the app is still starting: the page is not listening yet.
        pending.0 = Some(target);
    } else if let Some(w) = app.get_webview_window("main") {
        let _ = w.emit(NAVIGATE_EVENT, target);
    }
}

/// Acts on arguments: this start's, or another start's handed over.
#[cfg_attr(not(windows), allow(dead_code))]
fn handle_args(app: &AppHandle, args: &[String]) {
    if args.iter().any(|a| a == "--quit") {
        app.exit(0);
        return;
    }
    if let Some(rect) = args.iter().position(|a| a == "--flyout").and_then(|i| args.get(i + 1)) {
        tray::show_flyout_at(app, rect);
        return;
    }
    // `--section about` (the tray's menu) also when the app is already open.
    let section = args.iter().position(|a| a == "--section").and_then(|i| args.get(i + 1));
    match args.iter().find_map(|a| links::parse(a)).or_else(|| links::parse(&format!("alkhandaq:{}", section?))) {
        Some(target) => navigate(app, target),
        None => open_main(app, None),
    }
}

/// khandaq-tray installed next to this app owns the one tray icon (see
/// packaging/windows/README.md; on Linux its StatusNotifierItem, see
/// khandaq-tray/src/linux/tray.rs); the app then shows none of its own.
fn separate_tray() -> bool {
    let name = if cfg!(windows) { "khandaq-tray.exe" } else { "khandaq-tray" };
    cfg!(any(windows, target_os = "linux"))
        && std::env::current_exe().ok().and_then(|e| Some(e.parent()?.join(name))).is_some_and(|p| p.is_file())
}

fn host_name() -> String {
    std::env::var("COMPUTERNAME").or_else(|_| std::fs::read_to_string("/etc/hostname").map(|s| s.trim().to_owned())).unwrap_or_default()
}

fn user_name() -> String {
    std::env::var("USERNAME").or_else(|_| std::env::var("USER")).unwrap_or_default()
}

/// macOS: shows the Dock icon while the window is open and removes it while
/// the app lives only in the menu bar (an "accessory" app). Elsewhere the
/// tray needs nothing similar.
fn set_in_dock(app: &AppHandle, visible: bool) {
    #[cfg(target_os = "macos")]
    {
        let policy = if visible { tauri::ActivationPolicy::Regular } else { tauri::ActivationPolicy::Accessory };
        if let Err(e) = app.set_activation_policy(policy) {
            tracing::warn!("could not change the Dock icon: {e}");
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = (app, visible);
}

fn main() {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(change) = elevate::from_args(&args) {
        let strings = format::Strings::load(locale::initial_language());
        std::process::exit(elevate::run_helper(change, &strings, &user_name()));
    }
    let demo = args.iter().any(|a| a == "--demo");
    // One app per person: a second start hands its arguments to the running
    // one (which may still be starting: give it a few seconds) and ends, so
    // there is never a second window or tray icon.
    #[cfg(unix)]
    use unixshell as instance;
    #[cfg(windows)]
    use winshell as instance;
    if instance::already_running(demo) {
        for _ in 0..30 {
            if instance::forward(&args, demo) {
                return;
            }
            thread::sleep(Duration::from_millis(200));
        }
        return;
    }
    if args.iter().any(|a| a == "--quit") {
        return;
    }
    let flyout = args.iter().position(|a| a == "--flyout").and_then(|i| args.get(i + 1)).cloned();
    let pending = args.iter().find_map(|a| links::parse(a));
    let hidden = (args.iter().any(|a| a == "--hidden") || flyout.is_some()) && pending.is_none();
    let page = match args.iter().position(|a| a == "--section").and_then(|i| args.get(i + 1)) {
        Some(section) => format!("index.html#{section}"),
        None => "index.html".to_owned(),
    };

    let (wake_tx, wake_rx) = mpsc::channel();
    let backend = if demo { Backend::Demo(Box::new(Mutex::new(Demo::new()))) } else { Backend::Agent(Client::default()) };
    let shared = Arc::new(Shared {
        backend,
        snapshot: Mutex::new(Snapshot {
            demo,
            online: false,
            error: None,
            status: None,
            acceptances: Value::Array(Vec::new()),
            received_at: None,
            polled_at: UtcTimestamp::now(),
        }),
        wake: Mutex::new(wake_tx),
        lang: Mutex::new(locale::initial_language()),
        user: user_name(),
        // Demo data is another machine's scan; don't pair it with this host's name.
        host: if demo { "[MACHINE-NAME]".to_owned() } else { host_name() },
        pending: Mutex::new((pending, false)),
        demo_prefs: Mutex::default(),
    });

    tauri::Builder::default()
        .manage(Arc::clone(&shared))
        .invoke_handler(tauri::generate_handler![
            app_info,
            get_state,
            agent,
            privacy_connections,
            set_language,
            show_main,
            hide_flyout,
            open_url,
            open_target,
            elevate,
            service_check,
            start_service,
            repair_install,
            set_window_theme,
            collect_diagnostics,
            export_report,
            user_updates::user_updates_refresh,
            user_updates::user_updates_apply,
            user_updates::user_updates_status,
            user_updates::user_updates_stop,
            take_pending_link,
            pick_path,
            get_notify_prefs,
            set_notify_prefs,
            breach_password,
            breach_account
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            // Windows: the page draws the frame (52 px top bar, caption
            // buttons); the OS keeps the shadow and the resize edges. Linux
            // keeps its native frame.
            let frameless = cfg!(windows);
            #[cfg_attr(not(windows), allow(unused_mut))]
            let mut builder = WebviewWindowBuilder::new(app, "main", WebviewUrl::App(page.into()));
            #[cfg(windows)]
            if let Some(dir) = winshell::admin_webview_dir() {
                builder = builder.data_directory(dir);
            }
            let main = builder
                .title("Al-Khandaq")
                // The page's own background from the first frame: no white flash.
                .background_color(theme::background(theme::initial_light()))
                .inner_size(1280.0, 832.0)
                .min_inner_size(960.0, 640.0)
                .decorations(!frameless)
                .shadow(true)
                .visible(!hidden)
                .build()?;
            #[cfg(windows)]
            if let Ok(hwnd) = main.hwnd() {
                winshell::install(&handle, windows::Win32::Foundation::HWND(hwnd.0), frameless, demo, |app, args| handle_args(app, &args));
            }
            #[cfg(unix)]
            unixshell::install(&handle, demo, |app, args| {
                let target = app.clone();
                let _ = app.run_on_main_thread(move || handle_args(&target, &args));
            });
            let tray_ok = separate_tray()
                || match tray::build(&handle, &shared) {
                    Ok(()) => true,
                    Err(e) => {
                        tracing::warn!("no tray icon: {e}");
                        false
                    }
                };
            if cfg!(windows) {
                tray::build_flyout(&handle)?;
            }
            if let Some(rect) = &flyout {
                tray::show_flyout_at(&handle, rect);
            }
            // Started at login with --hidden: menu bar only, no Dock icon.
            if hidden && tray_ok {
                set_in_dock(&handle, false);
            }
            main.on_window_event({
                let main = main.clone();
                let handle = handle.clone();
                move |event| {
                    // With a tray the app keeps running; without one, closing quits.
                    if let WindowEvent::CloseRequested { api, .. } = event
                        && tray_ok
                    {
                        api.prevent_close();
                        let _ = main.hide();
                        set_in_dock(&handle, false);
                    }
                }
            });
            #[cfg(target_os = "macos")]
            alerts::listen(&handle);
            let poll_shared = Arc::clone(&shared);
            thread::Builder::new().name("status-poll".into()).spawn(move || poll_loop(handle, poll_shared, wake_rx))?;
            // Per-user apps the service cannot update: listed in this session.
            user_updates::spawn_background(Arc::clone(&shared));
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running Al-Khandaq");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::tests::{endpoint, fake_agent};

    fn held(status: Value) -> Snapshot {
        Snapshot {
            demo: false,
            online: true,
            error: None,
            status: Some(status),
            acceptances: Value::Array(Vec::new()),
            received_at: Some(UtcTimestamp::now()),
            polled_at: UtcTimestamp::now(),
        }
    }

    /// Session 3B: with a named report the poll asks `status_if_changed`
    /// and keeps the report it holds when the agent leaves it out.
    #[test]
    fn polls_keep_the_report_the_agent_leaves_out() {
        let name = endpoint("since");
        let server = fake_agent(&name, 2, |line| {
            let data = if line.contains("status_if_changed") {
                serde_json::json!({"scanning": false, "report": null, "report_rev": "7.2026-11-12.0", "report_unchanged": true})
            } else {
                serde_json::json!({"scanning": false, "report": {"score": 1}, "report_rev": "7.2026-11-12.0"})
            };
            format!(r#"{{"ok":true,"protocol":2,"data":{data}}}"#)
        });
        let backend = Backend::Agent(Client::new(&name));
        let first = poll_status(&backend, &Snapshot { online: false, status: None, ..held(Value::Null) }).unwrap();
        assert_eq!(first["report"]["score"], 1);
        let second = poll_status(&backend, &held(first.clone())).unwrap();
        assert_eq!(second, first, "the held report is kept and the snapshot compares equal");
        let seen = server.join().unwrap();
        assert_eq!(seen[0], r#"{"cmd":"status"}"#);
        assert_eq!(seen[1], r#"{"cmd":"status_if_changed","report_rev":"7.2026-11-12.0"}"#);
    }

    /// An agent that does not know the request is asked plain `status`.
    #[test]
    fn an_older_agent_gets_plain_status() {
        let name = endpoint("older");
        let server = fake_agent(&name, 2, |line| {
            if line.contains("status_if_changed") {
                r#"{"ok":false,"protocol":2,"error":"invalid request: unknown variant"}"#.into()
            } else {
                r#"{"ok":true,"protocol":2,"data":{"report":{"score":2}}}"#.into()
            }
        });
        let backend = Backend::Agent(Client::new(&name));
        let status = poll_status(&backend, &held(serde_json::json!({"report": {"score": 1}, "report_rev": "1.2026-11-12.0"}))).unwrap();
        assert_eq!(status["report"]["score"], 2);
        assert_eq!(server.join().unwrap().len(), 2);
    }
}
