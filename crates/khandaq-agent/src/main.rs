//! `khandaq-agent`: the background half of Al-Khandaq.
//!
//! Runs as a LocalSystem service on Windows, a systemd service on Linux or a
//! launchd daemon on macOS (or in the foreground with `run --console`), re-runs each check on its own
//! interval, writes the merged report to `state/latest.json`, keeps history in
//! `khandaq.db`, hosts actions (`actions`) and monitors (`monitors`), serves
//! the local API v2 (`\\.\pipe\khandaq` or a Unix socket, see
//! `ipc`) and can alert a webhook (`webhook`).

mod acl;
mod actions;
mod agent;
mod ai_fix;
mod audit;
mod av_policy;
mod config;
mod crash;
mod db;
#[cfg(feature = "demo")]
mod demo;
mod diag;
mod dir;
mod drift;
mod driver_fix;
#[cfg(test)]
mod e2e_tests;
mod evidence;
mod fixes;
mod footprint;
mod history;
#[cfg(windows)]
mod install_id;
mod ipc;
mod licence;
mod lifecycle;
mod logging;
mod monitors;
mod paths;
mod policy;
mod power;
mod privacy_settings;
mod profiles;
mod registry;
mod scheduler;
mod selfcheck;
mod selfprotect;
mod selfupdate;
#[cfg(windows)]
mod service;
#[cfg(target_os = "linux")]
#[path = "systemd.rs"]
mod service;
#[cfg(target_os = "macos")]
#[path = "launchd.rs"]
mod service;
mod service_acl;
#[cfg(windows)]
mod settings_win;
mod siem;
#[cfg(unix)]
mod signals;
mod simulate;
mod state;
mod store;
mod updates;
mod webhook;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, mpsc};

use clap::{Parser, Subcommand};

use crate::config::Loaded;
use crate::paths::Paths;
use crate::webhook::Webhook;

#[derive(Parser)]
#[command(name = "khandaq-agent", version, about = "Al-Khandaq background security posture agent")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the agent in the foreground (development and testing).
    Run {
        /// Required: confirms foreground mode. The service is started by the service manager instead.
        #[arg(long)]
        console: bool,
        /// Keep all data under DIR instead of %ProgramData%\Al-Khandaq (Windows) or
        /// /var/lib/khandaq, /var/log/khandaq and /var/cache/khandaq (Linux).
        #[arg(long, value_name = "DIR")]
        data_dir: Option<PathBuf>,
        /// Config file instead of agent.toml next to khandaq-agent.exe (Windows) or /etc/khandaq/agent.toml.
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
        /// Run the startup scan, write the results and exit (no IPC endpoint).
        #[arg(long)]
        once: bool,
    },
    /// Manage the system service (Windows service, systemd unit or launchd daemon; needs admin or root).
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Print the running agent's status as JSON (API v2 `status`, via the local IPC endpoint).
    Status,
    /// Write a diagnostics zip (redacted config, logs, crash records, latest
    /// report, versions, service and folder permissions, database schema).
    /// Reads the data folder directly, so it works while the agent is down;
    /// run it as an administrator (root) to include everything.
    Diag {
        /// The zip to write; must not exist. Default: AlKhandaq-diag-<host>-<time>.zip here.
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
        /// Data folder, as for `run --data-dir`.
        #[arg(long, value_name = "DIR")]
        data_dir: Option<PathBuf>,
        /// Config file, as for `run --config`.
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
    },
    /// Ask the running agent to scan now.
    ScanNow,
    /// The detached upgrade helper the service starts for a self-update
    /// (runs the installer, health-checks, rolls back). Not for people.
    #[command(hide = true)]
    UpdateRun {
        #[arg(long, value_name = "FILE")]
        plan: PathBuf,
    },
    /// Send one test event to every configured SIEM output (Event Log,
    /// syslog; the webhook gets a test alert) and report what happened.
    SiemTest {
        /// Config file, as for `run --config`.
        #[arg(long, value_name = "FILE")]
        config: Option<PathBuf>,
    },
    /// The sandboxed scan worker; only the agent starts this (see khandaq_av::worker).
    #[command(hide = true)]
    ScanWorker,
    /// Prove behaviour protection with a harmless simulation: `ransomware`
    /// "encrypts" dummy files in a fresh temporary folder from a copy of this
    /// program; `lolbin` starts PowerShell with an encoded no-op and
    /// `certutil -encode` on a dummy file. Nothing outside the temporary
    /// folder is touched. Detection runs in this process unless `--service`.
    Simulate {
        #[arg(value_enum)]
        scenario: simulate::Scenario,
        /// Also plant canary files in the simulation folder (ransomware).
        #[arg(long)]
        canary: bool,
        /// Leave detection and response to the running agent service and watch its records.
        #[arg(long)]
        service: bool,
        /// Keep the simulation's data folder (detections, quarantine) for inspection.
        #[arg(long)]
        keep: bool,
        /// `idle`: how long to measure.
        #[arg(long, default_value_t = 60)]
        seconds: u64,
    },
    /// The simulated ransomware process started by `simulate ransomware`.
    #[command(hide = true)]
    SimulateWorker { dir: PathBuf },
}

#[derive(Subcommand)]
enum ServiceAction {
    Install,
    Uninstall,
    Start,
    Stop,
    /// Secure, or create, the data folder and exit, as the service does at
    /// start. Installers run this before starting the service, so a folder
    /// the agent did not create is moved aside (or setup fails with the
    /// reason) before the agent first runs.
    PrepareData,
    /// Delete what the uninstaller leaves when the person chose to delete
    /// data: agent.toml (settings, licence key, secrets) and the agent's
    /// registry key `HKLM\SOFTWARE\Akhund Baba\Al-Khandaq`. The licence
    /// ledger stays. Uninstallers run it after the service is stopped and
    /// delete the data folder themselves.
    #[cfg(windows)]
    Purge,
    /// Put every quarantined file back where it came from, with the checks
    /// of a single restore; what cannot go back stays and is listed. For
    /// uninstallers, after the service has stopped (it would quarantine
    /// the files again).
    RestoreQuarantine,
    /// Permanently delete every quarantined file.
    DeleteQuarantine,
    /// Remove the ransomware canaries and the decoy credential files from
    /// every home folder (a decoy someone changed stays). For uninstallers,
    /// after the service has stopped (it would plant them again).
    RemoveDecoys,
    /// Service entry point; only the service manager (SCM, systemd or launchd) should run this.
    #[command(hide = true)]
    Run,
}

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Run { console, data_dir, config, once } => {
            if !console {
                eprintln!("use `run --console` for foreground mode; the service is started with `service start`");
                return ExitCode::from(2);
            }
            let paths = data_dir.map_or_else(Paths::system, Paths::new);
            run_agent(&paths, &config.unwrap_or_else(config::default_path), true, once)
        }
        Command::Service { action } => service_command(action),
        Command::Status => client(r#"{"cmd":"status"}"#),
        Command::Diag { out, data_dir, config } => {
            let paths = data_dir.map_or_else(Paths::system, Paths::new);
            let config = config.unwrap_or_else(config::default_path);
            let out = out.unwrap_or_else(|| PathBuf::from(diag::file_name()));
            write_diag(&paths, &config, &out)
        }
        Command::ScanNow => client(r#"{"cmd":"scan_now"}"#),
        Command::UpdateRun { plan } => selfupdate::install::helper_main(&plan),
        Command::SiemTest { config } => siem_test(&config.unwrap_or_else(config::default_path)),
        Command::ScanWorker => ExitCode::from(khandaq_av::worker::serve() as u8),
        Command::Simulate { scenario, canary, service, keep, seconds } => simulate::main(scenario, canary, service, keep, seconds),
        Command::SimulateWorker { dir } => simulate::worker(&dir),
    }
}

/// Makes the antivirus parse files in sandboxed `scan-worker` processes.
pub fn configure_scan_worker(loaded: &Loaded) {
    let mode = loaded.config.security.scan_worker;
    let Ok(exe) = std::env::current_exe() else {
        // Still configured: `require` then refuses every file (fail closed)
        // and `prefer` falls back, instead of silently parsing in the agent.
        tracing::error!(?mode, "cannot find the agent binary to start scan workers");
        khandaq_av::worker::configure(khandaq_av::worker::Launch { exe: std::path::PathBuf::new(), args: vec![], mode });
        return;
    };
    // The small worker binary next to the agent; else the agent itself (`scan-worker`).
    let worker = exe.with_file_name(if cfg!(windows) { "khandaq-scan-worker.exe" } else { "khandaq-scan-worker" });
    // Fixed install locations too: on macOS the agent may run through the
    // /usr/local/bin link, whose folder holds no worker.
    let installed = [
        std::path::PathBuf::from("/usr/lib/khandaq/khandaq-scan-worker"),
        std::path::PathBuf::from("/usr/local/libexec/al-khandaq/khandaq-scan-worker"),
    ];
    let worker = std::iter::once(worker).chain(installed).find(|p| p.is_file());
    let launch = match worker {
        Some(exe) => khandaq_av::worker::Launch { exe, args: vec![], mode },
        None => khandaq_av::worker::Launch { exe, args: vec!["scan-worker".into()], mode },
    };
    tracing::info!(?mode, worker = %launch.exe.display(), "antivirus content scanning runs in a sandboxed worker process");
    khandaq_av::worker::configure(launch);
}

/// Runs the agent in this process until it is stopped: console mode on every
/// platform, and the systemd and launchd services. The Windows service has its own entry
/// point in `service.rs`.
fn run_agent(paths: &Paths, config_path: &Path, log_to_stderr: bool, once: bool) -> ExitCode {
    let (tx, rx) = mpsc::channel();
    // Before any thread exists, so every thread inherits the blocked signals.
    #[cfg(unix)]
    if let Err(e) = signals::forward_to(tx.clone()) {
        eprintln!("cannot set up signal handling: {e}");
        return ExitCode::FAILURE;
    }
    let mut loaded = Loaded::load(config_path);
    let policy = khandaq_core::managed::current();
    let policy_problems = loaded.config.apply_policy(&policy);
    // Lock the data folder down before the first write or log line (see `paths`).
    let notes = match paths.prepare(khandaq_core::platform::is_elevated()) {
        Ok(notes) => notes,
        Err(e) => {
            let message = format!("cannot prepare data directory {}: {e}", paths.root().display());
            paths::report_refusal(&message);
            eprintln!("{message} (try --data-dir)");
            return ExitCode::FAILURE;
        }
    };
    let _log_guard = logging::init(paths.log_dir(), log_to_stderr, &loaded.config.retention);
    crash::install(paths);
    for note in notes {
        tracing::warn!("data directory: {note}");
    }
    if let Some(problem) = &loaded.problem {
        tracing::error!(config = %loaded.path.display(), %problem, "agent.toml is not used; running on defaults (finding agent.config.invalid)");
    }
    loaded.config.apply_proxy();
    start_siem(&loaded, &policy, &policy_problems);

    let (shared, hosted) = host(paths, &loaded, tx);
    if !once {
        start_ipc(&shared);
    }
    agent::run(paths, rx, &shared, hosted, &options(paths, &loaded, &policy, once));
    stop_siem();
    #[cfg(unix)]
    if !once {
        ipc::remove_socket();
    }
    ExitCode::SUCCESS
}

/// Collects what this platform runs and builds the state the IPC server,
/// action workers and monitors share.
fn host(paths: &Paths, loaded: &Loaded, commands: mpsc::Sender<agent::Command>) -> (Arc<agent::Shared>, agent::Hosted) {
    configure_scan_worker(loaded);
    let ctx = khandaq_core::CheckContext::detect();
    let mut registry = registry::collect(&ctx.platform);
    registry.checks.push(Box::new(config::ConfigCheck::new(loaded)));
    registry.checks.push(Box::new(lifecycle::IntegrityCheck::new()));
    registry.checks.push(Box::new(footprint::Footprint::new(paths, &loaded.config.retention)));
    registry.checks.push(Box::new(selfupdate::StalenessCheck::new()));
    registry.checks.push(Box::new(khandaq_av::worker::check::WorkerStatus::new()));
    let mut store = store::Store::open(&paths.db()).unwrap_or_else(|e| {
        tracing::error!(error = %e, db = %paths.db().display(), "agent database unavailable; events, audit log and acceptances are kept in memory only");
        store::Store::in_memory().expect("in-memory SQLite works")
    });
    lifecycle::init_audit(&mut store, paths);
    let journal = Arc::new(profiles::Journal::open(&paths.db()).unwrap_or_else(|e| {
        tracing::error!(error = %e, "hardening profile journal unavailable; profile runs are kept in memory only");
        profiles::Journal::in_memory()
    }));
    let mut actions = registry.actions;
    let settings = profiles::system_store(paths.state_dir().join("fix-backups"));
    actions.extend(profiles::actions(journal.clone(), settings.clone()));
    actions.extend(fixes::actions(journal.clone(), settings));
    actions.extend(ai_fix::actions(paths.state_dir().join("ai-fix-backups")));
    let config_key = loaded.config.licence.as_ref().map(|l| l.key.clone());
    let licence = licence::Licensing::load(paths, config_key.as_deref());
    // Logs the licence state once at start. `clock_back` is only reported
    // while a trial organisation key is loaded.
    if licence.status().state == khandaq_core::ipc::LicenceState::ClockBack {
        siem::emit(siem::Event::new(
            siem::EventId::ClockTampered,
            siem::Level::Warning,
            "The system clock is earlier than a time the agent has already seen",
        ));
    }
    let shared = Arc::new(agent::Shared::with_journal(commands, ctx, store, actions, journal, licence));
    let db_schema = rusqlite::Connection::open(paths.db()).ok().and_then(|c| db::version(&c).ok());
    let _ = shared.info.set(agent::AgentInfo {
        paths: paths.clone(),
        config_path: loaded.path.clone(),
        install_id: public_install_id(paths),
        hostname: khandaq_core::document::hostname(),
        db_schema,
    });
    // Update settings, and update runs that survive a restart.
    shared.updates.open(&paths.state_dir());
    shared.privacy.open(&paths.state_dir(), loaded.config.privacy.clone());
    privacy_settings::apply_config(&loaded.config);
    let install_id = shared.info.get().and_then(|i| i.install_id.clone());
    // Managed computers (organisation policy or a fleet) keep `notify` by default.
    let managed = !khandaq_core::managed::current().is_empty() || loaded.config.fleet.is_some();
    shared.selfupdate.open(paths, &loaded.config.update, install_id, managed);
    shared.actions.persist_to(&paths.state_dir());
    announce_scan_worker(&shared);
    let hosted = agent::Hosted { checks: registry.checks, monitors: registry.monitors, policies: registry.policies };
    (shared, hosted)
}

/// When scan workers stop (or start again) being able to start: a History
/// entry, and the `av.worker.status` check runs at once, so "Scanning is
/// paused" is a finding the tray and app announce as a new problem.
fn announce_scan_worker(shared: &Arc<agent::Shared>) {
    let weak = Arc::downgrade(shared);
    khandaq_av::worker::on_availability(Arc::new(move |up, error| {
        let Some(shared) = weak.upgrade() else { return };
        let meta = khandaq_core::MonitorMeta {
            id: "av.worker",
            title: "Safe scanner",
            domain: khandaq_core::Domain::Software,
            targets: khandaq_core::Targets::EVERYWHERE,
            description: "The sandboxed process the antivirus parses files in.",
            requires_admin: false,
        };
        let event = if up {
            meta.event(khandaq_core::Severity::Info, khandaq_core::Status::Pass, "The safe scanner started again; scanning resumed")
        } else {
            meta.event(khandaq_core::Severity::High, khandaq_core::Status::Fail, "Scanning is paused: the safe scanner could not start")
                .evidence("error", error)
        };
        if let Err(e) = shared.with_store(|s| s.insert_event(&event)) {
            tracing::warn!(error = %e, "could not record the scan worker event");
        }
        let _ = shared.commands.send(agent::Command::Rescan(vec![khandaq_av::worker::check::ID.into()]));
    }));
}

/// This installation's public id: 128 random bits in `state/install-id`,
/// made once. Unrelated to the secret Windows InstallId that proves the data
/// folder is ours (`install_id.rs`); this one may be shared freely.
fn public_install_id(paths: &Paths) -> Option<String> {
    const NAME: &str = "install-id";
    if let Ok(text) = std::fs::read_to_string(paths.state_dir().join(NAME)) {
        let id = text.trim();
        if id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(id.to_ascii_lowercase());
        }
    }
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).ok()?;
    let id: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    match paths.state().and_then(|dir| dir.write_atomic(NAME, id.as_bytes())) {
        Ok(()) => Some(id),
        Err(e) => {
            tracing::warn!(error = %e, "could not save the install id");
            None
        }
    }
}

/// The agent loop's options from the config file.
fn options(paths: &Paths, loaded: &Loaded, policy: &khandaq_core::managed::ManagedPolicy, once: bool) -> agent::Options {
    agent::Options {
        once,
        webhook: load_webhook(paths, loaded),
        retention: loaded.config.retention.clone(),
        schedule: loaded.config.schedule.clone(),
        checks: policy.checks.clone(),
    }
}

/// The webhook from the config file, if one is configured.
fn load_webhook(paths: &Paths, loaded: &Loaded) -> Option<Webhook> {
    let config = loaded.config.webhook.as_ref()?;
    tracing::info!(config = %loaded.path.display(), signed = config.secret.is_some(), "webhook alerts enabled");
    let hook = Webhook::with_queue(config, &paths.state_dir().join("webhook-queue"));
    hook.start_sender();
    Some(hook)
}

/// `siem-test`: each output once, synchronously, so errors show here.
fn siem_test(config_path: &Path) -> ExitCode {
    let mut loaded = Loaded::load(config_path);
    let policy = khandaq_core::managed::current();
    for p in policy.problems.iter().chain(&loaded.config.apply_policy(&policy)) {
        eprintln!("policy problem: {p}");
    }
    if let Some(p) = &loaded.problem {
        eprintln!("{}: {p} (running on defaults)", loaded.path.display());
    }
    loaded.config.apply_proxy();
    let event = siem::Event::new(siem::EventId::AgentStarted, siem::Level::Info, "Al-Khandaq SIEM test event").with("test", "true");
    let mut failed = false;
    let sinks = siem::sinks_from(&loaded.config);
    if sinks.is_empty() && loaded.config.webhook.is_none() {
        println!("no SIEM output is configured (event_log is Windows only)");
    }
    for mut sink in sinks {
        match sink.send(&event) {
            Ok(()) => println!("{}: sent event {} ({})", sink.name(), event.id, event.name),
            Err(e) => {
                failed = true;
                println!("{}: FAILED: {e}", sink.name());
            }
        }
    }
    if let Some(w) = &loaded.config.webhook {
        match Webhook::new(w).send(&event) {
            Ok(()) => println!("webhook: sent test alert to {}", w.url),
            Err(e) => {
                failed = true;
                println!("webhook: FAILED: {e}");
            }
        }
    }
    if failed { ExitCode::FAILURE } else { ExitCode::SUCCESS }
}

/// The last event, given a moment to reach the sinks.
fn stop_siem() {
    siem::emit(siem::Event::new(siem::EventId::AgentStopped, siem::Level::Info, "Al-Khandaq agent stopped"));
    siem::flush(std::time::Duration::from_secs(3));
}

/// Event Log and syslog outputs, and the start-up events.
fn start_siem(loaded: &Loaded, policy: &khandaq_core::managed::ManagedPolicy, policy_problems: &[String]) {
    siem::init(siem::sinks_from(&loaded.config));
    siem::emit(
        siem::Event::new(siem::EventId::AgentStarted, siem::Level::Info, "Al-Khandaq agent started")
            .with("config", loaded.path.display())
            .with("elevated", khandaq_core::platform::is_elevated()),
    );
    if let Some(problem) = &loaded.problem {
        siem::emit(
            siem::Event::new(siem::EventId::ConfigInvalid, siem::Level::Error, "agent.toml is invalid; the agent runs on its defaults")
                .with("path", loaded.path.display())
                .with("problem", problem),
        );
    }
    let locked = policy.locked();
    if !locked.is_empty() {
        tracing::info!(sources = ?policy.sources, managed = ?locked, "organisation policy applied");
        siem::emit(
            siem::Event::new(
                siem::EventId::PolicyApplied,
                siem::Level::Info,
                format!("Organisation policy applied ({} settings)", locked.len()),
            )
            .with("sources", policy.sources.join("; "))
            .with("managed", locked.into_iter().collect::<Vec<_>>().join(",")),
        );
    }
    for problem in policy.problems.iter().chain(policy_problems) {
        tracing::warn!(%problem, "organisation policy problem");
        siem::emit(siem::Event::new(siem::EventId::PolicyProblem, siem::Level::Warning, problem.clone()));
    }
}

/// Serves IPC on its own thread; it keeps retrying while the endpoint is taken.
fn start_ipc(shared: &Arc<agent::Shared>) {
    let shared = shared.clone();
    if let Err(e) = std::thread::Builder::new().name("ipc".into()).spawn(move || ipc::run(shared)) {
        tracing::error!(error = %e, "could not start the IPC thread");
    }
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn service_command(action: ServiceAction) -> ExitCode {
    let result = match action {
        ServiceAction::Install => service::install(),
        ServiceAction::Uninstall => service::uninstall(),
        ServiceAction::Start => service::start(),
        ServiceAction::Stop => service::stop(),
        ServiceAction::PrepareData => return prepare_data(),
        ServiceAction::RestoreQuarantine => return restore_quarantine(),
        ServiceAction::DeleteQuarantine => return delete_quarantine(),
        ServiceAction::RemoveDecoys => return remove_decoys(),
        #[cfg(windows)]
        ServiceAction::Purge => return purge(),
        #[cfg(windows)]
        ServiceAction::Run => service::run_dispatcher().map_err(Into::into),
        #[cfg(unix)]
        ServiceAction::Run => return service::run(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `service prepare-data`: what the service does before its first write.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn prepare_data() -> ExitCode {
    if !khandaq_core::platform::is_elevated() {
        eprintln!("error: prepare-data needs an elevated (administrator) prompt or root");
        return ExitCode::FAILURE;
    }
    let paths = Paths::system();
    match paths.prepare(true) {
        Ok(notes) => {
            for note in notes {
                println!("{note}");
            }
            println!("data folder {} is ready", paths.root().display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            let message = format!("cannot prepare data directory {}: {e}", paths.root().display());
            paths::report_refusal(&message);
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

/// `service restore-quarantine`: see `ServiceAction::RestoreQuarantine`.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn restore_quarantine() -> ExitCode {
    if !khandaq_core::platform::is_elevated() {
        eprintln!("error: restoring needs an elevated (administrator) prompt or root");
        return ExitCode::FAILURE;
    }
    let store = khandaq_av::quarantine::Quarantine::system();
    let done = match store.restore_all() {
        Ok(done) => done,
        Err(e) => {
            eprintln!("error: cannot read {}: {e}", store.root().display());
            return ExitCode::FAILURE;
        }
    };
    for path in &done.restored {
        println!("restored {}", path.display());
    }
    for (item, why) in &done.failed {
        eprintln!("not restored {}: {why}", item.original_path.display());
    }
    println!("{} restored, {} left in {}", done.restored.len(), done.failed.len(), store.root().display());
    if done.failed.is_empty() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

/// `service remove-decoys`: see `ServiceAction::RemoveDecoys`.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn remove_decoys() -> ExitCode {
    if !khandaq_core::platform::is_elevated() {
        eprintln!("error: removing decoys needs an elevated (administrator) prompt or root");
        return ExitCode::FAILURE;
    }
    use khandaq_av::behaviour::canary;
    canary::remove(&canary::folders());
    canary::remove_decoys();
    let left = canary::planted_decoys();
    for d in &left {
        eprintln!("not removed {}", d.path.display());
    }
    if left.is_empty() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

/// `service delete-quarantine`: goes on after a failure, like `purge`.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn delete_quarantine() -> ExitCode {
    if !khandaq_core::platform::is_elevated() {
        eprintln!("error: deleting needs an elevated (administrator) prompt or root");
        return ExitCode::FAILURE;
    }
    let store = khandaq_av::quarantine::Quarantine::system();
    let items = match store.list() {
        Ok(items) => items,
        Err(e) => {
            eprintln!("error: cannot read {}: {e}", store.root().display());
            return ExitCode::FAILURE;
        }
    };
    let mut failed = false;
    for item in items {
        if let Err(e) = store.delete(&item.id) {
            failed = true;
            eprintln!("not deleted {}: {e}", item.id);
        }
    }
    if failed { ExitCode::FAILURE } else { ExitCode::SUCCESS }
}

/// `service purge`: see `ServiceAction::Purge`. Goes on after a failure so
/// one stuck item does not keep the rest; the exit code reports it.
#[cfg(windows)]
fn purge() -> ExitCode {
    if !khandaq_core::platform::is_elevated() {
        eprintln!("error: purge needs an elevated (administrator) prompt");
        return ExitCode::FAILURE;
    }
    let mut failed = false;
    let toml = config::default_path();
    match std::fs::remove_file(&toml) {
        Ok(()) => println!("deleted {}", toml.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            failed = true;
            eprintln!("error: cannot delete {}: {e}", toml.display());
        }
    }
    match install_id::remove_all() {
        Ok(true) => println!(r"deleted HKLM\SOFTWARE\Akhund Baba\Al-Khandaq"),
        Ok(false) => {}
        Err(e) => {
            failed = true;
            eprintln!(r"error: cannot delete HKLM\SOFTWARE\Akhund Baba\Al-Khandaq: {e}");
        }
    }
    // Every person's app and tray data. Their trays are ended first: as
    // SYSTEM this reaches all sessions, and a running tray holds its log open.
    let taskkill =
        std::path::Path::new(&std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into())).join(r"System32\taskkill.exe");
    let ended = std::process::Command::new(taskkill).args(["/f", "/im", "khandaq-tray.exe", "/im", "khandaq-app.exe"]).output();
    if ended.is_ok_and(|o| o.status.success()) {
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    for root in user_profile::roots() {
        match user_profile::remove_app_data(&root) {
            Ok(removed) => removed.iter().for_each(|p| println!("deleted {}", p.display())),
            Err(e) => {
                failed = true;
                eprintln!("error: {}: {e}", root.display());
            }
        }
    }
    if failed { ExitCode::FAILURE } else { ExitCode::SUCCESS }
}

/// Removing what the app and tray keep in each person's profile.
#[cfg(any(windows, test))]
mod user_profile {
    use std::io;
    use std::path::{Path, PathBuf};

    /// The two folder names under `AppData\Local`.
    const DATA: [&str; 2] = ["Al-Khandaq", "org.alkhandaq.app"];

    #[cfg(windows)]
    pub fn roots() -> Vec<PathBuf> {
        let list = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
        let hklm = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
        let Ok(key) = hklm.open_subkey(list) else { return Vec::new() };
        key.enum_keys()
            .filter_map(Result::ok)
            .filter_map(|sid| key.open_subkey(sid).ok()?.get_value::<String, _>("ProfileImagePath").ok())
            .map(PathBuf::from)
            .collect()
    }

    fn is_link(path: &Path) -> io::Result<bool> {
        let meta = std::fs::symlink_metadata(path)?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const REPARSE_POINT: u32 = 0x400;
            Ok(meta.file_attributes() & REPARSE_POINT != 0)
        }
        #[cfg(not(windows))]
        Ok(meta.file_type().is_symlink())
    }

    /// Deletes the app's folders from one profile. This runs as SYSTEM in
    /// folders the person owns: a junction anywhere on the way means the
    /// profile is skipped, never followed. `remove_dir_all` does not follow
    /// links inside the folder either.
    pub fn remove_app_data(profile: &Path) -> io::Result<Vec<PathBuf>> {
        let local = profile.join("AppData").join("Local");
        for step in [profile.to_path_buf(), profile.join("AppData"), local.clone()] {
            match is_link(&step) {
                Ok(false) => {}
                Ok(true) => return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is a link; skipped", step.display()))),
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
                Err(e) => return Err(e),
            }
        }
        let mut removed = Vec::new();
        for name in DATA {
            let dir = local.join(name);
            match is_link(&dir) {
                Ok(true) => std::fs::remove_dir(&dir).or_else(|_| std::fs::remove_file(&dir))?,
                Ok(false) => std::fs::remove_dir_all(&dir)?,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            }
            removed.push(dir);
        }
        Ok(removed)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn removes_only_the_apps_folders() {
            let dir = tempfile::tempdir().unwrap();
            let local = dir.path().join("AppData").join("Local");
            for sub in ["Al-Khandaq/logs", "org.alkhandaq.app/EBWebView", "Other"] {
                std::fs::create_dir_all(local.join(sub)).unwrap();
            }
            std::fs::write(local.join("Al-Khandaq/logs/tray.log"), "x").unwrap();
            assert_eq!(remove_app_data(dir.path()).unwrap().len(), 2);
            assert!(local.join("Other").is_dir() && !local.join("Al-Khandaq").exists() && !local.join("org.alkhandaq.app").exists());
            assert!(remove_app_data(dir.path()).unwrap().is_empty(), "nothing left is fine");
            assert!(remove_app_data(&dir.path().join("no-such-profile")).unwrap().is_empty());
        }

        #[cfg(unix)]
        #[test]
        fn a_link_on_the_way_is_never_followed() {
            let dir = tempfile::tempdir().unwrap();
            let elsewhere = dir.path().join("elsewhere");
            std::fs::create_dir_all(elsewhere.join("Local/Al-Khandaq")).unwrap();
            let profile = dir.path().join("p");
            std::fs::create_dir_all(&profile).unwrap();
            std::os::unix::fs::symlink(&elsewhere, profile.join("AppData")).unwrap();
            assert!(remove_app_data(&profile).is_err());
            assert!(elsewhere.join("Local/Al-Khandaq").is_dir());
        }
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn service_command(_action: ServiceAction) -> ExitCode {
    eprintln!("the service is supported on Windows, Linux and macOS only");
    ExitCode::FAILURE
}

fn write_diag(paths: &Paths, config: &Path, out: &Path) -> ExitCode {
    let live = ipc::request(r#"{"cmd":"status"}"#)
        .ok()
        .and_then(|reply| serde_json::from_str::<serde_json::Value>(&reply).ok())
        .and_then(|v| v.get("data").cloned());
    let bytes = match diag::collect(paths, config, live) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: could not build the diagnostics bundle: {e}");
            return ExitCode::FAILURE;
        }
    };
    // create_new: never replace a file, nor follow a link planted at the name.
    let written =
        std::fs::OpenOptions::new().write(true).create_new(true).open(out).and_then(|mut f| std::io::Write::write_all(&mut f, &bytes));
    match written {
        Ok(()) => {
            println!("{} ({} KiB)", out.display(), bytes.len().div_ceil(1024));
            if !khandaq_core::platform::is_elevated() {
                eprintln!("note: not elevated; files only an administrator can read are missing (see manifest.json \"problems\")");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: cannot write {}: {e}", out.display());
            ExitCode::FAILURE
        }
    }
}

fn client(request: &str) -> ExitCode {
    match ipc::request(request) {
        Ok(reply) if !reply.is_empty() => {
            print!("{reply}");
            ExitCode::SUCCESS
        }
        Ok(_) => {
            eprintln!("the agent on {} closed the connection without replying", ipc::endpoint());
            ExitCode::FAILURE
        }
        Err(e) if khandaq_core::agent_link::is_unverified(&e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("cannot reach the agent on {}: {e}", ipc::endpoint());
            ExitCode::FAILURE
        }
    }
}
