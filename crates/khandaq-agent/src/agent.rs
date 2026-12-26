//! The agent loop: runs due checks, merges results, persists them and
//! publishes a snapshot for the IPC server. It also owns the lifetime of the
//! hosted monitors and automatic policies, and rescans after actions.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use khandaq_core::ipc::Acceptance;
use khandaq_core::runner::{CHECK_TIMEOUT, WORKERS};
use khandaq_core::{Action, Check, CheckContext, Finding, Monitor, Report, ScanProgress, StopToken, run_checks_reporting};
use khandaq_time::UtcTimestamp;

use khandaq_core::expert::role::{self, RoleInfo};

use crate::actions::ActionHost;
use crate::config::{RetentionConfig, ScheduleConfig};
use crate::history::{History, NewProblem, RunKind};
use crate::licence::Licensing;
use crate::monitors::MonitorHost;
use crate::paths::Paths;
use crate::policy::{self, AutoPolicy};
use crate::profiles::Journal;
use crate::scheduler::Schedule;
use crate::state::{LatestState, write_latest_json};
use crate::store::Store;
use crate::updates::UpdateService;
use crate::webhook::{self, Webhook};

/// Longest the loop sleeps without re-checking the schedule, so clock jumps
/// (sleep/resume) are corrected within a few minutes.
const MAX_SLEEP: Duration = Duration::from_secs(300);
/// Manual scan requests are refused during this cooldown, before acknowledging them.
const MANUAL_SCAN_COOLDOWN: Duration = Duration::from_secs(30);
/// The startup scan waits this long after a boot, plus up to
/// `BOOT_DELAY_JITTER`, so logon is not slowed (`[schedule] boot_delay_secs`).
const BOOT_DELAY: Duration = Duration::from_secs(300);
const BOOT_DELAY_JITTER: Duration = Duration::from_secs(300);
/// An agent that starts later than this after boot (installed, updated,
/// restarted) scans at once.
const BOOT_WINDOW: Duration = Duration::from_secs(600);
/// Checks that read a lot (inventories, update searches, file scans) and
/// wait for mains power on a laptop (`[schedule] defer_on_battery`).
pub const HEAVY_CHECKS: &[&str] = &["av.scan", "sw.inventory", "sw.vuln", "sw.updates", "sw.winget", "os.update"];
/// How long a heavy check waits on battery before it runs anyway.
const BATTERY_MAX_DEFER: Duration = Duration::from_secs(24 * 3600);
const BATTERY_RETRY: Duration = Duration::from_secs(30 * 60);
/// Monitor problem events stay in the status's `new_problems` this long,
/// at most `MAX_EVENT_PROBLEMS` of them.
pub const EVENT_PROBLEM_TTL: khandaq_time::TimeDelta = khandaq_time::TimeDelta::hours(1);
const MAX_EVENT_PROBLEMS: usize = 100;
/// How long shutdown waits for monitors and for running actions.
const MONITOR_STOP_TIMEOUT: Duration = Duration::from_secs(10);
const ACTION_STOP_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `only`: check id prefix, or every check.
    ScanNow {
        only: Option<String>,
    },
    /// Rescan these check ids (after an action).
    Rescan(Vec<String>),
    Stop,
}

#[derive(Default)]
struct ManualScan {
    last: Option<Instant>,
    pending: bool,
}

/// State shared with the IPC server, action workers and monitors.
pub struct Shared {
    pub commands: Sender<Command>,
    pub ctx: CheckContext,
    pub actions: ActionHost,
    /// What kind of machine this is, detected once at start.
    pub role: RoleInfo,
    /// Hardening profile runs, shared with the profile actions.
    pub journal: Arc<Journal>,
    /// The organisation key and the features it unlocks (see `licence`).
    /// Fixes never depend on it.
    pub licence: Licensing,
    /// Update settings, background plans, pending lists, restarts.
    pub updates: UpdateService,
    /// What may leave this computer (see `privacy_settings`).
    pub privacy: crate::privacy_settings::PrivacyService,
    /// Al-Khandaq's own updates: self-update and the content channel.
    pub selfupdate: crate::selfupdate::Service,
    /// Per-account limits on what standard users may ask for (`ipc::limits`).
    pub ipc_limits: Mutex<crate::ipc::limits::Limiter>,
    manual_scan: Mutex<ManualScan>,
    scanning: AtomicBool,
    progress: Mutex<Option<ScanProgress>>,
    snapshot: Mutex<Snapshot>,
    store: Mutex<Store>,
    monitors: Mutex<BTreeSet<String>>,
    retention: OnceLock<RetentionConfig>,
    /// Where this agent keeps its data and config, and who it is (set at start).
    pub info: OnceLock<AgentInfo>,
}

/// Facts about this agent for `status`, reports and diagnostics.
#[derive(Debug, Clone)]
pub struct AgentInfo {
    pub paths: Paths,
    pub config_path: std::path::PathBuf,
    /// Public, random id of this installation (`state/install-id`).
    pub install_id: Option<String>,
    pub hostname: String,
    /// `khandaq.db` schema version after migrating.
    pub db_schema: Option<i32>,
}

#[derive(Default)]
pub struct Snapshot {
    pub report: Option<Report>,
    /// Goes up whenever `report` changes (a scan tick, a re-score), so a
    /// client that holds the report can be told it is still current
    /// ([`Snapshot::report_rev`]).
    pub report_seq: u64,
    /// New problems of the last scan tick (legacy `status` shape).
    pub new_problems: Vec<NewProblem>,
    /// The same problems as full findings.
    pub new_findings: Vec<Finding>,
    /// Recent problem events from monitors, oldest first (see `EVENT_PROBLEM_TTL`).
    pub event_problems: Vec<Finding>,
    /// The latest scan tick and the latest tick that ran every check.
    pub scan: Option<khandaq_core::ipc::ScanSummary>,
}

impl Snapshot {
    /// Names the report as one caller sees it: its revision, the UTC day
    /// (acceptances lapse by date, which changes the score without a new
    /// report) and whether the caller sees every user's findings.
    pub fn report_rev(&self, sees_all: bool) -> String {
        format!("{}.{}.{}", self.report_seq, UtcTimestamp::now().date(), u8::from(sees_all))
    }

    fn set_report(&mut self, report: Report) {
        self.report = Some(report);
        self.report_seq += 1;
    }
}

impl Shared {
    /// With an in-memory profile journal and a key with every organisation feature (tests).
    #[cfg(test)]
    pub fn new(commands: Sender<Command>, ctx: CheckContext, store: Store, actions: Vec<Box<dyn Action>>) -> Self {
        Self::with_journal(commands, ctx, store, actions, Arc::new(Journal::in_memory()), Licensing::licensed_for_tests())
    }

    /// [`Shared::new`] with the journal the profile actions among `actions` write.
    pub fn with_journal(
        commands: Sender<Command>,
        ctx: CheckContext,
        store: Store,
        actions: Vec<Box<dyn Action>>,
        journal: Arc<Journal>,
        licence: Licensing,
    ) -> Self {
        Self {
            commands,
            role: role::detect(&ctx.platform),
            ctx,
            actions: ActionHost::new(actions),
            journal,
            licence,
            updates: UpdateService::default(),
            privacy: Default::default(),
            selfupdate: Default::default(),
            ipc_limits: Mutex::default(),
            manual_scan: Mutex::default(),
            scanning: AtomicBool::new(false),
            progress: Mutex::default(),
            snapshot: Mutex::default(),
            store: Mutex::new(store),
            monitors: Mutex::default(),
            retention: OnceLock::new(),
            info: OnceLock::new(),
        }
    }

    /// The public install id and host name, for report documents.
    pub fn identity(&self) -> (Option<String>, String) {
        match self.info.get() {
            Some(i) => (i.install_id.clone(), i.hostname.clone()),
            None => (None, khandaq_core::document::hostname()),
        }
    }

    /// `[retention]` from the config file (defaults until the loop starts).
    pub fn retention(&self) -> RetentionConfig {
        self.retention.get().cloned().unwrap_or_default()
    }

    pub fn scanning(&self) -> bool {
        self.scanning.load(Ordering::Relaxed)
    }

    /// Reserves the global cooldown and queues a manual scan atomically.
    /// Callers only receive "queued" after this succeeds.
    pub fn request_scan(&self, only: Option<String>) -> Result<(), String> {
        let mut state = lock(&self.manual_scan);
        if state.pending {
            return Err("another scan is already queued".into());
        }
        if let Some(at) = state.last {
            let remaining = MANUAL_SCAN_COOLDOWN.saturating_sub(at.elapsed());
            if !remaining.is_zero() {
                let seconds = remaining.as_secs_f64().ceil() as u64;
                return Err(format!("another scan was requested recently; try again in {seconds} s"));
            }
        }
        self.commands.send(Command::ScanNow { only }).map_err(|_| "the agent is stopping".to_string())?;
        state.last = Some(Instant::now());
        state.pending = true;
        Ok(())
    }

    fn manual_scan_started(&self) {
        let mut state = lock(&self.manual_scan);
        state.pending = false;
        state.last = Some(Instant::now());
    }

    /// Publishes `report` as the latest scan (tests).
    #[cfg(test)]
    pub fn set_report(&self, report: Report) {
        lock(&self.snapshot).set_report(report);
    }

    /// How far the running scan has got; `None` when no scan runs.
    pub fn scan_progress(&self) -> Option<ScanProgress> {
        if self.scanning() { lock(&self.progress).clone() } else { None }
    }

    /// Runs `f` with the latest snapshot while holding the lock.
    pub fn with_snapshot<R>(&self, f: impl FnOnce(&Snapshot) -> R) -> R {
        f(&lock(&self.snapshot))
    }

    /// Runs `f` with the agent's store while holding the lock.
    pub fn with_store<R>(&self, f: impl FnOnce(&Store) -> R) -> R {
        f(&lock(&self.store))
    }

    /// Current acceptances; empty if the store cannot be read.
    pub fn acceptances(&self) -> Vec<Acceptance> {
        self.with_store(|s| s.acceptances()).unwrap_or_else(|e| {
            tracing::error!(error = %e, "could not read acceptances");
            Vec::new()
        })
    }

    /// Remembers how long a scan tick took and how many checks it ran; a tick
    /// that ran every check also becomes the "last full scan".
    pub fn record_scan(&self, started_at: khandaq_time::UtcTimestamp, duration_ms: u64, run: usize, total: usize) {
        let mut snap = lock(&self.snapshot);
        let kept = snap.scan.take();
        let full = run >= total;
        snap.scan = Some(khandaq_core::ipc::ScanSummary {
            last_started_at: started_at,
            last_duration_ms: duration_ms,
            last_checks_run: run,
            checks_total: total,
            last_full_at: if full { Some(started_at) } else { kept.as_ref().and_then(|k| k.last_full_at) },
            last_full_duration_ms: if full { Some(duration_ms) } else { kept.and_then(|k| k.last_full_duration_ms) },
        });
    }

    /// Re-scores the published report after acceptances changed.
    pub fn rescore(&self) {
        let acceptances = self.acceptances();
        let mut snap = lock(&self.snapshot);
        if let Some(report) = snap.report.as_mut() {
            report.score = khandaq_core::score::compute_accepting(report.findings(), &acceptances);
            snap.report_seq += 1;
        }
    }

    pub fn monitors_running(&self) -> Vec<String> {
        lock(&self.monitors).iter().cloned().collect()
    }

    pub fn set_monitor_running(&self, id: &str, running: bool) {
        let mut m = lock(&self.monitors);
        if running {
            m.insert(id.to_owned());
        } else {
            m.remove(id);
        }
    }

    pub fn add_event_problem(&self, event: Finding) {
        let mut snap = lock(&self.snapshot);
        let cutoff = UtcTimestamp::now() - EVENT_PROBLEM_TTL;
        snap.event_problems.retain(|e| e.observed_at > cutoff);
        if snap.event_problems.len() >= MAX_EVENT_PROBLEMS {
            snap.event_problems.remove(0);
        }
        snap.event_problems.push(event);
    }
}

/// What the loop runs besides the actions (which live in `Shared`).
pub struct Hosted {
    pub checks: Vec<Box<dyn Check>>,
    pub monitors: Vec<Box<dyn Monitor>>,
    pub policies: Vec<Box<dyn AutoPolicy>>,
}

pub struct Options {
    /// Exit after the startup scan (no monitors, no policies).
    pub once: bool,
    /// Alert this webhook when things get worse (see `webhook`).
    pub webhook: Option<Webhook>,
    pub retention: RetentionConfig,
    pub schedule: ScheduleConfig,
    /// Checks the organisation disabled, and managed intervals.
    pub checks: khandaq_core::managed::ChecksPolicy,
}

impl Options {
    /// Defaults with these two set (tests).
    #[cfg(test)]
    pub fn basic(once: bool, webhook: Option<Webhook>) -> Self {
        Self { once, webhook, retention: RetentionConfig::default(), schedule: ScheduleConfig::default(), checks: Default::default() }
    }
}

/// The checks this machine runs: right platform, not disabled by policy.
fn hosted_checks(all: Vec<Box<dyn Check>>, ctx: &CheckContext, policy: &khandaq_core::managed::ChecksPolicy) -> Vec<Arc<dyn Check>> {
    let (mut kept, mut disabled) = (Vec::new(), 0);
    for c in all.into_iter().filter(|c| c.meta().targets.includes(&ctx.platform)) {
        if policy.is_disabled(c.meta().id) {
            disabled += 1;
        } else {
            kept.push(Arc::from(c));
        }
    }
    if disabled > 0 {
        tracing::info!(disabled, "checks disabled by organisation policy");
    }
    kept
}

/// When the startup scan runs: after a boot, `BOOT_DELAY` plus jitter (or
/// `boot_delay_secs`) from boot; otherwise now. `--once` never waits.
fn first_scan(opts: &Options, uptime: Duration, now: SystemTime) -> SystemTime {
    if opts.once || uptime >= BOOT_WINDOW {
        return now;
    }
    let delay = opts.schedule.boot_delay_secs.map(Duration::from_secs).unwrap_or_else(|| {
        // Jitter from the clock's nanoseconds: enough to spread a fleet booted together.
        let nanos = now.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
        BOOT_DELAY + BOOT_DELAY_JITTER.mul_f64(f64::from(nanos % 1000) / 1000.0)
    });
    now + delay.saturating_sub(uptime)
}

/// The due checks that should wait for mains power, if on battery.
fn deferred_on_battery(checks: &[Arc<dyn Check>], due: &[usize], schedule: &Schedule, now: SystemTime, on_battery: bool) -> Vec<usize> {
    if !on_battery {
        return Vec::new();
    }
    due.iter()
        .copied()
        .filter(|&i| HEAVY_CHECKS.iter().any(|p| checks[i].meta().id.starts_with(p)))
        // Never ran, or ran recently enough: may wait. Overdue by a day: runs.
        .filter(|&i| schedule.last_ran(i).is_some_and(|t| now.duration_since(t).unwrap_or_default() < BATTERY_MAX_DEFER))
        .collect()
}

/// Runs until `Command::Stop` arrives or every sender is dropped.
pub fn run(paths: &Paths, commands: Receiver<Command>, shared: &Arc<Shared>, hosted: Hosted, opts: &Options) {
    let _ = shared.retention.set(opts.retention.clone());
    if opts.schedule.low_priority {
        // Linux: this thread and the check threads it spawns (see `power`).
        crate::power::lower_this_thread();
    }
    let ctx = &shared.ctx;
    let checks = hosted_checks(hosted.checks, ctx, &opts.checks);
    tracing::info!(
        checks = checks.len(),
        actions = shared.actions.list().len(),
        monitors = hosted.monitors.len(),
        policies = hosted.policies.len(),
        elevated = ctx.is_elevated,
        platform = %ctx.platform.name,
        data_dir = %paths.root().display(),
        "agent started"
    );
    if !opts.once {
        crate::lifecycle::on_start(shared, paths);
    }
    match shared.with_store(|s| s.prune_audit(UtcTimestamp::now(), opts.retention.audit_days)) {
        Ok(0) => {}
        Ok(n) => tracing::info!(runs = n, days = opts.retention.audit_days, "pruned the action audit log ([retention] audit_days)"),
        Err(e) => tracing::warn!(error = %e, "could not prune the audit log"),
    }
    match shared.with_store(|s| s.audit_close_interrupted(UtcTimestamp::now())) {
        Ok(0) => {}
        Ok(n) => tracing::warn!(runs = n, "closed action runs interrupted by the previous agent stop"),
        Err(e) => tracing::error!(error = %e, "could not check the audit log"),
    }
    // Update runs from before the restart: closed, or started again if queued.
    crate::actions::restore(shared);

    let mut history = match History::open(&paths.db()) {
        Ok(h) => Some(h),
        Err(e) => {
            tracing::error!(error = %e, db = %paths.db().display(), "history database unavailable; continuing without it");
            None
        }
    };

    let background_stop = StopToken::new();
    let restart_watch = if opts.once { None } else { crate::updates::spawn_restart_watch(shared, &background_stop) };
    let self_update = if opts.once { None } else { crate::selfupdate::spawn(shared, &background_stop) };
    let self_watch = if opts.once { None } else { crate::lifecycle::spawn_watch(shared, paths, &background_stop) };
    let (monitor_host, policy_thread) = if opts.once {
        (None, None)
    } else {
        let monitors = hosted.monitors.into_iter().filter(|m| m.meta().targets.includes(&ctx.platform)).collect();
        (Some(MonitorHost::start(shared, monitors, opts.webhook.clone())), policy::spawn(shared, hosted.policies, &background_stop))
    };

    // Verdict of the previous scan, for webhook alerts; seeded from history so
    // a restart does not re-alert.
    let mut previous_verdict = history.as_ref().and_then(|h| h.last_verdict().ok().flatten());
    let host = webhook::host_name();

    // Fixes that needed a restart: check them again now that one happened.
    match shared.journal.take_reverify(boot_time()) {
        Ok(ids) if !ids.is_empty() => {
            tracing::info!(checks = ids.len(), "verifying fixes that waited for this restart");
            let _ = shared.commands.send(Command::Rescan(ids));
        }
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "could not read the checks to verify after a restart"),
    }

    let first = first_scan(opts, uptime(), SystemTime::now());
    if let Ok(wait) = first.duration_since(SystemTime::now())
        && wait > Duration::from_secs(1)
    {
        tracing::info!(secs = wait.as_secs(), "the machine just started; the first scan waits (Scan now runs at once)");
    }
    let mut schedule = Schedule::new(checks.iter().map(|c| opts.checks.interval(c.meta().id).unwrap_or(c.meta().interval)), first);
    let mut latest = LatestState::new(checks.len());
    let mut kind = RunKind::Startup;
    // Checks already given their one extra try after missing their time.
    let mut retried: std::collections::HashSet<String> = std::collections::HashSet::new();

    loop {
        let mut due = schedule.due(SystemTime::now());
        if !due.is_empty() && opts.schedule.defer_on_battery && kind != RunKind::Manual {
            let now = SystemTime::now();
            let wait = deferred_on_battery(&checks, &due, &schedule, now, crate::power::on_battery());
            if !wait.is_empty() {
                tracing::info!(checks = wait.len(), "on battery: heavy checks wait for mains power (at most a day)");
                schedule.postpone(&wait, now + BATTERY_RETRY);
                due.retain(|i| !wait.contains(i));
            }
        }
        if !due.is_empty() {
            shared.scanning.store(true, Ordering::Relaxed);
            let priority = crate::power::ScanPriority::enter(opts.schedule.low_priority, !shared.actions.running().is_empty());
            let subset: Vec<Arc<dyn Check>> = due.iter().map(|&i| Arc::clone(&checks[i])).collect();
            let started_at = UtcTimestamp::now();
            // Scheduled and "Scan now" runs both land here. The runner never
            // starts a check whose earlier run is still alive (it reports
            // "still running since HH:MM"), and caps abandoned threads, so a
            // hung WMI/COM call does not leak a thread per scan.
            let mut partial = run_checks_reporting(&subset, ctx, WORKERS, CHECK_TIMEOUT, &mut |p| {
                *lock(&shared.progress) = Some(p);
            });
            *lock(&shared.progress) = None;
            drop(priority);
            for f in partial.runs.iter_mut().flat_map(|r| r.findings.iter_mut()) {
                khandaq_core::remedies::attach(f);
            }
            schedule.mark_ran(&due, SystemTime::now());
            // A check that did not finish in time (or is still running from before)
            // gets one more try in two minutes, once the machine is quieter; its
            // last good result is shown meanwhile. A second miss waits for its
            // normal interval.
            let mut retry = Vec::new();
            for (&i, run) in due.iter().zip(&partial.runs) {
                let id = run.check_id.as_str();
                let missed = run.findings.iter().any(|f| {
                    f.evidence
                        .get("reason")
                        .is_some_and(|r| r == khandaq_core::runner::TIMEOUT_REASON || r == khandaq_core::runner::STILL_RUNNING_REASON)
                        || f.evidence.contains_key("stale_reason")
                });
                if !missed {
                    retried.remove(id);
                } else if retried.insert(id.to_owned()) {
                    retry.push(i);
                }
            }
            if !retry.is_empty() {
                tracing::info!(checks = retry.len(), "checks that missed their time are tried once more in two minutes");
                schedule.postpone(&retry, SystemTime::now() + Duration::from_secs(120));
            }
            shared.record_scan(started_at, partial.duration_ms, due.len(), checks.len());
            for (&i, run) in due.iter().zip(&partial.runs) {
                latest.update(i, run.clone());
            }
            let report = latest.report(started_at, partial.duration_ms, ctx.is_elevated, &ctx.platform, &shared.acceptances());
            let verdict = report.score.verdict;
            let for_alert = report.clone();
            let new_problems = publish(paths, history.as_mut(), shared, kind, report, &partial.runs, &opts.retention);
            let new_findings = shared.with_snapshot(|s| s.new_findings.clone());
            for event in crate::siem::scan_events(previous_verdict, &for_alert, &new_findings.iter().collect::<Vec<_>>()) {
                crate::siem::emit(event);
            }
            // A webhook leaves the machine: findings that name people say it without the names.
            let alert_problems = crate::webhook::exportable(&new_problems, &for_alert);
            if let Some(hook) = &opts.webhook
                && let Some(payload) = webhook::build(previous_verdict, &for_alert, &alert_problems, &host)
            {
                hook.send_in_background(payload);
            }
            previous_verdict = Some(verdict);
            shared.scanning.store(false, Ordering::Relaxed);
            kind = RunKind::Scheduled;
            if opts.once {
                break;
            }
        }

        let wait = schedule.next_wakeup().map_or(MAX_SLEEP, |t| t.duration_since(SystemTime::now()).unwrap_or_default()).min(MAX_SLEEP);
        match commands.recv_timeout(wait) {
            Ok(Command::ScanNow { only }) => {
                shared.manual_scan_started();
                match only {
                    None => {
                        tracing::info!("manual scan requested");
                        schedule.force_all(SystemTime::now());
                    }
                    Some(prefix) => {
                        let picked = indices(&checks, |id| id.starts_with(&prefix));
                        tracing::info!(prefix = %prefix, checks = picked.len(), "manual scan of some checks requested");
                        schedule.force(&picked, SystemTime::now());
                    }
                }
                kind = RunKind::Manual;
            }
            Ok(Command::Rescan(ids)) => {
                let picked = indices(&checks, |id| ids.iter().any(|i| i == id));
                tracing::info!(checks = picked.len(), "rescanning checks affected by an action");
                schedule.force(&picked, SystemTime::now());
                kind = RunKind::AfterAction;
            }
            Ok(Command::Stop) | Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }
    }

    background_stop.stop();
    if let Some(m) = monitor_host {
        m.stop(MONITOR_STOP_TIMEOUT);
        // Nobody could resume a program frozen for a decision once the agent is gone.
        khandaq_av::behaviour::ask::stop_held();
    }
    if let Some(p) = policy_thread {
        let _ = p.join();
    }
    if let Some(w) = restart_watch {
        let _ = w.join();
    }
    if let Some(w) = self_update {
        let _ = w.join();
    }
    if let Some(w) = self_watch {
        let _ = w.join();
    }
    shared.actions.shutdown(ACTION_STOP_TIMEOUT);
    khandaq_av::worker::shutdown_idle();
    if !opts.once {
        crate::lifecycle::on_stop(shared);
    }
    tracing::info!("agent stopped");
}

/// How long this machine has been up.
fn uptime() -> Duration {
    #[cfg(windows)]
    // SAFETY: no arguments, no side effects.
    let uptime_ms = unsafe { windows::Win32::System::SystemInformation::GetTickCount64() };
    #[cfg(not(windows))]
    let uptime_ms = std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse::<f64>().ok()))
        .map_or(0, |s| (s * 1000.0) as u64);
    Duration::from_millis(uptime_ms)
}

/// When this machine last started, from its uptime.
fn boot_time() -> khandaq_time::UtcTimestamp {
    UtcTimestamp::now() - khandaq_time::Duration::milliseconds(uptime().as_millis() as i64)
}

fn indices(checks: &[Arc<dyn Check>], pick: impl Fn(&str) -> bool) -> Vec<usize> {
    (0..checks.len()).filter(|&i| pick(checks[i].meta().id)).collect()
}

/// Persists and publishes one tick's report; returns the tick's new problems.
/// The MSI's uninstall dialog runs unelevated and cannot read the data
/// folder, so the agent leaves the number of quarantined files in the
/// world-readable Add/Remove Programs key the MSI owns. Only a hint for the
/// warning: the uninstaller's actions read the real quarantine.
fn note_quarantine_for_uninstaller() {
    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE};
        let path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Al-Khandaq";
        // Absent for the Inno setup, which counts for itself.
        let Ok(key) = winreg::RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(path, KEY_READ | KEY_SET_VALUE) else { return };
        let Ok(items) = khandaq_av::quarantine::Quarantine::system().list() else { return };
        let count = items.len().to_string();
        if key.get_value::<String, _>("QuarantineItems").ok().as_deref() != Some(count.as_str())
            && let Err(e) = key.set_value("QuarantineItems", &count)
        {
            tracing::debug!(error = %e, "could not note the quarantine count");
        }
    }
}

fn publish(
    paths: &Paths,
    history: Option<&mut History>,
    shared: &Shared,
    kind: RunKind,
    report: Report,
    executed: &[khandaq_core::CheckRun],
    retention: &RetentionConfig,
) -> Vec<NewProblem> {
    note_quarantine_for_uninstaller();
    let (install_id, hostname) = shared.identity();
    if let Err(e) = paths.state().and_then(|state| write_latest_json(state, &report, install_id, hostname)) {
        tracing::error!(error = %e, path = %paths.latest_json().display(), "could not write latest.json");
    }

    let mut new_problems = Vec::new();
    if let Some(history) = history {
        let stored = history.record(kind, &report, executed).and_then(|run_id| history.new_problems(run_id));
        match stored {
            Ok(p) => new_problems = p,
            Err(e) => tracing::error!(error = %e, "could not record scan history"),
        }
        if let Err(e) = history.prune(khandaq_time::Duration::days(retention.history_days.into())) {
            tracing::warn!(error = %e, "could not prune history");
        }
        if let Err(e) = history.enforce_ceiling(retention.db_max_bytes()) {
            tracing::warn!(error = %e, "could not keep khandaq.db under its size limit");
        }
    }

    // Only what the score counts: no notes, nothing accepted, each item once.
    let findings: Vec<&Finding> = report.findings().collect();
    let counted: Vec<&Finding> = report.score.counted.iter().filter_map(|&i| findings.get(i).copied()).collect();
    let is = |p: &NewProblem, f: &Finding| f.check_id == p.check_id && f.status == p.status && f.summary == p.summary;
    let new_findings: Vec<Finding> = counted.iter().filter(|f| new_problems.iter().any(|p| is(p, f))).map(|f| (*f).clone()).collect();
    new_problems.retain(|p| new_findings.iter().any(|f| is(p, f)));

    let s = &report.score;
    tracing::info!(
        kind = ?kind,
        checks_run = executed.len(),
        score = s.value,
        verdict = ?s.verdict,
        failed = s.failed,
        warnings = s.warnings,
        accepted = s.accepted,
        new_problems = new_problems.len(),
        "scan finished"
    );
    for p in &new_problems {
        tracing::warn!(check = %p.check_id, severity = ?p.severity, status = ?p.status, "new problem: {}", p.summary);
    }

    crate::drift::track(shared, executed, UtcTimestamp::now());
    let mut snap = lock(&shared.snapshot);
    snap.set_report(report);
    snap.new_problems = new_problems.clone();
    snap.new_findings = new_findings;
    new_problems
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_hosts_agent_integrity_configuration_and_update_health() {
        let mut ctx = CheckContext::detect();
        ctx.platform.family = khandaq_core::OsFamily::MacOS;
        let loaded = crate::config::Loaded { path: "agent.toml".into(), config: crate::config::Config::default(), problem: None };
        let checks: Vec<Box<dyn Check>> = vec![
            Box::new(crate::config::ConfigCheck::new(&loaded)),
            Box::new(crate::lifecycle::IntegrityCheck::new()),
            Box::new(crate::selfupdate::StalenessCheck::new()),
        ];
        let hosted = hosted_checks(checks, &ctx, &Default::default());
        let ids: Vec<_> = hosted.iter().map(|check| check.meta().id).collect();
        assert_eq!(ids, [crate::config::CONFIG_CHECK_ID, crate::audit::INTEGRITY_FINDING, crate::selfupdate::STALE_FINDING]);
    }

    #[test]
    fn manual_scan_cooldown_refuses_before_queueing_and_expires() {
        let (tx, rx) = std::sync::mpsc::channel();
        let shared = Shared::new(tx, CheckContext::detect(), Store::in_memory().unwrap(), Vec::new());
        assert_eq!(shared.request_scan(Some("os.".into())), Ok(()));
        assert_eq!(rx.try_recv(), Ok(Command::ScanNow { only: Some("os.".into()) }));
        // A scan waiting behind other work remains reserved even after 30 seconds.
        lock(&shared.manual_scan).last = Some(Instant::now() - MANUAL_SCAN_COOLDOWN);
        assert_eq!(shared.request_scan(None), Err("another scan is already queued".into()));
        shared.manual_scan_started();
        let error = shared.request_scan(Some("net.".into())).unwrap_err();
        assert!(error.contains("try again in "), "{error}");
        assert!(rx.try_recv().is_err());
        lock(&shared.manual_scan).last = Some(Instant::now() - MANUAL_SCAN_COOLDOWN);
        assert_eq!(shared.request_scan(Some("net.".into())), Ok(()));
        assert_eq!(rx.try_recv(), Ok(Command::ScanNow { only: Some("net.".into()) }));
        *lock(&shared.manual_scan) = ManualScan::default();
        drop(rx);
        assert_eq!(shared.request_scan(None), Err("the agent is stopping".into()));
        let state = lock(&shared.manual_scan);
        assert!(state.last.is_none() && !state.pending, "a failed send does not reserve the cooldown");
    }

    #[test]
    fn the_first_scan_waits_only_after_a_boot() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let mut opts = Options::basic(false, None);
        // Up for an hour (service restarted, agent updated): now.
        assert_eq!(first_scan(&opts, Duration::from_secs(3600), now), now);
        // Just booted: 5-10 minutes from boot.
        let at = first_scan(&opts, Duration::from_secs(30), now);
        let wait = at.duration_since(now).unwrap();
        assert!(wait >= BOOT_DELAY - Duration::from_secs(30) && wait <= BOOT_DELAY + BOOT_DELAY_JITTER, "{wait:?}");
        opts.schedule.boot_delay_secs = Some(0);
        assert_eq!(first_scan(&opts, Duration::from_secs(30), now), now);
        opts.schedule.boot_delay_secs = Some(120);
        assert_eq!(first_scan(&opts, Duration::from_secs(30), now), now + Duration::from_secs(90));
        assert_eq!(first_scan(&Options::basic(true, None), Duration::from_secs(5), now), now, "--once never waits");
    }
}
