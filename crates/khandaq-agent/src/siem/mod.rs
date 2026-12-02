//! Security events for SIEMs: the Windows Event Log, the macOS unified log,
//! RFC 5424 syslog and (for the alerts it always carried) the webhook.
//!
//! Every event has a stable numeric id and a stable dotted name, listed in
//! [`EventId`] and in `docs/siem.md`. Ids are a public contract: never
//! renumber one, only add.
//!
//! Sinks are set up once at start ([`init`]). [`emit`] never blocks the
//! caller: events go to a bounded queue served by one thread, and an event
//! that does not fit is counted and dropped (the agent's own log still has
//! it). Before `init`, and in tests, `emit` only logs.

#[cfg(windows)]
pub mod eventlog;
pub mod syslog;
#[cfg(target_os = "macos")]
pub mod unified;

use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};

use khandaq_time::UtcTimestamp;
use serde::Serialize;

/// How serious an event is; maps to the Event Log type and syslog severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Info,
    Warning,
    Error,
}

impl Level {
    /// RFC 5424 severity: 6 informational, 4 warning, 3 error.
    pub fn syslog_severity(self) -> u8 {
        match self {
            Level::Info => 6,
            Level::Warning => 4,
            Level::Error => 3,
        }
    }
}

/// The catalogue. The discriminant is the Event Log event id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[repr(u32)]
pub enum EventId {
    AgentStarted = 1000,
    AgentStopped = 1001,
    ConfigInvalid = 1100,
    PolicyApplied = 1101,
    PolicyProblem = 1102,
    SettingsChanged = 1103,
    VerdictWorse = 2000,
    VerdictBetter = 2001,
    NewFailure = 2100,
    Detection = 3000,
    MonitorAlert = 3001,
    Behaviour = 3002,
    FixApplied = 4000,
    FixFailed = 4001,
    FixUndone = 4002,
    ClockTampered = 5000,
    AccessRefused = 5001,
}

impl EventId {
    #[cfg(test)]
    pub const ALL: [EventId; 17] = [
        EventId::AgentStarted,
        EventId::AgentStopped,
        EventId::ConfigInvalid,
        EventId::PolicyApplied,
        EventId::PolicyProblem,
        EventId::SettingsChanged,
        EventId::VerdictWorse,
        EventId::VerdictBetter,
        EventId::NewFailure,
        EventId::Detection,
        EventId::MonitorAlert,
        EventId::Behaviour,
        EventId::FixApplied,
        EventId::FixFailed,
        EventId::FixUndone,
        EventId::ClockTampered,
        EventId::AccessRefused,
    ];

    pub fn code(self) -> u32 {
        self as u32
    }

    /// Stable machine name; the syslog MSGID.
    pub fn name(self) -> &'static str {
        match self {
            EventId::AgentStarted => "agent.started",
            EventId::AgentStopped => "agent.stopped",
            EventId::ConfigInvalid => "config.invalid",
            EventId::PolicyApplied => "config.policy",
            EventId::PolicyProblem => "config.policy_problem",
            EventId::SettingsChanged => "config.settings_changed",
            EventId::VerdictWorse => "verdict.worse",
            EventId::VerdictBetter => "verdict.better",
            EventId::NewFailure => "finding.new_fail",
            EventId::Detection => "av.detection",
            EventId::MonitorAlert => "monitor.alert",
            EventId::Behaviour => "av.behaviour",
            EventId::FixApplied => "fix.applied",
            EventId::FixFailed => "fix.failed",
            EventId::FixUndone => "fix.undone",
            EventId::ClockTampered => "tamper.clock",
            EventId::AccessRefused => "tamper.access_refused",
        }
    }
}

/// One security event.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Event {
    pub id: u32,
    pub name: &'static str,
    pub level: Level,
    pub timestamp: UtcTimestamp,
    pub host: String,
    pub agent_version: &'static str,
    /// One English sentence.
    pub message: String,
    /// Stable keys (`check_id`, `severity`, `action_id`, `run_id`, ...).
    pub data: BTreeMap<String, String>,
}

impl Event {
    pub fn new(id: EventId, level: Level, message: impl Into<String>) -> Self {
        Self {
            id: id.code(),
            name: id.name(),
            level,
            timestamp: UtcTimestamp::now(),
            host: khandaq_core::privacy::export_host(host()),
            agent_version: env!("CARGO_PKG_VERSION"),
            message: khandaq_core::privacy::export_text(&message.into()),
            data: BTreeMap::new(),
        }
    }

    pub fn with(mut self, key: &str, value: impl ToString) -> Self {
        self.data.insert(key.to_owned(), khandaq_core::privacy::export_text(&value.to_string()));
        self
    }

    /// Message plus `key: value` lines, for the Event Log.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn text(&self) -> String {
        let mut s = self.message.clone();
        if !self.data.is_empty() {
            s.push_str("\r\n");
            for (k, v) in &self.data {
                s.push_str(&format!("\r\n{k}: {v}"));
            }
        }
        s.push_str(&format!("\r\n\r\nevent: {} ({})", self.name, self.id));
        s
    }
}

fn host() -> &'static str {
    static HOST: OnceLock<String> = OnceLock::new();
    HOST.get_or_init(crate::webhook::host_name)
}

/// Where events go. Each sink gets every event.
pub trait Sink: Send {
    fn name(&self) -> &'static str;
    fn send(&mut self, event: &Event) -> Result<(), String>;
}

struct Hub {
    tx: SyncSender<Event>,
}

static HUB: OnceLock<Hub> = OnceLock::new();
static DROPPED: AtomicU64 = AtomicU64::new(0);
/// Events queued but not yet handed to every sink.
static PENDING: AtomicU64 = AtomicU64::new(0);
const QUEUE: usize = 1000;

/// Starts the sink thread. Calling it again does nothing.
pub fn init(sinks: Vec<Box<dyn Sink>>) {
    if sinks.is_empty() || HUB.get().is_some() {
        return;
    }
    let (tx, rx) = std::sync::mpsc::sync_channel::<Event>(QUEUE);
    let names: Vec<&str> = sinks.iter().map(|s| s.name()).collect();
    tracing::info!(sinks = ?names, "SIEM outputs enabled");
    let spawned = std::thread::Builder::new().name("siem".into()).spawn(move || {
        let mut sinks = sinks;
        let mut failing = vec![false; sinks.len()];
        for event in rx {
            for (sink, failing) in sinks.iter_mut().zip(failing.iter_mut()) {
                match sink.send(&event) {
                    Ok(()) => {
                        if *failing {
                            tracing::info!(sink = sink.name(), "SIEM output works again");
                        }
                        *failing = false;
                    }
                    Err(e) => {
                        // Logged once per outage, not once per event.
                        if !*failing {
                            tracing::warn!(sink = sink.name(), error = %e, "SIEM output failed; events are dropped until it works again");
                        }
                        *failing = true;
                    }
                }
            }
            PENDING.fetch_sub(1, Ordering::Relaxed);
        }
    });
    match spawned {
        Ok(_) => {
            let _ = HUB.set(Hub { tx });
        }
        Err(e) => tracing::error!(error = %e, "could not start the SIEM thread"),
    }
}

/// Queues `event` for every sink; never blocks.
pub fn emit(event: Event) {
    tracing::debug!(id = event.id, name = event.name, "security event: {}", event.message);
    let Some(hub) = HUB.get() else { return };
    PENDING.fetch_add(1, Ordering::Relaxed);
    match hub.tx.try_send(event) {
        Ok(()) => {}
        Err(TrySendError::Full(_)) => {
            PENDING.fetch_sub(1, Ordering::Relaxed);
            let n = DROPPED.fetch_add(1, Ordering::Relaxed) + 1;
            if n.is_power_of_two() {
                tracing::warn!(dropped = n, "SIEM queue full; events dropped");
            }
        }
        Err(TrySendError::Disconnected(_)) => {
            PENDING.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// Waits (at most `timeout`) until queued events reached the sinks; used at shutdown.
pub fn flush(timeout: std::time::Duration) {
    let until = std::time::Instant::now() + timeout;
    while PENDING.load(Ordering::Relaxed) > 0 && std::time::Instant::now() < until {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Builds the sinks the configuration asks for.
pub fn sinks_from(config: &crate::config::Config) -> Vec<Box<dyn Sink>> {
    let mut sinks: Vec<Box<dyn Sink>> = Vec::new();
    #[cfg(windows)]
    if config.event_log.enabled {
        match eventlog::EventLogSink::open() {
            Ok(s) => sinks.push(Box::new(s)),
            Err(e) => tracing::warn!(error = %e, "could not open the Windows Event Log; events are not written there"),
        }
    }
    // The unified log is the Mac's Event Log; the same switch turns it off.
    #[cfg(target_os = "macos")]
    if config.event_log.enabled {
        sinks.push(Box::new(unified::UnifiedLogSink::open()));
    }
    if let Some(s) = &config.syslog {
        match syslog::SyslogSink::new(s) {
            Ok(sink) => sinks.push(Box::new(sink)),
            Err(e) => tracing::warn!(error = %e, "syslog output not started"),
        }
    }
    sinks
}

// ---- event builders used around the agent ----

use khandaq_core::{ActionOutcome, Finding, OutcomeStatus, Report, Severity, Status, Verdict};

fn verdict_name(v: Verdict) -> &'static str {
    match v {
        Verdict::Safe => "safe",
        Verdict::AtRisk => "at_risk",
        Verdict::Critical => "critical",
        Verdict::Incomplete => "incomplete",
    }
}

fn severity_name(s: Severity) -> &'static str {
    match s {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

/// Events for one finished scan tick: a verdict change, and each new Fail.
pub fn scan_events(previous: Option<Verdict>, report: &Report, new_failures: &[&Finding]) -> Vec<Event> {
    let mut out = Vec::new();
    let s = &report.score;
    if let Some(prev) = previous
        && prev != s.verdict
    {
        let worse = s.verdict.rank() > prev.rank();
        let (id, level) = match (worse, s.verdict) {
            (true, Verdict::Critical) => (EventId::VerdictWorse, Level::Error),
            (true, _) => (EventId::VerdictWorse, Level::Warning),
            (false, _) => (EventId::VerdictBetter, Level::Info),
        };
        out.push(
            Event::new(
                id,
                level,
                format!("Verdict changed from {} to {} (score {}/100)", verdict_name(prev), verdict_name(s.verdict), s.value),
            )
            .with("previous_verdict", verdict_name(prev))
            .with("verdict", verdict_name(s.verdict))
            .with("score", s.value)
            .with("failed", s.failed)
            .with("warnings", s.warnings),
        );
    }
    for f in new_failures.iter().filter(|f| f.status == Status::Fail) {
        let level = if f.severity >= Severity::High { Level::Error } else { Level::Warning };
        out.push(
            Event::new(EventId::NewFailure, level, format!("New failure: {}", khandaq_core::privacy::export_summary(f)))
                .with("check_id", &f.check_id)
                .with("severity", severity_name(f.severity))
                .with("domain", format!("{:?}", f.domain).to_ascii_lowercase()),
        );
    }
    out
}

/// A monitor event worth a SIEM's attention (Fail only).
pub fn monitor_event(f: &Finding) -> Option<Event> {
    if f.check_id == "av.behaviour" {
        return behaviour_event(f);
    }
    if f.status != Status::Fail {
        return None;
    }
    let (id, level) =
        if f.check_id.starts_with("av.") { (EventId::Detection, Level::Error) } else { (EventId::MonitorAlert, Level::Warning) };
    let shown = khandaq_core::privacy::for_export(f);
    let f = &*shown;
    let mut e = Event::new(id, level, f.summary.clone()).with("check_id", &f.check_id).with("severity", severity_name(f.severity));
    for key in ["path", "sha256", "rule", "subject", "verdict", "process"] {
        if let Some(v) = f.evidence.get(key) {
            e = e.with(key, v);
        }
    }
    Some(e)
}

/// A behaviour detection (Fail and Warn): the rule, its author and licence
/// (DRL 1.1 attribution), the process and its tree, and the response.
fn behaviour_event(f: &Finding) -> Option<Event> {
    let level = match f.status {
        Status::Fail => Level::Error,
        Status::Warn => Level::Warning,
        _ => return None,
    };
    let mut e =
        Event::new(EventId::Behaviour, level, f.summary.clone()).with("check_id", &f.check_id).with("severity", severity_name(f.severity));
    for key in [
        "detection_id",
        "kind",
        "title",
        "rule",
        "rule_author",
        "rule_license",
        "process",
        "pid",
        "path",
        "tree",
        "response",
        "attack",
        "simulated",
    ] {
        if let Some(v) = f.evidence.get(key) {
            e = e.with(key, v);
        }
    }
    Some(e)
}

/// Rollback actions: their success is "fix undone".
pub fn is_undo(action_id: &str) -> bool {
    action_id == crate::profiles::ROLLBACK || action_id.ends_with(".rollback") || action_id.ends_with(".undo")
}

/// A finished action run.
pub fn action_event(outcome: &ActionOutcome, run_id: &str) -> Event {
    let ok = matches!(outcome.status, OutcomeStatus::Succeeded);
    let (id, level, verb) = match (ok, is_undo(&outcome.action_id)) {
        (true, true) => (EventId::FixUndone, Level::Info, "undone"),
        (true, false) => (EventId::FixApplied, Level::Info, "applied"),
        (false, _) => (EventId::FixFailed, Level::Warning, "did not complete"),
    };
    let failed = outcome.items.iter().filter(|i| !i.succeeded).count();
    Event::new(id, level, format!("{} {verb} (approved by {})", outcome.action_id, outcome.approved_by))
        .with("action_id", &outcome.action_id)
        .with("run_id", run_id)
        .with("approved_by", &outcome.approved_by)
        .with("status", format!("{:?}", outcome.status).to_ascii_lowercase())
        .with("items", outcome.items.len())
        .with("items_failed", failed)
        .with("reboot_required", outcome.reboot_required)
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::{CheckRun, Domain, ItemOutcome, PlatformInfo, score};

    #[test]
    fn ids_and_names_are_unique_and_stable() {
        let mut ids: Vec<u32> = EventId::ALL.iter().map(|e| e.code()).collect();
        let mut names: Vec<&str> = EventId::ALL.iter().map(|e| e.name()).collect();
        ids.sort();
        ids.dedup();
        names.sort();
        names.dedup();
        assert_eq!((ids.len(), names.len()), (EventId::ALL.len(), EventId::ALL.len()));
        // Published in docs/siem.md: changing these breaks customers' rules.
        assert_eq!(EventId::NewFailure.code(), 2100);
        assert_eq!(EventId::Detection.code(), 3000);
        assert_eq!(EventId::FixUndone.name(), "fix.undone");
        assert!(names.iter().all(|n| n.len() <= 32 && n.is_ascii() && !n.contains(' ')), "valid syslog MSGIDs");
    }

    fn report(findings: Vec<Finding>) -> Report {
        Report {
            started_at: UtcTimestamp::now(),
            duration_ms: 1,
            elevated: true,
            platform: PlatformInfo::detect(),
            score: score::compute(&findings),
            runs: vec![CheckRun { check_id: "t".into(), title: "t".into(), duration_ms: 1, findings }],
        }
    }

    #[test]
    fn scan_events_cover_verdict_changes_and_new_failures() {
        let fail = Finding::new("os.uac", Domain::Os, Severity::Critical, Status::Fail, "UAC is off");
        let warn = Finding::new("os.x", Domain::Os, Severity::Low, Status::Warn, "meh");
        let r = report(vec![fail.clone(), warn.clone()]);
        let ev = scan_events(Some(Verdict::Safe), &r, &[&fail, &warn]);
        assert_eq!(ev.len(), 2, "{ev:?}");
        assert_eq!((ev[0].id, ev[0].level), (2000, Level::Error));
        assert_eq!(ev[0].data["previous_verdict"], "safe");
        assert_eq!((ev[1].id, ev[1].data["check_id"].as_str()), (2100, "os.uac"));
        assert!(scan_events(Some(Verdict::Critical), &r, &[]).is_empty(), "same verdict, nothing new");
        assert!(scan_events(None, &r, &[]).is_empty(), "first scan: no change to report");
        let ok = report(vec![Finding::new("os.uac", Domain::Os, Severity::Critical, Status::Pass, "UAC on")]);
        assert_eq!(scan_events(Some(Verdict::Critical), &ok, &[])[0].id, 2001);
    }

    #[test]
    fn monitor_and_action_events() {
        let det =
            Finding::new("av.realtime", Domain::Software, Severity::Critical, Status::Fail, "Malware found").evidence("path", "C:\\x.exe");
        let e = monitor_event(&det).unwrap();
        assert_eq!((e.id, e.data["path"].as_str()), (3000, "C:\\x.exe"));
        assert!(monitor_event(&Finding::new("net.x", Domain::Network, Severity::Low, Status::Pass, "fine")).is_none());
        let mut o = ActionOutcome {
            action_id: "os.uac.enable".into(),
            status: OutcomeStatus::Succeeded,
            started_at: UtcTimestamp::now(),
            finished_at: UtcTimestamp::now(),
            items: vec![ItemOutcome { name: "UAC".into(), succeeded: true, detail: None }],
            reboot_required: true,
            approved_by: "PC\\admin".into(),
        };
        assert_eq!(action_event(&o, "r1").id, 4000);
        o.action_id = crate::profiles::ROLLBACK.into();
        assert_eq!(action_event(&o, "r1").id, 4002);
        o.status = OutcomeStatus::Failed;
        let e = action_event(&o, "r1");
        assert_eq!((e.id, e.level), (4001, Level::Warning));
        assert!(e.text().contains("approved_by: PC\\admin") && e.text().ends_with("(4001)"));
    }
}
