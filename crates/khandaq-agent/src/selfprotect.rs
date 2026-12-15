//! What a normal user, and so an AI agent running as that user, can still do
//! to quiet Al-Khandaq without an administrator, made visible and recorded
//! by the service itself.
//!
//! - **Muted alerts.** The person's own `notify.json` decides which toasts
//!   the tray shows; that stays their choice. The tray reports whether those
//!   settings keep high problems from showing (`Request::TrayAlive`,
//!   `NotifyPrefs::mutes_important`). The agent records the change in its
//!   signed audit trail (`alerts.muted` / `alerts.unmuted`), names the
//!   program that changed the file when behaviour protection saw it (rule
//!   [`NOTIFY_RULE`]), and reports `agent.self.alerts` to that person. Every
//!   problem still reaches the agent's own history and log: muting only
//!   hides toasts. The finding shows at once; the audit records are at most
//!   one muted/unmuted pair per account an hour ([`MUTE_RECORD_EVERY`]).
//!   A gap between sweeps much longer than [`SWEEP_EVERY`] (sleep and
//!   resume) restarts every tray's silence clock instead of raising an alarm.
//! - **A stopped tray.** An account with an active, unlocked desktop
//!   (Windows) whose tray reported before but has been silent for
//!   [`TRAY_SILENT`] gets `tray.missing` once, until it reports again
//!   (`tray.back`), and the same finding. The agent does not restart it:
//!   starting programs on a person's desktop from SYSTEM would fight them in
//!   a loop. The finding says how to start it again.
//! - **Postponed scans.** A full-screen report that holds back a due
//!   scheduled scan is recorded once per due scan (`scan.postponed`, with the
//!   account), and `khandaq_av::schedule::FULLSCREEN_MAX_DEFER` limits how
//!   long that can last.
//!
//! The tray's reports come from the person's own account, so a program
//! running as that person can still send false ones; what it cannot do is
//! remove the agent's records of what was reported.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use khandaq_core::{CheckMeta, Finding, Severity};
use khandaq_time::UtcTimestamp;
use serde_json::json;

use crate::agent::Shared;

pub const ALERTS_FINDING: &str = "agent.self.alerts";

/// No report for this long from an account with a desktop: its tray stopped.
/// The tray reports every minute.
pub const TRAY_SILENT: Duration = Duration::from_secs(3 * 60);

/// How often [`sweep`] looks for silent trays.
pub const SWEEP_EVERY: Duration = Duration::from_secs(60);

/// The behaviour rule "AI Agent Changes Al-Khandaq Notification Settings".
pub const NOTIFY_RULE: &str = "7d1c6f8e-3a52-4f0b-9b8e-2a6a0d6f1208";

/// A detection of [`NOTIFY_RULE`] this long before muting is taken as its cause.
const BLAME_WINDOW: Duration = Duration::from_secs(15 * 60);

/// At most one `alerts.muted` record (and so one muted/unmuted pair) per
/// account this often, so a program toggling the setting cannot flood the
/// audit trail (at most 48 records a day). A mute that starts inside the hour
/// is recorded once the hour is over, if it still holds.
const MUTE_RECORD_EVERY: Duration = Duration::from_secs(60 * 60);

/// Accounts remembered; more are ignored (a PC has a handful).
const MAX_ACCOUNTS: usize = 64;

/// Audit trail kinds.
pub mod kind {
    pub const ALERTS_MUTED: &str = "alerts.muted";
    pub const ALERTS_UNMUTED: &str = "alerts.unmuted";
    pub const TRAY_MISSING: &str = "tray.missing";
    pub const TRAY_BACK: &str = "tray.back";
    pub const SCAN_POSTPONED: &str = "scan.postponed";
}

/// What the agent knows about one account's tray.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Account {
    seen: Option<Instant>,
    muted_since: Option<UtcTimestamp>,
    /// The program behaviour protection saw changing the settings.
    muted_by: Option<String>,
    missing_since: Option<UtcTimestamp>,
    /// The current mute has its `alerts.muted` record.
    mute_recorded: bool,
    /// When the last `alerts.muted` record was written.
    last_mute_record: Option<Instant>,
}

/// A change worth an audit record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Muted { by: Option<String> },
    Unmuted,
    TrayMissing,
    TrayBack,
}

impl Event {
    fn kind(&self) -> &'static str {
        match self {
            Event::Muted { .. } => kind::ALERTS_MUTED,
            Event::Unmuted => kind::ALERTS_UNMUTED,
            Event::TrayMissing => kind::TRAY_MISSING,
            Event::TrayBack => kind::TRAY_BACK,
        }
    }
}

pub type Accounts = HashMap<String, Account>;

static STATE: Mutex<Option<Accounts>> = Mutex::new(None);

/// When [`sweep`] last ran.
static LAST_SWEEP: Mutex<Option<Instant>> = Mutex::new(None);

/// The last due scan a postponement was recorded for.
static POSTPONED: Mutex<Option<Option<UtcTimestamp>>> = Mutex::new(None);

fn with_state<R>(f: impl FnOnce(&mut Accounts) -> R) -> R {
    let mut g = STATE.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(HashMap::new))
}

/// A tray report from `account`: what changed. `blame` names who muted, if known.
pub fn on_alive(
    map: &mut Accounts,
    account: &str,
    muted: bool,
    now: UtcTimestamp,
    at: Instant,
    blame: impl FnOnce() -> Option<String>,
) -> Vec<Event> {
    if !map.contains_key(account) && map.len() >= MAX_ACCOUNTS {
        return Vec::new();
    }
    let a = map.entry(account.to_string()).or_default();
    let mut out = Vec::new();
    a.seen = Some(at);
    if a.missing_since.take().is_some() {
        out.push(Event::TrayBack);
    }
    match (muted, a.muted_since.is_some()) {
        (true, false) => {
            a.muted_since = Some(now);
            a.muted_by = blame();
        }
        (false, true) => {
            a.muted_since = None;
            a.muted_by = None;
            // Only a recorded mute gets its end recorded, so the trail has whole pairs.
            if std::mem::take(&mut a.mute_recorded) {
                out.push(Event::Unmuted);
            }
        }
        _ => {}
    }
    // The finding shows a mute at once; the audit record waits for the hourly allowance.
    if a.muted_since.is_some()
        && !a.mute_recorded
        && a.last_mute_record.is_none_or(|t| at.saturating_duration_since(t) >= MUTE_RECORD_EVERY)
    {
        a.mute_recorded = true;
        a.last_mute_record = Some(at);
        out.push(Event::Muted { by: a.muted_by.clone() });
    }
    out
}

/// Accounts whose tray went silent while they have a desktop. `previous` is
/// when the last sweep ran: a much longer gap means the machine slept (or the
/// agent was held up), so every tray gets a fresh start instead of an alarm.
pub fn on_sweep(
    map: &mut Accounts,
    now: UtcTimestamp,
    at: Instant,
    previous: &mut Option<Instant>,
    has_desktop: &dyn Fn(&str) -> bool,
) -> Vec<(String, Event)> {
    let resumed = previous.is_some_and(|p| at.saturating_duration_since(p) > 2 * SWEEP_EVERY);
    *previous = Some(at);
    if resumed {
        for a in map.values_mut() {
            if a.seen.is_some() {
                a.seen = Some(at);
            }
        }
        return Vec::new();
    }
    let mut out = Vec::new();
    for (account, a) in map.iter_mut() {
        let silent = a.seen.is_some_and(|s| at.saturating_duration_since(s) >= TRAY_SILENT);
        if silent && a.missing_since.is_none() && has_desktop(account) {
            a.missing_since = Some(now);
            out.push((account.clone(), Event::TrayMissing));
        }
    }
    out
}

/// `Request::TrayAlive` from `account` (verified by `acl`).
pub fn tray_alive(shared: &Shared, account: &str, muted: bool) {
    let events = with_state(|m| on_alive(m, account, muted, UtcTimestamp::now(), Instant::now(), || who_muted(UtcTimestamp::now())));
    for e in events {
        record(shared, account, &e);
    }
}

/// Looks for silent trays; called every [`SWEEP_EVERY`] by `lifecycle`.
pub fn sweep(shared: &Shared) {
    let mut last = LAST_SWEEP.lock().unwrap_or_else(|e| e.into_inner());
    let events = with_state(|m| on_sweep(m, UtcTimestamp::now(), Instant::now(), &mut last, &crate::ipc::has_active_desktop));
    drop(last);
    for (account, e) in events {
        record(shared, &account, &e);
    }
}

/// The program behaviour protection last saw changing notification settings, shortly before `now`.
fn who_muted(now: UtcTimestamp) -> Option<String> {
    let since = now - khandaq_time::Duration::seconds(BLAME_WINDOW.as_secs() as i64);
    blame_in(&khandaq_av::behaviour::store::load(), since)
}

/// The image name of the newest [`NOTIFY_RULE`] detection at or after `since`.
pub fn blame_in(list: &[khandaq_av::behaviour::store::Detection], since: UtcTimestamp) -> Option<String> {
    list.iter()
        .filter(|d| d.rule_id == NOTIFY_RULE && d.at >= since)
        .max_by_key(|d| d.at)
        .map(|d| d.image.rsplit(['\\', '/']).next().unwrap_or(&d.image).to_string())
}

fn record(shared: &Shared, account: &str, e: &Event) {
    let body = match e {
        Event::Muted { by } => json!({"by": by}),
        _ => json!({}),
    };
    tracing::warn!(account, kind = e.kind(), "self-protection event");
    if let Err(err) = shared.with_store(|s| s.record(e.kind(), account, "user-session", &body)) {
        tracing::error!(error = %err, "could not record {}", e.kind());
    }
}

/// A scheduled scan due since `last_started` waits for a full-screen app
/// `account` reported: recorded once per due scan.
pub fn scan_postponed(shared: &Shared, account: &str, last_started: Option<UtcTimestamp>) {
    if !first_postponement(&mut POSTPONED.lock().unwrap_or_else(|e| e.into_inner()), last_started) {
        return;
    }
    let body = json!({"last_scan": last_started.map(|t| t.to_string())});
    if let Err(err) = shared.with_store(|s| s.record(kind::SCAN_POSTPONED, account, "av.scan.scheduled", &body)) {
        tracing::error!(error = %err, "could not record a postponed scan");
    }
}

/// Whether this is the first postponement of the scan due since `last_started`.
fn first_postponement(seen: &mut Option<Option<UtcTimestamp>>, last_started: Option<UtcTimestamp>) -> bool {
    if *seen == Some(last_started) {
        return false;
    }
    *seen = Some(last_started);
    true
}

/// `agent.self.alerts`, one per account that muted alerts or whose tray stopped.
/// `user` evidence keeps each one to that person (and administrators).
pub fn findings(meta: &CheckMeta) -> Vec<Finding> {
    with_state(|m| findings_of(meta, m))
}

fn findings_of(meta: &CheckMeta, map: &Accounts) -> Vec<Finding> {
    let mut accounts: Vec<_> = map.iter().collect();
    accounts.sort_by(|a, b| a.0.cmp(b.0));
    let mut out = Vec::new();
    for (account, a) in accounts {
        if let Some(since) = a.missing_since {
            let mut f = meta
                .warn(format!("Al-Khandaq's tray stopped in {account}'s session at {since}; alerts are not shown there"))
                .key("sum.agent.self.alerts.tray_missing", &[("user", account), ("time", &since.to_string())])
                .evidence("user", account)
                .evidence("since", since.to_string())
                .remediation("Start Al-Khandaq Tray from the Start menu, or sign out and in again.");
            f.severity = Severity::Medium;
            out.push(f);
        }
        if let Some(since) = a.muted_since {
            let (summary, key, by) = match &a.muted_by {
                Some(by) => (format!("Alerts were muted by {by} at {since}"), "sum.agent.self.alerts.muted_by", by.as_str()),
                None => (format!("Alerts for {account} are muted since {since}"), "sum.agent.self.alerts.muted", ""),
            };
            let mut f = meta
                .warn(summary)
                .key(key, &[("user", account), ("time", &since.to_string()), ("process", by)])
                .evidence("user", account)
                .evidence("since", since.to_string())
                .remediation(
                    "If you did not choose this, set notifications back to Important in Settings. Problems are still recorded in History.",
                );
            if !by.is_empty() {
                f = f.evidence("process", by);
            }
            f.severity = Severity::Low;
            out.push(f);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Check;

    use crate::lifecycle::IntegrityCheck;

    fn t(s: &str) -> UtcTimestamp {
        s.parse().unwrap()
    }

    #[test]
    fn muting_and_unmuting_are_recorded_once_each() {
        let mut m = Accounts::new();
        let at = Instant::now();
        let now = t("2026-12-15T10:00:00Z");
        assert_eq!(on_alive(&mut m, r"PC\amr", false, now, at, || None), vec![]);
        assert_eq!(
            on_alive(&mut m, r"PC\amr", true, now, at, || Some("node.exe".into())),
            vec![Event::Muted { by: Some("node.exe".into()) }]
        );
        assert_eq!(on_alive(&mut m, r"PC\amr", true, now, at, || panic!("asked again")), vec![]);
        let meta = CheckMeta { id: ALERTS_FINDING, ..crate::lifecycle::IntegrityCheck::new().meta().clone() };
        let f = findings_of(&meta, &m);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].evidence.get("process").map(String::as_str), Some("node.exe"));
        assert_eq!(f[0].evidence.get("user").map(String::as_str), Some(r"PC\amr"));
        assert_eq!(on_alive(&mut m, r"PC\amr", false, now, at, || None), vec![Event::Unmuted]);
        assert!(findings_of(&meta, &m).is_empty());
    }

    #[test]
    fn a_silent_tray_with_a_desktop_is_reported_once_until_it_returns() {
        let mut m = Accounts::new();
        let start = Instant::now();
        let now = t("2026-12-15T10:00:00Z");
        on_alive(&mut m, r"PC\amr", false, now, start, || None);
        on_alive(&mut m, r"PC\guest", false, now, start, || None);
        let later = start + TRAY_SILENT + Duration::from_secs(1);
        assert!(on_sweep(&mut m, now, start + Duration::from_secs(60), &mut None, &|_| true).is_empty(), "not silent yet");
        let desk = |a: &str| a == r"PC\amr";
        assert_eq!(
            on_sweep(&mut m, now, later, &mut None, &desk),
            vec![(r"PC\amr".to_string(), Event::TrayMissing)],
            "signed-out accounts do not count"
        );
        assert!(on_sweep(&mut m, now, later, &mut None, &desk).is_empty(), "once");
        let meta = CheckMeta { id: ALERTS_FINDING, ..crate::lifecycle::IntegrityCheck::new().meta().clone() };
        assert_eq!(findings_of(&meta, &m)[0].severity, Severity::Medium);
        assert_eq!(on_alive(&mut m, r"PC\amr", false, now, later, || None), vec![Event::TrayBack]);
        assert!(findings_of(&meta, &m).is_empty());
        // An account never seen is not reported: there is no tray to miss.
        assert!(on_sweep(&mut Accounts::new(), now, later, &mut None, &|_| true).is_empty());
    }

    #[test]
    fn a_resume_from_sleep_is_not_a_stopped_tray() {
        let mut m = Accounts::new();
        let start = Instant::now();
        let now = t("2026-12-15T10:00:00Z");
        on_alive(&mut m, r"PC\amr", false, now, start, || None);
        let mut prev = Some(start);
        // The machine slept for an hour: the first sweep after it only restarts the clocks.
        let woke = start + Duration::from_secs(3600);
        assert!(on_sweep(&mut m, now, woke, &mut prev, &|_| true).is_empty());
        assert!(on_sweep(&mut m, now, woke + SWEEP_EVERY, &mut prev, &|_| true).is_empty());
        // A tray that still does not report is reported after the usual silence.
        let silent = woke + TRAY_SILENT;
        assert!(on_sweep(&mut m, now, silent - SWEEP_EVERY, &mut prev, &|_| true).is_empty());
        assert_eq!(on_sweep(&mut m, now, silent, &mut prev, &|_| true).len(), 1);
    }

    #[test]
    fn toggling_mute_writes_at_most_one_pair_an_hour() {
        let mut m = Accounts::new();
        let start = Instant::now();
        let now = t("2026-12-15T10:00:00Z");
        let mut written = 0;
        // Toggled on every report (4 a minute) for a day.
        for i in 0..4 * 60 * 24u64 {
            written += on_alive(&mut m, r"PC\amr", i % 2 == 0, now, start + Duration::from_secs(15 * i), || None).len();
        }
        assert!(written <= 48, "{written}");
        // A mute that began inside the hour is still recorded once the hour is over.
        let mut m = Accounts::new();
        assert_eq!(on_alive(&mut m, "u", true, now, start, || None).len(), 1);
        assert_eq!(on_alive(&mut m, "u", false, now, start + Duration::from_secs(60), || None), vec![Event::Unmuted]);
        assert!(on_alive(&mut m, "u", true, now, start + Duration::from_secs(120), || None).is_empty(), "inside the hour");
        assert!(findings_of(&CheckMeta { id: ALERTS_FINDING, ..IntegrityCheck::new().meta().clone() }, &m).len() == 1, "shown at once");
        let hour = start + MUTE_RECORD_EVERY;
        assert_eq!(on_alive(&mut m, "u", true, now, hour, || None), vec![Event::Muted { by: None }]);
        assert!(on_alive(&mut m, "u", true, now, hour + Duration::from_secs(60), || None).is_empty());
    }

    #[test]
    fn accounts_are_capped() {
        let mut m = Accounts::new();
        for i in 0..MAX_ACCOUNTS + 5 {
            on_alive(&mut m, &format!("PC\\u{i}"), true, t("2026-12-15T10:00:00Z"), Instant::now(), || None);
        }
        assert_eq!(m.len(), MAX_ACCOUNTS);
    }

    #[test]
    fn the_muting_program_is_the_newest_rule_hit_in_the_window() {
        let det = |rule: &str, at: &str, image: &str| {
            let mut d: khandaq_av::behaviour::store::Detection = serde_json::from_value(json!({
                "id": "1-2", "at": at, "kind": "rule", "title": "x", "level": "high", "rule_author": "", "rule_license": "",
                "pid": 1, "image": image, "tree": [], "summary": "", "state": "alerted"
            }))
            .unwrap();
            d.rule_id = rule.into();
            d
        };
        let list = vec![
            det(NOTIFY_RULE, "2026-12-15T09:40:00Z", r"C:\old\agent.exe"),
            det(NOTIFY_RULE, "2026-12-15T09:58:00Z", r"C:\Program Files\nodejs\node.exe"),
            det("other", "2026-12-15T09:59:00Z", r"C:\x\other.exe"),
        ];
        assert_eq!(blame_in(&list, t("2026-12-15T09:45:00Z")).as_deref(), Some("node.exe"));
        assert_eq!(blame_in(&list, t("2026-12-15T09:59:30Z")), None);
    }

    #[test]
    fn a_postponement_is_recorded_once_per_due_scan() {
        let mut seen = None;
        let a = Some(t("2026-12-01T10:00:00Z"));
        assert!(first_postponement(&mut seen, a));
        assert!(!first_postponement(&mut seen, a));
        assert!(first_postponement(&mut seen, Some(t("2026-12-08T10:00:00Z"))));
        assert!(first_postponement(&mut seen, None));
    }
}
