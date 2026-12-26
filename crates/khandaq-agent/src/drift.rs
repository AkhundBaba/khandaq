//! Drift tracking after each scan tick: compares every check that ran with
//! its baseline (`khandaq_core::expert::drift`), keeps the baselines in the
//! store, and records each drift as an `agent.drift` event. A changed item is
//! also a new problem in the status, so the app says so; a regression is not,
//! since the scan already names the problem itself.

use khandaq_core::expert::drift::{self, DriftKind};
use khandaq_core::{CheckRun, Domain, Finding};
use khandaq_time::UtcTimestamp;

use crate::agent::Shared;

/// Updates baselines from `executed` and returns the drift events recorded.
pub fn track(shared: &Shared, executed: &[CheckRun], now: UtcTimestamp) -> Vec<Finding> {
    let baselines = match shared.with_store(|s| s.baselines()) {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(error = %e, "could not read drift baselines; drift is not tracked this tick");
            return Vec::new();
        }
    };
    let mut events = Vec::new();
    for run in executed {
        let (found, baseline) = drift::compare(baselines.get(&run.check_id), run, now);
        if let Some(b) = baseline
            && let Err(e) = shared.with_store(|s| s.set_baseline(&b))
        {
            tracing::warn!(error = %e, check = %run.check_id, "could not store the drift baseline");
        }
        let domain = run.findings.first().map_or(Domain::Os, |f| f.domain);
        for d in found {
            let event = drift::event(&d, domain);
            tracing::warn!(check = %d.check_id, kind = ?d.kind, "drift: {}", event.summary);
            if let Err(e) = shared.with_store(|s| s.insert_event(&event)) {
                tracing::warn!(error = %e, "could not record the drift event");
            }
            if d.kind != DriftKind::Regressed && event.counts_as_problem() {
                shared.add_event_problem(event.clone());
            }
            events.push(event);
        }
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    use khandaq_core::{CheckContext, Severity, Status};

    use crate::store::Store;

    fn run(status: Status, summary: &str) -> CheckRun {
        CheckRun {
            check_id: "os.hardening.uac".into(),
            title: "User Account Control".into(),
            duration_ms: 0,
            findings: vec![Finding::new("os.hardening.uac", Domain::Os, Severity::High, status, summary)],
        }
    }

    #[test]
    fn a_passing_check_that_fails_raises_one_event() {
        let (tx, _rx) = mpsc::channel();
        let ctx = CheckContext { is_elevated: false, platform: khandaq_core::PlatformInfo::detect() };
        let shared = Shared::new(tx, ctx, Store::in_memory().unwrap(), Vec::new());
        let now = UtcTimestamp::now();
        assert!(track(&shared, &[run(Status::Fail, "off")], now).is_empty(), "first-run findings are not drift");
        assert!(track(&shared, &[run(Status::Pass, "on")], now).is_empty());
        let events = track(&shared, &[run(Status::Fail, "off")], now);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].evidence["check"], "os.hardening.uac");
        assert!(track(&shared, &[run(Status::Fail, "off")], now).is_empty(), "reported once");
        assert_eq!(shared.with_store(|s| s.recent_events(10)).unwrap().len(), 1);
        assert_eq!(shared.with_snapshot(|s| s.event_problems.len()), 0, "the scan counts the problem itself");

        // A new item is counted, and the baseline survives the database.
        let tasks = |names: &[&str]| {
            let mut r = run(Status::Pass, "listed");
            r.check_id = "os.persistence.scheduled_tasks".into();
            r.findings[0].watched = names.iter().map(|n| khandaq_core::finding::Watched::new(*n, *n)).collect();
            r
        };
        assert!(track(&shared, &[tasks(&["a"])], now).is_empty());
        let events = track(&shared, &[tasks(&["evil", "a"])], now);
        assert_eq!((events.len(), events[0].evidence["items"].as_str()), (1, "evil"));
        assert_eq!(shared.with_snapshot(|s| s.event_problems.len()), 1);
    }
}
