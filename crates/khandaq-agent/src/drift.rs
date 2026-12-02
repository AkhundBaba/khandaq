//! Drift tracking after each scan tick: compares every check that ran with
//! its baseline (`khandaq_core::expert::drift`), keeps the baselines in the
//! store, and records each drift as an `agent.drift` event, which the status
//! shows as a new problem so the tray notifies.

use khandaq_core::expert::drift;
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
        let Some(d) = found else { continue };
        let domain = run.findings.first().map_or(Domain::Os, |f| f.domain);
        let event = drift::event(&d, domain);
        tracing::warn!(check = %d.check_id, kind = ?d.kind, "drift: {}", event.summary);
        if let Err(e) = shared.with_store(|s| s.insert_event(&event)) {
            tracing::warn!(error = %e, "could not record the drift event");
        }
        shared.add_event_problem(event.clone());
        events.push(event);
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
        assert_eq!(shared.with_snapshot(|s| s.event_problems.len()), 1);
    }
}
