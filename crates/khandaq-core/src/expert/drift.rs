//! Drift: something that was good is no longer.
//!
//! The agent keeps one [`Baseline`] per check: the last run in which every
//! finding of that check passed. [`compare`] looks at a new run of the check
//! against it:
//!
//! - **regressed**: the baseline passed and the check now fails or warns;
//! - **changed**: a configuration check still passes, but what it saw differs
//!   (a new administrator, a firewall profile, a DNS server).
//!
//! A check with no baseline (first run, or it never passed) raises nothing,
//! so drift is separate from first-run findings. A run that errored says
//! nothing either way and leaves the baseline alone. A regression is raised
//! once; the check must pass again before it can raise another.

use khandaq_time::UtcTimestamp;
use serde::{Deserialize, Serialize};

use crate::finding::{Finding, Severity, Status};
use crate::runner::CheckRun;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Baseline {
    pub check_id: String,
    /// Fingerprint of the passing findings: their summaries and evidence.
    pub digest: String,
    pub summary: String,
    pub at: UtcTimestamp,
    /// A regression from this baseline was already reported.
    #[serde(default)]
    pub regressed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftKind {
    Regressed,
    Changed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drift {
    pub check_id: String,
    pub title: String,
    pub kind: DriftKind,
    /// What the check said when it last passed.
    pub before: String,
    pub after: String,
    pub severity: Severity,
    pub since: UtcTimestamp,
}

/// Evidence id the drift event carries.
pub const EVENT_CHECK_ID: &str = "agent.drift";

/// Checks whose passing evidence is configuration, so a change is news.
const CONFIG_CHECKS: &[&str] = &[
    "os.accounts.admins",
    "os.accounts.uid0",
    "os.accounts.sudo_nopasswd",
    "os.hardening.",
    // A new autostart, LSA package or COM override while the rest stay signed.
    "os.persistence.",
    "os.identity.hidden_accounts",
    "os.ssh.",
    "os.defender.exclusions",
    "net.firewall.profiles",
    "net.dns.servers",
    "net.proxy.settings",
    "net.hosts.redirects",
    "net.certs.roots",
];

fn is_config(check_id: &str) -> bool {
    CONFIG_CHECKS.iter().any(|p| if p.ends_with('.') { check_id.starts_with(p) } else { check_id == *p })
}

/// FNV-1a over the run's summaries and evidence, in finding order. Not a
/// security hash: it only tells "same" from "different".
pub fn digest(run: &CheckRun) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut eat = |s: &str| {
        for b in s.bytes().chain([0u8]) {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    for f in &run.findings {
        eat(&f.summary);
        for (k, v) in &f.evidence {
            eat(k);
            eat(v);
        }
    }
    format!("{h:016x}")
}

/// Compares a new run with the check's baseline. Returns the drift to report,
/// if any, and the baseline to keep (`None`: leave it as it is).
pub fn compare(baseline: Option<&Baseline>, run: &CheckRun, now: UtcTimestamp) -> (Option<Drift>, Option<Baseline>) {
    let problems: Vec<&Finding> = run.findings.iter().filter(|f| f.is_problem()).collect();
    let errored = run.findings.is_empty() || run.findings.iter().any(|f| f.status == Status::Error);
    let passing = problems.is_empty() && !errored && run.findings.iter().any(|f| f.status == Status::Pass);
    let drift = |kind, after: String, severity| Drift {
        check_id: run.check_id.clone(),
        title: run.title.clone(),
        kind,
        before: baseline.map(|b| b.summary.clone()).unwrap_or_default(),
        after,
        severity,
        since: baseline.map_or(now, |b| b.at),
    };

    if let Some(worst) = problems.iter().max_by_key(|f| (f.status == Status::Fail, f.severity)) {
        return match baseline {
            Some(b) if !b.regressed => {
                (Some(drift(DriftKind::Regressed, worst.summary.clone(), worst.severity)), Some(Baseline { regressed: true, ..b.clone() }))
            }
            _ => (None, None),
        };
    }
    if !passing {
        return (None, None);
    }
    let summary = run.findings.iter().find(|f| f.status == Status::Pass).map(|f| f.summary.clone()).unwrap_or_default();
    let fresh = Baseline { check_id: run.check_id.clone(), digest: digest(run), summary: summary.clone(), at: now, regressed: false };
    let changed = baseline.is_some_and(|b| !b.regressed && b.digest != fresh.digest && is_config(&run.check_id));
    (changed.then(|| drift(DriftKind::Changed, summary, Severity::Low)), Some(fresh))
}

/// The event the agent records and shows for a drift.
pub fn event(d: &Drift, domain: crate::finding::Domain) -> Finding {
    let (status, summary, key) = match d.kind {
        DriftKind::Regressed => {
            (Status::Fail, format!("{} was passing and now reports a problem: {}", d.title, d.after), "sum.drift.regressed")
        }
        DriftKind::Changed => (Status::Warn, format!("{} changed: {}", d.title, d.after), "sum.drift.changed"),
    };
    Finding::new(EVENT_CHECK_ID, domain, d.severity, status, summary)
        .key(key, &[("title", &d.title), ("after", &d.after)])
        .evidence("check", &d.check_id)
        .evidence(
            "drift",
            match d.kind {
                DriftKind::Regressed => "regressed",
                DriftKind::Changed => "changed",
            },
        )
        .evidence("before", &d.before)
        .evidence("after", &d.after)
        .evidence("good_since", d.since.to_rfc3339())
        .remediation("If you did not make this change, find out who did. Changes nobody planned can be the first sign of an intrusion.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Domain;

    fn run(id: &str, findings: Vec<Finding>) -> CheckRun {
        CheckRun { check_id: id.into(), title: "T".into(), duration_ms: 0, findings }
    }

    fn pass(id: &str, summary: &str) -> Finding {
        Finding::new(id, Domain::Os, Severity::High, Status::Pass, summary)
    }

    fn now() -> UtcTimestamp {
        UtcTimestamp::now()
    }

    #[test]
    fn first_runs_are_not_drift() {
        let failing = run("os.x", vec![Finding::new("os.x", Domain::Os, Severity::High, Status::Fail, "bad")]);
        assert_eq!(compare(None, &failing, now()), (None, None));
        let (d, b) = compare(None, &run("os.x", vec![pass("os.x", "ok")]), now());
        assert!(d.is_none());
        assert_eq!(b.unwrap().summary, "ok");
    }

    #[test]
    fn pass_then_fail_regresses_once() {
        let (_, b) = compare(None, &run("os.x", vec![pass("os.x", "ok")]), now());
        let b = b.unwrap();
        let failing = run("os.x", vec![Finding::new("os.x", Domain::Os, Severity::High, Status::Fail, "off")]);
        let (d, b2) = compare(Some(&b), &failing, now());
        let d = d.unwrap();
        assert_eq!((d.kind, d.before.as_str(), d.after.as_str(), d.severity), (DriftKind::Regressed, "ok", "off", Severity::High));
        let b2 = b2.unwrap();
        assert!(b2.regressed);
        assert_eq!(compare(Some(&b2), &failing, now()), (None, None), "reported once");
        // Passing again re-arms it.
        let (d, b3) = compare(Some(&b2), &run("os.x", vec![pass("os.x", "ok")]), now());
        assert!(d.is_none());
        assert!(!b3.unwrap().regressed);
    }

    #[test]
    fn errors_change_nothing() {
        let (_, b) = compare(None, &run("os.x", vec![pass("os.x", "ok")]), now());
        let err = run("os.x", vec![Finding::new("os.x", Domain::Os, Severity::High, Status::Error, "?")]);
        assert_eq!(compare(b.as_ref(), &err, now()), (None, None));
    }

    #[test]
    fn config_changes_are_reported_but_other_checks_are_not() {
        let admins = |who: &str| run("os.accounts.admins", vec![pass("os.accounts.admins", "2 admins").evidence("members", who)]);
        let (_, b) = compare(None, &admins("a, b"), now());
        let (d, _) = compare(b.as_ref(), &admins("a, b"), now());
        assert!(d.is_none(), "same evidence is no change");
        let (d, b2) = compare(b.as_ref(), &admins("a, b, mallory"), now());
        assert_eq!(d.unwrap().kind, DriftKind::Changed);
        assert_ne!(b2.unwrap().digest, b.unwrap().digest);

        let volatile = |n: &str| run("os.update.latest_age", vec![pass("os.update.latest_age", "fine").evidence("days", n)]);
        let (_, b) = compare(None, &volatile("3"), now());
        assert!(compare(b.as_ref(), &volatile("4"), now()).0.is_none());
    }

    #[test]
    fn events_name_the_check() {
        let (_, b) = compare(None, &run("os.x", vec![pass("os.x", "ok")]), now());
        let failing = run("os.x", vec![Finding::new("os.x", Domain::Os, Severity::Medium, Status::Warn, "off")]);
        let d = compare(b.as_ref(), &failing, now()).0.unwrap();
        let e = event(&d, Domain::Os);
        assert_eq!(
            (e.check_id.as_str(), e.evidence["check"].as_str(), e.evidence["drift"].as_str()),
            (EVENT_CHECK_ID, "os.x", "regressed")
        );
        assert!(e.is_problem());
    }
}
