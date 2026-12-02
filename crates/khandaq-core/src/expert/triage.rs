//! "I think I've been hacked": the findings that matter for a first look,
//! grouped the way a responder would walk through them.
//!
//! Read-only: it regroups what the checks and monitors already collected. The
//! next steps (disconnect, preserve evidence, change passwords from a clean
//! device, call IT) are fixed text in the UI's languages.

use khandaq_time::{Duration, UtcTimestamp};
use serde::Serialize;

use crate::finding::Finding;
use crate::runner::Report;

/// Sections in the order a responder looks: what starts by itself, who can
/// sign in, who is connected, what the antivirus saw, what is listening or
/// redirected, what was plugged in.
pub const SECTIONS: &[(&str, &[&str])] = &[
    ("persistence", &["os.persistence."]),
    ("accounts", &["os.accounts."]),
    ("remote", &["sw.remote.", "net.remote.", "net.firewall.remote_rules", "os.ssh."]),
    ("malware", &["os.defender.", "av."]),
    ("network", &["net.ports.listening", "net.hosts.redirects", "net.proxy.settings", "net.dns.servers", "net.certs.roots"]),
    ("usb", &["hw.usb."]),
];

/// How far back monitor and drift events are shown.
pub const EVENT_WINDOW_DAYS: i64 = 7;
const MAX_EVENTS: usize = 50;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TriageSection {
    pub id: &'static str,
    /// Problems first (worst first), then everything else the checks saw.
    pub findings: Vec<Finding>,
    pub problems: usize,
    /// Checks in this section that ran on this machine.
    pub checks: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Triage {
    pub sections: Vec<TriageSection>,
    /// Monitor and drift events of the last [`EVENT_WINDOW_DAYS`], newest first.
    pub events: Vec<Finding>,
}

fn matches(prefixes: &[&str], check_id: &str) -> bool {
    prefixes.iter().any(|p| if p.ends_with('.') { check_id.starts_with(p) } else { check_id == *p })
}

pub fn build(report: Option<&Report>, events: &[Finding], now: UtcTimestamp) -> Triage {
    let sections = SECTIONS
        .iter()
        .map(|(id, prefixes)| {
            let runs: Vec<_> = report.into_iter().flat_map(|r| r.runs.iter()).filter(|r| matches(prefixes, &r.check_id)).collect();
            let mut findings: Vec<Finding> = runs.iter().flat_map(|r| r.findings.iter().cloned()).collect();
            findings.sort_by_key(|f| (!f.is_problem(), std::cmp::Reverse(f.severity)));
            TriageSection { id, problems: findings.iter().filter(|f| f.is_problem()).count(), checks: runs.len(), findings }
        })
        .collect();
    let cutoff = now - Duration::days(EVENT_WINDOW_DAYS);
    let mut recent: Vec<Finding> = events.iter().filter(|e| e.observed_at >= cutoff).cloned().collect();
    recent.sort_by_key(|e| std::cmp::Reverse(e.observed_at));
    recent.truncate(MAX_EVENTS);
    Triage { sections, events: recent }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Domain, Severity, Status};
    use crate::platform::PlatformInfo;
    use crate::runner::CheckRun;

    fn run(id: &str, findings: Vec<Finding>) -> CheckRun {
        CheckRun { check_id: id.into(), title: id.into(), duration_ms: 0, findings }
    }

    #[test]
    fn groups_problems_first_and_keeps_recent_events() {
        let f = |id: &str, sev, status| Finding::new(id, Domain::Os, sev, status, id);
        let runs = vec![
            run(
                "os.persistence.run_keys",
                vec![f("os.persistence.run_keys", Severity::Low, Status::Pass), f("os.persistence.run_keys", Severity::High, Status::Warn)],
            ),
            run("os.accounts.admins", vec![f("os.accounts.admins", Severity::Medium, Status::Pass)]),
            run("os.update.pending", vec![f("os.update.pending", Severity::High, Status::Fail)]),
        ];
        let report = Report {
            started_at: UtcTimestamp::now(),
            duration_ms: 0,
            elevated: true,
            platform: PlatformInfo::detect(),
            score: crate::score::compute(runs.iter().flat_map(|r| r.findings.iter())),
            runs,
        };
        let now = UtcTimestamp::now();
        let mut old = f("hw.usb.event", Severity::Medium, Status::Warn);
        old.observed_at = now - Duration::days(30);
        let fresh = f("hw.usb.event", Severity::Medium, Status::Warn);
        let t = build(Some(&report), &[old, fresh], now);
        assert_eq!(t.sections.len(), SECTIONS.len());
        let persistence = &t.sections[0];
        assert_eq!((persistence.problems, persistence.checks), (1, 1));
        assert_eq!(persistence.findings[0].status, Status::Warn);
        assert!(t.sections.iter().all(|s| s.findings.iter().all(|f| f.check_id != "os.update.pending")));
        assert_eq!(t.events.len(), 1);
    }

    #[test]
    fn works_without_a_report() {
        let t = build(None, &[], UtcTimestamp::now());
        assert!(t.sections.iter().all(|s| s.checks == 0 && s.findings.is_empty()));
    }
}
