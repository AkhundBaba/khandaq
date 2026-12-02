//! "Fix first": the order in which to work through the problems.
//!
//! [`rank`] is pure. It orders problems; it never drops one, never changes
//! the score or the verdict, and says why each item is where it is through
//! [`Reason`]s the UI can translate. See `docs/expert-layer.md` for the weights.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use super::role::{self, Role};
use crate::action::FixRef;
use crate::finding::{Finding, Severity, Status};
use crate::frameworks;
use crate::ipc::Acceptance;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonCode {
    /// How bad the finding is; always present.
    Severity,
    /// A warning rather than a failure.
    OnlyWarning,
    /// Software with vulnerabilities on CISA's Known Exploited list.
    KnownExploited,
    /// Something reachable from the network: remote access, listening ports.
    NetworkReachable,
    /// The control makes ATT&CK techniques harder.
    Attack,
    /// An Essential Eight Maturity Level 1 control.
    EssentialEightMl1,
    /// One approval fixes it.
    OneClickFix,
    /// Firmware, hardware or reinstall work.
    HighEffort,
    /// Adjusted for this machine's role; see `Priority::role_note`.
    Role,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Reason {
    pub code: ReasonCode,
    pub points: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Effort {
    /// An action the agent hosts fixes it after one approval.
    OneClick,
    /// Settings or steps a person follows.
    Manual,
    /// Firmware, hardware, encryption or an OS upgrade.
    High,
}

/// One check's problems, ranked.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Priority {
    pub check_id: String,
    /// The summary of the finding that ranked highest.
    pub summary: String,
    pub severity: Severity,
    pub status: Status,
    pub score: i32,
    /// Problems this check reported, counted as the score counts them.
    pub problems: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<FixRef>,
    pub effort: Effort,
    pub reasons: Vec<Reason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_note: Option<&'static str>,
}

fn severity_points(s: Severity) -> i32 {
    match s {
        Severity::Info => 4,
        Severity::Low => 12,
        Severity::Medium => 30,
        Severity::High => 60,
        Severity::Critical => 100,
    }
}

const HIGH_EFFORT: &[&str] = &[
    "hw.tpm.",
    "hw.boot.",
    "hw.vbs.",
    "hw.dma.",
    "hw.cpu.",
    "hw.fwupd.",
    "hw.kernel.lockdown",
    "os.bitlocker.",
    "os.encryption.",
    "os.lifecycle.",
    "os.update.release_support",
];

fn known_exploited(f: &Finding) -> bool {
    f.check_id == "sw.vuln.kev"
        || f.evidence.get("kev_count").and_then(|n| n.parse::<u32>().ok()).is_some_and(|n| n > 0)
        || f.evidence.get("ransomware_use").is_some_and(|v| v == "known")
}

/// A port bound to anything but loopback, or a remote-access finding.
fn network_reachable(f: &Finding) -> bool {
    let id = f.check_id.as_str();
    if id.starts_with("net.remote.") || id == "net.firewall.remote_rules" || id == "sw.remote.sessions" || id.starts_with("os.ssh.") {
        return true;
    }
    if id != "net.ports.listening" {
        return false;
    }
    if f.evidence.get("tcp_exposed").is_some_and(|v| !v.trim().is_empty()) {
        return true;
    }
    f.evidence.get("addresses").is_some_and(|a| {
        a.split(',').map(str::trim).filter(|x| !x.is_empty()).any(|x| {
            let host = x.rsplit_once(':').map_or(x, |(h, _)| h).trim_matches(['[', ']']);
            !(host.starts_with("127.") || host == "::1" || host.eq_ignore_ascii_case("localhost"))
        })
    })
}

/// Scores one problem finding.
fn score(f: &Finding, role: Role, has_action: &dyn Fn(&str) -> bool) -> (i32, Effort, Vec<Reason>, Option<&'static str>) {
    let mut reasons = vec![Reason { code: ReasonCode::Severity, points: severity_points(f.severity) }];
    if f.status == Status::Warn {
        let base = severity_points(f.severity);
        reasons.push(Reason { code: ReasonCode::OnlyWarning, points: -(base * 2 / 5) });
    }
    if known_exploited(f) {
        reasons.push(Reason { code: ReasonCode::KnownExploited, points: 40 });
    }
    if network_reachable(f) {
        reasons.push(Reason { code: ReasonCode::NetworkReachable, points: 20 });
    }
    if let Some(m) = frameworks::mapping(&f.check_id) {
        if !m.attack.is_empty() {
            reasons.push(Reason { code: ReasonCode::Attack, points: (m.attack.len() as i32 * 5).min(15) });
        }
        if m.essential_eight.iter().any(|r| r.level == 1) {
            reasons.push(Reason { code: ReasonCode::EssentialEightMl1, points: 10 });
        }
    }
    let effort = if f.fix.as_ref().is_some_and(|x| has_action(&x.action_id)) {
        reasons.push(Reason { code: ReasonCode::OneClickFix, points: 10 });
        Effort::OneClick
    } else if HIGH_EFFORT.iter().any(|p| f.check_id.starts_with(p)) {
        reasons.push(Reason { code: ReasonCode::HighEffort, points: -15 });
        Effort::High
    } else {
        Effort::Manual
    };
    let advice = role::advice_for(f, role);
    if let Some(a) = advice.filter(|a| a.delta != 0) {
        reasons.push(Reason { code: ReasonCode::Role, points: a.delta });
    }
    (reasons.iter().map(|r| r.points).sum(), effort, reasons, advice.map(|a| a.note))
}

/// Problems (as [`Finding::counts_as_problem`], not accepted), one entry per
/// check. Severity comes first, so a Critical is never below a High; within a
/// severity the score orders them, which is where known exploitation counts.
/// `has_action` says whether the agent hosts an action id, so a fix that
/// cannot run here is not counted as one click.
pub fn rank<'a>(
    findings: impl IntoIterator<Item = &'a Finding>,
    acceptances: &[Acceptance],
    role: Role,
    has_action: &dyn Fn(&str) -> bool,
) -> Vec<Priority> {
    let mut by_check: BTreeMap<&str, Priority> = BTreeMap::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    // Winget's list is reported twice; the report with the fix stands for it.
    let mut findings: Vec<&Finding> = findings.into_iter().collect();
    findings.sort_by_key(|f| f.reports_winget_updates() && f.fix.is_none());
    for f in findings {
        if !f.counts_as_problem() || acceptances.iter().any(|a| a.covers(f)) {
            continue;
        }
        let (points, effort, reasons, role_note) = score(f, role, has_action);
        let entry = by_check.entry(f.check_id.as_str()).or_insert_with(|| Priority {
            check_id: f.check_id.clone(),
            summary: f.summary.clone(),
            severity: f.severity,
            status: f.status,
            score: i32::MIN,
            problems: 0,
            fix: None,
            effort,
            reasons: Vec::new(),
            role_note,
        });
        if seen.insert(f.count_key()) {
            entry.problems += 1;
        }
        // The check is as bad as its worst finding, not its highest-scoring one.
        if entry.score == i32::MIN || (f.severity, points) > (entry.severity, entry.score) {
            *entry = Priority {
                check_id: f.check_id.clone(),
                summary: f.summary.clone(),
                severity: f.severity,
                status: f.status,
                score: points,
                problems: entry.problems,
                fix: f.fix.clone(),
                effort,
                reasons,
                role_note,
            };
        }
    }
    let mut out: Vec<Priority> = by_check.into_values().filter(|p| p.problems > 0).collect();
    out.sort_by(|a, b| b.severity.cmp(&a.severity).then(b.score.cmp(&a.score)).then_with(|| a.check_id.cmp(&b.check_id)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Domain;

    fn f(id: &str, severity: Severity, status: Status) -> Finding {
        Finding::new(id, Domain::Os, severity, status, id)
    }

    fn none(_: &str) -> bool {
        false
    }

    fn ids(p: &[Priority]) -> Vec<&str> {
        p.iter().map(|x| x.check_id.as_str()).collect()
    }

    #[test]
    fn winget_list_is_one_row_and_keeps_its_fix() {
        let item = |id| f(id, Severity::Low, Status::Warn).evidence("subject", "winget");
        let fix = crate::action::FixRef::new("sw.package.upgrade");
        let findings = [item("sw.winget.upgrades"), item("os.update.pending").fix(fix.clone())];
        let p = rank(&findings, &[], Role::Desktop, &none);
        assert_eq!(ids(&p), ["os.update.pending"]);
        assert_eq!((p[0].problems, p[0].fix.as_ref()), (1, Some(&fix)));
    }

    #[test]
    fn only_unaccepted_problems_one_per_check() {
        let findings = [
            f("a.x", Severity::High, Status::Pass),
            f("b.x", Severity::Medium, Status::Fail).evidence("subject", "1"),
            f("b.x", Severity::Low, Status::Warn).evidence("subject", "2"),
            f("c.x", Severity::High, Status::Fail),
            f("d.x", Severity::High, Status::Error),
        ];
        let accepted = Acceptance {
            check_id: "c.x".into(),
            subject: None,
            by: "a".into(),
            at: khandaq_time::UtcTimestamp::now(),
            note: None,
            review_on: None,
        };
        let p = rank(&findings, &[accepted], Role::Desktop, &none);
        assert_eq!(ids(&p), ["b.x"]);
        assert_eq!((p[0].problems, p[0].severity), (2, Severity::Medium));
    }

    #[test]
    fn severity_and_warnings_order_plain_findings() {
        let findings = [
            f("z.low", Severity::Low, Status::Fail),
            f("z.crit", Severity::Critical, Status::Fail),
            f("z.high_warn", Severity::High, Status::Warn),
            f("z.high", Severity::High, Status::Fail),
        ];
        let p = rank(&findings, &[], Role::Desktop, &none);
        assert_eq!(ids(&p), ["z.crit", "z.high", "z.high_warn", "z.low"]);
    }

    #[test]
    fn known_exploited_leads_within_its_severity() {
        let kev = f("sw.vuln.osv", Severity::High, Status::Fail).evidence("kev_count", 2);
        let plain = f("a.high", Severity::High, Status::Fail);
        let p = rank(&[plain, kev], &[], Role::Desktop, &none);
        assert_eq!(p[0].check_id, "sw.vuln.osv");
        assert!(p[0].reasons.iter().any(|r| r.code == ReasonCode::KnownExploited));
    }

    /// QA round 2: Node.js (High, exploited) was #1 above Mimikatz (Critical).
    #[test]
    fn a_critical_is_never_below_a_high() {
        let kev = f("sw.vuln.osv", Severity::High, Status::Fail).evidence("kev_count", 2);
        let exposed = f("net.remote.rdp", Severity::High, Status::Fail);
        let critical = f("z.malware", Severity::Critical, Status::Warn);
        let p = rank(&[kev, exposed, critical], &[], Role::Desktop, &none);
        assert_eq!(p[0].check_id, "z.malware");
        // Within one check too: its Critical sets its place.
        let kev = f("c.x", Severity::High, Status::Fail).evidence("kev_count", 2);
        let p = rank(&[f("c.x", Severity::Critical, Status::Warn), kev], &[], Role::Desktop, &none);
        assert_eq!(p[0].severity, Severity::Critical);
    }

    /// Fix first and the score count the same problems.
    #[test]
    fn counts_agree_with_the_score() {
        let findings = [
            f("a.x", Severity::High, Status::Fail),
            f("a.x", Severity::High, Status::Fail),
            f("b.x", Severity::Info, Status::Warn),
            f("c.x", Severity::Low, Status::Warn).evidence("subject", "1"),
            f("c.x", Severity::Low, Status::Warn).evidence("subject", "2"),
        ];
        let p = rank(&findings, &[], Role::Desktop, &none);
        assert_eq!(p.iter().map(|x| x.problems).sum::<usize>(), crate::score::compute(&findings).problems);
        assert!(p.iter().all(|x| x.check_id != "b.x"), "info is not a problem");
    }

    #[test]
    fn exposure_needs_a_non_loopback_address() {
        let local = f("net.ports.listening", Severity::Medium, Status::Warn).evidence("addresses", "127.0.0.1:5432, [::1]:5432");
        let open = f("net.ports.listening", Severity::Medium, Status::Warn).evidence("addresses", "0.0.0.0:5432");
        assert!(!network_reachable(&local));
        assert!(network_reachable(&open));
    }

    #[test]
    fn a_one_click_fix_counts_only_when_hosted() {
        let fixable = f("z.a", Severity::Medium, Status::Fail).fix(FixRef::new("t.fix"));
        let p = rank(std::slice::from_ref(&fixable), &[], Role::Desktop, &|id| id == "t.fix");
        assert_eq!(p[0].effort, Effort::OneClick);
        let p = rank(&[fixable], &[], Role::Desktop, &none);
        assert_eq!(p[0].effort, Effort::Manual);
    }

    #[test]
    fn role_reorders_without_hiding() {
        let findings = [f("net.remote.rdp", Severity::Medium, Status::Fail), f("net.wifi.open_profiles", Severity::Medium, Status::Fail)];
        let laptop = rank(&findings, &[], Role::Laptop, &none);
        let server = rank(&findings, &[], Role::Server, &none);
        assert_eq!(laptop.len(), 2);
        assert_eq!(server.len(), 2);
        let pos = |p: &[Priority], id: &str| p.iter().position(|x| x.check_id == id).unwrap();
        assert!(laptop[pos(&laptop, "net.remote.rdp")].score > server[pos(&server, "net.remote.rdp")].score);
        assert_eq!(server[pos(&server, "net.wifi.open_profiles")].role_note, Some("wifi_wired"));
    }

    #[test]
    fn ties_are_deterministic() {
        let a = [f("t.b", Severity::Low, Status::Fail), f("t.a", Severity::Low, Status::Fail)];
        assert_eq!(ids(&rank(&a, &[], Role::Desktop, &none)), ["t.a", "t.b"]);
    }

    #[test]
    fn high_effort_is_marked() {
        let p = rank(&[f("hw.tpm.present", Severity::Medium, Status::Fail)], &[], Role::Desktop, &none);
        assert_eq!(p[0].effort, Effort::High);
    }
}
