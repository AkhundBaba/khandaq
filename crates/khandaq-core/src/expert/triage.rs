//! "I think I've been hacked": the findings that matter for a first look,
//! grouped the way a responder would walk through them.
//!
//! Read-only: it regroups what the checks and monitors already collected. The
//! next steps (disconnect, preserve evidence, change passwords from a clean
//! device, call IT) are fixed text in the UI's languages.
//!
//! [`agent`] is the "my AI agent did something" path: one timeline of what an
//! AI agent was seen doing (behaviour detections under an agent, decoy
//! reads, `sw.ai.changes`, new start-up items from drift) and, from the
//! agent, which transcript folders and credential files changed in the same
//! week, by name and time only. Next steps link to existing actions.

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
    /// Left out when nothing points at an AI agent, so older answers read the same.
    #[serde(skip_serializing_if = "AgentTriage::is_empty")]
    pub agent: AgentTriage,
}

/// A folder or file that changed lately: where, which tool, and when.
/// Never its contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileMark {
    /// `transcripts` (a tool's session folder) or `credentials` (a key or credential file).
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    pub user: String,
    pub path: String,
    /// The earliest and latest change inside the window.
    pub first: UtcTimestamp,
    pub last: UtcTimestamp,
    /// Files changed inside the window.
    pub files: usize,
}

/// One line of the agent timeline: an event or a changed file.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AgentEntry {
    pub at: UtcTimestamp,
    /// `behaviour`, `decoy`, `ai_change`, `startup`, `transcripts` or `credentials`.
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event: Option<Finding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<FileMark>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct AgentTriage {
    /// Newest first, at most [`MAX_AGENT_ENTRIES`].
    pub timeline: Vec<AgentEntry>,
    /// AI agents named by any entry.
    pub agents: Vec<String>,
}

impl AgentTriage {
    pub fn is_empty(&self) -> bool {
        self.timeline.is_empty()
    }
}

const MAX_AGENT_ENTRIES: usize = 200;

/// What kind of agent-timeline entry an event is, and the agent it names.
fn agent_kind(e: &Finding) -> Option<(&'static str, Option<String>)> {
    let ev = |k: &str| e.evidence.get(k).filter(|v| !v.is_empty()).cloned();
    match e.check_id.as_str() {
        "av.behaviour" if e.evidence.get("kind").is_some_and(|k| k == "decoy") => Some(("decoy", ev("ev.agent"))),
        "av.behaviour" => ev("ev.agent").map(|a| ("behaviour", Some(a))),
        "sw.ai.changes" => Some(("ai_change", ev("agent"))),
        super::drift::EVENT_CHECK_ID if e.evidence.get("check").is_some_and(|c| c.starts_with("os.persistence.")) => {
            Some(("startup", None))
        }
        _ => None,
    }
}

/// The agent timeline from monitor and drift events and the agent's file
/// marks, last [`EVENT_WINDOW_DAYS`] only, newest first.
pub fn agent(events: &[Finding], files: &[FileMark], now: UtcTimestamp) -> AgentTriage {
    let cutoff = now - Duration::days(EVENT_WINDOW_DAYS);
    let mut timeline: Vec<AgentEntry> = events
        .iter()
        .filter(|e| e.observed_at >= cutoff)
        .filter_map(|e| {
            let (kind, agent) = agent_kind(e)?;
            Some(AgentEntry { at: e.observed_at, kind, agent, event: Some(e.clone()), file: None })
        })
        .collect();
    // Only when something points at an agent: files that changed are not news by themselves.
    if !timeline.is_empty() {
        timeline.extend(files.iter().filter(|f| f.last >= cutoff).map(|f| AgentEntry {
            at: f.last,
            kind: f.kind,
            agent: f.tool.clone().filter(|_| f.kind == "transcripts"),
            event: None,
            file: Some(f.clone()),
        }));
    }
    timeline.sort_by_key(|e| std::cmp::Reverse(e.at));
    timeline.truncate(MAX_AGENT_ENTRIES);
    let mut agents: Vec<String> = timeline.iter().filter_map(|e| e.agent.clone()).collect();
    agents.sort();
    agents.dedup();
    AgentTriage { timeline, agents }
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
    let agent = agent(events, &[], now);
    Triage { sections, events: recent, agent }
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
    fn agent_timeline_keeps_agent_events_and_files_only() {
        let now = UtcTimestamp::now();
        let ev = |id: &str, kv: &[(&str, &str)], ago: i64| {
            let mut f = Finding::new(id, Domain::Software, Severity::High, Status::Fail, id);
            for (k, v) in kv {
                f = f.evidence(*k, *v);
            }
            f.observed_at = now - Duration::hours(ago);
            f
        };
        let events = vec![
            ev("av.behaviour", &[("kind", "rule"), ("ev.agent", "Claude Code")], 1),
            ev("av.behaviour", &[("kind", "rule")], 2),
            ev("av.behaviour", &[("kind", "decoy")], 3),
            ev("sw.ai.changes", &[("setting", "sandbox_mode")], 4),
            ev(crate::expert::drift::EVENT_CHECK_ID, &[("check", "os.persistence.run_keys")], 5),
            ev(crate::expert::drift::EVENT_CHECK_ID, &[("check", "net.dns.servers")], 5),
            ev("sw.ai.changes", &[], 24 * 30),
            ev("hw.usb.arrival", &[], 1),
        ];
        let mark = |kind, hours| FileMark {
            kind,
            tool: Some("Codex".into()),
            user: "alex".into(),
            path: "/home/alex/x".into(),
            first: now - Duration::hours(hours + 1),
            last: now - Duration::hours(hours),
            files: 2,
        };
        let files = vec![mark("transcripts", 0), mark("credentials", 6), mark("credentials", 24 * 9)];
        let t = agent(&events, &files, now);
        let kinds: Vec<&str> = t.timeline.iter().map(|e| e.kind).collect();
        assert_eq!(kinds, ["transcripts", "behaviour", "decoy", "ai_change", "startup", "credentials"]);
        assert_eq!(t.agents, ["Claude Code", "Codex"]);
        assert!(t.timeline[5].agent.is_none(), "a credential file names no agent");
        // Files alone point at nothing.
        assert!(agent(&[], &files, now).is_empty());
        assert!(serde_json::to_value(build(None, &[], now)).unwrap().get("agent").is_none());
    }

    #[test]
    fn works_without_a_report() {
        let t = build(None, &[], UtcTimestamp::now());
        assert!(t.sections.iter().all(|s| s.checks == 0 && s.findings.is_empty()));
    }
}
