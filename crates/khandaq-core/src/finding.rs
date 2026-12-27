use std::collections::BTreeMap;

use khandaq_time::UtcTimestamp;
use serde::{Deserialize, Serialize};

use crate::action::FixRef;
pub use crate::expert::drift::{Watch, Watched, watch_all};

/// The checks that report pending updates; both list winget's.
pub const UPDATE_CHECKS: [&str; 2] = ["os.update.pending", "sw.winget.upgrades"];
/// The `subject` evidence of a finding about winget's pending list.
pub const WINGET_SUBJECT: &str = "winget";

/// Which layer of the machine a check looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Domain {
    Hardware,
    Os,
    Software,
    Network,
}

/// How bad a failing finding is. Ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Inspected and fine.
    Pass,
    /// Not ideal, but not a clear vulnerability (e.g. signatures 3 days old).
    Warn,
    /// Insecure; the user should act.
    Fail,
    /// The check could not determine the state (e.g. needs admin).
    Error,
    /// Does not apply to this machine (e.g. no Wi-Fi adapter).
    NotApplicable,
}

/// How much of a fix the app can do itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// One approved plan fixes it, and it can be undone.
    Auto,
    /// The app does part of it or opens the right place; a person finishes
    /// it, usually after a pre-check or a confirmation.
    Guided,
    /// A person does it, with the commands or settings page given.
    Manual,
    /// Nothing to do on this machine (e.g. buy hardware).
    None,
}

/// One step of a [`Remediation`], rendered in order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Step {
    /// A sentence from the app's string table (`key`), with placeholders.
    Text {
        key: String,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        args: BTreeMap<String, String>,
    },
    /// Opens a settings page or console the app knows by id (its fixed
    /// opener table); never a raw URI.
    Open { target_id: String },
    /// A command a person can copy and run.
    Command {
        /// `powershell`, `cmd` or `sh`.
        shell: String,
        text: String,
        #[serde(default)]
        needs_admin: bool,
    },
    /// An agent action that fixes it, planned and approved as usual.
    Fix(FixRef),
}

/// `one` when `n` is 1, otherwise `many`: English summaries read "1 CVE", "2 CVEs".
pub fn plural<'a>(n: impl TryInto<i64>, one: &'a str, many: &'a str) -> &'a str {
    if n.try_into().ok() == Some(1) { one } else { many }
}

/// "1 account", "3 accounts".
pub fn count(n: impl TryInto<i64> + Copy + std::fmt::Display, one: &str, many: &str) -> String {
    format!("{n} {}", plural(n, one, many))
}

/// A sentence from the app's string table with its placeholders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub key: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub args: BTreeMap<String, String>,
}

/// What to do about a finding, as steps the app can render and run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Remediation {
    pub tier: Tier,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<Step>,
}

impl Remediation {
    pub fn new(tier: Tier) -> Self {
        Self { tier, steps: Vec::new() }
    }

    pub fn text(mut self, key: impl Into<String>) -> Self {
        self.steps.push(Step::Text { key: key.into(), args: BTreeMap::new() });
        self
    }

    pub fn open(mut self, target_id: impl Into<String>) -> Self {
        self.steps.push(Step::Open { target_id: target_id.into() });
        self
    }

    pub fn command(mut self, shell: &str, text: impl Into<String>, needs_admin: bool) -> Self {
        self.steps.push(Step::Command { shell: shell.into(), text: text.into(), needs_admin });
        self
    }

    pub fn fix(mut self, fix: FixRef) -> Self {
        self.steps.push(Step::Fix(fix));
        self
    }

    /// The first agent action among the steps.
    pub fn first_fix(&self) -> Option<&FixRef> {
        self.steps.iter().find_map(|s| match s {
            Step::Fix(f) => Some(f),
            _ => None,
        })
    }

    /// Whether a person can act on it from the app: open a page or copy a command.
    pub fn has_open_or_command(&self) -> bool {
        self.steps.iter().any(|s| matches!(s, Step::Open { .. } | Step::Command { .. }))
    }
}

/// One observation produced by a check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub check_id: String,
    pub domain: Domain,
    pub severity: Severity,
    pub status: Status,
    /// Short, user-facing sentence, e.g. "Real-time protection is off".
    pub summary: String,
    /// The summary as a string-table key (`sum.<check id>[.<variant>]`) with
    /// its placeholders, so the app can show it in the reader's language.
    /// `summary` stays the English text for logs, reports and old clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_key: Option<Message>,
    /// Raw values backing the summary, e.g. {"port": "3389", "process": "svchost"}.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub evidence: BTreeMap<String, String>,
    /// What the user or admin should do, if anything, as English text.
    /// Kept for one release as the fallback for clients that do not read
    /// [`Finding::remedy`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    /// The fix as structured steps: what the app can do itself, open, or
    /// show as a command. Filled in by the agent from `crate::remedies`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remedy: Option<Remediation>,
    /// The action that fixes this finding, when one exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<FixRef>,
    /// Advisory URLs, CVE ids, baseline references.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
    pub observed_at: UtcTimestamp,
    /// The items behind this finding whose change is news (tasks, services,
    /// certificates), for [`crate::expert::drift`]. In memory only: never in a
    /// report, the history or anything that leaves the agent.
    #[serde(skip)]
    pub watched: Vec<Watched>,
}

/// Summary arguments that measure a problem: "Only 33 GB free" and "Only 31 GB
/// free" are one problem.
const MEASURES: &[&str] = &[
    "age",
    "cache",
    "days",
    "ext_size",
    "free",
    "hours",
    "line",
    "memory",
    "percent",
    "pct",
    "reclaimable",
    "secs",
    "size",
    "spare",
    "temp",
    "total",
    "used",
];

/// Arguments that say how many things a problem covers, the most telling first.
const COUNTS: &[&str] = &["flagged", "count", "n"];

/// Whether the problem named `now` was already there as `before` (both from
/// [`Finding::identity`]): the same item, covering no more things than it did.
pub fn same_problem(before: &str, now: &str) -> bool {
    let split = |s: &str| match s.split_once('\u{1f}') {
        Some((item, n)) => (item.to_owned(), n.parse::<u64>().ok()),
        None => (s.to_owned(), None),
    };
    let ((a, was), (b, is)) = (split(before), split(now));
    a == b && was.zip(is).is_none_or(|(was, is)| is <= was)
}

impl Finding {
    pub fn new(check_id: impl Into<String>, domain: Domain, severity: Severity, status: Status, summary: impl Into<String>) -> Self {
        Self {
            check_id: check_id.into(),
            domain,
            severity,
            status,
            summary: summary.into(),
            summary_key: None,
            evidence: BTreeMap::new(),
            remediation: None,
            remedy: None,
            fix: None,
            references: Vec::new(),
            observed_at: UtcTimestamp::now(),
            watched: Vec::new(),
        }
    }

    /// Adds an item whose change is news.
    pub fn watch(mut self, item: Watched) -> Self {
        self.watched.push(item);
        self
    }

    pub fn evidence(mut self, key: impl Into<String>, value: impl ToString) -> Self {
        self.evidence.insert(key.into(), value.to_string());
        self
    }

    /// Sets the translatable form of the summary: `key` with `args`.
    pub fn key(mut self, key: impl Into<String>, args: &[(&str, &str)]) -> Self {
        let args = args.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        self.summary_key = Some(Message { key: key.into(), args });
        self
    }

    /// A remedy: tier, the sentence `key` with `args`, then whatever `rest` adds.
    pub fn remedy_with(self, tier: Tier, key: &str, args: &[(&str, &str)], rest: impl FnOnce(Remediation) -> Remediation) -> Self {
        let args = args.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let r = Remediation { tier, steps: vec![Step::Text { key: key.into(), args }] };
        self.remedy(rest(r))
    }

    pub fn remediation(mut self, text: impl Into<String>) -> Self {
        self.remediation = Some(text.into());
        self
    }

    pub fn remedy(mut self, remedy: Remediation) -> Self {
        self.remedy = Some(remedy);
        self
    }

    pub fn fix(mut self, fix: FixRef) -> Self {
        self.fix = Some(fix);
        self
    }

    pub fn reference(mut self, reference: impl Into<String>) -> Self {
        self.references.push(reference.into());
        self
    }

    /// How a finding is recognised as "the same problem" everywhere: across
    /// scans (NEW or gone), in the counts and in the history. Its check and
    /// item (the `subject` evidence), or its text when it names no item.
    pub fn problem_key(&self) -> (String, String) {
        (self.check_id.clone(), self.evidence.get("subject").cloned().unwrap_or_else(|| self.summary.clone()))
    }

    /// Which of its check's problems this is, for telling a new one from one
    /// that only reads differently: its `subject`, else its summary key with
    /// the arguments that name something. Measurements are left out (`~`) and
    /// a count follows after `\u{1f}`; compare with [`same_problem`].
    pub fn identity(&self) -> String {
        if let Some(subject) = self.evidence.get("subject") {
            return subject.clone();
        }
        let Some(m) = &self.summary_key else { return self.summary.clone() };
        let mut item = m.key.clone();
        for (k, v) in &m.args {
            match k.as_str() {
                k if COUNTS.contains(&k) => {}
                k if MEASURES.contains(&k) => item.push_str("|~"),
                k => item.push_str(&format!("|{k}={v}")),
            }
        }
        match COUNTS.iter().find_map(|c| m.args.get(*c)) {
            Some(n) => format!("{item}\u{1f}{n}"),
            None => item,
        }
    }

    /// The item this finding counts as: [`Self::problem_key`], except that
    /// antivirus detections are one per file however many rules matched it,
    /// and winget's pending list is one item whichever check reported it.
    pub fn count_key(&self) -> (String, String) {
        if self.reports_winget_updates() {
            return ("updates".into(), WINGET_SUBJECT.into());
        }
        match self.evidence.get("path") {
            Some(path) if self.evidence.contains_key("rule") => (self.check_id.clone(), path.to_lowercase()),
            _ => self.problem_key(),
        }
    }

    /// A problem from one of the [`UPDATE_CHECKS`] about winget's pending list.
    pub fn reports_winget_updates(&self) -> bool {
        self.is_problem()
            && UPDATE_CHECKS.contains(&self.check_id.as_str())
            && self.evidence.get("subject").is_some_and(|s| s == WINGET_SUBJECT)
    }

    /// A record of the harmless anti-virus test file (EICAR): shown, never a problem.
    pub fn is_test_file(&self) -> bool {
        self.evidence.get("test_file").is_some_and(|v| v == "true")
    }

    /// THE definition of a problem: failed or warned, and not merely
    /// informational. Whether a person accepted it is decided by the score,
    /// which also counts each item once (see [`crate::score::compute_accepting`]).
    pub fn counts_as_problem(&self) -> bool {
        self.is_problem() && self.severity != Severity::Info && !self.is_test_file()
    }

    /// True when the finding means the machine is less secure than it should be.
    pub fn is_problem(&self) -> bool {
        matches!(self.status, Status::Fail | Status::Warn)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_findings_still_load() {
        // A 1.0.0-rc.1 finding: no `remedy` field.
        let json = r#"{"check_id":"os.defender.realtime","domain":"os","severity":"high","status":"fail",
            "summary":"Real-time protection is off","remediation":"Turn it on","observed_at":"2026-11-01T10:00:00Z"}"#;
        let f: Finding = serde_json::from_str(json).unwrap();
        assert_eq!(f.remedy, None);
        assert_eq!(f.remediation.as_deref(), Some("Turn it on"));
        assert!(!serde_json::to_string(&f).unwrap().contains("remedy"));
    }

    #[test]
    fn a_problem_is_known_by_what_it_is_about_not_by_its_numbers() {
        let f =
            |key: &str, args: &[(&str, &str)]| Finding::new("c", Domain::Os, Severity::Low, Status::Warn, "text").key(key, args).identity();
        let low = |free| f("sum.free", &[("drive", "C:"), ("free", free), ("percent", "9")]);
        assert!(same_problem(&low("33 GB"), &low("31 GB")));
        assert!(!same_problem(&low("33 GB"), &f("sum.free", &[("drive", "D:"), ("free", "33 GB"), ("percent", "9")])));
        let port = |p| f("sum.port", &[("port", p), ("proto", "tcp")]);
        assert!(!same_problem(&port("3389"), &port("445")));
        let jobs = |n, flagged| f("sum.cron", &[("n", n), ("flagged", flagged)]);
        assert!(same_problem(&jobs("9", "2"), &jobs("12", "1")), "fewer than before is not new");
        assert!(!same_problem(&jobs("9", "2"), &jobs("9", "3")), "one more is");
        let named = Finding::new("c", Domain::Os, Severity::Low, Status::Warn, "72 flaws").evidence("subject", "App");
        assert_eq!(named.identity(), "App");
    }

    #[test]
    fn remedy_round_trips() {
        let r = Remediation::new(Tier::Auto)
            .text("rem.os.defender.realtime")
            .open("ms-settings:windowsdefender")
            .command("powershell", "Set-MpPreference -DisableRealtimeMonitoring $false", true)
            .fix(FixRef::new("fix.setting").arg("setting", "win.defender_realtime"));
        let f = Finding::new("os.defender.realtime", Domain::Os, Severity::High, Status::Fail, "off").remedy(r.clone());
        let json = serde_json::to_string(&f).unwrap();
        assert!(json.contains(r#""kind":"open""#) && json.contains(r#""tier":"auto""#), "{json}");
        let back: Finding = serde_json::from_str(&json).unwrap();
        assert_eq!(back.remedy, Some(r.clone()));
        assert_eq!(r.first_fix().unwrap().action_id, "fix.setting");
        assert!(r.has_open_or_command());
    }
}
