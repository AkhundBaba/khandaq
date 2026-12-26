//! Drift: something that was good is no longer, or an item a person cares
//! about was added, removed or altered.
//!
//! The agent keeps one [`Baseline`] per check. [`compare`] looks at a new run
//! of the check against it:
//!
//! - **regressed**: every finding passed and the check now reports a problem;
//! - **changed**: an item the check watches is new, gone or different (a task,
//!   a service, an administrator, a root certificate, a hardening setting).
//!
//! Items are compared by name, never by the check's text: a new app version, a
//! different order, a count or an age changes nothing. Checks name their items
//! with [`Finding::watch`]; `os.hardening.*` and `os.ssh.*` settings are read
//! from the evidence of a passing run.
//!
//! A check with no baseline (first run) raises nothing, so drift is separate
//! from first-run findings. A run that errored says nothing either way and
//! leaves the baseline alone. A regression is raised once; the check must pass
//! again before it can raise another.

use std::collections::{BTreeMap, BTreeSet};

use khandaq_time::UtcTimestamp;
use serde::{Deserialize, Serialize};

use crate::finding::{Finding, Remediation, Severity, Status, Tier};
use crate::runner::CheckRun;

/// Raise this when what the checks watch, or how items are named, changes: a
/// baseline from another version is replaced once without a word.
const SCHEMA: u32 = 1;

/// What about an item is news.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Watch {
    /// Arriving, leaving and changing.
    #[default]
    Item,
    /// Arriving and changing; it goes away by itself (a `RunOnce` entry).
    Once,
    /// Changing only; it comes and goes by itself (a network adapter).
    Setting,
}

/// One item a check watches.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Watched {
    /// What tells it from the check's other items, the same in every run.
    pub key: String,
    /// What people call it.
    pub name: String,
    /// The user it belongs to; only they and administrators see its events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// What it is or does. A value that could not be read is `""` or `unknown`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub state: BTreeMap<String, String>,
    #[serde(default)]
    pub watch: Watch,
    /// It changes in everyday use (DNS from the network): noted, not a warning.
    #[serde(default)]
    pub routine: bool,
    /// It is a problem by itself, which the scan reports as one.
    #[serde(default)]
    pub problem: bool,
}

impl Watched {
    pub fn new(key: impl Into<String>, name: impl Into<String>) -> Self {
        Self { key: stable_name(&key.into()), name: name.into(), ..Default::default() }
    }

    pub fn state(mut self, field: &str, value: impl ToString) -> Self {
        self.state.insert(field.into(), value.to_string());
        self
    }

    pub fn user(mut self, user: Option<&str>) -> Self {
        self.user = user.map(str::to_owned);
        self
    }

    pub fn as_a(mut self, watch: Watch) -> Self {
        self.watch = watch;
        self
    }

    pub fn routine(mut self, routine: bool) -> Self {
        self.routine = routine;
        self
    }
}

/// Gives a check's items to its first finding, for checks that report many items in one.
pub fn watch_all(findings: &mut [Finding], items: impl IntoIterator<Item = Watched>) {
    if let Some(f) = findings.first_mut() {
        f.watched.extend(items);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Baseline {
    pub check_id: String,
    pub summary: String,
    pub at: UtcTimestamp,
    /// The check has a problem now, or never passed: it must pass before it can regress.
    #[serde(default)]
    pub regressed: bool,
    #[serde(default)]
    pub schema: u32,
    #[serde(default)]
    pub items: Vec<Watched>,
    /// Users whose items have never been read: their first reading is not news.
    #[serde(default)]
    pub unread: BTreeSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DriftKind {
    Regressed,
    Added,
    Removed,
    Altered,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drift {
    pub check_id: String,
    pub title: String,
    pub kind: DriftKind,
    /// The items that changed; empty for a regression.
    pub items: Vec<String>,
    pub user: Option<String>,
    /// What the check said when it last passed, or what the items were.
    pub before: String,
    pub after: String,
    /// Info: a change of everyday use, recorded but not counted as a problem.
    pub severity: Severity,
    pub since: UtcTimestamp,
}

/// Evidence id the drift event carries.
pub const EVENT_CHECK_ID: &str = "agent.drift";

/// Evidence of `os.hardening.*` and `os.ssh.*` that is not a setting: counts,
/// versions that update themselves, and notes about the run.
const NOT_SETTINGS: &[&str] = &[
    "basis",
    "build",
    "complain",
    "context",
    "contexts_checked",
    "enforce",
    "features",
    "files",
    "installed",
    "interfaces_enabled",
    "interfaces_inactive_ignored",
    "interfaces_total",
    "level",
    "note",
    "other",
    "profiles_skipped",
    "reason",
    "registry_not_read_for",
    "runtime",
    "scope",
    "searched",
    "source",
    "stale_reason",
    "subject",
    "user",
    "users_checked",
    "variant",
    "version",
];

/// `s` without the parts installers change on every update: GUIDs and version
/// numbers of three or more parts become `*`.
fn stable_name(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(c) = rest.chars().next() {
        let version = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.').len();
        let guid = rest.get(..38).filter(|g| {
            g.starts_with('{') && g.ends_with('}') && g[1..37].chars().all(|c| c.is_ascii_hexdigit() || c == '-') && g.contains('-')
        });
        let skip = if guid.is_some() {
            38
        } else if c.is_ascii_digit() && rest[..version].trim_end_matches('.').matches('.').count() >= 2 {
            rest[..version].trim_end_matches('.').len()
        } else {
            0
        };
        if skip > 0 {
            out.push('*');
            rest = &rest[skip..];
        } else if version > 0 {
            out.push_str(&rest[..version]);
            rest = &rest[version..];
        } else {
            out.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    out
}

/// A command without the version folders an update renames: `...\Edge\159.0.4402.78\x.exe`,
/// `app-1.2.3`, and the hash of a driver-store folder. Only folders of a local
/// path; an address or a network share stays as written.
fn stable_command(s: &str) -> String {
    if s.contains("://") || s.contains(r"\\") {
        return s.to_owned();
    }
    let sep = if s.contains('\\') { '\\' } else { '/' };
    let parts: Vec<&str> = s.split(sep).collect();
    let last = parts.len() - 1;
    let folder = |(i, p): (usize, &&str)| -> String {
        let number = p.trim_start_matches("app-").trim_start_matches('v');
        let version = number.starts_with(|c: char| c.is_ascii_digit())
            && number.contains('.')
            && number.chars().all(|c| c.is_ascii_alphanumeric() || ".-_+".contains(c));
        match p.rsplit_once('_') {
            _ if i == 0 || i == last => (*p).to_owned(),
            _ if version => "*".into(),
            Some((name, hash)) if hash.len() == 16 && hash.chars().all(|c| c.is_ascii_hexdigit()) => format!("{name}_*"),
            _ => (*p).to_owned(),
        }
    };
    parts.iter().enumerate().map(folder).collect::<Vec<_>>().join(&sep.to_string())
}

/// `value` of `field` as it is compared; `None` when it was not read.
fn comparable(field: &str, value: &str) -> Option<String> {
    let v = value.trim();
    let unread = v.is_empty() || v.eq_ignore_ascii_case("unknown") || v == "(unreadable)" || v.contains("not checked");
    if unread {
        return None;
    }
    Some(match field {
        "command" => stable_command(v),
        // Mid-update a file can be gone for a moment.
        "signer" if v == "file missing" => return None,
        // Publishers spell themselves differently from one certificate to the next.
        "signer" => v.split(|c: char| !c.is_alphanumeric()).find(|w| !w.is_empty()).unwrap_or(v).to_lowercase(),
        _ => v.to_owned(),
    })
}

/// The fields of `new` that differ from `old`. One either side lacks is no difference.
fn altered<'a>(old: &'a Watched, new: &'a Watched) -> Vec<(&'a str, &'a str, &'a str)> {
    new.state
        .iter()
        .filter_map(|(field, now)| {
            let was = old.state.get(field)?;
            let differs = comparable(field, was)? != comparable(field, now)?;
            differs.then_some((field.as_str(), was.as_str(), now.as_str()))
        })
        .collect()
}

/// The items of a run. Two with one key are told apart by a number, in a fixed order.
fn items(run: &CheckRun) -> Vec<Watched> {
    let settings = ["os.hardening.", "os.ssh."].iter().any(|p| run.check_id.starts_with(p));
    let mut all: Vec<Watched> = Vec::new();
    for f in &run.findings {
        let alone = f.watched.len() == 1 && f.counts_as_problem();
        all.extend(f.watched.iter().cloned().map(|w| Watched { problem: alone, ..w }));
        if settings && f.watched.is_empty() && run.findings.len() == 1 && f.status == Status::Pass {
            let named = f.evidence.iter().filter(|(k, _)| !NOT_SETTINGS.contains(&k.as_str()));
            all.extend(named.map(|(k, v)| Watched::new(k, k).state("value", v).as_a(Watch::Setting)));
        }
    }
    all.sort_by(|a, b| (&a.key, &a.state).cmp(&(&b.key, &b.state)));
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for w in &mut all {
        let n = seen.entry(w.key.clone()).or_default();
        *n += 1;
        if *n > 1 {
            w.key = format!("{}#{n}", w.key);
        }
    }
    all
}

/// Users whose items this run did not read (`khandaq_os::users::Coverage`).
fn unread_users(run: &CheckRun) -> BTreeSet<String> {
    let named = run.findings.iter().flat_map(|f| ["registry_not_read_for", "profiles_skipped"].map(|k| f.evidence.get(k)));
    named.flatten().flat_map(|list| list.split("; ")).map(|u| u.split(" (").next().unwrap_or(u).to_owned()).collect()
}

/// Whether `users` names the owner of an item. A profile folder can be the account with a suffix (`parwin.PC`).
fn names(users: &BTreeSet<String>, owner: Option<&String>) -> bool {
    owner.is_some_and(|u| users.contains(u) || u.split('.').next().is_some_and(|account| users.contains(account)))
}

/// An item's name, what it was and what it is.
type Change = (String, String, String);

/// Compares a new run with the check's baseline. Returns the drifts to report
/// and the baseline to keep (`None`: leave it as it is).
pub fn compare(baseline: Option<&Baseline>, run: &CheckRun, now: UtcTimestamp) -> (Vec<Drift>, Option<Baseline>) {
    if run.findings.is_empty() || run.findings.iter().any(|f| f.status == Status::Error) {
        return (Vec::new(), None);
    }
    let problem = run.findings.iter().filter(|f| f.counts_as_problem()).max_by_key(|f| (f.status == Status::Fail, f.severity));
    let clean = !run.findings.iter().any(Finding::is_problem) && run.findings.iter().any(|f| f.status == Status::Pass);
    let found = items(run);
    if problem.is_none() && !clean && found.is_empty() {
        return (Vec::new(), None);
    }
    let since = baseline.map_or(now, |b| b.at);
    let drift = |kind, before: String, after: String, severity| Drift {
        check_id: run.check_id.clone(),
        title: run.title.clone(),
        kind,
        items: Vec::new(),
        user: None,
        before,
        after,
        severity,
        since,
    };

    let mut out = Vec::new();
    if let (Some(worst), Some(b)) = (problem, baseline.filter(|b| !b.regressed)) {
        out.push(drift(DriftKind::Regressed, b.summary.clone(), worst.summary.clone(), worst.severity));
    }

    let not_read = unread_users(run);
    let known = baseline.filter(|b| b.schema == SCHEMA);
    let mut keep = found.clone();
    if let Some(b) = known {
        // One event per kind, owner and weight, naming all its items.
        let mut groups: BTreeMap<(DriftKind, Option<String>, bool), Vec<Change>> = BTreeMap::new();
        let mut add = |kind, w: &Watched, before: String, after: String| {
            groups.entry((kind, w.user.clone(), w.routine)).or_default().push((w.name.clone(), before, after));
        };
        let before: BTreeMap<&str, &Watched> = b.items.iter().map(|o| (o.key.as_str(), o)).collect();
        for w in &mut keep {
            let Some(old) = before.get(w.key.as_str()) else {
                let first_reading = names(&b.unread, w.user.as_ref());
                if w.watch != Watch::Setting && !w.problem && !first_reading {
                    add(DriftKind::Added, w, String::new(), describe(w));
                }
                continue;
            };
            let differences = altered(old, w);
            if !differences.is_empty() && (old.problem || !w.problem) {
                let side = |pick: fn(&(&str, &str, &str)) -> String| differences.iter().map(pick).collect::<Vec<_>>().join(", ");
                add(DriftKind::Altered, w, side(|d| d.1.to_owned()), side(|d| d.2.to_owned()));
            }
            // What could not be read this time keeps its last known value.
            for (field, was) in &old.state {
                if w.state.get(field).is_none_or(|v| comparable(field, v).is_none()) {
                    w.state.insert(field.clone(), was.clone());
                }
            }
        }
        let present: BTreeSet<&str> = found.iter().map(|w| w.key.as_str()).collect();
        for old in b.items.iter().filter(|o| !present.contains(o.key.as_str())) {
            // A setting is only read from a passing run, a signed-out user not at all.
            if old.watch == Watch::Item && !names(&not_read, old.user.as_ref()) {
                add(DriftKind::Removed, old, describe(old), String::new());
            } else {
                keep.push(old.clone());
            }
        }
        for ((kind, user, routine), list) in groups {
            let one = list.len() == 1;
            let side = |pick: fn(&Change) -> &String| {
                let told: Vec<String> = list
                    .iter()
                    .filter(|x| !pick(x).is_empty())
                    .map(|x| if one { pick(x).clone() } else { format!("{}: {}", x.0, pick(x)) })
                    .collect();
                told.join("; ")
            };
            let severity = if routine { Severity::Info } else { Severity::Low };
            out.push(Drift {
                items: list.iter().map(|x| x.0.clone()).collect(),
                user,
                ..drift(kind, side(|x| &x.1), side(|x| &x.2), severity)
            });
        }
    }

    let passed = run.findings.iter().find(|f| f.status == Status::Pass).map(|f| f.summary.clone()).unwrap_or_default();
    let fresh = Baseline {
        check_id: run.check_id.clone(),
        summary: if problem.is_none() { passed } else { baseline.map(|b| b.summary.clone()).unwrap_or_default() },
        at: if problem.is_none() { now } else { since },
        regressed: problem.is_some(),
        schema: SCHEMA,
        items: keep,
        unread: match known {
            Some(b) => b.unread.intersection(&not_read).cloned().collect(),
            None => not_read,
        },
    };
    (out, Some(fresh))
}

/// What an item is, in its own values: a command, an address.
fn describe(w: &Watched) -> String {
    ["command", "path", "servers", "value"]
        .iter()
        .find_map(|k| w.state.get(*k))
        .or_else(|| w.state.values().next())
        .cloned()
        .unwrap_or_else(|| w.name.clone())
}

/// Names shown in an event's sentence; the rest are counted. All are in its evidence.
const NAMED: usize = 3;

/// The event the agent records and shows for a drift.
pub fn event(d: &Drift, domain: crate::finding::Domain) -> Finding {
    let mut names = d.items.iter().take(NAMED).map(|n| format!("'{n}'")).collect::<Vec<_>>().join(", ");
    if d.items.len() > NAMED {
        names.push_str(&format!(" +{}", d.items.len() - NAMED));
    }
    let title = &d.title;
    let (status, summary, key, kind) = match d.kind {
        DriftKind::Regressed => {
            (Status::Fail, format!("{title} was passing and now reports a problem: {}", d.after), "sum.drift.regressed", "regressed")
        }
        DriftKind::Added => (Status::Warn, format!("{title}: new {names}"), "sum.drift.added", "added"),
        DriftKind::Removed => (Status::Warn, format!("{title}: removed {names}"), "sum.drift.removed", "removed"),
        DriftKind::Altered => (Status::Warn, format!("{title}: changed {names}"), "sum.drift.altered", "altered"),
    };
    let f = Finding::new(EVENT_CHECK_ID, domain, d.severity, status, summary);
    let f = match d.kind {
        DriftKind::Regressed => f.key(key, &[("title", title), ("after", &d.after)]),
        _ => f.key(key, &[("title", title), ("items", &names)]).evidence("change", kind).evidence("items", d.items.join("; ")),
    };
    let f = match &d.user {
        Some(user) => f.evidence("user", user),
        None => f,
    };
    let (advice, rem) = if d.severity == Severity::Info {
        ("This is normal after joining another network or starting a VPN. Look into it only if you did neither.", "rem.drift.network")
    } else if d.check_id == "net.certs.roots" {
        (
            "Windows adds and removes well-known certificate authorities by itself. If you do not recognise the name, find out which program added it: whoever holds the key of a trusted root can read your encrypted traffic.",
            "rem.drift.roots",
        )
    } else {
        (
            "If you did not make this change, find out who did. Changes nobody planned can be the first sign of an intrusion.",
            "rem.drift.other",
        )
    };
    f.evidence("check", &d.check_id)
        .evidence("drift", if d.kind == DriftKind::Regressed { "regressed" } else { "changed" })
        .evidence("before", &d.before)
        .evidence("after", &d.after)
        .evidence("good_since", d.since.to_rfc3339())
        .remediation(advice)
        .remedy(Remediation::new(Tier::Manual).text(rem))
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

    /// A task as the check reports it: name, command, signer.
    fn task(name: &str, command: &str, signer: &str) -> Finding {
        pass("os.persistence.scheduled_tasks", name).watch(Watched::new(name, name).state("command", command).state("signer", signer))
    }

    fn tasks(findings: Vec<Finding>) -> CheckRun {
        run("os.persistence.scheduled_tasks", findings)
    }

    /// What `after` raises against a baseline taken from `before`.
    fn change(before: &CheckRun, after: &CheckRun) -> Vec<Drift> {
        let (none, b) = compare(None, before, now());
        assert!(none.is_empty(), "a first run is not drift");
        compare(b.as_ref(), after, now()).0
    }

    #[test]
    fn first_runs_are_not_drift() {
        let bad = || run("os.x", vec![Finding::new("os.x", Domain::Os, Severity::High, Status::Fail, "bad")]);
        let (d, b) = compare(None, &bad(), now());
        assert!(d.is_empty() && b.as_ref().unwrap().regressed);
        assert!(compare(b.as_ref(), &bad(), now()).0.is_empty(), "it never passed");
        let (d, b) = compare(None, &run("os.x", vec![pass("os.x", "ok")]), now());
        assert!(d.is_empty());
        assert_eq!(b.unwrap().summary, "ok");
    }

    #[test]
    fn pass_then_fail_regresses_once() {
        let (_, b) = compare(None, &run("os.x", vec![pass("os.x", "ok")]), now());
        let failing = run("os.x", vec![Finding::new("os.x", Domain::Os, Severity::High, Status::Fail, "off")]);
        let (d, b2) = compare(b.as_ref(), &failing, now());
        assert_eq!(d.len(), 1);
        assert_eq!(
            (d[0].kind, d[0].before.as_str(), d[0].after.as_str(), d[0].severity),
            (DriftKind::Regressed, "ok", "off", Severity::High)
        );
        assert!(b2.as_ref().unwrap().regressed);
        assert!(compare(b2.as_ref(), &failing, now()).0.is_empty(), "reported once");
        // Passing again re-arms it.
        let (d, b3) = compare(b2.as_ref(), &run("os.x", vec![pass("os.x", "ok")]), now());
        assert!(d.is_empty());
        assert_eq!(compare(b3.as_ref(), &failing, now()).0.len(), 1);
        // A note (Info) is not a problem.
        let note = run("os.x", vec![Finding::new("os.x", Domain::Os, Severity::Info, Status::Warn, "note")]);
        assert!(compare(b3.as_ref(), &note, now()).0.is_empty());
    }

    #[test]
    fn errors_change_nothing() {
        let (_, b) = compare(None, &tasks(vec![task("A", "a.exe", "X")]), now());
        let err = tasks(vec![Finding::new("os.x", Domain::Os, Severity::High, Status::Error, "?")]);
        assert_eq!(compare(b.as_ref(), &err, now()), (vec![], None));
    }

    #[test]
    fn order_wording_counts_and_unread_values_are_no_change() {
        let before = tasks(vec![task("A", "a.exe", "Contoso Ltd").evidence("n", 34), task("B", "b.exe", "unsigned")]);
        let mut b = task("B", "b.exe", "unsigned");
        b.summary = "worded another way".into();
        let after = tasks(vec![b.evidence("added_by_a_new_version", "x"), task("A", "a.exe", "file missing").evidence("n", 35)]);
        assert_eq!(change(&before, &after), []);
        // The signer that could not be read is remembered: unsigned afterwards is news.
        let (_, base) = compare(None, &before, now());
        let (_, base) = compare(base.as_ref(), &after, now());
        let d = compare(base.as_ref(), &tasks(vec![task("A", "a.exe", "unsigned"), task("B", "b.exe", "unsigned")]), now()).0;
        assert_eq!((d[0].kind, d[0].before.as_str(), d[0].after.as_str()), (DriftKind::Altered, "Contoso Ltd", "unsigned"));
    }

    #[test]
    fn a_program_updating_itself_is_no_change() {
        let before = tasks(vec![
            task(
                "Updater152.0.7933.0{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
                r"C:\Program Files\B\152.0.7933.0\u.exe --wake",
                "Contoso Inc.",
            ),
            task("Driver", r"C:\W\FileRepository\x.inf_amd64_01a5341a45b84f7d\d.exe", "FABRIKAM CORPORATION"),
        ]);
        let after = tasks(vec![
            task("Updater153.0.1.2{A3017226-FE2A-4295-8BDF-00C3A9A7E4C5}", r"C:\Program Files\B\153.0.1.2\u.exe --wake", "Contoso, Inc."),
            task("Driver", r"C:\W\FileRepository\x.inf_amd64_9dcdc4a5c38592f7\d.exe", "Fabrikam Corp."),
        ]);
        assert_eq!(change(&before, &after), []);
    }

    #[test]
    fn attacks_on_start_up_items_are_named() {
        let before = tasks(vec![task("A", r"C:\a\1.2.3\a.exe", "Contoso"), task("Up1.2.3", "u.exe", "Contoso"), task("C", "c.exe", "X")]);
        let kinds = |after: Vec<Finding>| -> Vec<(DriftKind, Vec<String>)> {
            change(&before, &tasks(after)).into_iter().map(|d| (d.kind, d.items)).collect()
        };
        let same = || vec![task("A", r"C:\a\1.2.3\a.exe", "Contoso"), task("Up1.2.3", "u.exe", "Contoso"), task("C", "c.exe", "X")];
        // A new one, also one named like another's next version.
        let mut more = same();
        more.push(task("evil", "powershell -enc AAAA", "Microsoft Windows"));
        more.push(task("Up9.9.9", "zz.exe", "unsigned"));
        assert_eq!(kinds(more), [(DriftKind::Added, vec!["Up9.9.9".to_string(), "evil".into()])]);
        // Another program, other arguments, a remote path in place of a version folder.
        for command in [r"C:\b\1.2.3\a.exe", r"C:\a\1.2.3\a.exe --load x.dll", r"\\1.2.3.4\a\a.exe", r"C:\a\1.2.3\b.exe"] {
            let mut list = same();
            list[0] = task("A", command, "Contoso");
            assert_eq!(kinds(list), [(DriftKind::Altered, vec!["A".to_string()])], "{command}");
        }
        assert!(stable_command("sh -c http://203.0.113.7/x") != stable_command("sh -c http://203.0.113.8/x"));
        // The file behind it replaced: it is no longer signed.
        let mut list = same();
        list[0] = task("A", r"C:\a\1.2.3\a.exe", "unsigned");
        assert_eq!(kinds(list), [(DriftKind::Altered, vec!["A".to_string()])]);
        assert_eq!(kinds(same()[..2].to_vec()), [(DriftKind::Removed, vec!["C".to_string()])]);
    }

    #[test]
    fn a_new_item_is_reported_while_the_check_already_has_a_problem() {
        let bad = || {
            let mut f = task("old", "o.exe", "unsigned");
            (f.status, f.severity) = (Status::Warn, Severity::Low);
            f
        };
        let mut worse = task("new and flagged", "n.exe", "unsigned");
        (worse.status, worse.severity) = (Status::Warn, Severity::Low);
        let d = change(&tasks(vec![bad()]), &tasks(vec![bad(), task("quiet", "q.exe", "X"), worse]));
        assert_eq!(d.len(), 1, "a flagged item is a new problem of the scan already: {d:?}");
        assert_eq!((d[0].kind, d[0].items.as_slice()), (DriftKind::Added, &["quiet".to_string()][..]));
        // One finding over many items: the added one is named even when the finding is a problem.
        let many = |names: &[&str]| {
            let f = Finding::new("os.persistence.scheduled_tasks", Domain::Os, Severity::Low, Status::Warn, "some are odd");
            tasks(vec![names.iter().fold(f, |f, n| f.watch(Watched::new(*n, *n)))])
        };
        assert_eq!(change(&many(&["a", "b"]), &many(&["a", "b", "c"]))[0].items, ["c"]);
    }

    #[test]
    fn signed_out_users_and_entries_that_run_once_do_not_come_and_go() {
        let of = |name: &str, user: &str| pass("os.persistence.run_keys", name).watch(Watched::new(name, name).user(Some(user)));
        let anyone = || pass("os.persistence.run_keys", "m").watch(Watched::new("m", "m"));
        let both = run("os.persistence.run_keys", vec![anyone(), of("x", "parwin")]);
        let gone = run("os.persistence.run_keys", vec![anyone().evidence("registry_not_read_for", "daud; parwin")]);
        let (_, b) = compare(None, &both, now());
        let (d, b) = compare(b.as_ref(), &gone, now());
        assert_eq!(d, []);
        assert_eq!(compare(b.as_ref(), &both, now()).0, [], "signed in again");
        // Added while signed out is still news, and says whose it is.
        let more = run("os.persistence.run_keys", vec![anyone(), of("x", "parwin"), of("y", "parwin")]);
        let d = compare(b.as_ref(), &more, now()).0;
        assert_eq!((d[0].items.as_slice(), d[0].user.as_deref()), (&["y".to_string()][..], Some("parwin")));
        assert_eq!(event(&d[0], Domain::Os).evidence["user"], "parwin");
        // A user never read before: the first reading is a first run.
        assert_eq!(change(&gone, &both), []);

        let once = run(
            "os.persistence.run_keys",
            vec![anyone(), pass("os.persistence.run_keys", "o").watch(Watched::new("o", "o").as_a(Watch::Once))],
        );
        let without = run("os.persistence.run_keys", vec![anyone()]);
        assert_eq!(change(&once, &without), []);
        assert_eq!(change(&without, &once)[0].items, ["o"]);
    }

    #[test]
    fn hardening_settings_are_named_and_counts_ignored() {
        let uac = |level: &str| {
            run("os.hardening.uac", vec![pass("os.hardening.uac", "UAC is on").evidence("ConsentPromptBehaviorAdmin", level)])
        };
        let d = change(&uac("2"), &uac("5"));
        assert_eq!(
            (d[0].kind, d[0].items.as_slice(), d[0].before.as_str(), d[0].after.as_str()),
            (DriftKind::Altered, &["ConsentPromptBehaviorAdmin".to_string()][..], "2", "5")
        );
        let netbios = |n: u32| run("os.hardening.netbios", vec![pass("os.hardening.netbios", "off").evidence("interfaces_total", n)]);
        assert_eq!(change(&netbios(2), &netbios(4)), []);
        // Failing is the regression, not a change too.
        let mut off = uac("0");
        off.findings[0].status = Status::Fail;
        let d = change(&uac("5"), &off);
        assert_eq!(d.iter().map(|d| d.kind).collect::<Vec<_>>(), [DriftKind::Regressed]);
    }

    #[test]
    fn old_baselines_are_replaced_once_in_silence() {
        let old = r#"{"check_id":"os.persistence.scheduled_tasks","digest":"00ff","summary":"was","at":"2026-12-26T06:51:45Z"}"#;
        let old: Baseline = serde_json::from_str(old).unwrap();
        let list = tasks(vec![task("A", "a.exe", "X")]);
        let (d, b) = compare(Some(&old), &list, now());
        assert_eq!(d, []);
        let b: Baseline = serde_json::from_str(&serde_json::to_string(&b.unwrap()).unwrap()).unwrap();
        let d = compare(Some(&b), &tasks(vec![task("A", "a.exe", "X"), task("B", "b.exe", "X")]), now()).0;
        assert_eq!(d[0].items, ["B"], "and the next change counts");
        // A check that broke across the update is still told.
        let failing = tasks(vec![Finding::new("os.x", Domain::Os, Severity::High, Status::Fail, "off")]);
        assert_eq!(compare(Some(&old), &failing, now()).0[0].kind, DriftKind::Regressed);
    }

    #[test]
    fn everyday_network_changes_are_not_called_an_intrusion() {
        let dns = |servers: &str, by_hand: bool| {
            let w = Watched::new("Wi-Fi", "Wi-Fi").state("servers", servers).as_a(Watch::Setting).routine(!by_hand);
            run("net.dns.servers", vec![pass("net.dns.servers", "ok").watch(w)])
        };
        let d = change(&dns("192.168.1.1", false), &dns("10.0.0.1", false));
        let e = event(&d[0], Domain::Network);
        assert_eq!((e.severity, e.counts_as_problem()), (Severity::Info, false));
        assert!(!e.remediation.unwrap().contains("intrusion"));
        // Set by hand, as DNS-changing malware does.
        let d = change(&dns("192.168.1.1", false), &dns("8.8.8.8", true));
        let e = event(&d[0], Domain::Network);
        assert!(e.counts_as_problem() && e.remediation.unwrap().contains("intrusion"));
        let none = run("net.dns.servers", vec![pass("net.dns.servers", "ok")]);
        assert_eq!(change(&dns("1.1.1.1", false), &none), [], "a VPN that disconnects");
        assert_eq!(change(&none, &dns("1.1.1.1", false)), []);
    }

    #[test]
    fn events_name_the_check_and_the_items() {
        let d = change(&tasks(vec![]), &tasks(vec![]));
        assert_eq!(d, []);
        let names = ["a", "b", "c", "d"];
        let d = change(&tasks(vec![task("z", "z", "X")]), &tasks(["z"].iter().chain(&names).map(|n| task(n, n, "X")).collect()));
        let e = event(&d[0], Domain::Os);
        assert_eq!(e.summary, "T: new 'a', 'b', 'c' +1");
        assert_eq!(
            (e.check_id.as_str(), e.evidence["check"].as_str(), e.evidence["drift"].as_str()),
            (EVENT_CHECK_ID, "os.persistence.scheduled_tasks", "changed")
        );
        assert_eq!((e.evidence["change"].as_str(), e.evidence["items"].as_str()), ("added", "a; b; c; d"));
        assert!(e.counts_as_problem());
    }
}
