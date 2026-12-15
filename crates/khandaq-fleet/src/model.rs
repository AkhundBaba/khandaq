//! Pure fleet logic: re-scoring, staleness, problem grouping, score history.
//! Everything takes `now` so it is testable without a clock.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use khandaq_core::ipc::Acceptance;
use khandaq_core::{Domain, Edition, Finding, Report, Severity, Status, Verdict, score};
use khandaq_time::{Date, Duration, UtcTimestamp};
use serde::{Deserialize, Serialize};

use khandaq_fleet_proto::ai::AiKind;

use crate::db::{MachineRow, ReportSummary};
use crate::i18n::Lang;
use crate::util;

/// A machine silent for longer than this is "Unknown — not reporting".
pub const STALE_AFTER: Duration = Duration::hours(24);

// ---------- problems ----------

/// One open problem in a report, kept small so every upload can store its list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProblemRef {
    /// `check_id` + summary with digits masked, so "40 updates" and "41
    /// updates" (or two WinRAR versions) are the same problem across
    /// reports and machines.
    pub key: String,
    pub check_id: String,
    pub title: String,
    pub summary: String,
    pub domain: Domain,
    pub severity: Severity,
    pub status: Status,
    pub observed_at: UtcTimestamp,
}

impl ProblemRef {
    pub fn sev(&self) -> Sev {
        sev(self.status, self.severity)
    }
}

pub fn problem_key(f: &Finding) -> String {
    let mut masked = String::with_capacity(f.summary.len());
    let mut last_digit = false;
    for c in f.summary.chars() {
        if c.is_ascii_digit() {
            if !last_digit {
                masked.push('#');
            }
            last_digit = true;
        } else {
            masked.push(c);
            last_digit = false;
        }
    }
    format!("{}|{}", f.check_id, masked)
}

/// Short stable id for a problem key, safe for URLs.
pub fn problem_id(key: &str) -> String {
    util::sha256_hex(key)[..16].to_owned()
}

/// Re-scores a report with the machine's acceptances. The server never trusts
/// the score an agent sent.
pub fn rescore(mut report: Report, acceptances: &[Acceptance]) -> Report {
    report.score = score::compute_accepting(report.findings(), acceptances);
    report
}

/// The report's open (unaccepted) problems, worst first.
pub fn problems_of(report: &Report, acceptances: &[Acceptance]) -> Vec<ProblemRef> {
    let mut out: Vec<ProblemRef> = report
        .runs
        .iter()
        .flat_map(|run| run.findings.iter().map(move |f| (run, f)))
        .filter(|(_, f)| f.is_problem() && !acceptances.iter().any(|a| a.covers(f)))
        .map(|(run, f)| ProblemRef {
            key: problem_key(f),
            check_id: f.check_id.clone(),
            title: run.title.clone(),
            summary: f.summary.clone(),
            domain: f.domain,
            severity: f.severity,
            status: f.status,
            observed_at: f.observed_at,
        })
        .collect();
    out.sort_by(|a, b| b.sev().rank.cmp(&a.sev().rank).then_with(|| a.summary.cmp(&b.summary)));
    out.dedup_by(|a, b| a.key == b.key);
    out
}

/// Problems a person accepted (◆), with who and when.
pub fn accepted_of<'a>(report: &'a Report, acceptances: &'a [Acceptance]) -> Vec<(&'a Finding, &'a Acceptance)> {
    report.findings().filter(|f| f.is_problem()).filter_map(|f| acceptances.iter().find(|a| a.covers(f)).map(|a| (f, a))).collect()
}

/// Findings that could not be checked (needs admin, API missing, check failed).
pub fn unknowns_of(report: &Report) -> Vec<&Finding> {
    report.findings().filter(|f| f.status == Status::Error).collect()
}

// ---------- severity words and glyphs ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sev {
    /// kq-g class: crit, bad, warn, info, ok, unknown.
    pub glyph: &'static str,
    pub word: &'static str,
    /// Translation key for `word`.
    pub key: &'static str,
    /// Higher is worse.
    pub rank: u8,
}

pub fn sev(status: Status, severity: Severity) -> Sev {
    let s = severity as u8;
    match (status, severity) {
        (Status::Fail, Severity::Critical) => Sev { glyph: "crit", word: "Critical", key: "level.crit", rank: 20 + s },
        (Status::Fail, Severity::High) => Sev { glyph: "bad", word: "High", key: "level.bad", rank: 20 + s },
        (Status::Fail, Severity::Medium) => Sev { glyph: "warn", word: "Medium", key: "level.medium", rank: 20 + s },
        (Status::Fail, Severity::Low) => Sev { glyph: "warn", word: "Low", key: "level.low", rank: 20 + s },
        (Status::Warn, Severity::Info) | (Status::Fail, Severity::Info) => Sev { glyph: "info", word: "Info", key: "level.info", rank: s },
        (Status::Warn, _) => Sev { glyph: "warn", word: "Warning", key: "level.warn", rank: 10 + s },
        (Status::Pass, _) => Sev { glyph: "ok", word: "Pass", key: "level.ok", rank: 0 },
        (Status::Error, _) => Sev { glyph: "unknown", word: "Couldn't check", key: "level.unknown", rank: 0 },
        (Status::NotApplicable, _) => Sev { glyph: "info", word: "Not applicable", key: "level.na", rank: 0 },
    }
}

pub fn domain_label(d: Domain) -> &'static str {
    match d {
        Domain::Hardware => "Hardware",
        Domain::Os => "Operating system",
        Domain::Software => "Software",
        Domain::Network => "Network",
    }
}

pub fn domain_key(d: Domain) -> &'static str {
    match d {
        Domain::Hardware => "domain.hardware",
        Domain::Os => "domain.os",
        Domain::Software => "domain.software",
        Domain::Network => "domain.network",
    }
}

/// The strata order: most exposed first, the hardware floor last.
pub const STRATA: [Domain; 4] = [Domain::Network, Domain::Software, Domain::Os, Domain::Hardware];

pub fn role_label(e: Edition) -> &'static str {
    match e {
        Edition::Workstation => "Workstation",
        Edition::Server => "Server",
        Edition::DomainController => "Domain controller",
    }
}

pub fn role_key(e: Edition) -> &'static str {
    match e {
        Edition::Workstation => "edition.workstation",
        Edition::Server => "edition.server",
        Edition::DomainController => "edition.domain_controller",
    }
}

// ---------- staleness and verdicts ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    /// Reported within the expected interval.
    Current,
    /// Missed a couple of reports but within a day: shown with ▲.
    Late,
    /// Silent for more than [`STALE_AFTER`], or never reported.
    Stale,
}

pub fn freshness(last_seen: Option<UtcTimestamp>, now: UtcTimestamp, interval: Duration) -> Freshness {
    let Some(seen) = last_seen else { return Freshness::Stale };
    let age = now - seen;
    if age > STALE_AFTER {
        Freshness::Stale
    } else if age > interval * 2 + Duration::minutes(5) {
        Freshness::Late
    } else {
        Freshness::Current
    }
}

/// What the fleet shows for a machine: its verdict only while it reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FleetVerdict {
    Critical,
    AtRisk,
    /// Reporting, but checks that matter could not run (not elevated, errors).
    Incomplete,
    Unknown,
    Safe,
}

impl FleetVerdict {
    pub fn of(m: &MachineRow, now: UtcTimestamp, interval: Duration) -> Self {
        if m.revoked_at.is_some() || freshness(m.last_seen, now, interval) == Freshness::Stale {
            return FleetVerdict::Unknown;
        }
        match m.verdict {
            Some(Verdict::Critical) => FleetVerdict::Critical,
            Some(Verdict::AtRisk) => FleetVerdict::AtRisk,
            Some(Verdict::Incomplete) => FleetVerdict::Incomplete,
            Some(Verdict::Safe) => FleetVerdict::Safe,
            None => FleetVerdict::Unknown,
        }
    }

    pub fn glyph(self) -> &'static str {
        match self {
            FleetVerdict::Critical => "crit",
            FleetVerdict::AtRisk => "warn",
            FleetVerdict::Incomplete => "info",
            FleetVerdict::Safe => "ok",
            FleetVerdict::Unknown => "unknown",
        }
    }

    pub fn word(self) -> &'static str {
        match self {
            FleetVerdict::Critical => "Critical",
            FleetVerdict::AtRisk => "At risk",
            FleetVerdict::Incomplete => "Incomplete",
            FleetVerdict::Safe => "Safe",
            FleetVerdict::Unknown => "Unknown",
        }
    }

    /// Translation key for `word`.
    pub fn key(self) -> &'static str {
        match self {
            FleetVerdict::Critical => "verdict.critical",
            FleetVerdict::AtRisk => "verdict.at_risk",
            FleetVerdict::Incomplete => "verdict.incomplete",
            FleetVerdict::Safe => "verdict.safe",
            FleetVerdict::Unknown => "verdict.unknown",
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            FleetVerdict::Critical => "critical",
            FleetVerdict::AtRisk => "at_risk",
            FleetVerdict::Incomplete => "incomplete",
            FleetVerdict::Safe => "safe",
            FleetVerdict::Unknown => "unknown",
        }
    }

    pub fn from_slug(s: &str) -> Option<Self> {
        [FleetVerdict::Critical, FleetVerdict::AtRisk, FleetVerdict::Incomplete, FleetVerdict::Safe, FleetVerdict::Unknown]
            .into_iter()
            .find(|v| v.slug() == s)
    }
}

pub fn verdict_word(v: Verdict) -> &'static str {
    match v {
        Verdict::Safe => "Safe",
        Verdict::AtRisk => "At risk",
        Verdict::Critical => "Critical",
        Verdict::Incomplete => "Incomplete",
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counts {
    pub critical: usize,
    pub at_risk: usize,
    pub incomplete: usize,
    pub safe: usize,
    pub unknown: usize,
}

impl Counts {
    pub fn total(&self) -> usize {
        self.critical + self.at_risk + self.incomplete + self.safe + self.unknown
    }
}

pub fn counts(machines: &[MachineRow], now: UtcTimestamp, interval: Duration) -> Counts {
    let mut c = Counts::default();
    for m in machines {
        match FleetVerdict::of(m, now, interval) {
            FleetVerdict::Critical => c.critical += 1,
            FleetVerdict::AtRisk => c.at_risk += 1,
            FleetVerdict::Incomplete => c.incomplete += 1,
            FleetVerdict::Safe => c.safe += 1,
            FleetVerdict::Unknown => c.unknown += 1,
        }
    }
    c
}

/// Worst open problem on a machine's latest report.
pub fn top_problem(m: &MachineRow) -> Option<ProblemRef> {
    problems_of(m.report.as_ref()?, &m.acceptances).into_iter().next()
}

/// Machines, worst first: critical, at risk, not reporting, safe; then by score.
pub fn sort_worst_first(machines: &mut [MachineRow], now: UtcTimestamp, interval: Duration) {
    machines.sort_by(|a, b| {
        FleetVerdict::of(a, now, interval)
            .cmp(&FleetVerdict::of(b, now, interval))
            .then_with(|| a.score.unwrap_or(101).cmp(&b.score.unwrap_or(101)))
            .then_with(|| a.hostname.cmp(&b.hostname))
    });
}

// ---------- fleet-wide problem groups ----------

#[derive(Debug, Clone)]
pub struct ProblemGroup {
    pub id: String,
    pub key: String,
    pub summary: String,
    pub title: String,
    pub domain: Domain,
    pub sev: Sev,
    /// Reporting machines that have it (id, hostname).
    pub machines: Vec<(String, String)>,
    pub first_seen: Option<UtcTimestamp>,
}

/// One AI tool, MCP server, extension, exposed server, setting or
/// unapproved item across the fleet: "which AI tools run where".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiGroup {
    pub kind: AiKind,
    pub name: String,
    /// The distinct details seen (versions, agents, ports, cases).
    pub details: Vec<String>,
    /// Machines that report it (id, hostname), and user profiles in all.
    pub machines: Vec<(String, String)>,
    pub users: u32,
}

/// Groups the AI inventories of enrolled (not revoked) machines. Problems first (unapproved, exposed, risky settings), then the most
/// widespread.
pub fn group_ai(machines: &[MachineRow]) -> Vec<AiGroup> {
    let mut groups: BTreeMap<(AiKind, String), AiGroup> = BTreeMap::new();
    for m in machines.iter().filter(|m| m.revoked_at.is_none()) {
        for i in m.ai.items.iter().filter(|i| i.kind != AiKind::Other) {
            let g = groups.entry((i.kind, i.name.clone())).or_insert_with(|| AiGroup {
                kind: i.kind,
                name: i.name.clone(),
                details: Vec::new(),
                machines: Vec::new(),
                users: 0,
            });
            if !i.detail.is_empty() && !g.details.contains(&i.detail) {
                g.details.push(i.detail.clone());
            }
            if !g.machines.iter().any(|(id, _)| id == &m.id) {
                g.machines.push((m.id.clone(), m.hostname.clone()));
            }
            g.users = g.users.saturating_add(i.users);
        }
    }
    let rank = |k: AiKind| match k {
        AiKind::Unapproved => 0,
        AiKind::Exposed => 1,
        AiKind::Setting => 2,
        AiKind::Tool => 3,
        AiKind::McpServer => 4,
        AiKind::Extension => 5,
        AiKind::Other => 6,
    };
    let mut out: Vec<AiGroup> = groups.into_values().collect();
    for g in &mut out {
        g.details.sort();
    }
    out.sort_by(|a, b| rank(a.kind).cmp(&rank(b.kind)).then(b.machines.len().cmp(&a.machines.len())).then(a.name.cmp(&b.name)));
    out
}

pub fn ai_kind_key(k: AiKind) -> &'static str {
    match k {
        AiKind::Tool => "ai.kind.tool",
        AiKind::McpServer => "ai.kind.mcp",
        AiKind::Extension => "ai.kind.extension",
        AiKind::Exposed => "ai.kind.exposed",
        AiKind::Setting => "ai.kind.setting",
        AiKind::Unapproved => "ai.kind.unapproved",
        // Never stored (the server drops unknown kinds); shown as a setting if it ever is.
        AiKind::Other => "ai.kind.setting",
    }
}

/// Groups open problems across machines that are still reporting. Stale
/// machines are left out: their data is too old to count either way.
pub fn group_problems(
    machines: &[MachineRow],
    first_seen: &[(String, String, UtcTimestamp)],
    now: UtcTimestamp,
    interval: Duration,
) -> Vec<ProblemGroup> {
    let mut groups: BTreeMap<String, ProblemGroup> = BTreeMap::new();
    for m in machines {
        if FleetVerdict::of(m, now, interval) == FleetVerdict::Unknown {
            continue;
        }
        let Some(report) = &m.report else { continue };
        for p in problems_of(report, &m.acceptances) {
            let g = groups.entry(p.key.clone()).or_insert_with(|| ProblemGroup {
                id: problem_id(&p.key),
                key: p.key.clone(),
                summary: p.summary.clone(),
                title: p.title.clone(),
                domain: p.domain,
                sev: p.sev(),
                machines: Vec::new(),
                first_seen: None,
            });
            if p.sev().rank > g.sev.rank {
                g.sev = p.sev();
                g.summary = p.summary.clone();
            }
            if !g.machines.iter().any(|(id, _)| id == &m.id) {
                g.machines.push((m.id.clone(), m.hostname.clone()));
            }
        }
    }
    let mut first: HashMap<&str, UtcTimestamp> = HashMap::new();
    for (_, key, at) in first_seen {
        first.entry(key.as_str()).and_modify(|t| *t = (*t).min(*at)).or_insert(*at);
    }
    let mut out: Vec<ProblemGroup> = groups
        .into_values()
        .map(|mut g| {
            g.first_seen = first.get(g.key.as_str()).copied();
            g.machines.sort_by(|a, b| a.1.cmp(&b.1));
            g
        })
        .collect();
    out.sort_by(|a, b| b.sev.rank.cmp(&a.sev.rank).then(b.machines.len().cmp(&a.machines.len())).then_with(|| a.summary.cmp(&b.summary)));
    out
}

/// The overview's headline sentence and the paragraph under it.
pub fn headline(
    lang: Lang,
    counts: &Counts,
    groups: &[ProblemGroup],
    machines: &[MachineRow],
    now: UtcTimestamp,
    interval: Duration,
) -> (String, String) {
    let mut lede = Vec::new();
    let title = if counts.total() == 0 {
        lang.t("headline.empty").to_owned()
    } else if counts.critical > 0 {
        let crit_ids: BTreeSet<&str> =
            machines.iter().filter(|m| FleetVerdict::of(m, now, interval) == FleetVerdict::Critical).map(|m| m.id.as_str()).collect();
        let shared = groups.iter().find(|g| g.sev.glyph == "crit" && crit_ids.iter().all(|id| g.machines.iter().any(|(mid, _)| mid == id)));
        let crit = lang.fn_("headline.critical", counts.critical, &[("n", &counts.critical)]);
        match shared {
            Some(g) if counts.critical > 1 => {
                let both = if counts.critical == 2 { "headline.same_problem_two" } else { "headline.same_problem_all" };
                lede.push(lang.f("headline.fix_clears", &[("summary", &g.summary)]));
                format!("{crit} {}", lang.t(both))
            }
            _ => crit,
        }
    } else if counts.at_risk > 0 {
        lang.fn_("headline.at_risk", counts.at_risk, &[("n", &counts.at_risk)])
    } else if counts.incomplete > 0 {
        lang.fn_("headline.incomplete", counts.incomplete, &[("n", &counts.incomplete)])
    } else if counts.safe > 0 {
        lang.f("headline.all_safe", &[("n", &counts.safe)])
    } else {
        lang.t("headline.none_reporting").to_owned()
    };
    if counts.unknown > 0 {
        lede.push(lang.fn_("headline.unknown", counts.unknown, &[("n", &counts.unknown)]));
    }
    (title, lede.join(" "))
}

// ---------- score history ----------

#[derive(Debug, Clone, PartialEq)]
pub struct DayPoint {
    pub date: Date,
    /// Score of the last report that day; `None` when the machine sent nothing.
    pub score: Option<u8>,
    pub previous: Option<u8>,
    pub cause: Cause,
}

/// Why a day's score differs from the reading before it.
#[derive(Debug, Clone, PartialEq)]
pub enum Cause {
    NoReport,
    First,
    /// A problem appeared (the worst new one), and how many others with it.
    New {
        summary: String,
        others: usize,
    },
    Fixed {
        summary: String,
        others: usize,
    },
    NoChange,
    SeverityChanged,
}

impl Cause {
    pub fn text(&self, lang: Lang) -> String {
        let more = |n: usize| if n > 0 { lang.f("cause.more", &[("n", &n)]) } else { String::new() };
        match self {
            Cause::NoReport => lang.t("cause.no_report").to_owned(),
            Cause::First => lang.t("cause.first").to_owned(),
            Cause::New { summary, others } => format!("{}{}", lang.f("cause.new", &[("summary", summary)]), more(*others)),
            Cause::Fixed { summary, others } => format!("{}{}", lang.f("cause.fixed", &[("summary", summary)]), more(*others)),
            Cause::NoChange => lang.t("cause.no_change").to_owned(),
            Cause::SeverityChanged => lang.t("cause.severity").to_owned(),
        }
    }
}

/// One reading per day (the day's last report) for the `days` days ending
/// `today`, each with a plain-words cause for the change since the reading
/// before. `baseline` is the last report before the window.
pub fn daily_history(summaries: &[ReportSummary], baseline: Option<&ReportSummary>, today: Date, days: u32) -> Vec<DayPoint> {
    let start = today - Duration::days(i64::from(days) - 1);
    let mut last_of_day: BTreeMap<Date, &ReportSummary> = BTreeMap::new();
    for s in summaries {
        let Some(d) = s.received_at.checked_date() else { continue };
        if d >= start && d <= today {
            last_of_day.insert(d, s);
        }
    }
    let mut prev: Option<&ReportSummary> = baseline;
    let mut out = Vec::new();
    for i in 0..days {
        let date = start + Duration::days(i64::from(i));
        let Some(cur) = last_of_day.get(&date).copied() else {
            out.push(DayPoint { date, score: None, previous: prev.map(|p| p.score), cause: Cause::NoReport });
            continue;
        };
        let cause = match prev {
            None => Cause::First,
            Some(p) => change_cause(p, cur),
        };
        out.push(DayPoint { date, score: Some(cur.score), previous: prev.map(|p| p.score), cause });
        prev = Some(cur);
    }
    out
}

fn change_cause(prev: &ReportSummary, cur: &ReportSummary) -> Cause {
    let before: BTreeSet<&str> = prev.problems.iter().map(|p| p.key.as_str()).collect();
    let after: BTreeSet<&str> = cur.problems.iter().map(|p| p.key.as_str()).collect();
    let mut new: Vec<&ProblemRef> = cur.problems.iter().filter(|p| !before.contains(p.key.as_str())).collect();
    let mut gone: Vec<&ProblemRef> = prev.problems.iter().filter(|p| !after.contains(p.key.as_str())).collect();
    new.sort_by_key(|p| std::cmp::Reverse(p.sev().rank));
    gone.sort_by_key(|p| std::cmp::Reverse(p.sev().rank));
    match (new.first(), gone.first()) {
        (Some(n), _) => Cause::New { summary: n.summary.clone(), others: new.len() - 1 },
        (None, Some(g)) => Cause::Fixed { summary: g.summary.clone(), others: gone.len() - 1 },
        (None, None) if prev.score == cur.score => Cause::NoChange,
        (None, None) => Cause::SeverityChanged,
    }
}

/// Problems that were open at some point in `summaries` but not in the latest
/// one, with the time of the first report that no longer had them.
pub fn fixed_since(summaries: &[ReportSummary]) -> Vec<(ProblemRef, UtcTimestamp)> {
    let Some(latest) = summaries.last() else { return Vec::new() };
    let open_now: BTreeSet<&str> = latest.problems.iter().map(|p| p.key.as_str()).collect();
    let mut last_present: HashMap<&str, (usize, &ProblemRef)> = HashMap::new();
    for (i, s) in summaries.iter().enumerate() {
        for p in &s.problems {
            last_present.insert(p.key.as_str(), (i, p));
        }
    }
    let mut out: Vec<(ProblemRef, UtcTimestamp)> = last_present
        .into_iter()
        .filter(|(k, _)| !open_now.contains(k))
        .map(|(_, (i, p))| (p.clone(), summaries[i + 1].received_at))
        .collect();
    out.sort_by_key(|f| std::cmp::Reverse(f.1));
    out
}

// ---------- formatting ----------

pub fn fmt_date(t: UtcTimestamp) -> String {
    t.strftime("%-d %b %Y").to_string()
}

pub fn fmt_datetime(t: UtcTimestamp) -> String {
    t.strftime("%-d %b %Y %H:%M").to_string()
}

pub fn fmt_day(d: Date) -> String {
    d.strftime("%-d %b").to_string()
}

/// "just now", "12 min ago", "3 h ago", "26 h ago", "4 days ago".
pub fn ago(t: UtcTimestamp, now: UtcTimestamp) -> String {
    let secs = (now - t).num_seconds().max(0);
    match secs {
        0..60 => "just now".into(),
        60..3600 => format!("{} min ago", secs / 60),
        3600..172_800 => format!("{} h ago", secs / 3600),
        _ => format!("{} days ago", secs / 86_400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::{OsFamily, PlatformInfo};

    fn t(s: &str) -> UtcTimestamp {
        UtcTimestamp::parse_from_rfc3339(s).unwrap()
    }

    fn machine(id: &str, verdict: Option<Verdict>, last_seen: Option<&str>) -> MachineRow {
        MachineRow {
            id: id.into(),
            hostname: id.to_uppercase(),
            owner: None,
            platform: PlatformInfo {
                family: OsFamily::Windows,
                edition: Edition::Workstation,
                name: "Windows 11 Pro".into(),
                version: "24H2".into(),
                build: Some(26100),
                distro: None,
                wsl: false,
            },
            agent_version: "0.1.0".into(),
            enrolled_at: t("2026-10-01T00:00:00Z"),
            revoked_at: None,
            last_seen: last_seen.map(t),
            verdict,
            score: Some(50),
            report: None,
            acceptances: vec![],
            events: vec![],
            ai: Default::default(),
            stale_notified: false,
            last_notice: None,
        }
    }

    #[test]
    fn staleness_thresholds() {
        let now = t("2026-10-31T12:00:00Z");
        let iv = Duration::minutes(15);
        assert_eq!(freshness(Some(t("2026-10-31T11:50:00Z")), now, iv), Freshness::Current);
        assert_eq!(freshness(Some(t("2026-10-31T10:00:00Z")), now, iv), Freshness::Late);
        assert_eq!(freshness(Some(t("2026-10-30T12:00:01Z")), now, iv), Freshness::Late);
        assert_eq!(freshness(Some(t("2026-10-30T11:59:59Z")), now, iv), Freshness::Stale);
        assert_eq!(freshness(None, now, iv), Freshness::Stale);
    }

    #[test]
    fn stale_machine_is_unknown_not_its_last_verdict() {
        let now = t("2026-10-31T12:00:00Z");
        let iv = Duration::minutes(15);
        let fresh = machine("a", Some(Verdict::Safe), Some("2026-10-31T11:55:00Z"));
        let stale = machine("b", Some(Verdict::Safe), Some("2026-10-30T08:41:00Z"));
        let never = machine("c", None, None);
        let mut revoked = machine("d", Some(Verdict::Safe), Some("2026-10-31T11:55:00Z"));
        revoked.revoked_at = Some(now);
        assert_eq!(FleetVerdict::of(&fresh, now, iv), FleetVerdict::Safe);
        assert_eq!(FleetVerdict::of(&stale, now, iv), FleetVerdict::Unknown);
        assert_eq!(FleetVerdict::of(&never, now, iv), FleetVerdict::Unknown);
        assert_eq!(FleetVerdict::of(&revoked, now, iv), FleetVerdict::Unknown);
        let c = counts(&[fresh, stale, never, revoked], now, iv);
        assert_eq!(c, Counts { critical: 0, at_risk: 0, incomplete: 0, safe: 1, unknown: 3 });
    }

    #[test]
    fn keys_mask_numbers() {
        let a = Finding::new(
            "sw.winget.upgrades",
            Domain::Software,
            Severity::Low,
            Status::Warn,
            "40 installed program(s) have updates available",
        );
        let b = Finding::new(
            "sw.winget.upgrades",
            Domain::Software,
            Severity::Low,
            Status::Warn,
            "41 installed program(s) have updates available",
        );
        assert_eq!(problem_key(&a), problem_key(&b));
        assert_eq!(problem_key(&a), "sw.winget.upgrades|# installed program(s) have updates available");
    }

    fn summary(at: &str, score: u8, problems: &[(&str, Severity, Status)]) -> ReportSummary {
        ReportSummary {
            id: 0,
            received_at: t(at),
            score,
            verdict: Verdict::AtRisk,
            problems: problems
                .iter()
                .map(|(s, sev, st)| ProblemRef {
                    key: format!("x|{s}"),
                    check_id: "x".into(),
                    title: "X".into(),
                    summary: (*s).into(),
                    domain: Domain::Os,
                    severity: *sev,
                    status: *st,
                    observed_at: t(at),
                })
                .collect(),
        }
    }

    #[test]
    fn history_takes_last_report_per_day_and_explains_changes() {
        let base = summary("2026-10-24T20:00:00Z", 84, &[]);
        let rows = vec![
            summary("2026-10-25T09:00:00Z", 80, &[("Spooler running", Severity::High, Status::Fail)]),
            summary("2026-10-25T21:00:00Z", 84, &[]),
            summary("2026-10-27T10:00:00Z", 78, &[("RDP open", Severity::Medium, Status::Warn)]),
            summary("2026-10-28T10:00:00Z", 84, &[]),
        ];
        let h = daily_history(&rows, Some(&base), t("2026-10-28T12:00:00Z").date(), 4);
        let got: Vec<(String, Option<u8>, String)> = h.iter().map(|d| (fmt_day(d.date), d.score, d.cause.text(Lang::En))).collect();
        assert_eq!(
            got,
            vec![
                ("25 Oct".into(), Some(84), "No change".into()),
                ("26 Oct".into(), None, "No report this day".into()),
                ("27 Oct".into(), Some(78), "New: RDP open".into()),
                ("28 Oct".into(), Some(84), "Fixed: RDP open".into()),
            ]
        );
        assert_eq!(h[2].previous, Some(84));
    }

    #[test]
    fn fixed_problems_are_dated_by_first_report_without_them() {
        let rows = vec![
            summary("2026-10-28T10:00:00Z", 70, &[("A", Severity::High, Status::Fail), ("B", Severity::Low, Status::Warn)]),
            summary("2026-10-29T10:00:00Z", 80, &[("B", Severity::Low, Status::Warn)]),
            summary("2026-10-30T10:00:00Z", 90, &[]),
        ];
        let fixed: Vec<(String, String)> = fixed_since(&rows).into_iter().map(|(p, at)| (p.summary, fmt_day(at.date()))).collect();
        assert_eq!(fixed, vec![("B".into(), "30 Oct".into()), ("A".into(), "29 Oct".into())]);
    }

    #[test]
    fn relative_times() {
        let now = t("2026-10-31T12:00:00Z");
        assert_eq!(ago(t("2026-10-31T11:48:00Z"), now), "12 min ago");
        assert_eq!(ago(t("2026-10-30T10:00:00Z"), now), "26 h ago");
        assert_eq!(ago(t("2026-10-27T12:00:00Z"), now), "4 days ago");
    }

    #[test]
    fn severity_words_never_imply_more_than_the_data() {
        assert_eq!(sev(Status::Fail, Severity::Critical).word, "Critical");
        assert_eq!(sev(Status::Warn, Severity::High).word, "Warning");
        assert!(sev(Status::Fail, Severity::Low).rank > sev(Status::Warn, Severity::Critical).rank);
    }

    #[test]
    fn ai_groups_say_which_tools_run_where() {
        use khandaq_fleet_proto::ai::{AiInventory, AiItem};
        let item = |kind, name: &str, detail: &str| AiItem { kind, name: name.into(), detail: detail.into(), users: 1 };
        let mut a = machine("a", None, None);
        a.ai = AiInventory {
            items: vec![item(AiKind::Tool, "claude-code", "Claude Code 2.1"), item(AiKind::Exposed, "Ollama", "open_noauth:11434")],
            dropped: 0,
        };
        let mut b = machine("b", None, None);
        b.ai = AiInventory {
            items: vec![item(AiKind::Tool, "claude-code", "Claude Code 2.2"), item(AiKind::Unapproved, "Aider", "")],
            dropped: 0,
        };
        let mut gone = machine("c", None, None);
        gone.revoked_at = Some(t("2026-10-02T00:00:00Z"));
        gone.ai = b.ai.clone();
        let g = group_ai(&[a, b, gone]);
        assert_eq!(g.iter().map(|g| g.name.as_str()).collect::<Vec<_>>(), ["Aider", "Ollama", "claude-code"]);
        let claude = &g[2];
        assert_eq!(claude.machines.len(), 2);
        assert_eq!(claude.details, ["Claude Code 2.1", "Claude Code 2.2"]);
        assert_eq!(claude.users, 2);
        assert_eq!(g[0].machines, [("b".to_string(), "B".to_string())], "revoked machines do not count");
    }
}
