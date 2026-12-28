//! Scan history in SQLite (`khandaq.db`).
//!
//! One `runs` row per scheduler tick (holding the merged score at that point)
//! and one `findings` row per finding produced by the checks that actually ran
//! in that tick. "New problems" compares each check's findings with that same
//! check's previous run, so partial ticks compare like with like.

use std::path::Path;

use khandaq_core::{CheckRun, Finding, Report, Severity, Status, Verdict};
use khandaq_time::{Duration, SecondsFormat, UtcTimestamp};
use rusqlite::{Connection, params};
use serde::Serialize;

use khandaq_core::ipc::{Acceptance, DiffItem, ScanDiff, ScorePoint};

/// Why a tick ran; stored in `runs.kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunKind {
    Startup,
    Scheduled,
    Manual,
    /// Rescan of the checks an action affected.
    AfterAction,
}

impl RunKind {
    fn as_str(self) -> &'static str {
        match self {
            RunKind::Startup => "startup",
            RunKind::Scheduled => "scheduled",
            RunKind::Manual => "manual",
            RunKind::AfterAction => "action",
        }
    }
}

/// A Fail/Warn finding that the same check did not report in its previous run.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NewProblem {
    pub check_id: String,
    pub severity: Severity,
    pub status: Status,
    pub summary: String,
}

/// Identity of a finding across runs: its check, status and item
/// ([`Finding::identity`]), so another age, size or wording is the same
/// problem and not a NEW one each scan.
pub fn fingerprint(f: &Finding) -> String {
    format!("{}|{}|{}", f.check_id, enum_str(&f.status), f.identity())
}

/// The item part of a stored fingerprint.
fn item_of(fingerprint: &str) -> &str {
    fingerprint.splitn(3, '|').nth(2).unwrap_or(fingerprint)
}

/// One stored problem, as [`History::new_problems`] compares it.
struct Row {
    check_id: String,
    severity: Severity,
    status: Status,
    summary: String,
    fingerprint: String,
}

impl Row {
    /// Whether this problem of the check's previous run is `now`, no worse than it was.
    fn covers(&self, now: &Row) -> bool {
        let (was, is) = (item_of(&self.fingerprint), item_of(&now.fingerprint));
        let digits_aside = |s: &str| s.chars().filter(|c| !c.is_ascii_digit() && *c != '.').collect::<String>();
        // Rows of older versions hold the text: there only a measurement (`|~`) may differ.
        let old_row = || was == self.summary && is.contains("|~") && digits_aside(was) == digits_aside(&now.summary);
        let same = khandaq_core::finding::same_problem(was, is) || self.summary == now.summary || old_row();
        same && !(self.status == Status::Warn && now.status == Status::Fail)
    }
}

pub struct History {
    conn: Connection,
}

impl History {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        Self::init(Connection::open(path)?)
    }

    #[cfg(test)]
    fn in_memory() -> rusqlite::Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(mut conn: Connection) -> rusqlite::Result<Self> {
        crate::db::prepare(&mut conn)?;
        Ok(Self { conn })
    }

    /// Stores one tick: `merged` supplies the run-level score, `executed` the
    /// findings of the checks that ran. Returns the new run id.
    pub fn record(&mut self, kind: RunKind, merged: &Report, executed: &[CheckRun]) -> rusqlite::Result<i64> {
        let tx = self.conn.transaction()?;
        let s = &merged.score;
        tx.execute(
            "INSERT INTO runs (started_at, duration_ms, kind, checks_run, score, verdict, failed, warnings, passed, unknown)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                ts(merged.started_at),
                merged.duration_ms as i64,
                kind.as_str(),
                executed.len() as i64,
                s.value,
                enum_str(&s.verdict),
                s.failed as i64,
                s.warnings as i64,
                s.passed as i64,
                s.unknown as i64,
            ],
        )?;
        let run_id = tx.last_insert_rowid();
        {
            let mut insert = tx.prepare(
                "INSERT INTO findings (run_id, check_id, fingerprint, domain, severity, status, summary, remediation, evidence, observed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )?;
            for f in executed.iter().flat_map(|r| r.findings.iter()) {
                insert.execute(params![
                    run_id,
                    f.check_id,
                    fingerprint(f),
                    enum_str(&f.domain),
                    enum_str(&f.severity),
                    enum_str(&f.status),
                    f.summary,
                    f.remediation,
                    serde_json::to_string(&f.evidence).unwrap_or_default(),
                    ts(f.observed_at),
                ])?;
            }
        }
        tx.commit()?;
        Ok(run_id)
    }

    /// Problems in run `run_id` that the same check did not report the last
    /// time it could look, or that got worse. On the very first run every problem is new.
    pub fn new_problems(&self, run_id: i64) -> rusqlite::Result<Vec<NewProblem>> {
        let mut before: std::collections::HashMap<String, Vec<Row>> = std::collections::HashMap::new();
        let previous = "(SELECT c.check_id, (SELECT MAX(q.run_id) FROM findings q
                                             WHERE q.check_id = c.check_id AND q.run_id < ?1 AND q.status <> 'error') AS run_id
                         FROM (SELECT DISTINCT check_id FROM findings WHERE run_id = ?1) c)";
        for row in self.problems(previous, run_id)? {
            before.entry(row.check_id.clone()).or_default().push(row);
        }
        Ok(self
            .problems("(SELECT DISTINCT check_id, run_id FROM findings WHERE run_id = ?1)", run_id)?
            .into_iter()
            .filter(|now| !before.get(&now.check_id).is_some_and(|rows| rows.iter().any(|was| was.covers(now))))
            .map(|r| NewProblem { check_id: r.check_id, severity: r.severity, status: r.status, summary: r.summary })
            .collect())
    }

    /// Failed and warned findings of the (check, run) pairs `which` selects; `?1` is `run_id`.
    fn problems(&self, which: &str, run_id: i64) -> rusqlite::Result<Vec<Row>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT f.check_id, f.severity, f.status, f.summary, f.fingerprint
             FROM {which} w CROSS JOIN findings f ON f.check_id = w.check_id AND f.run_id = w.run_id
             WHERE f.status IN ('fail', 'warn') ORDER BY f.id"
        ))?;
        let rows = stmt.query_map([run_id], |r| {
            Ok(Row {
                check_id: r.get(0)?,
                severity: parse_enum(&r.get::<_, String>(1)?)?,
                status: parse_enum(&r.get::<_, String>(2)?)?,
                summary: r.get(3)?,
                fingerprint: r.get(4)?,
            })
        })?;
        rows.collect()
    }

    /// A read-only connection for queries from the IPC thread (no migration:
    /// the agent loop's connection did that).
    pub fn open_read(path: &Path) -> rusqlite::Result<Self> {
        let conn =
            Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        Ok(Self { conn })
    }

    fn point(row: &rusqlite::Row<'_>) -> rusqlite::Result<ScorePoint> {
        let at: String = row.get(1)?;
        Ok(ScorePoint {
            run_id: row.get(0)?,
            at: UtcTimestamp::parse_from_rfc3339(&at)
                .map_err(|e| rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(e)))?,
            kind: row.get(2)?,
            score: row.get::<_, i64>(3)?.clamp(0, 100) as u8,
            verdict: parse_enum(&row.get::<_, String>(4)?)?,
            failed: row.get::<_, i64>(5)? as usize,
            warnings: row.get::<_, i64>(6)? as usize,
            passed: row.get::<_, i64>(7)? as usize,
            unknown: row.get::<_, i64>(8)? as usize,
            domains: Default::default(),
        })
    }

    const POINT_COLUMNS: &'static str = "id, started_at, kind, score, verdict, failed, warnings, passed, unknown";

    fn run_point(&self, run_id: i64) -> rusqlite::Result<Option<ScorePoint>> {
        let mut stmt = self.conn.prepare(&format!("SELECT {} FROM runs WHERE id = ?1", Self::POINT_COLUMNS))?;
        let mut rows = stmt.query_map([run_id], Self::point)?;
        rows.next().transpose()
    }

    /// Every scan of the last `days`, oldest first, with each domain's score
    /// at that scan: the latest findings of every check up to that run,
    /// scored with today's acceptances. At most `max_points`: older scans are
    /// thinned to the last one per time slot; the newest is always kept.
    pub fn score_history(
        &self,
        days: u32,
        now: UtcTimestamp,
        acceptances: &[Acceptance],
        max_points: usize,
    ) -> rusqlite::Result<Vec<ScorePoint>> {
        let since = ts(now - Duration::days(days.into()));
        let mut stmt = self.conn.prepare(&format!("SELECT {} FROM runs WHERE started_at >= ?1 ORDER BY id", Self::POINT_COLUMNS))?;
        let mut points: Vec<ScorePoint> = stmt.query_map([&since], Self::point)?.collect::<rusqlite::Result<_>>()?;
        if points.len() > max_points && max_points > 1 {
            let first = points[0].at;
            let span = (now - first).num_seconds().max(1) as f64;
            let slot = |t: UtcTimestamp| (((t - first).num_seconds() as f64 / span) * (max_points - 1) as f64) as usize;
            let mut kept: Vec<ScorePoint> = Vec::with_capacity(max_points);
            for p in points {
                if kept.last().is_some_and(|k| slot(k.at) == slot(p.at)) {
                    kept.pop();
                }
                kept.push(p);
            }
            points = kept;
        }
        let Some(last_id) = points.last().map(|p| p.run_id) else { return Ok(points) };

        // Replay the findings in run order; at each kept run, score per domain.
        let mut stmt = self.conn.prepare(
            "SELECT run_id, check_id, domain, severity, status, summary, evidence FROM findings WHERE run_id <= ?1 ORDER BY run_id, id",
        )?;
        let mut rows = stmt.query([last_id])?;
        let mut latest: std::collections::HashMap<String, (i64, Vec<Finding>)> = std::collections::HashMap::new();
        let mut next = 0;
        let mut pending: Option<(i64, Finding)> = None;
        loop {
            let row = match pending.take() {
                Some(r) => Some(r),
                None => match rows.next()? {
                    Some(r) => Some((r.get::<_, i64>(0)?, stored_finding(r)?)),
                    None => None,
                },
            };
            // Before applying a row of a later run, score every point up to it.
            while next < points.len() && row.as_ref().is_none_or(|(run, _)| *run > points[next].run_id) {
                points[next].domains = domain_scores(latest.values().flat_map(|(_, f)| f.iter()), acceptances);
                next += 1;
            }
            let Some((run, f)) = row else { break };
            let entry = latest.entry(f.check_id.clone()).or_insert_with(|| (run, Vec::new()));
            if entry.0 != run {
                *entry = (run, Vec::new());
            }
            entry.1.push(f);
        }
        Ok(points)
    }

    /// The latest findings of every check as they stood after run `run_id`, each with its item.
    fn state_at(&self, run_id: i64) -> rusqlite::Result<Vec<(String, Finding)>> {
        let mut stmt = self.conn.prepare(
            "SELECT f.run_id, f.check_id, f.domain, f.severity, f.status, f.summary, f.evidence, f.fingerprint FROM findings f
             JOIN (SELECT check_id, MAX(run_id) AS r FROM findings WHERE run_id <= ?1 GROUP BY check_id) l
               ON f.check_id = l.check_id AND f.run_id = l.r
             ORDER BY f.check_id, f.id",
        )?;
        let rows = stmt.query_map([run_id], |r| {
            let fingerprint: String = r.get(7)?;
            let item = item_of(&fingerprint).split('\u{1f}').next().unwrap_or_default().to_owned();
            Ok((item, stored_finding(r)?))
        })?;
        rows.collect()
    }

    /// What changed between two runs (in either order of ids).
    pub fn scan_diff(&self, from: i64, to: i64) -> rusqlite::Result<Option<ScanDiff>> {
        let (Some(a), Some(b)) = (self.run_point(from)?, self.run_point(to)?) else { return Ok(None) };
        let (before, after) = (self.state_at(from)?, self.state_at(to)?);
        Ok(Some(diff_states(a, b, &before, &after)))
    }

    /// Verdict of the most recent run, if any (survives agent restarts).
    pub fn last_verdict(&self) -> rusqlite::Result<Option<Verdict>> {
        let mut stmt = self.conn.prepare("SELECT verdict FROM runs ORDER BY id DESC LIMIT 1")?;
        let mut rows = stmt.query([])?;
        match rows.next()? {
            Some(row) => parse_enum(&row.get::<_, String>(0)?).map(Some),
            None => Ok(None),
        }
    }

    /// Deletes runs (and their findings) older than `keep`.
    pub fn prune(&self, keep: Duration) -> rusqlite::Result<usize> {
        self.conn.execute("DELETE FROM runs WHERE started_at < ?1", [ts(UtcTimestamp::now() - keep)])
    }

    /// Stored scan runs.
    #[cfg(test)]
    pub fn run_count(&self) -> rusqlite::Result<i64> {
        self.conn.query_row("SELECT count(*) FROM runs", [], |r| r.get(0))
    }

    /// Keeps the database under `max_bytes` (see [`crate::db::shrink`]) and
    /// gives freed pages back to the file system.
    pub fn enforce_ceiling(&self, max_bytes: u64) -> rusqlite::Result<crate::db::Shrunk> {
        let shrunk = crate::db::shrink(&self.conn, max_bytes)?;
        if shrunk.runs > 0 || shrunk.events > 0 {
            tracing::warn!(
                runs = shrunk.runs,
                events = shrunk.events,
                max_mb = max_bytes / (1024 * 1024),
                "khandaq.db reached its size limit; deleted the oldest history"
            );
        }
        crate::db::reclaim(&self.conn)?;
        Ok(shrunk)
    }
}

fn stored_finding(row: &rusqlite::Row<'_>) -> rusqlite::Result<Finding> {
    let mut f = Finding::new(
        row.get::<_, String>(1)?,
        parse_enum(&row.get::<_, String>(2)?)?,
        parse_enum(&row.get::<_, String>(3)?)?,
        parse_enum(&row.get::<_, String>(4)?)?,
        row.get::<_, String>(5)?,
    );
    if let Ok(ev) = serde_json::from_str(&row.get::<_, String>(6)?) {
        f.evidence = ev;
    }
    Ok(f)
}

fn domain_scores<'a>(findings: impl Iterator<Item = &'a Finding>, acceptances: &[Acceptance]) -> std::collections::BTreeMap<String, u8> {
    let mut by: std::collections::BTreeMap<String, Vec<&Finding>> = std::collections::BTreeMap::new();
    for f in findings {
        by.entry(enum_str(&f.domain)).or_default().push(f);
    }
    by.into_iter().map(|(d, fs)| (d, khandaq_core::score::compute_accepting(fs, acceptances).value)).collect()
}

/// `before` and `after` as [`History::state_at`] gives them; a problem is
/// recognised by its check and item.
fn diff_states(from: ScorePoint, to: ScorePoint, before: &[(String, Finding)], after: &[(String, Finding)]) -> ScanDiff {
    use std::collections::BTreeMap;
    let problems = |fs: &[(String, Finding)]| -> BTreeMap<(String, String), Finding> {
        let bad = fs.iter().filter(|(_, f)| matches!(f.status, Status::Fail | Status::Warn));
        bad.map(|(item, f)| ((f.check_id.clone(), item.clone()), f.clone())).collect()
    };
    let item = |f: &Finding, before: Option<Status>, after: Option<Status>| DiffItem {
        check_id: f.check_id.clone(),
        domain: f.domain,
        severity: f.severity,
        before,
        after,
        summary: f.summary.clone(),
        summary_key: f.summary_key.clone(),
    };
    let (b, a) = (problems(before), problems(after));
    let mut out = ScanDiff { from, to, appeared: Vec::new(), resolved: Vec::new(), changed: Vec::new() };
    for (k, f) in &a {
        match b.get(k) {
            None => out.appeared.push(item(f, None, Some(f.status))),
            Some(old) if old.status != f.status => out.changed.push(item(f, Some(old.status), Some(f.status))),
            Some(_) => {}
        }
    }
    for (k, f) in &b {
        if !a.contains_key(k) {
            let now = after.iter().find(|(_, x)| x.check_id == f.check_id).map(|(_, x)| x.status);
            out.resolved.push(item(f, Some(f.status), now.filter(|s| !matches!(s, Status::Fail | Status::Warn))));
        }
    }
    let worst = |x: &DiffItem| std::cmp::Reverse(x.severity);
    out.appeared.sort_by_key(worst);
    out.resolved.sort_by_key(worst);
    out.changed.sort_by_key(worst);
    out
}

fn ts(t: UtcTimestamp) -> String {
    t.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// The serde name of a unit enum variant, e.g. `Status::Fail` -> `"fail"`.
fn enum_str<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(s)) => s,
        other => format!("{other:?}"),
    }
}

fn parse_enum<T: serde::de::DeserializeOwned>(s: &str) -> rusqlite::Result<T> {
    serde_json::from_value(serde_json::Value::String(s.to_owned()))
        .map_err(|e| rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::{Domain, score};

    fn run(id: &str, findings: &[(Status, &str)]) -> CheckRun {
        CheckRun {
            check_id: id.into(),
            title: id.into(),
            duration_ms: 1,
            findings: findings.iter().map(|(st, s)| Finding::new(id, Domain::Os, Severity::High, *st, *s)).collect(),
        }
    }

    fn report(runs: &[CheckRun]) -> Report {
        Report {
            started_at: UtcTimestamp::now(),
            duration_ms: 1,
            elevated: false,
            platform: khandaq_core::PlatformInfo::detect(),
            runs: runs.to_vec(),
            score: score::compute(runs.iter().flat_map(|r| r.findings.iter())),
        }
    }

    fn summaries(p: &[NewProblem]) -> Vec<&str> {
        p.iter().map(|p| p.summary.as_str()).collect()
    }

    #[test]
    fn new_problems_compare_with_previous_run_of_same_check() {
        let mut h = History::in_memory().unwrap();
        let first = vec![run("a", &[(Status::Fail, "port 3389 open")]), run("b", &[(Status::Pass, "ok")])];
        let r1 = h.record(RunKind::Startup, &report(&first), &first).unwrap();
        assert_eq!(summaries(&h.new_problems(r1).unwrap()), ["port 3389 open"]);

        // Same problem again plus a new one from the same check: only the new one.
        let second = vec![run("a", &[(Status::Fail, "port 3389 open"), (Status::Fail, "port 445 open")])];
        let r2 = h.record(RunKind::Scheduled, &report(&second), &second).unwrap();
        assert_eq!(summaries(&h.new_problems(r2).unwrap()), ["port 445 open"]);

        // A partial tick of another check does not reset check "a"'s baseline.
        let third = vec![run("b", &[(Status::Warn, "meh")])];
        let r3 = h.record(RunKind::Scheduled, &report(&third), &third).unwrap();
        assert_eq!(summaries(&h.new_problems(r3).unwrap()), ["meh"]);
        let fourth = vec![run("a", &[(Status::Fail, "port 445 open")])];
        let r4 = h.record(RunKind::Manual, &report(&fourth), &fourth).unwrap();
        assert!(h.new_problems(r4).unwrap().is_empty());

        // Warn escalating to Fail counts as new.
        let fifth = vec![run("b", &[(Status::Fail, "meh")])];
        let r5 = h.record(RunKind::Scheduled, &report(&fifth), &fifth).unwrap();
        let p = h.new_problems(r5).unwrap();
        assert_eq!((p[0].status, p[0].severity), (Status::Fail, Severity::High));

        // Back to a warning is better, not new; and a run that could not look is no gap.
        for (status, text) in [(Status::Warn, "meh"), (Status::Error, "timed out"), (Status::Warn, "meh")] {
            let runs = vec![run("b", &[(status, text)])];
            let r = h.record(RunKind::Scheduled, &report(&runs), &runs).unwrap();
            assert!(h.new_problems(r).unwrap().is_empty(), "{text}");
        }
    }

    #[test]
    fn another_number_or_wording_is_not_a_new_problem() {
        let mut h = History::in_memory().unwrap();
        let disk = |text: &str, drive: &str, free: &str| {
            let mut r = run("os.storage.free_space", &[(Status::Warn, text)]);
            r.findings[0] = r.findings[0].clone().key("sum.os.storage.free_space.low", &[("drive", drive), ("free", free)]);
            r
        };
        let mut new = |r: CheckRun| {
            let runs = vec![r];
            let id = h.record(RunKind::Scheduled, &report(&runs), &runs).unwrap();
            summaries(&h.new_problems(id).unwrap()).len()
        };
        // An older version stored the text only.
        assert_eq!(new(run("os.storage.free_space", &[(Status::Warn, "Only 98.4 GB free on C:")])), 1);
        assert_eq!(new(disk("Only 101.2 GB free on C:", "C:", "101.2 GB")), 0, "the first scan after the update");
        assert_eq!(new(disk("Only 33 GB free on C:", "C:", "33 GB")), 0);
        assert_eq!(new(disk("Little room on C: (31 GB)", "C:", "31 GB")), 0, "worded another way");
        assert_eq!(new(disk("Only 31 GB free on D:", "D:", "31 GB")), 1, "another drive");
        let port = |p: &str| {
            let mut r = run("net.ports", &[(Status::Warn, &format!("port {p} is open"))]);
            r.findings[0] = r.findings[0].clone().key("sum.net.ports", &[("port", p)]);
            r
        };
        assert_eq!(new(run("net.ports", &[(Status::Warn, "port 3389 is open")])), 1);
        assert_eq!(new(port("3389")), 0);
        assert_eq!(new(port("5900")), 1, "another port is another problem");
    }

    #[test]
    fn last_verdict_is_the_newest_run() {
        let mut h = History::in_memory().unwrap();
        assert_eq!(h.last_verdict().unwrap(), None);
        let bad = vec![run("a", &[(Status::Fail, "x"), (Status::Fail, "y")])];
        h.record(RunKind::Startup, &report(&bad), &bad).unwrap();
        let good = vec![run("a", &[(Status::Pass, "x")])];
        h.record(RunKind::Scheduled, &report(&good), &good).unwrap();
        assert_eq!(h.last_verdict().unwrap(), Some(Verdict::Safe));
    }

    fn run_in(id: &str, domain: Domain, findings: &[(Status, &str)]) -> CheckRun {
        let mut r = run(id, findings);
        for f in &mut r.findings {
            f.domain = domain;
        }
        r
    }

    #[test]
    fn score_history_has_per_domain_scores_at_each_scan() {
        let mut h = History::in_memory().unwrap();
        let t0 = UtcTimestamp::now() - Duration::days(3);
        let mut at = |runs: &[CheckRun], when: UtcTimestamp| {
            let mut r = report(runs);
            r.started_at = when;
            h.record(RunKind::Scheduled, &r, runs).unwrap()
        };
        // Scan 1: os fails, network fine. Scan 2: only network runs and fails.
        // Scan 3: os is fixed.
        let r1 = at(&[run_in("os.a", Domain::Os, &[(Status::Fail, "bad")]), run_in("net.a", Domain::Network, &[(Status::Pass, "ok")])], t0);
        let r2 = at(&[run_in("net.a", Domain::Network, &[(Status::Fail, "open port")])], t0 + Duration::hours(1));
        let r3 = at(&[run_in("os.a", Domain::Os, &[(Status::Pass, "good")])], t0 + Duration::hours(2));
        let old = {
            let runs = [run_in("os.a", Domain::Os, &[(Status::Pass, "x")])];
            let mut r = report(&runs);
            r.started_at = UtcTimestamp::now() - Duration::days(200);
            h.record(RunKind::Scheduled, &r, &runs).unwrap()
        };
        let pts = h.score_history(90, UtcTimestamp::now(), &[], 400).unwrap();
        assert_eq!(pts.iter().map(|p| p.run_id).collect::<Vec<_>>(), [r1, r2, r3], "older than 90 days left out: {old}");
        assert_eq!(pts[0].domains["os"], 85);
        assert_eq!(pts[0].domains["network"], 100);
        assert_eq!(pts[1].domains["os"], 85, "os carried forward from scan 1");
        assert_eq!(pts[1].domains["network"], 85);
        assert_eq!((pts[2].domains["os"], pts[2].domains["network"]), (100, 85));

        // Thinning keeps the newest point.
        let thin = h.score_history(90, UtcTimestamp::now(), &[], 2).unwrap();
        assert_eq!(thin.last().unwrap().run_id, r3);
        assert!(thin.len() <= 2);

        // Drift between scan 1 and scan 3.
        let d = h.scan_diff(r1, r3).unwrap().unwrap();
        assert_eq!(d.appeared.iter().map(|i| i.summary.as_str()).collect::<Vec<_>>(), ["open port"]);
        assert_eq!(d.resolved.len(), 1);
        assert_eq!((d.resolved[0].check_id.as_str(), d.resolved[0].after), ("os.a", Some(Status::Pass)));
        assert!(h.scan_diff(r1, 9999).unwrap().is_none());
    }

    #[test]
    fn diff_reports_status_changes_of_the_same_item() {
        let mut h = History::in_memory().unwrap();
        let w = vec![run("a", &[(Status::Warn, "meh")])];
        let f = vec![run("a", &[(Status::Fail, "meh")])];
        let r1 = h.record(RunKind::Startup, &report(&w), &w).unwrap();
        let r2 = h.record(RunKind::Scheduled, &report(&f), &f).unwrap();
        let d = h.scan_diff(r1, r2).unwrap().unwrap();
        assert!(d.appeared.is_empty() && d.resolved.is_empty());
        assert_eq!((d.changed[0].before, d.changed[0].after), (Some(Status::Warn), Some(Status::Fail)));
    }

    #[test]
    fn prune_drops_old_runs_and_their_findings() {
        let mut h = History::in_memory().unwrap();
        let runs = vec![run("a", &[(Status::Fail, "x")])];
        let mut old = report(&runs);
        old.started_at = UtcTimestamp::now() - Duration::days(100);
        h.record(RunKind::Startup, &old, &runs).unwrap();
        h.record(RunKind::Scheduled, &report(&runs), &runs).unwrap();

        assert_eq!(h.prune(Duration::days(90)).unwrap(), 1);
        let findings: i64 = h.conn.query_row("SELECT COUNT(*) FROM findings", [], |r| r.get(0)).unwrap();
        assert_eq!(findings, 1);
    }
}
