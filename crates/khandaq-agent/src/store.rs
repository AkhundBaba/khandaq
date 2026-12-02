//! Agent records that IPC threads read and write, in `khandaq.db` next to the
//! scan history (`history.rs` owns `runs` and `findings`; this owns the rest):
//!
//! - `events`: monitor events. Pruned to `[retention] event_days` (30) and the
//!   newest `event_rows` (10,000).
//! - `audit_log`: one row per action run, inserted when it starts and
//!   completed when it ends. Kept for ever unless `[retention] audit_days` is set.
//! - `acceptances`: accepted findings (◆), one per (check, subject).
//! - `baselines`: per check, the last state in which it passed (drift).
//!
//! The schema and its migrations are in `db.rs`.

use std::collections::HashMap;
use std::path::Path;

use khandaq_core::expert::drift::Baseline;
use khandaq_core::ipc::Acceptance;
use khandaq_core::{ActionOutcome, ActionPlan, Finding, ItemOutcome, OutcomeStatus};
use khandaq_time::{SecondsFormat, UtcTimestamp};
use rusqlite::{Connection, params};

use crate::audit::{self, AuditKey, HeadFile, Verification};

/// Called with every newly signed checkpoint (writes `state/audit-head.json`).
pub type HeadWriter = Box<dyn Fn(&HeadFile) + Send>;

pub struct Store {
    conn: Connection,
    signer: Option<(std::sync::Arc<AuditKey>, Option<HeadWriter>)>,
}

impl Store {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        Self::init(Connection::open(path)?)
    }

    pub fn in_memory() -> rusqlite::Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(mut conn: Connection) -> rusqlite::Result<Self> {
        crate::db::prepare(&mut conn)?;
        let imported = audit::import_legacy(&conn, None)?;
        if imported > 0 {
            tracing::info!(rows = imported, "audit log rows from before the hash chain were chained as found");
        }
        Ok(Self { conn, signer: None })
    }

    // ---- audit chain ----

    /// From now on checkpoints are signed with `key`, and each one is
    /// handed to `head`. Signs the current head straight away.
    pub fn set_audit_signer(&mut self, key: std::sync::Arc<AuditKey>, head: Option<HeadWriter>) -> rusqlite::Result<()> {
        self.signer = Some((key, head));
        self.audit_checkpoint().map(drop)
    }

    fn key(&self) -> Option<&AuditKey> {
        self.signer.as_ref().map(|(k, _)| k.as_ref())
    }

    fn published(&self, c: Option<audit::Checkpoint>) {
        if let (Some(c), Some((_, Some(head)))) = (c, &self.signer) {
            head(&HeadFile::from(&c));
        }
    }

    /// Appends one record to the chain.
    pub fn record(&self, kind: &str, actor: &str, subject: &str, body: &serde_json::Value) -> rusqlite::Result<()> {
        let (_, signed) = audit::append(&self.conn, self.key(), kind, actor, subject, &body.to_string(), UtcTimestamp::now())?;
        self.published(signed);
        Ok(())
    }

    /// Signs the head now (start, stop, before pruning).
    pub fn audit_checkpoint(&self) -> rusqlite::Result<Option<audit::Checkpoint>> {
        let Some(key) = self.key() else { return Ok(None) };
        let c = audit::checkpoint_head(&self.conn, key)?;
        self.published(c.clone());
        Ok(c)
    }

    /// Verifies the chain against `public_key` (the key file's, not the
    /// database's; defaults to the signer's) and the head file.
    pub fn audit_verify(&self, public_key: Option<&[u8]>, head: Option<&HeadFile>) -> rusqlite::Result<Verification> {
        let own = self.key().map(|k| k.public_key());
        audit::verify(&self.conn, public_key.or(own.as_deref()), head)
    }

    /// The newest chain row of one of `kinds`.
    pub fn audit_last(&self, kinds: &[&str]) -> rusqlite::Result<Option<audit::Entry>> {
        Ok(audit::entries(&self.conn)?.into_iter().rev().find(|e| kinds.contains(&e.kind.as_str())))
    }

    // ---- events ----

    pub fn insert_event(&self, event: &Finding) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO events (observed_at, monitor_id, severity, status, summary, finding) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                ts(event.observed_at),
                event.check_id,
                enum_str(&event.severity),
                enum_str(&event.status),
                event.summary,
                serde_json::to_string(event).unwrap_or_default(),
            ],
        )?;
        Ok(())
    }

    /// Newest first.
    pub fn recent_events(&self, limit: u32) -> rusqlite::Result<Vec<Finding>> {
        let mut stmt = self.conn.prepare("SELECT finding FROM events ORDER BY id DESC LIMIT ?1")?;
        let rows = stmt.query_map([limit], |r| r.get::<_, String>(0))?;
        Ok(rows.filter_map(|r| r.ok()).filter_map(|json| serde_json::from_str(&json).ok()).collect())
    }

    /// Keeps events younger than `max_age_days` and at most `max_rows` of them.
    pub fn prune_events(&self, now: UtcTimestamp, max_age_days: i64, max_rows: i64) -> rusqlite::Result<usize> {
        let old = self.conn.execute("DELETE FROM events WHERE observed_at < ?1", [ts(now - khandaq_time::Duration::days(max_age_days))])?;
        let excess =
            self.conn.execute("DELETE FROM events WHERE id <= (SELECT id FROM events ORDER BY id DESC LIMIT 1 OFFSET ?1)", [max_rows])?;
        Ok(old + excess)
    }

    // ---- audit log ----

    /// Records that a run started, before anything changes, so a crash
    /// mid-run still leaves a trace.
    /// `planner` (who asked for the plan, when known) goes into the chain record.
    pub fn audit_started(
        &self,
        run_id: &str,
        plan: &ActionPlan,
        approved_by: &str,
        planner: Option<&khandaq_core::ipc::Planner>,
        started_at: UtcTimestamp,
    ) -> rusqlite::Result<()> {
        let plan_json = serde_json::to_string(plan).unwrap_or_default();
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO audit_log (run_id, action_id, approved_by, plan, state, started_at) VALUES (?1, ?2, ?3, ?4, 'running', ?5)",
            params![run_id, plan.action_id, approved_by, plan_json, ts(started_at)],
        )?;
        let body = audit::started_body(&plan.action_id, approved_by, planner, &plan_json);
        let (_, signed) = audit::append(&tx, self.key(), audit::kind::ACTION_STARTED, approved_by, run_id, &body, UtcTimestamp::now())?;
        tx.commit()?;
        self.published(signed);
        Ok(())
    }

    pub fn audit_finished(&self, run_id: &str, outcome: &ActionOutcome) -> rusqlite::Result<()> {
        let outcome_json = serde_json::to_string(outcome).unwrap_or_default();
        let tx = self.conn.unchecked_transaction()?;
        let n = tx.execute(
            "UPDATE audit_log SET state = 'finished', status = ?2, finished_at = ?3, outcome = ?4 WHERE run_id = ?1",
            params![run_id, enum_str(&outcome.status), ts(outcome.finished_at), outcome_json],
        )?;
        let mut signed = None;
        if n > 0 {
            let body = audit::finished_body(&outcome_json);
            signed =
                audit::append(&tx, self.key(), audit::kind::ACTION_FINISHED, &outcome.approved_by, run_id, &body, UtcTimestamp::now())?.1;
        }
        tx.commit()?;
        self.published(signed);
        Ok(())
    }

    /// Runs the agent never finished (it stopped or crashed mid-run) are
    /// closed as failed, so the log does not claim they are still running.
    pub fn audit_close_interrupted(&self, now: UtcTimestamp) -> rusqlite::Result<usize> {
        let mut stmt = self.conn.prepare("SELECT run_id, action_id, approved_by, started_at FROM audit_log WHERE state = 'running'")?;
        let open: Vec<(String, String, String, String)> =
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect::<Result<_, _>>()?;
        for (run_id, action_id, approved_by, started_at) in &open {
            let outcome = ActionOutcome {
                action_id: action_id.clone(),
                status: OutcomeStatus::Failed,
                started_at: UtcTimestamp::parse_from_rfc3339(started_at).unwrap_or(now),
                finished_at: now,
                items: vec![ItemOutcome {
                    name: "Run".into(),
                    succeeded: false,
                    detail: Some("The agent stopped before the action finished; check the machine's state".into()),
                }],
                reboot_required: false,
                approved_by: approved_by.clone(),
            };
            self.audit_finished(run_id, &outcome)?;
        }
        Ok(open.len())
    }

    /// Finished runs, newest first.
    pub fn audit_log(&self, limit: u32) -> rusqlite::Result<Vec<ActionOutcome>> {
        let mut stmt = self.conn.prepare("SELECT outcome FROM audit_log WHERE outcome IS NOT NULL ORDER BY id DESC LIMIT ?1")?;
        let rows = stmt.query_map([limit], |r| r.get::<_, String>(0))?;
        Ok(rows.filter_map(|r| r.ok()).filter_map(|json| serde_json::from_str(&json).ok()).collect())
    }

    /// Deletes finished runs that started more than `keep_days` ago
    /// (`[retention] audit_days`; 0, the default, keeps them all). Running
    /// rows are never deleted. See the hardening note on [`crate::db::shrink`].
    ///
    /// The chain prefix that vouches for the deleted rows goes with them; a
    /// signed checkpoint at the cut stays as the anchor (`audit::prune`).
    /// Nothing is pruned while the chain does not verify, nor without the
    /// signing key.
    pub fn prune_audit(&self, now: UtcTimestamp, keep_days: u32) -> rusqlite::Result<usize> {
        if keep_days == 0 {
            return Ok(0);
        }
        let Some(key) = self.key() else {
            tracing::warn!("audit retention skipped: no signing key");
            return Ok(0);
        };
        let tx = self.conn.unchecked_transaction()?;
        let result = audit::prune(&tx, key, now - khandaq_time::Duration::days(keep_days.into()))?;
        tx.commit()?;
        match result {
            Ok(n) => {
                self.audit_checkpoint()?;
                Ok(n)
            }
            Err(why) => {
                tracing::error!("{why}");
                Ok(0)
            }
        }
    }

    // ---- acceptances ----

    /// Adds or replaces the acceptance for (check, subject).
    pub fn accept(&self, a: &Acceptance) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO acceptances (check_id, subject, by, at, note, review_on) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![a.check_id, a.subject.as_deref().unwrap_or(""), a.by, ts(a.at), a.note, a.review_on.map(|d| d.to_string()),],
        )?;
        Ok(())
    }

    pub fn unaccept(&self, check_id: &str, subject: Option<&str>) -> rusqlite::Result<bool> {
        let n =
            self.conn.execute("DELETE FROM acceptances WHERE check_id = ?1 AND subject = ?2", params![check_id, subject.unwrap_or("")])?;
        Ok(n > 0)
    }

    pub fn acceptances(&self) -> rusqlite::Result<Vec<Acceptance>> {
        let mut stmt =
            self.conn.prepare("SELECT check_id, subject, by, at, note, review_on FROM acceptances ORDER BY check_id, subject")?;
        let rows = stmt.query_map([], |r| {
            let subject: String = r.get(1)?;
            let at: String = r.get(3)?;
            let review_on: Option<String> = r.get(5)?;
            Ok(Acceptance {
                check_id: r.get(0)?,
                subject: (!subject.is_empty()).then_some(subject),
                by: r.get(2)?,
                at: UtcTimestamp::parse_from_rfc3339(&at).unwrap_or_default(),
                note: r.get(4)?,
                review_on: review_on.and_then(|d| d.parse().ok()),
            })
        })?;
        rows.collect()
    }

    // ---- drift baselines ----

    pub fn baselines(&self) -> rusqlite::Result<HashMap<String, Baseline>> {
        let mut stmt = self.conn.prepare("SELECT baseline FROM baselines")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        Ok(rows
            .filter_map(|r| r.ok())
            .filter_map(|json| serde_json::from_str::<Baseline>(&json).ok())
            .map(|b| (b.check_id.clone(), b))
            .collect())
    }

    pub fn set_baseline(&self, b: &Baseline) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT INTO baselines (check_id, baseline) VALUES (?1, ?2)
             ON CONFLICT(check_id) DO UPDATE SET baseline = excluded.baseline",
            params![b.check_id, serde_json::to_string(b).unwrap_or_default()],
        )?;
        Ok(())
    }

    #[cfg(test)]
    pub fn audit_state(&self, run_id: &str) -> rusqlite::Result<Option<(String, Option<String>)>> {
        use rusqlite::OptionalExtension;
        self.conn.query_row("SELECT state, status FROM audit_log WHERE run_id = ?1", [run_id], |r| Ok((r.get(0)?, r.get(1)?))).optional()
    }

    #[cfg(test)]
    pub fn event_count(&self) -> i64 {
        self.conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0)).unwrap()
    }
}

fn ts(t: UtcTimestamp) -> String {
    t.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn enum_str<T: serde::Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(s)) => s,
        other => format!("{other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::{Domain, Severity, Status};
    use std::collections::BTreeMap;

    fn event(summary: &str, at: UtcTimestamp) -> Finding {
        let mut f = Finding::new("t.monitor", Domain::Software, Severity::Low, Status::Warn, summary);
        f.observed_at = at;
        f
    }

    #[test]
    fn events_are_pruned_by_age_and_count() {
        let s = Store::in_memory().unwrap();
        let now = UtcTimestamp::now();
        s.insert_event(&event("old", now - khandaq_time::Duration::days(31))).unwrap();
        for i in 0..5 {
            s.insert_event(&event(&format!("e{i}"), now)).unwrap();
        }
        assert_eq!(s.prune_events(now, 30, 3).unwrap(), 3);
        let left: Vec<_> = s.recent_events(10).unwrap().into_iter().map(|e| e.summary).collect();
        assert_eq!(left, ["e4", "e3", "e2"]);
    }

    #[test]
    fn audit_rows_track_runs_and_close_interrupted_ones() {
        let s = Store::in_memory().unwrap();
        let plan = ActionPlan {
            action_id: "t.act".into(),
            args: BTreeMap::new(),
            summary: "x".into(),
            items: vec![],
            reboot_may_be_required: false,
            warnings: vec![],
            planned_at: UtcTimestamp::now(),
        };
        s.audit_started("r1", &plan, "alice", None, UtcTimestamp::now()).unwrap();
        s.audit_started("r2", &plan, "bob", None, UtcTimestamp::now()).unwrap();
        assert!(s.audit_log(10).unwrap().is_empty());
        let outcome = ActionOutcome {
            action_id: "t.act".into(),
            status: OutcomeStatus::Succeeded,
            started_at: UtcTimestamp::now(),
            finished_at: UtcTimestamp::now(),
            items: vec![],
            reboot_required: false,
            approved_by: "alice".into(),
        };
        s.audit_finished("r1", &outcome).unwrap();
        assert_eq!(s.audit_close_interrupted(UtcTimestamp::now()).unwrap(), 1);
        let log = s.audit_log(10).unwrap();
        assert_eq!(log.len(), 2);
        assert_eq!((log[0].status, log[0].approved_by.as_str()), (OutcomeStatus::Failed, "bob"));
        assert_eq!(s.audit_state("r1").unwrap(), Some(("finished".into(), Some("succeeded".into()))));
    }

    #[test]
    fn acceptances_round_trip_and_replace() {
        let s = Store::in_memory().unwrap();
        let mut a = Acceptance {
            check_id: "sw.remote.installed".into(),
            subject: Some("TeamViewer".into()),
            by: "Amr".into(),
            at: UtcTimestamp::now(),
            note: Some("IT support".into()),
            review_on: "2027-01-31".parse().ok(),
        };
        s.accept(&a).unwrap();
        a.note = None;
        s.accept(&a).unwrap();
        s.accept(&Acceptance { subject: None, ..a.clone() }).unwrap();
        let all = s.acceptances().unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[1].note, None);
        assert_eq!(all[1].review_on, a.review_on);
        assert!(s.unaccept("sw.remote.installed", Some("TeamViewer")).unwrap());
        assert!(!s.unaccept("sw.remote.installed", Some("TeamViewer")).unwrap());
        assert_eq!(s.acceptances().unwrap()[0].subject, None);
    }
}
