//! `khandaq.db`: connection setup, the schema and its migrations.
//!
//! One file holds every agent table. `history.rs` owns `runs` and `findings`,
//! `store.rs` owns `events`, `audit_log`, `acceptances` and `baselines`, and
//! `profiles.rs` owns `profile_runs` and `reverify_after_restart`; each opens
//! its own connection through [`prepare`], which brings the file to
//! [`VERSION`] first.
//!
//! The schema version is SQLite's `PRAGMA user_version`. 1.0.0-rc.1 and
//! earlier never set it (0). Each [`MIGRATIONS`] step runs in one `BEGIN
//! IMMEDIATE` transaction together with the version bump, so a crash leaves
//! the file at the old version or the new one, never between. Steps are
//! append-only: never edit a released one, add the next instead.
//!
//! A file from a newer agent (a downgrade) is used as it is and never
//! migrated down; steps only ever add tables, columns and indexes, so the
//! older agent still finds what it knows.
//!
//! The file uses `auto_vacuum = INCREMENTAL` so pruning can give space back
//! ([`reclaim`]); files from before that switch are converted once with a
//! `VACUUM` when first opened.

use std::time::Duration;

use rusqlite::{Connection, OptionalExtension};

/// The schema this build writes.
pub const VERSION: i32 = 4;

/// `(version reached, what it does, SQL)`.
pub const MIGRATIONS: &[(i32, &str, &str)] = &[
    (1, "1.0.0-rc.1 schema", V1),
    (2, "fixes waiting for a restart", V2),
    (3, "audit log index for retention", V3),
    (4, "tamper-evident audit chain and plan planner", V4),
];

/// The 1.0.0-rc.1 tables, exactly as rc.1 created them (`IF NOT EXISTS`, so
/// an rc.1 file at version 0 passes through unchanged).
const V1: &str = "
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    observed_at TEXT    NOT NULL,
    monitor_id  TEXT    NOT NULL,
    severity    TEXT    NOT NULL,
    status      TEXT    NOT NULL,
    summary     TEXT    NOT NULL,
    finding     TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS events_observed_at ON events(observed_at);
CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id      TEXT    NOT NULL UNIQUE,
    action_id   TEXT    NOT NULL,
    approved_by TEXT    NOT NULL,
    plan        TEXT    NOT NULL,
    state       TEXT    NOT NULL,
    status      TEXT,
    started_at  TEXT    NOT NULL,
    finished_at TEXT,
    outcome     TEXT
);
CREATE TABLE IF NOT EXISTS acceptances (
    check_id    TEXT    NOT NULL,
    subject     TEXT    NOT NULL,
    by          TEXT    NOT NULL,
    at          TEXT    NOT NULL,
    note        TEXT,
    review_on   TEXT,
    PRIMARY KEY (check_id, subject)
);
CREATE TABLE IF NOT EXISTS baselines (
    check_id    TEXT    PRIMARY KEY,
    baseline    TEXT    NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at  TEXT    NOT NULL,
    duration_ms INTEGER NOT NULL,
    kind        TEXT    NOT NULL,
    checks_run  INTEGER NOT NULL,
    score       INTEGER NOT NULL,
    verdict     TEXT    NOT NULL,
    failed      INTEGER NOT NULL,
    warnings    INTEGER NOT NULL,
    passed      INTEGER NOT NULL,
    unknown     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS runs_started_at ON runs(started_at);
CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY,
    run_id      INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    check_id    TEXT    NOT NULL,
    fingerprint TEXT    NOT NULL,
    domain      TEXT    NOT NULL,
    severity    TEXT    NOT NULL,
    status      TEXT    NOT NULL,
    summary     TEXT    NOT NULL,
    remediation TEXT,
    evidence    TEXT    NOT NULL,
    observed_at TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS findings_run ON findings(run_id);
CREATE INDEX IF NOT EXISTS findings_check_run ON findings(check_id, run_id);
CREATE TABLE IF NOT EXISTS profile_runs (
    id             TEXT PRIMARY KEY,
    applied_at     TEXT NOT NULL,
    run            TEXT NOT NULL,
    rolled_back_at TEXT
);
";

const V2: &str = "
CREATE TABLE IF NOT EXISTS reverify_after_restart (
    check_id TEXT PRIMARY KEY,
    since    TEXT NOT NULL
);
";

const V3: &str = "
CREATE INDEX IF NOT EXISTS audit_log_started_at ON audit_log(started_at);
";

/// The hash chain (`audit.rs`). `audit_log` rows stay the queryable view;
/// the chain vouches for them.
const V4: &str = "
CREATE TABLE IF NOT EXISTS audit_chain (
    seq        INTEGER PRIMARY KEY,
    at         TEXT    NOT NULL,
    kind       TEXT    NOT NULL,
    actor      TEXT    NOT NULL,
    subject    TEXT    NOT NULL,
    body       TEXT    NOT NULL,
    prev_hash  TEXT    NOT NULL,
    hash       TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_chain_subject ON audit_chain(subject);
CREATE TABLE IF NOT EXISTS audit_checkpoints (
    seq        INTEGER PRIMARY KEY,
    hash       TEXT    NOT NULL,
    at         TEXT    NOT NULL,
    key_id     TEXT    NOT NULL,
    public_key TEXT    NOT NULL,
    signature  TEXT    NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_anchor (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    seq        INTEGER NOT NULL,
    hash       TEXT    NOT NULL
);
";

/// Sets up a fresh connection to `khandaq.db` (or an in-memory one) and
/// migrates it to [`VERSION`].
pub fn prepare(conn: &mut Connection) -> rusqlite::Result<()> {
    conn.busy_timeout(Duration::from_secs(5))?;
    use_incremental_vacuum(conn)?;
    // In-memory databases answer "memory"; that is fine.
    let _: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
    conn.pragma_update(None, "foreign_keys", true)?;
    migrate(conn)?;
    Ok(())
}

/// The file's schema version.
pub fn version(conn: &Connection) -> rusqlite::Result<i32> {
    conn.query_row("PRAGMA user_version", [], |r| r.get(0))
}

/// Runs the steps above the file's version. Returns the version it ends at.
pub fn migrate(conn: &mut Connection) -> rusqlite::Result<i32> {
    loop {
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        // Read under the write lock: another connection may have migrated meanwhile.
        let at = version(&tx)?;
        if at > VERSION {
            tracing::warn!(file = at, build = VERSION, "khandaq.db is from a newer agent; using it without migrating");
            return Ok(at);
        }
        let Some(&(to, what, sql)) = MIGRATIONS.iter().find(|(to, ..)| *to > at) else {
            return Ok(at);
        };
        tx.execute_batch(sql)?;
        tx.pragma_update(None, "user_version", to)?;
        tx.commit()?;
        if at > 0 || to > 1 {
            tracing::info!(from = at, to, "khandaq.db migrated: {what}");
        }
    }
}

/// Switches the file to incremental auto-vacuum. A file that already has
/// tables needs one `VACUUM` for that, which rewrites it (once).
fn use_incremental_vacuum(conn: &Connection) -> rusqlite::Result<()> {
    let mode: i64 = conn.query_row("PRAGMA auto_vacuum", [], |r| r.get(0))?;
    if mode == 2 {
        return Ok(());
    }
    conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
    let tables: i64 = conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get(0))?;
    if tables > 0 {
        let started = std::time::Instant::now();
        conn.execute_batch("VACUUM")?;
        tracing::info!(ms = started.elapsed().as_millis() as u64, "khandaq.db converted to incremental auto-vacuum");
    }
    Ok(())
}

/// Bytes the file holds in use (pages minus free pages).
pub fn used_bytes(conn: &Connection) -> rusqlite::Result<u64> {
    let pages: i64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
    let free: i64 = conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
    let size: i64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
    Ok(((pages - free).max(0) * size) as u64)
}

/// What [`shrink`] deleted.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Shrunk {
    pub runs: usize,
    pub events: usize,
}

/// Scan runs [`shrink`] always keeps, however small the ceiling.
pub const MIN_RUNS_KEPT: i64 = 10;

/// Deletes the oldest scan runs (with their findings), then the oldest
/// monitor events, a tenth at a time, until the file uses at most
/// `max_bytes`. Never touches the audit log, acceptances, baselines or
/// profile runs: those are records of decisions, pruned only by their own
/// retention setting (`[retention] audit_days`). Stops once only
/// [`MIN_RUNS_KEPT`] runs and no events are left.
///
/// Hardening note (W3): when the audit log becomes tamper-evident (hash
/// chain), its retention must delete whole chain prefixes and keep the hash
/// of the last deleted row as the new anchor, never single rows.
pub fn shrink(conn: &Connection, max_bytes: u64) -> rusqlite::Result<Shrunk> {
    let mut done = Shrunk::default();
    while used_bytes(conn)? > max_bytes {
        let runs: i64 = conn.query_row("SELECT count(*) FROM runs", [], |r| r.get(0))?;
        let events: i64 = conn.query_row("SELECT count(*) FROM events", [], |r| r.get(0))?;
        if runs > MIN_RUNS_KEPT {
            let n = ((runs - MIN_RUNS_KEPT) / 10).max(1);
            done.runs += conn.execute("DELETE FROM runs WHERE id IN (SELECT id FROM runs ORDER BY id LIMIT ?1)", [n])?;
        } else if events > 0 {
            let n = (events / 10).max(1);
            done.events += conn.execute("DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY id LIMIT ?1)", [n])?;
        } else {
            break;
        }
    }
    Ok(done)
}

/// Gives free pages back to the file system after pruning.
pub fn reclaim(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch("PRAGMA incremental_vacuum")?;
    // Fold the WAL back in so the -wal file does not keep the old size.
    let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(())).optional();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("khandaq-db-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("khandaq.db")
    }

    #[test]
    fn steps_are_in_order_and_end_at_version() {
        let versions: Vec<i32> = MIGRATIONS.iter().map(|m| m.0).collect();
        assert_eq!(versions, (1..=VERSION).collect::<Vec<_>>());
    }

    #[test]
    fn a_new_file_gets_every_table_and_incremental_vacuum() {
        let path = temp_db("new");
        let mut conn = Connection::open(&path).unwrap();
        prepare(&mut conn).unwrap();
        assert_eq!(version(&conn).unwrap(), VERSION);
        let mode: i64 = conn.query_row("PRAGMA auto_vacuum", [], |r| r.get(0)).unwrap();
        assert_eq!(mode, 2);
        for table in [
            "events",
            "audit_log",
            "acceptances",
            "baselines",
            "runs",
            "findings",
            "profile_runs",
            "reverify_after_restart",
            "audit_chain",
            "audit_checkpoints",
            "audit_anchor",
        ] {
            let n: i64 =
                conn.query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?1", [table], |r| r.get(0)).unwrap();
            assert_eq!(n, 1, "{table}");
        }
        // Opening again is a no-op.
        drop(conn);
        let mut again = Connection::open(&path).unwrap();
        prepare(&mut again).unwrap();
        assert_eq!(version(&again).unwrap(), VERSION);
        drop(again);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn shrink_deletes_oldest_runs_then_events_but_never_the_audit_log() {
        let mut conn = Connection::open_in_memory().unwrap();
        prepare(&mut conn).unwrap();
        let blob = "x".repeat(4000);
        for i in 0..200 {
            conn.execute(
                "INSERT INTO runs (started_at, duration_ms, kind, checks_run, score, verdict, failed, warnings, passed, unknown) VALUES (?1, 1, 'scheduled', 1, 90, 'safe', 0, 0, 1, 0)",
                [format!("2026-01-01T00:00:{:02}Z", i % 60)],
            )
            .unwrap();
            let run = conn.last_insert_rowid();
            conn.execute(
                "INSERT INTO findings (run_id, check_id, fingerprint, domain, severity, status, summary, evidence, observed_at) VALUES (?1, 'a', 'f', 'os', 'high', 'pass', ?2, '{}', 'now')",
                rusqlite::params![run, blob],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO events (observed_at, monitor_id, severity, status, summary, finding) VALUES ('now', 'm', 'low', 'warn', 's', ?1)",
                [&blob],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO audit_log (run_id, action_id, approved_by, plan, state, started_at) VALUES ('r1', 'a', 'me', ?1, 'finished', 'now')",
            [&blob],
        )
        .unwrap();
        let before = used_bytes(&conn).unwrap();
        let shrunk = shrink(&conn, before / 2).unwrap();
        assert!(used_bytes(&conn).unwrap() <= before / 2);
        assert!(shrunk.runs > 0);
        let orphans: i64 =
            conn.query_row("SELECT count(*) FROM findings WHERE run_id NOT IN (SELECT id FROM runs)", [], |r| r.get(0)).unwrap();
        assert_eq!(orphans, 0, "findings go with their run");
        let newest: i64 = conn.query_row("SELECT max(id) FROM runs", [], |r| r.get(0)).unwrap();
        assert_eq!(newest, 200, "the newest runs stay");

        // A ceiling nothing can meet: keeps MIN_RUNS_KEPT runs and the audit log.
        shrink(&conn, 1).unwrap();
        let runs: i64 = conn.query_row("SELECT count(*) FROM runs", [], |r| r.get(0)).unwrap();
        let events: i64 = conn.query_row("SELECT count(*) FROM events", [], |r| r.get(0)).unwrap();
        let audit: i64 = conn.query_row("SELECT count(*) FROM audit_log", [], |r| r.get(0)).unwrap();
        assert_eq!((runs, events, audit), (MIN_RUNS_KEPT, 0, 1));
        reclaim(&conn).unwrap();
    }

    #[test]
    fn a_newer_file_is_left_alone() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(V1).unwrap();
        conn.pragma_update(None, "user_version", VERSION + 5).unwrap();
        assert_eq!(migrate(&mut conn).unwrap(), VERSION + 5);
        assert_eq!(version(&conn).unwrap(), VERSION + 5);
    }

    /// `tests/fixtures/khandaq-1.0.0-rc.1.sql` is a khandaq.db as 1.0.0-rc.1
    /// left it (user_version 0, auto_vacuum off, rows in every table). The
    /// upgrade must keep every row readable through today's code.
    #[test]
    fn an_rc1_file_upgrades_without_losing_rows() {
        let path = temp_db("rc1");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(include_str!("../tests/fixtures/khandaq-1.0.0-rc.1.sql")).unwrap();
            assert_eq!(version(&conn).unwrap(), 0);
            let mode: i64 = conn.query_row("PRAGMA auto_vacuum", [], |r| r.get(0)).unwrap();
            assert_eq!(mode, 0);
        }

        // The agent opens the file the way it does at start.
        let store = crate::store::Store::open(&path).unwrap();
        let journal = crate::profiles::Journal::open(&path).unwrap();
        let history = crate::history::History::open(&path).unwrap();

        let events = store.recent_events(100).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].check_id, "net.listen.new");
        let audit = store.audit_log(100).unwrap();
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].approved_by, "DESKTOP\\amr");
        let accepted = store.acceptances().unwrap();
        assert_eq!(accepted.len(), 1);
        assert_eq!(accepted[0].subject.as_deref(), Some("TeamViewer"));
        assert_eq!(store.baselines().unwrap().len(), 1);
        assert_eq!(history.last_verdict().unwrap(), Some(khandaq_core::Verdict::AtRisk));
        assert_eq!(history.run_count().unwrap(), 2);
        assert_eq!(journal.runs(10).unwrap().len(), 1);
        // The table rc.1 did not have works.
        journal.add_reverify(&["os.vbs".into()], khandaq_time::UtcTimestamp::now()).unwrap();

        let conn = Connection::open(&path).unwrap();
        assert_eq!(version(&conn).unwrap(), VERSION);
        let mode: i64 = conn.query_row("PRAGMA auto_vacuum", [], |r| r.get(0)).unwrap();
        assert_eq!(mode, 2);
        let findings: i64 = conn.query_row("SELECT count(*) FROM findings", [], |r| r.get(0)).unwrap();
        assert_eq!(findings, 3);
        drop((store, journal, history, conn));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
