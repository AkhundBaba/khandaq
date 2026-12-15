//! SQLite storage: one file, WAL mode, every statement parameterised.
//!
//! Times are stored as Unix seconds (UTC). Only each machine's latest full
//! report is kept (`machines.report_json`); every upload also leaves a small
//! summary row in `reports` (score, verdict, the problems it listed), which is
//! what score history and "first seen"/"fixed" are computed from.

use std::path::Path;
use std::sync::{Arc, Mutex};

use khandaq_core::ipc::Acceptance;
use khandaq_core::{ActionOutcome, Finding, PlatformInfo, Report, Verdict};
use khandaq_fleet_proto::ai::AiInventory;
use khandaq_fleet_proto::{Command, CommandEnvelope};
use khandaq_time::UtcTimestamp;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};

use crate::model::ProblemRef;
use crate::util;

pub type DbResult<T> = Result<T, rusqlite::Error>;

/// Reports older than this are deleted (the machine's latest is always kept).
pub const REPORT_RETENTION_DAYS: i64 = 90;
/// Monitor events kept per machine.
pub const EVENTS_KEPT: usize = 200;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS admins (
    id            INTEGER PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    admin_id   INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    csrf       TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS enroll_tokens (
    id         INTEGER PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    label      TEXT NOT NULL,
    max_uses   INTEGER NOT NULL,
    uses       INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    created_by TEXT NOT NULL,
    revoked_at INTEGER
);
CREATE TABLE IF NOT EXISTS machines (
    id              TEXT PRIMARY KEY,
    hostname        TEXT NOT NULL,
    key_hash        TEXT NOT NULL UNIQUE,
    owner           TEXT,
    platform_json   TEXT NOT NULL,
    agent_version   TEXT NOT NULL,
    enroll_token_id INTEGER,
    enrolled_at     INTEGER NOT NULL,
    revoked_at      INTEGER,
    last_seen       INTEGER,
    verdict         TEXT,
    score           INTEGER,
    report_json     TEXT,
    acceptances_json TEXT NOT NULL DEFAULT '[]',
    events_json     TEXT NOT NULL DEFAULT '[]',
    stale_notified  INTEGER NOT NULL DEFAULT 0,
    last_notice_at  INTEGER,
    last_notice     TEXT,
    ai_json         TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS reports (
    id            INTEGER PRIMARY KEY,
    machine_id    TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
    received_at   INTEGER NOT NULL,
    started_at    INTEGER NOT NULL,
    score         INTEGER NOT NULL,
    verdict       TEXT NOT NULL,
    failed        INTEGER NOT NULL,
    warnings      INTEGER NOT NULL,
    passed        INTEGER NOT NULL,
    unknown       INTEGER NOT NULL,
    accepted      INTEGER NOT NULL,
    problems_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS reports_by_machine ON reports(machine_id, received_at);
CREATE TABLE IF NOT EXISTS first_seen (
    machine_id  TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
    problem_key TEXT NOT NULL,
    first_seen  INTEGER NOT NULL,
    PRIMARY KEY (machine_id, problem_key)
);
CREATE TABLE IF NOT EXISTS audit (
    id           INTEGER PRIMARY KEY,
    machine_id   TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
    action_id    TEXT NOT NULL,
    started_at   INTEGER NOT NULL,
    outcome_json TEXT NOT NULL,
    UNIQUE (machine_id, action_id, started_at)
);
CREATE TABLE IF NOT EXISTS commands (
    id           TEXT PRIMARY KEY,
    machine_id   TEXT NOT NULL REFERENCES machines(id) ON DELETE CASCADE,
    command_json TEXT NOT NULL,
    issued_by    TEXT NOT NULL,
    issued_at    INTEGER NOT NULL,
    delivered_at INTEGER,
    acked_at     INTEGER,
    ok           INTEGER,
    detail       TEXT
);
CREATE TABLE IF NOT EXISTS admin_log (
    id     INTEGER PRIMARY KEY,
    at     INTEGER NOT NULL,
    admin  TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL
);
"#;

/// Brings a database made by an older version up to date. Each step checks
/// before it changes anything, so it is safe to run on every start.
fn migrate(conn: &Connection) -> DbResult<()> {
    // 1. Per-admin console language (BCP 47 tag); NULL = follow the browser.
    if !has_column(conn, "admins", "lang")? {
        conn.execute_batch("ALTER TABLE admins ADD COLUMN lang TEXT")?;
    }
    // 2. The AI tool inventory of the latest report (names, versions, counts only).
    if !has_column(conn, "machines", "ai_json")? {
        conn.execute_batch("ALTER TABLE machines ADD COLUMN ai_json TEXT NOT NULL DEFAULT '{}'")?;
    }
    Ok(())
}

fn has_column(conn: &Connection, table: &str, column: &str) -> DbResult<bool> {
    let mut st = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let names = st.query_map([], |r| r.get::<_, String>(1))?;
    for n in names {
        if n? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Shared handle; statements run on the blocking pool via [`Db::call`].
#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
}

impl Db {
    pub fn open(path: &Path) -> DbResult<Self> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> DbResult<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> DbResult<Self> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(SCHEMA)?;
        migrate(&conn)?;
        Ok(Self { conn: Arc::new(Mutex::new(conn)) })
    }

    /// Runs `f` with the connection on tokio's blocking pool.
    pub async fn call<R, F>(&self, f: F) -> DbResult<R>
    where
        F: FnOnce(&mut Connection) -> DbResult<R> + Send + 'static,
        R: Send + 'static,
    {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = conn.lock().unwrap_or_else(|p| p.into_inner());
            f(&mut guard)
        })
        .await
        .expect("database task panicked")
    }

    /// Synchronous access, for the CLI and tests.
    pub fn with<R>(&self, f: impl FnOnce(&mut Connection) -> DbResult<R>) -> DbResult<R> {
        let mut guard = self.conn.lock().unwrap_or_else(|p| p.into_inner());
        f(&mut guard)
    }
}

pub fn ts(t: UtcTimestamp) -> i64 {
    t.timestamp()
}

pub fn from_ts(s: i64) -> UtcTimestamp {
    UtcTimestamp::from_timestamp(s, 0).unwrap_or_default()
}

fn json<T: Serialize>(v: &T) -> String {
    serde_json::to_string(v).expect("plain data serializes")
}

fn parse<T: for<'de> Deserialize<'de> + Default>(s: Option<String>) -> T {
    s.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

pub fn verdict_str(v: Verdict) -> &'static str {
    match v {
        Verdict::Safe => "safe",
        Verdict::AtRisk => "at_risk",
        Verdict::Critical => "critical",
        Verdict::Incomplete => "incomplete",
    }
}

pub fn parse_verdict(s: &str) -> Option<Verdict> {
    match s {
        "safe" => Some(Verdict::Safe),
        "at_risk" => Some(Verdict::AtRisk),
        "critical" => Some(Verdict::Critical),
        "incomplete" => Some(Verdict::Incomplete),
        _ => None,
    }
}

pub fn log_admin(conn: &Connection, admin: &str, action: &str, target: &str, now: UtcTimestamp) -> DbResult<()> {
    conn.execute("INSERT INTO admin_log (at, admin, action, target) VALUES (?1, ?2, ?3, ?4)", params![ts(now), admin, action, target])?;
    Ok(())
}

// ---------- admins and sessions ----------

pub fn create_admin(conn: &Connection, username: &str, password_hash: &str, now: UtcTimestamp) -> DbResult<i64> {
    conn.execute(
        "INSERT INTO admins (username, password_hash, created_at) VALUES (?1, ?2, ?3)",
        params![username, password_hash, ts(now)],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn set_admin_password(conn: &Connection, username: &str, password_hash: &str) -> DbResult<bool> {
    let n = conn.execute("UPDATE admins SET password_hash = ?2 WHERE username = ?1", params![username, password_hash])?;
    // Changing a password ends that admin's sessions.
    conn.execute("DELETE FROM sessions WHERE admin_id = (SELECT id FROM admins WHERE username = ?1)", params![username])?;
    Ok(n == 1)
}

pub fn admin_by_name(conn: &Connection, username: &str) -> DbResult<Option<(i64, String)>> {
    conn.query_row("SELECT id, password_hash FROM admins WHERE username = ?1", params![username], |r| Ok((r.get(0)?, r.get(1)?))).optional()
}

pub fn admin_count(conn: &Connection) -> DbResult<i64> {
    conn.query_row("SELECT COUNT(*) FROM admins", [], |r| r.get(0))
}

/// Stores an admin's console language (`None` = follow the browser).
pub fn set_admin_lang(conn: &Connection, admin_id: i64, lang: Option<&str>) -> DbResult<bool> {
    Ok(conn.execute("UPDATE admins SET lang = ?2 WHERE id = ?1", params![admin_id, lang])? == 1)
}

pub fn admin_lang(conn: &Connection, username: &str) -> DbResult<Option<String>> {
    Ok(conn
        .query_row("SELECT lang FROM admins WHERE username = ?1", params![username], |r| r.get::<_, Option<String>>(0))
        .optional()?
        .flatten())
}

#[derive(Debug, Clone)]
pub struct Session {
    pub admin_id: i64,
    pub username: String,
    pub csrf: String,
    /// The admin's chosen console language code, if they picked one.
    pub lang: Option<String>,
}

pub fn create_session(
    conn: &Connection,
    admin_id: i64,
    token_hash: &str,
    csrf: &str,
    now: UtcTimestamp,
    expires_at: UtcTimestamp,
) -> DbResult<()> {
    conn.execute("DELETE FROM sessions WHERE expires_at <= ?1", params![ts(now)])?;
    conn.execute(
        "INSERT INTO sessions (token_hash, admin_id, csrf, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![token_hash, admin_id, csrf, ts(now), ts(expires_at)],
    )?;
    Ok(())
}

pub fn session(conn: &Connection, token_hash: &str, now: UtcTimestamp) -> DbResult<Option<Session>> {
    conn.query_row(
        "SELECT s.admin_id, a.username, s.csrf, a.lang FROM sessions s JOIN admins a ON a.id = s.admin_id
         WHERE s.token_hash = ?1 AND s.expires_at > ?2",
        params![token_hash, ts(now)],
        |r| Ok(Session { admin_id: r.get(0)?, username: r.get(1)?, csrf: r.get(2)?, lang: r.get(3)? }),
    )
    .optional()
}

pub fn delete_session(conn: &Connection, token_hash: &str) -> DbResult<()> {
    conn.execute("DELETE FROM sessions WHERE token_hash = ?1", params![token_hash])?;
    Ok(())
}

// ---------- enrollment tokens ----------

#[derive(Debug, Clone)]
pub struct TokenRow {
    pub id: i64,
    pub label: String,
    pub max_uses: i64,
    pub uses: i64,
    pub expires_at: UtcTimestamp,
    pub created_at: UtcTimestamp,
    pub created_by: String,
    pub revoked_at: Option<UtcTimestamp>,
}

pub fn create_token(
    conn: &Connection,
    token_hash: &str,
    label: &str,
    max_uses: i64,
    expires_at: UtcTimestamp,
    created_by: &str,
    now: UtcTimestamp,
) -> DbResult<i64> {
    conn.execute(
        "INSERT INTO enroll_tokens (token_hash, label, max_uses, expires_at, created_at, created_by)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![token_hash, label, max_uses, ts(expires_at), ts(now), created_by],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn list_tokens(conn: &Connection) -> DbResult<Vec<TokenRow>> {
    let mut st = conn.prepare(
        "SELECT id, label, max_uses, uses, expires_at, created_at, created_by, revoked_at
         FROM enroll_tokens ORDER BY created_at DESC, id DESC LIMIT 500",
    )?;
    let rows = st.query_map([], |r| {
        Ok(TokenRow {
            id: r.get(0)?,
            label: r.get(1)?,
            max_uses: r.get(2)?,
            uses: r.get(3)?,
            expires_at: from_ts(r.get(4)?),
            created_at: from_ts(r.get(5)?),
            created_by: r.get(6)?,
            revoked_at: r.get::<_, Option<i64>>(7)?.map(from_ts),
        })
    })?;
    rows.collect()
}

pub fn revoke_token(conn: &Connection, id: i64, now: UtcTimestamp) -> DbResult<bool> {
    let n = conn.execute("UPDATE enroll_tokens SET revoked_at = ?2 WHERE id = ?1 AND revoked_at IS NULL", params![id, ts(now)])?;
    Ok(n == 1)
}

/// Uses one enrollment of a token: atomically checks it is unrevoked,
/// unexpired and not used up, and counts the use. Returns the token id.
pub fn consume_token(tx: &Transaction<'_>, token_hash: &str, now: UtcTimestamp) -> DbResult<Option<i64>> {
    tx.query_row(
        "UPDATE enroll_tokens SET uses = uses + 1
         WHERE token_hash = ?1 AND revoked_at IS NULL AND expires_at > ?2 AND uses < max_uses
         RETURNING id",
        params![token_hash, ts(now)],
        |r| r.get(0),
    )
    .optional()
}

// ---------- machines ----------

#[derive(Debug, Clone)]
pub struct MachineRow {
    pub id: String,
    pub hostname: String,
    pub owner: Option<String>,
    pub platform: PlatformInfo,
    pub agent_version: String,
    pub enrolled_at: UtcTimestamp,
    pub revoked_at: Option<UtcTimestamp>,
    pub last_seen: Option<UtcTimestamp>,
    pub verdict: Option<Verdict>,
    pub score: Option<u8>,
    pub report: Option<Report>,
    pub acceptances: Vec<Acceptance>,
    pub events: Vec<Finding>,
    pub ai: AiInventory,
    pub stale_notified: bool,
    pub last_notice: Option<(UtcTimestamp, String)>,
}

#[allow(clippy::too_many_arguments)]
pub fn insert_machine(
    tx: &Transaction<'_>,
    id: &str,
    hostname: &str,
    key_hash: &str,
    platform: &PlatformInfo,
    agent_version: &str,
    token_id: i64,
    now: UtcTimestamp,
) -> DbResult<()> {
    tx.execute(
        "INSERT INTO machines (id, hostname, key_hash, platform_json, agent_version, enroll_token_id, enrolled_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![id, hostname, key_hash, json(platform), agent_version, token_id, ts(now)],
    )?;
    Ok(())
}

/// The machine an API key belongs to, if the key is valid and not revoked.
pub fn machine_for_key(conn: &Connection, key_hash: &str) -> DbResult<Option<(String, String)>> {
    conn.query_row("SELECT id, hostname FROM machines WHERE key_hash = ?1 AND revoked_at IS NULL", params![key_hash], |r| {
        Ok((r.get(0)?, r.get(1)?))
    })
    .optional()
}

const MACHINE_COLS: &str = "id, hostname, owner, platform_json, agent_version, enrolled_at, revoked_at, last_seen, verdict, score,
     acceptances_json, events_json, stale_notified, last_notice_at, last_notice, ai_json";

fn machine_from_row(r: &rusqlite::Row<'_>, report: Option<String>) -> rusqlite::Result<MachineRow> {
    let platform: String = r.get(3)?;
    Ok(MachineRow {
        id: r.get(0)?,
        hostname: r.get(1)?,
        owner: r.get(2)?,
        platform: serde_json::from_str(&platform)
            .map_err(|e| rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(e)))?,
        agent_version: r.get(4)?,
        enrolled_at: from_ts(r.get(5)?),
        revoked_at: r.get::<_, Option<i64>>(6)?.map(from_ts),
        last_seen: r.get::<_, Option<i64>>(7)?.map(from_ts),
        verdict: r.get::<_, Option<String>>(8)?.as_deref().and_then(parse_verdict),
        score: r.get::<_, Option<i64>>(9)?.map(|s| s.clamp(0, 100) as u8),
        report: report.and_then(|s| serde_json::from_str(&s).ok()),
        acceptances: parse(r.get(10)?),
        events: parse(r.get(11)?),
        stale_notified: r.get::<_, i64>(12)? != 0,
        last_notice: match (r.get::<_, Option<i64>>(13)?, r.get::<_, Option<String>>(14)?) {
            (Some(at), Some(text)) => Some((from_ts(at), text)),
            _ => None,
        },
        ai: parse(r.get(15)?),
    })
}

/// All machines with their latest report.
pub fn list_machines(conn: &Connection) -> DbResult<Vec<MachineRow>> {
    let mut st = conn.prepare(&format!("SELECT {MACHINE_COLS}, report_json FROM machines ORDER BY hostname"))?;
    let rows = st.query_map([], |r| {
        let report: Option<String> = r.get(16)?;
        machine_from_row(r, report)
    })?;
    rows.collect()
}

pub fn machine(conn: &Connection, id: &str) -> DbResult<Option<MachineRow>> {
    conn.query_row(&format!("SELECT {MACHINE_COLS}, report_json FROM machines WHERE id = ?1"), params![id], |r| {
        let report: Option<String> = r.get(16)?;
        machine_from_row(r, report)
    })
    .optional()
}

pub fn set_owner(conn: &Connection, id: &str, owner: Option<&str>) -> DbResult<bool> {
    Ok(conn.execute("UPDATE machines SET owner = ?2 WHERE id = ?1", params![id, owner])? == 1)
}

pub fn revoke_machine(conn: &Connection, id: &str, now: UtcTimestamp) -> DbResult<bool> {
    Ok(conn.execute("UPDATE machines SET revoked_at = ?2 WHERE id = ?1 AND revoked_at IS NULL", params![id, ts(now)])? == 1)
}

pub fn set_notice(conn: &Connection, id: &str, text: &str, now: UtcTimestamp, stale: Option<bool>) -> DbResult<()> {
    conn.execute(
        "UPDATE machines SET last_notice_at = ?2, last_notice = ?3, stale_notified = COALESCE(?4, stale_notified) WHERE id = ?1",
        params![id, ts(now), text, stale.map(i64::from)],
    )?;
    Ok(())
}

/// Machines that went silent for longer than `stale_after_secs` and have not been announced.
pub fn newly_stale(conn: &Connection, now: UtcTimestamp, stale_after_secs: i64) -> DbResult<Vec<(String, String, UtcTimestamp)>> {
    let mut st = conn.prepare(
        "SELECT id, hostname, last_seen FROM machines
         WHERE revoked_at IS NULL AND stale_notified = 0 AND last_seen IS NOT NULL AND last_seen < ?1",
    )?;
    let rows = st.query_map(params![ts(now) - stale_after_secs], |r| Ok((r.get(0)?, r.get(1)?, from_ts(r.get(2)?))))?;
    rows.collect()
}

// ---------- report ingest ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportSummary {
    pub id: i64,
    pub received_at: UtcTimestamp,
    pub score: u8,
    pub verdict: Verdict,
    pub problems: Vec<ProblemRef>,
}

pub struct Ingest<'a> {
    pub machine_id: &'a str,
    pub hostname: &'a str,
    pub platform: &'a PlatformInfo,
    pub agent_version: &'a str,
    /// Already re-scored by the server.
    pub report: &'a Report,
    pub problems: &'a [ProblemRef],
    pub acceptances: &'a [Acceptance],
    pub events: &'a [Finding],
    pub audit: &'a [ActionOutcome],
    pub ai: &'a AiInventory,
    pub received_at: UtcTimestamp,
}

#[derive(Debug, Clone, Copy)]
pub struct Ingested {
    pub report_id: i64,
    pub previous_verdict: Option<Verdict>,
}

pub fn ingest(conn: &mut Connection, i: &Ingest<'_>) -> DbResult<Ingested> {
    let tx = conn.transaction()?;
    let (previous_verdict, old_events): (Option<Verdict>, Vec<Finding>) =
        tx.query_row("SELECT verdict, events_json FROM machines WHERE id = ?1", params![i.machine_id], |r| {
            Ok((r.get::<_, Option<String>>(0)?.as_deref().and_then(parse_verdict), parse(r.get(1)?)))
        })?;
    let s = &i.report.score;
    let now = ts(i.received_at);
    tx.execute(
        "INSERT INTO reports (machine_id, received_at, started_at, score, verdict, failed, warnings, passed, unknown, accepted, problems_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            i.machine_id,
            now,
            ts(i.report.started_at),
            s.value,
            verdict_str(s.verdict),
            s.failed as i64,
            s.warnings as i64,
            s.passed as i64,
            s.unknown as i64,
            s.accepted as i64,
            json(&i.problems),
        ],
    )?;
    let report_id = tx.last_insert_rowid();

    let mut events: Vec<Finding> = i.events.to_vec();
    for e in old_events {
        if !events.iter().any(|n| n.check_id == e.check_id && n.observed_at == e.observed_at && n.summary == e.summary) {
            events.push(e);
        }
    }
    events.sort_by_key(|e| std::cmp::Reverse(e.observed_at));
    events.truncate(EVENTS_KEPT);

    tx.execute(
        "UPDATE machines SET hostname = ?2, platform_json = ?3, agent_version = ?4, last_seen = ?5, verdict = ?6,
             score = ?7, report_json = ?8, acceptances_json = ?9, events_json = ?10, stale_notified = 0, ai_json = ?11
         WHERE id = ?1",
        params![
            i.machine_id,
            i.hostname,
            json(i.platform),
            i.agent_version,
            now,
            verdict_str(s.verdict),
            s.value,
            json(i.report),
            json(&i.acceptances),
            json(&events),
            json(i.ai),
        ],
    )?;
    {
        let mut st = tx.prepare("INSERT OR IGNORE INTO first_seen (machine_id, problem_key, first_seen) VALUES (?1, ?2, ?3)")?;
        for p in i.problems {
            st.execute(params![i.machine_id, p.key, ts(p.observed_at.min(i.received_at))])?;
        }
        let mut st = tx.prepare("INSERT OR IGNORE INTO audit (machine_id, action_id, started_at, outcome_json) VALUES (?1, ?2, ?3, ?4)")?;
        for o in i.audit {
            st.execute(params![i.machine_id, o.action_id, ts(o.started_at), json(o)])?;
        }
    }
    tx.execute(
        "DELETE FROM reports WHERE machine_id = ?1 AND received_at < ?2 AND id <> ?3",
        params![i.machine_id, now - REPORT_RETENTION_DAYS * 86_400, report_id],
    )?;
    tx.commit()?;
    Ok(Ingested { report_id, previous_verdict })
}

/// Report summaries for a machine received at or after `since`, oldest first.
pub fn report_summaries(conn: &Connection, machine_id: &str, since: UtcTimestamp) -> DbResult<Vec<ReportSummary>> {
    let mut st = conn.prepare(
        "SELECT id, received_at, score, verdict, problems_json FROM reports
         WHERE machine_id = ?1 AND received_at >= ?2 ORDER BY received_at, id",
    )?;
    let rows = st.query_map(params![machine_id, ts(since)], |r| {
        Ok(ReportSummary {
            id: r.get(0)?,
            received_at: from_ts(r.get(1)?),
            score: r.get::<_, i64>(2)?.clamp(0, 100) as u8,
            verdict: parse_verdict(&r.get::<_, String>(3)?).unwrap_or(Verdict::AtRisk),
            problems: parse(r.get(4)?),
        })
    })?;
    rows.collect()
}

/// The last report summary before `before`, if any (the baseline for a history window).
pub fn summary_before(conn: &Connection, machine_id: &str, before: UtcTimestamp) -> DbResult<Option<ReportSummary>> {
    conn.query_row(
        "SELECT id, received_at, score, verdict, problems_json FROM reports
         WHERE machine_id = ?1 AND received_at < ?2 ORDER BY received_at DESC, id DESC LIMIT 1",
        params![machine_id, ts(before)],
        |r| {
            Ok(ReportSummary {
                id: r.get(0)?,
                received_at: from_ts(r.get(1)?),
                score: r.get::<_, i64>(2)?.clamp(0, 100) as u8,
                verdict: parse_verdict(&r.get::<_, String>(3)?).unwrap_or(Verdict::AtRisk),
                problems: parse(r.get(4)?),
            })
        },
    )
    .optional()
}

/// First time each problem key was seen, for one machine or (None) every machine.
pub fn first_seen(conn: &Connection, machine_id: Option<&str>) -> DbResult<Vec<(String, String, UtcTimestamp)>> {
    let mut st = conn.prepare("SELECT machine_id, problem_key, first_seen FROM first_seen WHERE ?1 IS NULL OR machine_id = ?1")?;
    let rows = st.query_map(params![machine_id], |r| Ok((r.get(0)?, r.get(1)?, from_ts(r.get(2)?))))?;
    rows.collect()
}

pub fn audit_log(conn: &Connection, machine_id: &str, limit: i64) -> DbResult<Vec<ActionOutcome>> {
    let mut st = conn.prepare("SELECT outcome_json FROM audit WHERE machine_id = ?1 ORDER BY started_at DESC LIMIT ?2")?;
    let rows = st.query_map(params![machine_id, limit], |r| r.get::<_, String>(0))?;
    Ok(rows.filter_map(|s| s.ok().and_then(|s| serde_json::from_str(&s).ok())).collect())
}

// ---------- commands ----------

/// Commands not acknowledged within a day are dropped.
const COMMAND_TTL_SECS: i64 = 86_400;
/// A delivered command that is not acknowledged is offered again after this.
const REDELIVER_SECS: i64 = 600;

pub fn queue_command(conn: &Connection, machine_id: &str, cmd: &Command, by: &str, now: UtcTimestamp) -> DbResult<String> {
    let id = util::random_token("c_", 12);
    conn.execute(
        "INSERT INTO commands (id, machine_id, command_json, issued_by, issued_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![id, machine_id, json(cmd), by, ts(now)],
    )?;
    Ok(id)
}

pub fn take_commands(conn: &Connection, machine_id: &str, now: UtcTimestamp) -> DbResult<Vec<CommandEnvelope>> {
    let now_s = ts(now);
    let mut st = conn.prepare(
        "UPDATE commands SET delivered_at = ?2
         WHERE machine_id = ?1 AND acked_at IS NULL AND issued_at > ?3 AND (delivered_at IS NULL OR delivered_at < ?4)
         RETURNING id, command_json, issued_by, issued_at",
    )?;
    let rows = st.query_map(params![machine_id, now_s, now_s - COMMAND_TTL_SECS, now_s - REDELIVER_SECS], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (id, cmd, by, at) = row?;
        if let Ok(command) = serde_json::from_str(&cmd) {
            out.push(CommandEnvelope { id, issued_at: from_ts(at), issued_by: by, command });
        }
    }
    out.sort_by_key(|c| c.issued_at);
    Ok(out)
}

pub fn ack_command(conn: &Connection, machine_id: &str, id: &str, ok: bool, detail: Option<&str>, now: UtcTimestamp) -> DbResult<bool> {
    Ok(conn.execute(
        "UPDATE commands SET acked_at = ?3, ok = ?4, detail = ?5 WHERE id = ?1 AND machine_id = ?2 AND acked_at IS NULL",
        params![id, machine_id, ts(now), ok, detail],
    )? == 1)
}

#[derive(Debug, Clone)]
pub struct CommandRow {
    pub command: Command,
    pub issued_by: String,
    pub issued_at: UtcTimestamp,
    pub delivered_at: Option<UtcTimestamp>,
    pub acked_at: Option<UtcTimestamp>,
    pub ok: Option<bool>,
}

pub fn recent_commands(conn: &Connection, machine_id: &str, limit: i64) -> DbResult<Vec<CommandRow>> {
    let mut st = conn.prepare(
        "SELECT command_json, issued_by, issued_at, delivered_at, acked_at, ok FROM commands
         WHERE machine_id = ?1 ORDER BY issued_at DESC LIMIT ?2",
    )?;
    let rows = st.query_map(params![machine_id, limit], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, Option<i64>>(3)?,
            r.get::<_, Option<i64>>(4)?,
            r.get::<_, Option<bool>>(5)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (cmd, issued_by, issued_at, delivered_at, acked_at, ok) = row?;
        if let Ok(command) = serde_json::from_str(&cmd) {
            out.push(CommandRow {
                command,
                issued_by,
                issued_at: from_ts(issued_at),
                delivered_at: delivered_at.map(from_ts),
                acked_at: acked_at.map(from_ts),
                ok,
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD_ADMINS: &str = "CREATE TABLE admins (
        id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, created_at INTEGER NOT NULL);";

    #[test]
    fn old_databases_gain_the_language_column_and_keep_their_admins() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fleet.sqlite3");
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(OLD_ADMINS).unwrap();
            c.execute("INSERT INTO admins (username, password_hash, created_at) VALUES ('amr', 'h', 0)", []).unwrap();
        }
        let db = Db::open(&path).unwrap();
        db.with(|c| {
            assert!(has_column(c, "admins", "lang")?);
            assert_eq!(admin_lang(c, "amr")?, None);
            Ok(())
        })
        .unwrap();
        // Opening again does not fail on the already-added column.
        drop(db);
        Db::open(&path).unwrap();
    }

    #[test]
    fn admin_language_persists_across_restarts_and_reaches_the_session() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fleet.sqlite3");
        let now = UtcTimestamp::now();
        {
            let db = Db::open(&path).unwrap();
            db.with(|c| {
                let id = create_admin(c, "amr", "h", now)?;
                assert!(set_admin_lang(c, id, Some("ps"))?);
                create_session(c, id, "th", "csrf", now, now + khandaq_time::Duration::hours(1))
            })
            .unwrap();
        }
        let db = Db::open(&path).unwrap();
        db.with(|c| {
            assert_eq!(admin_lang(c, "amr")?.as_deref(), Some("ps"));
            let s = session(c, "th", now)?.expect("session");
            assert_eq!(s.lang.as_deref(), Some("ps"));
            set_admin_lang(c, s.admin_id, Some("fa-AF"))?;
            assert_eq!(session(c, "th", now)?.unwrap().lang.as_deref(), Some("fa-AF"));
            Ok(())
        })
        .unwrap();
    }
}
