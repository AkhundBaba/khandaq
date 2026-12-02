//! The tamper-evident audit trail (`audit_chain`, `audit_checkpoints`,
//! `audit_anchor` in `khandaq.db`).
//!
//! Every record the agent keeps about decisions (an action run starting and
//! finishing, a licence installed, the service starting and stopping, a
//! configuration change, a service permission change) is appended as one
//! row of a hash chain:
//!
//! ```text
//! hash(n) = SHA-256("khandaq.audit/1" | seq | at | kind | actor | subject | body | hash(n-1))
//! ```
//!
//! with every field length-prefixed, so no two different rows hash alike.
//! The first row links to [`GENESIS`] (or, after pruning, to the anchor).
//!
//! Every [`CHECKPOINT_EVERY`] rows, at start and at stop, the agent signs
//! the head `(seq, hash)` with its per-install Ed25519 key ([`AuditKey`]):
//! DPAPI-protected (machine scope) in the SYSTEM/Administrators-only data
//! folder on Windows, a root-only 0600 file on Linux. The latest checkpoint
//! is also written to `state/audit-head.json` and to the agent log, so a
//! database rolled back or emptied as a whole no longer matches.
//!
//! What this detects: a row edited, inserted, deleted or reordered by
//! anything that writes the database file without the key (another
//! administrator tool, a restored backup, a hand edit), checkpoints forged
//! without the key, and the `audit_log` table edited apart from the chain.
//! What it cannot: an attacker running as SYSTEM/root can read the key and
//! rewrite everything consistently. Rows after the last checkpoint are
//! chained but unsigned, so their removal from the tail is only caught by
//! the head file and the log. That is "tamper-evident against everyone but
//! the machine's own administrator", stated as such in the admin guide.
//!
//! Retention ([`prune`]) removes a whole prefix of the chain, never single
//! rows: it signs a checkpoint at the last removed row first and keeps it as
//! the new anchor, so verification after pruning starts from a signed point.

use std::collections::{BTreeMap, HashMap};

use khandaq_time::{SecondsFormat, UtcTimestamp};
use ring::digest::{SHA256, digest};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;

/// The `prev_hash` of the first row ever.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Rows between signed checkpoints.
pub const CHECKPOINT_EVERY: i64 = 16;
/// The finding raised when verification fails.
pub const INTEGRITY_FINDING: &str = "agent.audit.integrity";

const DOMAIN: &[u8] = b"khandaq.audit/1";
const CHECKPOINT_DOMAIN: &[u8] = b"khandaq.audit.checkpoint/1";

/// Kinds of chained records.
pub mod kind {
    pub const ACTION_STARTED: &str = "action.started";
    pub const ACTION_FINISHED: &str = "action.finished";
    /// An `audit_log` row from before the chain existed, chained once as found.
    pub const ACTION_IMPORTED: &str = "action.imported";
    pub const LICENCE_INSTALLED: &str = "licence.installed";
    pub const SERVICE_STARTED: &str = "service.started";
    pub const SERVICE_STOPPED: &str = "service.stopped";
    pub const CONFIG_CHANGED: &str = "config.changed";
    pub const SERVICE_DACL_CHANGED: &str = "service.dacl.changed";
    pub const SELF_INTEGRITY: &str = "agent.self_integrity";
    pub const KEY_CREATED: &str = "audit.key.created";
}

/// One chain row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Entry {
    pub seq: i64,
    pub at: String,
    pub kind: String,
    pub actor: String,
    pub subject: String,
    pub body: String,
    pub prev_hash: String,
    pub hash: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

fn field(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(bytes);
}

/// The hash of a row with these fields.
pub fn row_hash(seq: i64, at: &str, kind: &str, actor: &str, subject: &str, body: &str, prev_hash: &str) -> String {
    let mut buf = Vec::with_capacity(128 + body.len());
    field(&mut buf, DOMAIN);
    field(&mut buf, &seq.to_le_bytes());
    for part in [at, kind, actor, subject, body, prev_hash] {
        field(&mut buf, part.as_bytes());
    }
    hex(digest(&SHA256, &buf).as_ref())
}

fn checkpoint_message(seq: i64, hash: &str, at: &str) -> Vec<u8> {
    let mut buf = Vec::new();
    field(&mut buf, CHECKPOINT_DOMAIN);
    field(&mut buf, &seq.to_le_bytes());
    field(&mut buf, hash.as_bytes());
    field(&mut buf, at.as_bytes());
    buf
}

pub fn ts(t: UtcTimestamp) -> String {
    t.to_rfc3339_opts(SecondsFormat::Millis, true)
}

// ---------------------------------------------------------------- the key

/// The per-install signing key.
pub struct AuditKey {
    pair: Ed25519KeyPair,
}

impl std::fmt::Debug for AuditKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditKey").field("id", &self.id()).finish_non_exhaustive()
    }
}

impl AuditKey {
    /// A fresh key and its PKCS#8 encoding (to store).
    pub fn generate() -> Result<(Self, Vec<u8>), String> {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "cannot generate the audit key".to_string())?;
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| "cannot use the new audit key".to_string())?;
        Ok((Self { pair }, pkcs8.as_ref().to_vec()))
    }

    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, String> {
        Ed25519KeyPair::from_pkcs8(pkcs8).map(|pair| Self { pair }).map_err(|_| "the audit key file is damaged".into())
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.pair.public_key().as_ref().to_vec()
    }

    /// Short fingerprint: the first 16 hex digits of SHA-256(public key).
    pub fn id(&self) -> String {
        key_id(&self.public_key())
    }

    fn sign(&self, msg: &[u8]) -> String {
        hex(self.pair.sign(msg).as_ref())
    }
}

pub fn key_id(public_key: &[u8]) -> String {
    hex(digest(&SHA256, public_key).as_ref())[..16].to_string()
}

/// Where the key lives, `state/audit-key.bin`.
pub const KEY_FILE: &str = "audit-key.bin";
/// The latest signed checkpoint, `state/audit-head.json`.
pub const HEAD_FILE: &str = "audit-head.json";

/// Loads the key from the data folder, creating it on first start. On
/// Windows the file holds a DPAPI blob (machine scope), elsewhere the raw
/// PKCS#8 bytes in a 0600 file. Returns the key and whether it is new.
pub fn load_or_create_key(paths: &crate::paths::Paths) -> Result<(AuditKey, bool), String> {
    let path = paths.state_dir().join(KEY_FILE);
    match std::fs::read(&path) {
        Ok(stored) => {
            let pkcs8 = protect::unprotect(&stored)?;
            Ok((AuditKey::from_pkcs8(&pkcs8)?, false))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let (key, pkcs8) = AuditKey::generate()?;
            let stored = protect::protect(&pkcs8)?;
            paths.state().and_then(|dir| dir.write_private(KEY_FILE, &stored)).map_err(|e| format!("cannot save the audit key: {e}"))?;
            Ok((key, true))
        }
        Err(e) => Err(format!("cannot read the audit key: {e}")),
    }
}

/// The public half only, for verifying without signing.
pub fn load_public_key(paths: &crate::paths::Paths) -> Result<Vec<u8>, String> {
    let stored = std::fs::read(paths.state_dir().join(KEY_FILE)).map_err(|e| format!("cannot read the audit key: {e}"))?;
    Ok(AuditKey::from_pkcs8(&protect::unprotect(&stored)?)?.public_key())
}

#[cfg(windows)]
mod protect {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };

    fn blob(bytes: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB { cbData: bytes.len() as u32, pbData: bytes.as_ptr() as *mut u8 }
    }

    fn take(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
        let v = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) }.to_vec();
        let _ = unsafe { LocalFree(Some(HLOCAL(out.pbData.cast()))) };
        v
    }

    /// DPAPI, machine scope: only this machine can decrypt it; the data
    /// folder's DACL keeps other users from reading the file at all.
    pub fn protect(plain: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = CRYPT_INTEGER_BLOB::default();
        unsafe { CryptProtectData(&blob(plain), None, None, None, None, CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &mut out) }
            .map_err(|e| format!("DPAPI could not protect the audit key: {e}"))?;
        Ok(take(out))
    }

    pub fn unprotect(stored: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = CRYPT_INTEGER_BLOB::default();
        unsafe { CryptUnprotectData(&blob(stored), None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out) }
            .map_err(|e| format!("DPAPI could not open the audit key (copied from another machine?): {e}"))?;
        Ok(take(out))
    }
}

#[cfg(not(windows))]
mod protect {
    /// Root-only 0600 file (`Dir::write_private`); nothing more to do.
    pub fn protect(plain: &[u8]) -> Result<Vec<u8>, String> {
        Ok(plain.to_vec())
    }

    pub fn unprotect(stored: &[u8]) -> Result<Vec<u8>, String> {
        Ok(stored.to_vec())
    }
}

// ---------------------------------------------------------------- writing

/// The head `(seq, hash)`: the last row, else the anchor, else genesis.
pub fn head(conn: &Connection) -> rusqlite::Result<(i64, String)> {
    if let Some(h) =
        conn.query_row("SELECT seq, hash FROM audit_chain ORDER BY seq DESC LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?))).optional()?
    {
        return Ok(h);
    }
    Ok(anchor(conn)?.unwrap_or((0, GENESIS.to_string())))
}

pub fn anchor(conn: &Connection) -> rusqlite::Result<Option<(i64, String)>> {
    conn.query_row("SELECT seq, hash FROM audit_anchor WHERE id = 1", [], |r| Ok((r.get(0)?, r.get(1)?))).optional()
}

fn last_checkpoint(conn: &Connection) -> rusqlite::Result<Option<(i64, String)>> {
    conn.query_row("SELECT seq, hash FROM audit_checkpoints ORDER BY seq DESC LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?))).optional()
}

/// Appends one row and returns it, with the checkpoint it triggered: one is
/// signed every [`CHECKPOINT_EVERY`] rows when `key` is given. Call inside
/// the transaction that makes the change it records.
pub fn append(
    conn: &Connection,
    key: Option<&AuditKey>,
    kind: &str,
    actor: &str,
    subject: &str,
    body: &str,
    at: UtcTimestamp,
) -> rusqlite::Result<(Entry, Option<Checkpoint>)> {
    let (prev_seq, prev_hash) = head(conn)?;
    let seq = prev_seq + 1;
    let at = ts(at);
    let hash = row_hash(seq, &at, kind, actor, subject, body, &prev_hash);
    conn.execute(
        "INSERT INTO audit_chain (seq, at, kind, actor, subject, body, prev_hash, hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![seq, at, kind, actor, subject, body, prev_hash, hash],
    )?;
    let mut signed = None;
    if let Some(key) = key {
        let last = last_checkpoint(conn)?.map_or(0, |c| c.0);
        if seq - last >= CHECKPOINT_EVERY {
            signed = Some(sign_at(conn, key, seq, &hash, UtcTimestamp::now())?);
        }
    }
    let entry = Entry { seq, at, kind: kind.into(), actor: actor.into(), subject: subject.into(), body: body.into(), prev_hash, hash };
    Ok((entry, signed))
}

/// A signed checkpoint row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Checkpoint {
    pub seq: i64,
    pub hash: String,
    pub at: String,
    pub key_id: String,
    pub signature: String,
}

fn sign_at(conn: &Connection, key: &AuditKey, seq: i64, hash: &str, at: UtcTimestamp) -> rusqlite::Result<Checkpoint> {
    let at = ts(at);
    let signature = key.sign(&checkpoint_message(seq, hash, &at));
    let c = Checkpoint { seq, hash: hash.into(), at, key_id: key.id(), signature };
    conn.execute(
        "INSERT OR REPLACE INTO audit_checkpoints (seq, hash, at, key_id, public_key, signature) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![c.seq, c.hash, c.at, c.key_id, hex(&key.public_key()), c.signature],
    )?;
    tracing::info!(seq, hash = %c.hash, key = %c.key_id, "audit checkpoint signed");
    Ok(c)
}

/// Signs the current head unless it already is. Returns the newest checkpoint.
pub fn checkpoint_head(conn: &Connection, key: &AuditKey) -> rusqlite::Result<Option<Checkpoint>> {
    let (seq, hash) = head(conn)?;
    if seq == 0 {
        return Ok(None);
    }
    if let Some((s, _)) = last_checkpoint(conn)?
        && s >= seq
    {
        return checkpoints(conn).map(|mut c| c.pop());
    }
    sign_at(conn, key, seq, &hash, UtcTimestamp::now()).map(Some)
}

pub fn checkpoints(conn: &Connection) -> rusqlite::Result<Vec<Checkpoint>> {
    let mut stmt = conn.prepare("SELECT seq, hash, at, key_id, signature FROM audit_checkpoints ORDER BY seq")?;
    let rows =
        stmt.query_map([], |r| Ok(Checkpoint { seq: r.get(0)?, hash: r.get(1)?, at: r.get(2)?, key_id: r.get(3)?, signature: r.get(4)? }))?;
    rows.collect()
}

pub fn entries(conn: &Connection) -> rusqlite::Result<Vec<Entry>> {
    let mut stmt = conn.prepare("SELECT seq, at, kind, actor, subject, body, prev_hash, hash FROM audit_chain ORDER BY seq")?;
    let rows = stmt.query_map([], |r| {
        Ok(Entry {
            seq: r.get(0)?,
            at: r.get(1)?,
            kind: r.get(2)?,
            actor: r.get(3)?,
            subject: r.get(4)?,
            body: r.get(5)?,
            prev_hash: r.get(6)?,
            hash: r.get(7)?,
        })
    })?;
    rows.collect()
}

/// Chains the `audit_log` rows that predate the chain (an upgrade), once:
/// only while the chain is empty and was never pruned.
pub fn import_legacy(conn: &Connection, key: Option<&AuditKey>) -> rusqlite::Result<usize> {
    if head(conn)?.0 != 0 {
        return Ok(0);
    }
    let mut stmt = conn.prepare("SELECT run_id, approved_by, started_at FROM audit_log ORDER BY id")?;
    let rows: Vec<(String, String, String)> = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_, _>>()?;
    for (run_id, approved_by, _) in &rows {
        let body = row_body(conn, run_id)?.unwrap_or_default();
        append(conn, key, kind::ACTION_IMPORTED, approved_by, run_id, &body, UtcTimestamp::now())?;
    }
    Ok(rows.len())
}

/// The fields of an `audit_log` row the chain vouches for, as canonical JSON.
fn row_body(conn: &Connection, run_id: &str) -> rusqlite::Result<Option<String>> {
    conn.query_row("SELECT action_id, approved_by, plan, outcome FROM audit_log WHERE run_id = ?1", [run_id], |r| {
        let (action_id, approved_by, plan, outcome): (String, String, String, Option<String>) =
            (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?);
        Ok(serde_json::json!({"action_id": action_id, "approved_by": approved_by, "plan": plan, "outcome": outcome}).to_string())
    })
    .optional()
}

/// Body of an `action.started` row.
pub fn started_body(action_id: &str, approved_by: &str, planner: Option<&khandaq_core::ipc::Planner>, plan_json: &str) -> String {
    serde_json::json!({"action_id": action_id, "approved_by": approved_by, "planned_by": planner, "plan": plan_json}).to_string()
}

/// Body of an `action.finished` row.
pub fn finished_body(outcome_json: &str) -> String {
    serde_json::json!({"outcome": outcome_json}).to_string()
}

// ---------------------------------------------------------------- verifying

/// What [`verify`] found (the IPC type, so `khandaq audit verify` reads it as is).
pub use khandaq_core::ipc::AuditVerification as Verification;

/// Checks the chain, every checkpoint signature (with `public_key`, the
/// key read from the key file, never from the database), the anchor, the
/// head file, and that every `audit_log` row matches its chain rows.
pub fn verify(conn: &Connection, public_key: Option<&[u8]>, head_file: Option<&HeadFile>) -> rusqlite::Result<Verification> {
    let mut v = Verification { key_id: public_key.map(key_id), signatures_checked: public_key.is_some(), ..Default::default() };
    let problems = &mut v.problems;
    let anchor = anchor(conn)?;
    let (anchor_seq, anchor_hash) = anchor.clone().unwrap_or((0, GENESIS.to_string()));
    v.anchor_seq = anchor_seq;

    // 1. The chain itself.
    let rows = entries(conn)?;
    let mut hash_at: HashMap<i64, String> = HashMap::new();
    hash_at.insert(anchor_seq, anchor_hash.clone());
    let (mut expect_seq, mut expect_prev) = (anchor_seq + 1, anchor_hash.clone());
    for e in &rows {
        if e.seq != expect_seq {
            problems.push(format!("row {} follows row {}: rows {}..{} are missing", e.seq, expect_seq - 1, expect_seq, e.seq - 1));
        }
        if e.prev_hash != expect_prev {
            problems.push(format!("row {} does not link to the row before it", e.seq));
        }
        let recomputed = row_hash(e.seq, &e.at, &e.kind, &e.actor, &e.subject, &e.body, &e.prev_hash);
        if recomputed != e.hash {
            problems.push(format!("row {} ({} by {}) was changed after it was written", e.seq, e.kind, e.actor));
        }
        hash_at.insert(e.seq, e.hash.clone());
        expect_seq = e.seq + 1;
        expect_prev = e.hash.clone();
    }
    v.entries = rows.len() as u64;
    v.first_seq = rows.first().map(|e| e.seq);
    v.last_seq = rows.last().map(|e| e.seq);
    let last_seq = rows.last().map_or(anchor_seq, |e| e.seq);

    // 2. Checkpoints.
    let cps = checkpoints(conn)?;
    v.checkpoints = cps.len() as u64;
    let verifier = public_key.map(|k| UnparsedPublicKey::new(&ED25519, k.to_vec()));
    let mut signed_up_to = 0;
    for c in &cps {
        if c.seq > last_seq {
            problems.push(format!("checkpoint {} covers rows that are no longer there (the log was cut back to row {last_seq})", c.seq));
            continue;
        }
        match hash_at.get(&c.seq) {
            Some(h) if *h == c.hash => {}
            Some(_) => problems.push(format!("checkpoint {} does not match the chain at that row", c.seq)),
            None if c.seq < anchor_seq => continue, // older than the anchor: left by pruning, harmless
            None => problems.push(format!("checkpoint {} names a row that is missing", c.seq)),
        }
        if let Some(verifier) = &verifier {
            let ok = unhex(&c.signature).is_some_and(|sig| verifier.verify(&checkpoint_message(c.seq, &c.hash, &c.at), &sig).is_ok());
            if !ok {
                problems.push(format!("checkpoint {} has a signature this install's key did not make", c.seq));
                continue;
            }
        }
        signed_up_to = signed_up_to.max(c.seq);
    }
    if anchor_seq > 0 && !cps.iter().any(|c| c.seq == anchor_seq && c.hash == anchor_hash) {
        problems.push(format!("the retention anchor at row {anchor_seq} has no signed checkpoint"));
    }
    v.signed_up_to = signed_up_to;
    v.unsigned_tail = rows.iter().filter(|e| e.seq > signed_up_to).count() as u64;

    // 3. The head file: the database must not be behind (or beside) it.
    if let Some(h) = head_file {
        match hash_at.get(&h.seq) {
            Some(hash) if *hash == h.hash => {}
            Some(_) => problems.push(format!("row {} differs from the signed head recorded in {HEAD_FILE}", h.seq)),
            None if h.seq > last_seq => problems.push(format!(
                "{HEAD_FILE} records row {} but the log ends at row {last_seq}: rows were removed or the database was restored",
                h.seq
            )),
            None => {}
        }
    }

    // 4. The audit_log table against the chain.
    v.action_rows_checked = cross_check(conn, &rows, problems)?;
    v.ok = v.problems.is_empty();
    Ok(v)
}

/// What the chain says about each run.
#[derive(Default)]
struct Expected {
    approved_by: Option<String>,
    plan: Option<String>,
    outcome: Option<Option<String>>,
    started_seq: Option<i64>,
}

fn cross_check(conn: &Connection, rows: &[Entry], problems: &mut Vec<String>) -> rusqlite::Result<u64> {
    let mut runs: BTreeMap<&str, Expected> = BTreeMap::new();
    for e in rows {
        let body: serde_json::Value = serde_json::from_str(&e.body).unwrap_or_default();
        let s = |k: &str| body.get(k).and_then(|v| v.as_str()).map(str::to_string);
        match e.kind.as_str() {
            kind::ACTION_STARTED => {
                let x = runs.entry(e.subject.as_str()).or_default();
                x.approved_by = s("approved_by");
                x.plan = s("plan");
                x.started_seq = Some(e.seq);
            }
            kind::ACTION_FINISHED => runs.entry(e.subject.as_str()).or_default().outcome = Some(s("outcome")),
            kind::ACTION_IMPORTED => {
                let x = runs.entry(e.subject.as_str()).or_default();
                x.approved_by = s("approved_by");
                x.plan = s("plan");
                x.outcome = Some(s("outcome"));
                x.started_seq = Some(e.seq);
            }
            _ => {}
        }
    }
    let mut stmt = conn.prepare("SELECT run_id, approved_by, plan, outcome FROM audit_log ORDER BY id")?;
    let table: Vec<(String, String, String, Option<String>)> =
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect::<Result<_, _>>()?;
    let mut seen = std::collections::HashSet::new();
    for (run_id, approved_by, plan, outcome) in &table {
        seen.insert(run_id.as_str());
        let Some(x) = runs.get(run_id.as_str()) else {
            problems.push(format!("action run {run_id} in the audit log has no chain record (added or edited outside the agent)"));
            continue;
        };
        if x.approved_by.as_ref().is_some_and(|a| a != approved_by) {
            problems.push(format!("action run {run_id}: approver changed to {approved_by}"));
        }
        if x.plan.as_ref().is_some_and(|p| p != plan) {
            problems.push(format!("action run {run_id}: its plan was changed"));
        }
        if let Some(expected) = &x.outcome
            && expected != outcome
        {
            problems.push(format!("action run {run_id}: its outcome was changed"));
        }
    }
    for (run_id, x) in &runs {
        if x.started_seq.is_some() && !seen.contains(run_id) {
            problems.push(format!("action run {run_id} was deleted from the audit log"));
        }
    }
    Ok(table.len() as u64)
}

// ---------------------------------------------------------------- head file

/// `state/audit-head.json`: the newest checkpoint, outside the database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct HeadFile {
    pub seq: i64,
    pub hash: String,
    pub at: String,
    pub key_id: String,
}

impl From<&Checkpoint> for HeadFile {
    fn from(c: &Checkpoint) -> Self {
        Self { seq: c.seq, hash: c.hash.clone(), at: c.at.clone(), key_id: c.key_id.clone() }
    }
}

// ---------------------------------------------------------------- retention

/// Deletes the oldest whole prefix of the chain older than `cutoff`
/// together with the `audit_log` rows it alone vouches for. Refuses (and
/// returns 0 rows) when the chain does not verify: evidence is never pruned
/// away. Returns the `audit_log` rows deleted.
pub fn prune(conn: &Connection, key: &AuditKey, cutoff: UtcTimestamp) -> rusqlite::Result<Result<usize, String>> {
    let check = verify(conn, Some(&key.public_key()), None)?;
    if !check.ok {
        return Ok(Err(format!("the audit trail does not verify ({}); nothing pruned", check.problems.join("; "))));
    }
    let cutoff = ts(cutoff);
    // Runs that must stay: still running, or started on/after the cutoff.
    let mut stmt = conn.prepare("SELECT run_id FROM audit_log WHERE state != 'finished' OR started_at >= ?1")?;
    let keep: std::collections::HashSet<String> = stmt.query_map([&cutoff], |r| r.get(0))?.collect::<Result<_, _>>()?;
    let rows = entries(conn)?;
    let mut boundary: Option<&Entry> = None;
    for e in &rows {
        if e.at >= cutoff || keep.contains(&e.subject) {
            break;
        }
        boundary = Some(e);
    }
    let Some(b) = boundary else { return Ok(Ok(0)) };
    let pruned_runs: std::collections::HashSet<&str> = rows.iter().take_while(|e| e.seq <= b.seq).map(|e| e.subject.as_str()).collect();
    let kept_runs: std::collections::HashSet<&str> = rows.iter().filter(|e| e.seq > b.seq).map(|e| e.subject.as_str()).collect();
    sign_at(conn, key, b.seq, &b.hash, UtcTimestamp::now())?;
    conn.execute("INSERT OR REPLACE INTO audit_anchor (id, seq, hash) VALUES (1, ?1, ?2)", params![b.seq, b.hash])?;
    conn.execute("DELETE FROM audit_chain WHERE seq <= ?1", [b.seq])?;
    conn.execute("DELETE FROM audit_checkpoints WHERE seq < ?1", [b.seq])?;
    let mut deleted = 0;
    for run in pruned_runs.difference(&kept_runs) {
        deleted += conn.execute("DELETE FROM audit_log WHERE run_id = ?1 AND state = 'finished'", [run])?;
    }
    Ok(Ok(deleted))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Connection {
        let mut c = Connection::open_in_memory().unwrap();
        crate::db::prepare(&mut c).unwrap();
        c
    }

    fn add(c: &Connection, key: &AuditKey, n: usize) {
        for i in 0..n {
            append(c, Some(key), kind::SERVICE_STARTED, "SYSTEM", "agent", &format!("{{\"n\":{i}}}"), UtcTimestamp::now()).unwrap();
        }
    }

    #[test]
    fn a_clean_chain_verifies_and_signs_checkpoints() {
        let c = db();
        let (key, _) = AuditKey::generate().unwrap();
        add(&c, &key, 40);
        checkpoint_head(&c, &key).unwrap();
        let v = verify(&c, Some(&key.public_key()), None).unwrap();
        assert!(v.ok, "{:?}", v.problems);
        assert_eq!((v.entries, v.signed_up_to, v.unsigned_tail), (40, 40, 0));
        assert_eq!(v.checkpoints, 3, "at 16, 32 and the head");
    }

    #[test]
    fn edits_deletions_and_forged_signatures_are_found() {
        let (key, _) = AuditKey::generate().unwrap();

        let c = db();
        add(&c, &key, 10);
        c.execute("UPDATE audit_chain SET actor = 'mallory' WHERE seq = 4", []).unwrap();
        let v = verify(&c, Some(&key.public_key()), None).unwrap();
        assert!(!v.ok);
        assert!(v.problems.iter().any(|p| p.contains("row 4") && p.contains("changed")), "{:?}", v.problems);

        let c = db();
        add(&c, &key, 10);
        c.execute("DELETE FROM audit_chain WHERE seq = 5", []).unwrap();
        let v = verify(&c, Some(&key.public_key()), None).unwrap();
        assert!(v.problems.iter().any(|p| p.contains("missing")), "{:?}", v.problems);

        // A consistent rewrite without the key: rehash everything, re-sign with another key.
        let c = db();
        add(&c, &key, 20);
        let (other, _) = AuditKey::generate().unwrap();
        c.execute("DELETE FROM audit_chain", []).unwrap();
        c.execute("DELETE FROM audit_checkpoints", []).unwrap();
        add(&c, &other, 20);
        let v = verify(&c, Some(&key.public_key()), None).unwrap();
        assert!(v.problems.iter().any(|p| p.contains("signature")), "{:?}", v.problems);

        // Cutting the tail behind a checkpoint.
        let c = db();
        add(&c, &key, 20);
        c.execute("DELETE FROM audit_chain WHERE seq > 10", []).unwrap();
        let v = verify(&c, Some(&key.public_key()), None).unwrap();
        assert!(v.problems.iter().any(|p| p.contains("cut back")), "{:?}", v.problems);
    }

    #[test]
    fn the_head_file_catches_a_rolled_back_database() {
        let c = db();
        let (key, _) = AuditKey::generate().unwrap();
        add(&c, &key, 5);
        let head = HeadFile::from(&checkpoint_head(&c, &key).unwrap().unwrap());
        assert!(verify(&c, Some(&key.public_key()), Some(&head)).unwrap().ok);
        // Rows 4 and 5 and their checkpoint vanish (an older copy of the file).
        c.execute("DELETE FROM audit_chain WHERE seq > 3", []).unwrap();
        c.execute("DELETE FROM audit_checkpoints", []).unwrap();
        let v = verify(&c, Some(&key.public_key()), Some(&head)).unwrap();
        assert!(v.problems.iter().any(|p| p.contains(HEAD_FILE)), "{:?}", v.problems);
    }

    #[test]
    fn pruning_keeps_a_signed_anchor_and_still_verifies() {
        let c = db();
        let (key, _) = AuditKey::generate().unwrap();
        let old = UtcTimestamp::now() - khandaq_time::Duration::days(400);
        for i in 0..30 {
            append(&c, Some(&key), kind::SERVICE_STARTED, "SYSTEM", "agent", &format!("{{\"n\":{i}}}"), old).unwrap();
        }
        add(&c, &key, 5);
        let deleted = prune(&c, &key, UtcTimestamp::now() - khandaq_time::Duration::days(365)).unwrap().unwrap();
        assert_eq!(deleted, 0, "no action rows");
        let v = verify(&c, Some(&key.public_key()), None).unwrap();
        assert!(v.ok, "{:?}", v.problems);
        assert_eq!((v.anchor_seq, v.first_seq, v.entries), (30, Some(31), 5));
        // Tampering after pruning is still found, and so is a forged anchor.
        c.execute("UPDATE audit_anchor SET hash = ?1", [GENESIS]).unwrap();
        let v = verify(&c, Some(&key.public_key()), None).unwrap();
        assert!(!v.ok);
    }

    #[test]
    fn pruning_refuses_a_broken_chain() {
        let c = db();
        let (key, _) = AuditKey::generate().unwrap();
        append(&c, Some(&key), kind::SERVICE_STARTED, "SYSTEM", "agent", "{}", UtcTimestamp::now() - khandaq_time::Duration::days(400))
            .unwrap();
        add(&c, &key, 3);
        c.execute("UPDATE audit_chain SET body = '{\"x\":1}' WHERE seq = 2", []).unwrap();
        assert!(prune(&c, &key, UtcTimestamp::now()).unwrap().is_err());
        assert_eq!(entries(&c).unwrap().len(), 4);
    }

    #[test]
    fn hashes_are_unambiguous() {
        let a = row_hash(1, "t", "ab", "c", "", "", GENESIS);
        let b = row_hash(1, "t", "a", "bc", "", "", GENESIS);
        assert_ne!(a, b);
    }
}
