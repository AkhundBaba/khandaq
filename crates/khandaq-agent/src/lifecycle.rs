//! The agent watching itself: start and stop records, configuration
//! changes, the audit trail's integrity, its own binaries and (Windows) the
//! service's permissions.
//!
//! At start ([`on_start`]) the agent
//! - loads (or creates) its audit signing key and signs the chain head;
//! - appends `service.started`, saying whether the previous run ended with
//!   a clean stop (no `service.stopped` after the last start means it was
//!   killed, crashed or the machine lost power), and `config.changed` when
//!   `agent.toml` differs from what the previous start loaded;
//! - verifies the audit trail, its own binaries (`selfcheck`) and the
//!   service DACL (`service_acl`, Windows), and repairs the DACL.
//!
//! [`spawn_watch`] repeats the checkpoint, the verification and the DACL
//! comparison every [`WATCH_EVERY`], and looks for stopped trays
//! (`selfprotect`) every minute. [`on_stop`] appends `service.stopped`
//! and signs the head. The results feed [`IntegrityCheck`]: the findings
//! `agent.audit.integrity`, `agent.self.integrity` and
//! `agent.service.protection` in every report, and `agent.self.alerts`
//! (`selfprotect`) when someone muted alerts or their tray stopped.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use khandaq_core::ipc::AuditVerification;
use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, StopToken, Targets};
use serde_json::json;

use crate::agent::Shared;
use crate::audit::{self, HeadFile, kind};
use crate::paths::Paths;
use crate::store::Store;

/// How often the watch thread checks.
pub const WATCH_EVERY: Duration = Duration::from_secs(60 * 60);

pub const SELF_INTEGRITY_FINDING: &str = "agent.self.integrity";
pub const SERVICE_PROTECTION_FINDING: &str = "agent.service.protection";

/// The latest results, for [`IntegrityCheck`].
#[derive(Default)]
struct State {
    audit: Option<AuditVerification>,
    audit_error: Option<String>,
    binaries: Option<crate::selfcheck::Report>,
    service: Option<crate::service_acl::Status>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    let mut g = STATE.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(State::default))
}

/// Gives the store its signing key. Without one (the key cannot be read
/// or made) the chain is still written, unsigned, and `agent.audit.integrity`
/// says so.
pub fn init_audit(store: &mut Store, paths: &Paths) {
    match audit::load_or_create_key(paths) {
        Ok((key, created)) => {
            let key = Arc::new(key);
            if created {
                tracing::info!(key = %key.id(), "audit signing key created");
                let body = json!({"key_id": key.id(), "public_key": hex(&key.public_key())});
                if let Err(e) = store.record(kind::KEY_CREATED, "agent", &key.id(), &body) {
                    tracing::error!(error = %e, "could not record the new audit key");
                }
            }
            let head_paths = paths.clone();
            let writer: crate::store::HeadWriter = Box::new(move |h: &HeadFile| {
                let json = serde_json::to_vec_pretty(h).unwrap_or_default();
                if let Err(e) = head_paths.state().and_then(|d| d.write_atomic(audit::HEAD_FILE, &json)) {
                    tracing::warn!(error = %e, "could not write {}", audit::HEAD_FILE);
                }
            });
            if let Err(e) = store.set_audit_signer(key, Some(writer)) {
                tracing::error!(error = %e, "could not sign the audit trail");
            }
        }
        Err(e) => {
            tracing::error!(error = %e, "no audit signing key; the audit trail is chained but unsigned");
            with_state(|s| s.audit_error = Some(e));
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn read_head(paths: &Paths) -> Option<HeadFile> {
    let text = std::fs::read(paths.state_dir().join(audit::HEAD_FILE)).ok()?;
    serde_json::from_slice(&text).ok()
}

fn sha256_file(path: &std::path::Path) -> String {
    match std::fs::read(path) {
        Ok(bytes) => hex(ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref()),
        Err(_) => "absent".into(),
    }
}

/// Who the agent runs as, for its own records.
fn agent_actor() -> String {
    if cfg!(windows) { std::env::var("USERNAME").map_or_else(|_| "agent".into(), |u| u.to_string()) } else { "root".into() }
}

/// Records the start, the previous stop and configuration changes, then verifies everything.
pub fn on_start(shared: &Arc<Shared>, paths: &Paths) {
    let config_path = shared.info.get().map(|i| i.config_path.clone());
    let config_sha = config_path.as_deref().map(sha256_file).unwrap_or_else(|| "absent".into());
    let last = shared.with_store(|s| s.audit_last(&[kind::SERVICE_STARTED, kind::SERVICE_STOPPED])).unwrap_or(None);
    let previous = match &last {
        None => "first start",
        Some(e) if e.kind == kind::SERVICE_STOPPED => "clean stop",
        Some(_) => "ended without a clean stop (killed, crashed or power lost)",
    };
    let last_config = shared
        .with_store(|s| s.audit_last(&[kind::SERVICE_STARTED]))
        .ok()
        .flatten()
        .and_then(|e| serde_json::from_str::<serde_json::Value>(&e.body).ok())
        .and_then(|b| b.get("config_sha256").and_then(|v| v.as_str()).map(str::to_string));
    let body = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "pid": std::process::id(),
        "elevated": shared.ctx.is_elevated,
        "exe": std::env::current_exe().ok(),
        "config": config_path,
        "config_sha256": config_sha,
        "previous_run": previous,
    });
    let actor = agent_actor();
    let record = |kind: &str, subject: &str, body: &serde_json::Value| {
        if let Err(e) = shared.with_store(|s| s.record(kind, &actor, subject, body)) {
            tracing::error!(error = %e, kind, "could not append to the audit trail");
        }
    };
    record(kind::SERVICE_STARTED, "agent", &body);
    if last.as_ref().is_some_and(|e| e.kind == kind::SERVICE_STARTED) {
        tracing::warn!("the previous agent run ended without a clean stop");
    }
    if let Some(before) = last_config
        && before != config_sha
    {
        tracing::warn!(from = %before, to = %config_sha, "agent.toml changed since the previous start");
        record(kind::CONFIG_CHANGED, "agent.toml", &json!({"path": config_path, "from_sha256": before, "to_sha256": config_sha}));
    }

    let binaries = crate::selfcheck::verify_installed();
    if !binaries.ok() {
        tracing::error!(problems = ?binaries.problems, "agent binaries do not match their manifest");
        record(kind::SELF_INTEGRITY, "binaries", &serde_json::to_value(&binaries).unwrap_or_default());
    }
    with_state(|s| s.binaries = Some(binaries));
    watch_once(shared, paths, true);
}

/// One round of the watch: sign the head, verify, compare the service DACL.
fn watch_once(shared: &Arc<Shared>, paths: &Paths, at_start: bool) {
    let _ = shared.with_store(|s| s.audit_checkpoint());
    let v = verify_with(shared, paths);
    if !v.ok {
        tracing::error!(problems = ?v.problems, "the audit trail does not verify");
    }
    with_state(|s| s.audit = Some(v));

    let status = crate::service_acl::check_and_repair(at_start);
    if let Some(change) = status.change.as_ref() {
        let body = json!({"before": change.before, "after": change.after, "repaired": status.repaired});
        if let Err(e) = shared.with_store(|s| s.record(kind::SERVICE_DACL_CHANGED, "scm", "service", &body)) {
            tracing::error!(error = %e, "could not record the service permission change");
        }
    }
    with_state(|s| s.service = Some(status));
}

fn verify_with(shared: &Shared, paths: &Paths) -> AuditVerification {
    let key = audit::load_public_key(paths).ok();
    let head = read_head(paths);
    shared
        .with_store(|s| s.audit_verify(key.as_deref(), head.as_ref()))
        .unwrap_or_else(|e| AuditVerification { problems: vec![format!("the audit trail could not be read: {e}")], ..Default::default() })
}

/// `audit_verify` over IPC.
pub fn verify_audit(shared: &Shared) -> AuditVerification {
    let v = match shared.info.get() {
        Some(info) => verify_with(shared, &info.paths),
        None => shared.with_store(|s| s.audit_verify(None, None)).unwrap_or_default(),
    };
    with_state(|s| s.audit = Some(v.clone()));
    v
}

/// Repeats [`watch_once`] until `stop`.
pub fn spawn_watch(shared: &Arc<Shared>, paths: &Paths, stop: &StopToken) -> Option<std::thread::JoinHandle<()>> {
    let (shared, paths, stop) = (shared.clone(), paths.clone(), stop.clone());
    std::thread::Builder::new()
        .name("self-watch".into())
        .spawn(move || {
            let mut last = std::time::Instant::now();
            while !stop.wait(crate::selfprotect::SWEEP_EVERY) {
                crate::selfprotect::sweep(&shared);
                if last.elapsed() >= WATCH_EVERY {
                    last = std::time::Instant::now();
                    watch_once(&shared, &paths, false);
                }
            }
        })
        .ok()
}

/// Records the stop and signs the head.
pub fn on_stop(shared: &Shared) {
    let body = json!({"pid": std::process::id()});
    if let Err(e) =
        shared.with_store(|s| s.record(kind::SERVICE_STOPPED, &agent_actor(), "agent", &body).and_then(|_| s.audit_checkpoint()))
    {
        tracing::error!(error = %e, "could not record the stop in the audit trail");
    }
}

// ---------------------------------------------------------------- findings

/// The agent's findings about itself.
pub struct IntegrityCheck {
    meta: CheckMeta,
}

impl IntegrityCheck {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: audit::INTEGRITY_FINDING,
                title: "Al-Khandaq's own integrity",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                severity: Severity::High,
                description: "The audit trail verifies (hash chain and signed checkpoints), the agent's programs match \
                              their installed hashes, and only SYSTEM and Administrators can stop or reconfigure the service.",
                requires_admin: false,
                interval: Duration::from_secs(60 * 60),
            },
        }
    }
}

impl Default for IntegrityCheck {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for IntegrityCheck {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(with_state(|s| findings(&self.meta, s)))
    }
}

fn findings(meta: &CheckMeta, s: &State) -> Vec<Finding> {
    let mut out = Vec::new();
    out.push(match (&s.audit, &s.audit_error) {
        (Some(v), _) if !v.ok => meta
            .fail(format!(
                "The agent's audit trail was altered ({} problem{})",
                v.problems.len(),
                if v.problems.len() == 1 { "" } else { "s" }
            ))
            .key("sum.agent.audit.integrity.altered", &[("n", &v.problems.len().to_string())])
            .severity_is(Severity::High)
            .evidence("problems", v.problems.iter().take(10).cloned().collect::<Vec<_>>().join("; "))
            .evidence("entries", v.entries)
            .evidence("signed_up_to", v.signed_up_to)
            .remediation(
                "Something other than the agent changed khandaq.db. Keep a copy of the data folder for investigation, \
                 run `khandaq audit verify` for details, and check who has administrator access to this computer.",
            ),
        (_, Some(e)) => meta
            .warn("The audit trail is chained but not signed: the agent has no signing key")
            .key("sum.agent.audit.integrity.unsigned", &[])
            .severity_is(Severity::Medium)
            .evidence("error", e),
        (Some(v), None) if !v.signatures_checked => meta
            .warn("The audit trail's chain verifies, but its signatures could not be checked")
            .key("sum.agent.audit.integrity.signatures_unchecked", &[])
            .severity_is(Severity::Low)
            .evidence("entries", v.entries),
        (Some(v), None) => meta
            .pass(format!("The audit trail verifies ({} records, signed up to record {})", v.entries, v.signed_up_to))
            .key("sum.agent.audit.integrity.ok", &[("n", &v.entries.to_string()), ("signed_up_to", &v.signed_up_to.to_string())])
            .evidence("entries", v.entries)
            .evidence("key_id", v.key_id.clone().unwrap_or_default())
            .evidence("anchor_seq", v.anchor_seq),
        (None, None) => meta
            .finding(khandaq_core::Status::Error, "The audit trail has not been verified yet")
            .key("sum.agent.audit.integrity.not_verified", &[]),
    });
    let self_meta = CheckMeta { id: SELF_INTEGRITY_FINDING, ..meta.clone() };
    if let Some(b) = &s.binaries {
        out.push(crate::selfcheck::finding(&self_meta, b));
    }
    let svc_meta = CheckMeta { id: SERVICE_PROTECTION_FINDING, ..meta.clone() };
    if let Some(st) = &s.service {
        out.extend(crate::service_acl::finding(&svc_meta, st));
    }
    out.extend(crate::selfprotect::findings(&CheckMeta { id: crate::selfprotect::ALERTS_FINDING, ..meta.clone() }));
    out
}

/// Sets a finding's severity in a builder chain.
trait SeverityIs {
    fn severity_is(self, s: Severity) -> Self;
}

impl SeverityIs for Finding {
    fn severity_is(mut self, s: Severity) -> Self {
        self.severity = s;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    fn meta() -> CheckMeta {
        IntegrityCheck::new().meta().clone()
    }

    #[test]
    fn a_broken_chain_is_a_high_failure() {
        let s = State {
            audit: Some(AuditVerification { ok: false, problems: vec!["row 4 was changed".into()], ..Default::default() }),
            ..Default::default()
        };
        let f = &findings(&meta(), &s)[0];
        assert_eq!((f.check_id.as_str(), f.status, f.severity), (audit::INTEGRITY_FINDING, Status::Fail, Severity::High));
        assert!(f.evidence["problems"].contains("row 4"));
    }

    #[test]
    fn a_good_chain_passes_and_a_missing_key_warns() {
        let s = State {
            audit: Some(AuditVerification { ok: true, signatures_checked: true, entries: 3, ..Default::default() }),
            ..Default::default()
        };
        assert_eq!(findings(&meta(), &s)[0].status, Status::Pass);
        let s = State { audit_error: Some("denied".into()), ..Default::default() };
        assert_eq!(findings(&meta(), &s)[0].status, Status::Warn);
    }

    /// The end-to-end case the task asks for: a row of `audit_log` edited
    /// in the database file is caught by `verify`.
    #[test]
    fn verify_detects_a_tampered_audit_log_row() {
        let dir = std::env::temp_dir().join(format!("kq-audit-tamper-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = Paths::new(&dir);
        paths.create().unwrap();
        let mut store = Store::open(&paths.db()).unwrap();
        init_audit(&mut store, &paths);
        let plan = khandaq_core::ActionPlan {
            action_id: "t.act".into(),
            args: Default::default(),
            summary: "x".into(),
            items: vec![],
            reboot_may_be_required: false,
            warnings: vec![],
            planned_at: khandaq_time::UtcTimestamp::now(),
        };
        store.audit_started("r1", &plan, r"PC\amr", None, khandaq_time::UtcTimestamp::now()).unwrap();
        let outcome = khandaq_core::ActionOutcome {
            action_id: "t.act".into(),
            status: khandaq_core::OutcomeStatus::Succeeded,
            started_at: khandaq_time::UtcTimestamp::now(),
            finished_at: khandaq_time::UtcTimestamp::now(),
            items: vec![],
            reboot_required: false,
            approved_by: r"PC\amr".into(),
        };
        store.audit_finished("r1", &outcome).unwrap();
        store.audit_checkpoint().unwrap();
        let key = audit::load_public_key(&paths).unwrap();
        let head = read_head(&paths);
        assert!(head.is_some(), "the head file is written");
        let v = store.audit_verify(Some(&key), head.as_ref()).unwrap();
        assert!(v.ok, "{:?}", v.problems);
        drop(store);

        // Someone with write access to the file rewrites who approved the run.
        let conn = rusqlite::Connection::open(paths.db()).unwrap();
        conn.execute("UPDATE audit_log SET approved_by = 'PC\\mallory' WHERE run_id = 'r1'", []).unwrap();
        drop(conn);
        let store = Store::open(&paths.db()).unwrap();
        let v = store.audit_verify(Some(&key), head.as_ref()).unwrap();
        assert!(!v.ok);
        assert!(v.problems.iter().any(|p| p.contains("approver changed")), "{:?}", v.problems);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
