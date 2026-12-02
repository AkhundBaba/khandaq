//! Quarantine actions (`av.quarantine`, `av.restore`, `av.delete`), the
//! `av.quarantine.items` check, and what the automatic response picks.
//!
//! `av.quarantine` with `kill=1` first stops every process running the file
//! (and what they started; see `procs.rs`), so a running program can be
//! moved. The agent's `av-response` policy plans it on its own for
//! Malicious detections from the file watch and scheduled scans
//! ([`auto_candidates`]); Suspicious ones wait for a person unless the
//! settings say otherwise.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use khandaq_core::{
    Action, ActionMeta, ActionOutcome, ActionPlan, Check, CheckContext, CheckError, CheckMeta, Domain, Finding, FixRef, ItemOutcome,
    PlanItem, Progress, Severity, Status, Targets,
};
use khandaq_time::UtcTimestamp;

use crate::engine::{self, FileOutcome, ScanOptions};
use crate::procs;
use crate::quarantine::{self as store, Quarantine, QuarantineItem, Reason};

fn arg<'a>(args: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str, CheckError> {
    args.get(key).map(|s| s.trim()).filter(|s| !s.is_empty()).ok_or_else(|| CheckError::Other(format!("missing argument `{key}`")))
}

fn outcome(meta: &ActionMeta, started: khandaq_time::UtcTimestamp, approved_by: &str, item: ItemOutcome) -> ActionOutcome {
    let items = vec![item];
    ActionOutcome {
        action_id: meta.id.into(),
        status: ActionOutcome::status_from(&items),
        started_at: started,
        finished_at: UtcTimestamp::now(),
        items,
        reboot_required: false,
        approved_by: approved_by.into(),
    }
}

/// `av.quarantine`: moves the file in `path` into quarantine.
pub struct QuarantineFile {
    meta: ActionMeta,
    store: Quarantine,
}

impl QuarantineFile {
    pub fn new() -> Self {
        Self::with_store(Quarantine::system())
    }

    pub fn with_store(store: Quarantine) -> Self {
        Self {
            meta: ActionMeta {
                id: "av.quarantine",
                title: "Quarantine file",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                description: "Moves a flagged file into a locked folder where it cannot run. It can be restored later.",
                requires_admin: true,
                reversible: true,
            },
            store,
        }
    }
}

impl Default for QuarantineFile {
    fn default() -> Self {
        Self::new()
    }
}

impl Action for QuarantineFile {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    /// Pins the file's SHA-256 into the plan (the agent stores plans, so a
    /// client cannot change it); apply quarantines only a file with that hash.
    fn plan(&self, _ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let path = PathBuf::from(arg(args, "path")?);
        let (sha256, size) = store::fingerprint(&path).map_err(|e| CheckError::Other(format!("{}: {e}", path.display())))?;
        if let Some(detected) = args.get("sha256").filter(|d| !d.eq_ignore_ascii_case(&sha256)) {
            return Err(CheckError::Other(format!(
                "{} changed since it was detected (SHA-256 {detected}, now {sha256}); scan it again",
                path.display()
            )));
        }
        let mut args = args.clone();
        args.insert("sha256".into(), sha256.clone());
        let mut warnings = Vec::new();
        if !args.contains_key("rule") {
            warnings.push("No rule was given; the file will be scanned again to record why it was quarantined.".into());
        }
        let mut items = vec![PlanItem {
            name: path.display().to_string(),
            from: Some(format!("{size} bytes, SHA-256 {sha256}")),
            to: Some(self.store.root().display().to_string()),
        }];
        if kill_requested(&args) {
            let procs = procs::snapshot();
            for pid in procs::tree(&procs, &procs::users_of(&procs, &path), std::process::id()) {
                let name = procs.iter().find(|p| p.pid == pid).map(|p| p.name.clone()).unwrap_or_default();
                items.push(PlanItem { name: format!("{name} (process {pid})"), from: Some("running".into()), to: Some("stopped".into()) });
            }
        }
        Ok(ActionPlan {
            action_id: self.meta.id.into(),
            args,
            summary: format!(
                "Move {} into quarantine",
                path.file_name().map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned())
            ),
            items,
            reboot_may_be_required: false,
            warnings,
            planned_at: UtcTimestamp::now(),
        })
    }

    fn apply(
        &self,
        _ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        progress: &dyn Fn(Progress),
        _cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        let started = UtcTimestamp::now();
        let path = PathBuf::from(arg(&plan.args, "path")?);
        let sha256 = arg(&plan.args, "sha256")?;
        progress(Progress { current: path.display().to_string(), done: 0, total: 1 });
        let mut items = Vec::new();
        // Processes are looked up again now: the ones in the plan may have exited or started others.
        if kill_requested(&plan.args) && store::fingerprint(&path).is_ok_and(|(h, _)| h.eq_ignore_ascii_case(sha256)) {
            for s in procs::stop_users(&path) {
                items.push(ItemOutcome {
                    name: format!("{} (process {})", s.name, s.pid),
                    succeeded: s.ok,
                    detail: Some(if s.ok { "stopped".into() } else { "could not be stopped".into() }),
                });
            }
            if !items.is_empty() {
                // Give Windows a moment to release the image file.
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
        }
        let reason = reason_for(&path, plan.args.get("rule").cloned(), plan.args.get("detected_by").cloned());
        let item = match self.store.quarantine(&path, sha256, reason) {
            Ok(q) => ItemOutcome {
                name: path.display().to_string(),
                succeeded: true,
                detail: Some(format!("quarantined as {} · sha256 {}", q.id, q.sha256)),
            },
            Err(e) => ItemOutcome { name: path.display().to_string(), succeeded: false, detail: Some(e.to_string()) },
        };
        if item.succeeded {
            crate::scan::mark_handled(&path, sha256, approved_by);
        }
        items.insert(0, item);
        progress(Progress { current: path.display().to_string(), done: 1, total: 1 });
        Ok(ActionOutcome {
            action_id: self.meta.id.into(),
            status: ActionOutcome::status_from(&items[..1]),
            started_at: started,
            finished_at: UtcTimestamp::now(),
            items,
            reboot_required: false,
            approved_by: approved_by.into(),
        })
    }
}

fn kill_requested(args: &BTreeMap<String, String>) -> bool {
    args.get("kill").is_some_and(|v| v == "1" || v == "true")
}

/// Who found a detection, as far as the automatic response is concerned.
pub const AUTO_SOURCES: &[&str] = &["av.realtime.files", "av.realtime.removable", "av.scan.scheduled"];

/// The quarantines the automatic response should plan now: unresolved
/// detections from the file watch or a scheduled scan whose tier the
/// settings allow, newest first, one per file. `tried` holds (path, sha256)
/// pairs already attempted, so a failure is not retried every minute.
pub fn auto_candidates(
    records: &[crate::scan::DetectionRecord],
    cfg: &crate::config::AutoResponse,
    tried: &std::collections::HashSet<(String, String)>,
) -> Vec<FixRef> {
    use crate::rules::Confidence;
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    let mut sorted: Vec<&crate::scan::DetectionRecord> = records.iter().collect();
    sorted.sort_by_key(|r| std::cmp::Reverse(r.found_at));
    for r in sorted {
        // Only a high or critical detection is removed unasked; a medium
        // match (a script pattern quoted in source code, say) is reported.
        let allowed = r.detection.info.severity >= khandaq_core::Severity::High
            && match r.detection.info.confidence {
                Confidence::Malicious => cfg.quarantine_malicious,
                Confidence::Suspicious => cfg.quarantine_suspicious,
                Confidence::Pua => false,
            };
        let key = (r.path.display().to_string(), r.sha256.clone());
        if !allowed
            || r.handled_by.is_some()
            || !AUTO_SOURCES.contains(&r.found_by.as_str())
            || tried.contains(&key)
            || !seen.insert(key.clone())
        {
            continue;
        }
        out.push(
            FixRef::new("av.quarantine")
                .arg("path", &key.0)
                .arg("sha256", &r.sha256)
                .arg("rule", &r.detection.info.rule)
                .arg("detected_by", &r.found_by)
                .arg("kill", if cfg.kill_processes { "1" } else { "0" }),
        );
    }
    out
}

static URGENT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Tells the automatic response a new detection is waiting (the file watch
/// calls it), so it runs within seconds rather than at its next tick.
pub fn wake_response() {
    URGENT.store(true, std::sync::atomic::Ordering::Release);
}

/// Whether [`wake_response`] was called since the last check.
pub fn take_wake() -> bool {
    URGENT.swap(false, std::sync::atomic::Ordering::AcqRel)
}

/// The rule to record: the one given, else whatever matches now.
fn reason_for(path: &Path, rule: Option<String>, detected_by: Option<String>) -> Reason {
    let mut reason = Reason { rule, rule_source: None, detected_by };
    if let Ok(engine) = engine::shared()
        && let FileOutcome::Scanned(r) = engine.scanner(ScanOptions::default()).scan_path(path)
    {
        let hit = r.detections.iter().find(|d| reason.rule.as_deref().is_none_or(|want| want == d.info.rule)).or(r.detections.first());
        if let Some(d) = hit {
            reason.rule = reason.rule.or_else(|| Some(d.info.rule.clone()));
            reason.rule_source = Some(format!("{} · {} ({})", d.info.source, d.info.author, d.info.license));
        }
    }
    reason
}

/// `av.restore` / `av.delete`, both keyed by quarantine `id`.
pub struct QuarantineItemAction {
    meta: ActionMeta,
    restore: bool,
    store: Quarantine,
}

impl QuarantineItemAction {
    pub fn restore() -> Self {
        Self::restore_in(Quarantine::system())
    }

    pub fn delete() -> Self {
        Self::delete_in(Quarantine::system())
    }

    pub fn restore_in(store: Quarantine) -> Self {
        Self {
            meta: ActionMeta {
                id: "av.restore",
                title: "Restore quarantined file",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                description: "Puts a quarantined file back where it was, after checking it is unchanged.",
                requires_admin: true,
                reversible: true,
            },
            restore: true,
            store,
        }
    }

    pub fn delete_in(store: Quarantine) -> Self {
        Self {
            meta: ActionMeta {
                id: "av.delete",
                title: "Delete quarantined file permanently",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                description: "Permanently deletes a quarantined file. This cannot be undone.",
                requires_admin: true,
                reversible: false,
            },
            restore: false,
            store,
        }
    }

    fn item(&self, args: &BTreeMap<String, String>) -> Result<QuarantineItem, CheckError> {
        let id = arg(args, "id")?;
        self.store.get(id).map_err(|e| CheckError::Other(format!("quarantine item {id}: {e}")))
    }
}

impl Action for QuarantineItemAction {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, _ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let item = self.item(args)?;
        let original = item.original_path.display().to_string();
        let mut warnings = Vec::new();
        let (summary, to) = if self.restore {
            if item.original_path.exists() {
                warnings.push(format!("{original} exists again; restore will fail until it is moved away."));
            }
            if let Some(rule) = &item.rule {
                warnings.push(format!("This file matched {rule}. Only restore it if you are sure it is safe."));
            }
            (format!("Restore {original}"), Some(original.clone()))
        } else {
            warnings.push("The file is deleted permanently and cannot be restored.".into());
            (format!("Permanently delete the quarantined copy of {original}"), Some("deleted".into()))
        };
        Ok(ActionPlan {
            action_id: self.meta.id.into(),
            args: args.clone(),
            summary,
            items: vec![PlanItem { name: original, from: Some(format!("quarantine item {}", item.id)), to }],
            reboot_may_be_required: false,
            warnings,
            planned_at: UtcTimestamp::now(),
        })
    }

    fn apply(
        &self,
        _ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        _progress: &dyn Fn(Progress),
        _cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        let started = UtcTimestamp::now();
        let id = arg(&plan.args, "id")?;
        let name = plan.items.first().map(|i| i.name.clone()).unwrap_or_else(|| id.to_string());
        let result = if self.restore {
            self.store.restore(id).map(|p| format!("restored to {}", p.display()))
        } else {
            self.store.delete(id).map(|i| format!("deleted (sha256 {})", i.sha256))
        };
        let item = match result {
            Ok(detail) => ItemOutcome { name, succeeded: true, detail: Some(detail) },
            Err(e) => ItemOutcome { name, succeeded: false, detail: Some(e.to_string()) },
        };
        Ok(outcome(&self.meta, started, approved_by, item))
    }
}

/// `av.quarantine.items`: what is in quarantine (Info).
pub struct QuarantineItems {
    meta: CheckMeta,
    store: Quarantine,
}

impl QuarantineItems {
    pub fn new() -> Self {
        Self::with_store(Quarantine::system())
    }

    pub fn with_store(store: Quarantine) -> Self {
        Self {
            meta: CheckMeta {
                id: "av.quarantine.items",
                title: "Quarantined files",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                severity: Severity::Info,
                description: "Files Al-Khandaq moved into quarantine. They cannot run; each can be restored or deleted.",
                requires_admin: false,
                interval: Duration::from_secs(15 * 60),
            },
            store,
        }
    }
}

impl Default for QuarantineItems {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for QuarantineItems {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let items = match self.store.list() {
            Ok(items) => items,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Ok(vec![
                    self.meta.error("Reading the quarantine needs administrator rights").key("sum.av.quarantine.items.no_admin", &[]),
                ]);
            }
            Err(e) => return Err(e.into()),
        };
        if items.is_empty() {
            return Ok(vec![self.meta.pass("Quarantine is empty").key("sum.av.quarantine.items.empty", &[])]);
        }
        Ok(items.iter().map(|i| item_finding(&self.meta, i)).collect())
    }
}

fn item_finding(meta: &CheckMeta, i: &QuarantineItem) -> Finding {
    let mut f = meta
        .finding(Status::Pass, format!("{} is quarantined", i.original_path.display()))
        .key("sum.av.quarantine.items.item", &[("path", &i.original_path.display().to_string())])
        .evidence("id", &i.id)
        .evidence("original_path", i.original_path.display())
        .evidence("sha256", &i.sha256)
        .evidence("size", i.size)
        .evidence("quarantined_at", i.quarantined_at.to_rfc3339())
        .fix(FixRef::new("av.restore").arg("id", &i.id));
    if let Some(r) = &i.rule {
        f = f.evidence("rule", r);
    }
    if let Some(s) = &i.rule_source {
        f = f.evidence("rule_source", s);
    }
    if let Some(d) = &i.detected_by {
        f = f.evidence("detected_by", d);
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> CheckContext {
        CheckContext::detect()
    }

    #[test]
    fn quarantine_restore_delete_through_actions() {
        let dir = tempfile::tempdir().unwrap();
        let store = Quarantine::new(dir.path().join("q"));
        let file = dir.path().join("x.bin");
        std::fs::write(&file, b"payload").unwrap();

        let q = QuarantineFile::with_store(store.clone());
        let args: BTreeMap<String, String> =
            [("path".to_string(), file.display().to_string()), ("rule".to_string(), "KQ_Test".to_string())].into();
        let plan = q.plan(&ctx(), &args).unwrap();
        assert_eq!(plan.items.len(), 1);
        assert!(file.exists(), "planning must not change anything");
        assert_eq!(plan.args["sha256"], crate::engine::sha256_file(&file).unwrap());
        let out = q.apply(&ctx(), &plan, "tester", &|_| {}, &|| false).unwrap();
        assert_eq!(out.status, khandaq_core::OutcomeStatus::Succeeded, "{out:?}");
        assert!(!file.exists());

        let listed = QuarantineItems::with_store(store.clone()).run(&ctx()).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].evidence["rule"], "KQ_Test");
        let id = listed[0].evidence["id"].clone();

        let r = QuarantineItemAction::restore_in(store.clone());
        let plan = r.plan(&ctx(), &[("id".to_string(), id.clone())].into()).unwrap();
        r.apply(&ctx(), &plan, "tester", &|_| {}, &|| false).unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"payload");

        // Quarantine again, then delete.
        let plan = q.plan(&ctx(), &args).unwrap();
        q.apply(&ctx(), &plan, "tester", &|_| {}, &|| false).unwrap();
        let id = store.list().unwrap()[0].id.clone();
        let d = QuarantineItemAction::delete_in(store.clone());
        let plan = d.plan(&ctx(), &[("id".to_string(), id)].into()).unwrap();
        assert!(!plan.warnings.is_empty());
        d.apply(&ctx(), &plan, "tester", &|_| {}, &|| false).unwrap();
        assert!(store.list().unwrap().is_empty());
        assert!(!file.exists());
    }

    /// Regression for P0-2: the file is swapped between plan and apply.
    #[test]
    fn apply_refuses_a_file_swapped_after_the_plan() {
        let dir = tempfile::tempdir().unwrap();
        let store = Quarantine::new(dir.path().join("q"));
        let file = dir.path().join("x.bin");
        std::fs::write(&file, b"payload").unwrap();
        let q = QuarantineFile::with_store(store.clone());
        let args: BTreeMap<String, String> = [("path".to_string(), file.display().to_string())].into();
        let plan = q.plan(&ctx(), &args).unwrap();
        std::fs::write(&file, b"someone else's file now").unwrap();
        let out = q.apply(&ctx(), &plan, "tester", &|_| {}, &|| false).unwrap();
        assert_ne!(out.status, khandaq_core::OutcomeStatus::Succeeded, "{out:?}");
        assert!(out.items[0].detail.as_deref().unwrap_or("").contains("changed since it was detected"), "{out:?}");
        assert_eq!(std::fs::read(&file).unwrap(), b"someone else's file now");
        assert!(store.list().unwrap().is_empty());
    }

    #[test]
    fn only_high_malicious_detections_are_removed_unasked() {
        use crate::rules::{Confidence, RuleInfo};
        let rec = |name: &str, severity: khandaq_core::Severity| crate::scan::DetectionRecord {
            path: name.into(),
            sha256: format!("{name:0>64}"),
            detection: crate::engine::Detection {
                engine: "yara-x".into(),
                info: RuleInfo {
                    rule: "R".into(),
                    namespace: "khandaq".into(),
                    severity,
                    author: String::new(),
                    source: String::new(),
                    source_url: None,
                    license: String::new(),
                    description: None,
                    confidence: Confidence::Malicious,
                },
                member: None,
            },
            found_by: "av.realtime.files".into(),
            found_at: khandaq_time::UtcTimestamp::now(),
            second_opinion: vec![],
            second_opinion_keys: Vec::new(),
            signer: None,
            handled_by: None,
        };
        let recs =
            [rec("a", khandaq_core::Severity::Critical), rec("b", khandaq_core::Severity::High), rec("c", khandaq_core::Severity::Medium)];
        let picked = auto_candidates(&recs, &crate::config::AutoResponse::default(), &Default::default());
        let paths: Vec<&str> = picked.iter().map(|f| f.args["path"].as_str()).collect();
        assert_eq!(paths.len(), 2);
        assert!(!paths.contains(&"c"), "a medium match is reported, not removed");
    }

    #[test]
    fn plan_refuses_a_hash_other_than_the_detections() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("x.bin");
        std::fs::write(&file, b"payload").unwrap();
        let q = QuarantineFile::with_store(Quarantine::new(dir.path().join("q")));
        let args: BTreeMap<String, String> =
            [("path".to_string(), file.display().to_string()), ("sha256".to_string(), "00".repeat(32))].into();
        assert!(q.plan(&ctx(), &args).is_err());
    }
}
