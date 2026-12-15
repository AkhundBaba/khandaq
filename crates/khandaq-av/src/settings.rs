//! `av.settings.set`: the only way the antivirus settings change.
//!
//! The `settings` argument is the whole new [`AvConfig`] as JSON. Planning
//! validates it (exclusions especially) and lists every difference, one
//! line per changed setting and per added or removed exclusion, so the plan
//! a person approves says exactly what changes. Applying stamps who added
//! each new exclusion and when, writes `av.json` and reloads the engine.
//! Like every action run, it is recorded in the agent's audit log.

use std::collections::BTreeMap;

use khandaq_core::{
    Action, ActionMeta, ActionOutcome, ActionPlan, CheckContext, CheckError, Domain, ItemOutcome, PlanItem, Progress, Targets,
};
use khandaq_time::UtcTimestamp;
use serde_json::Value;

use crate::config::{AvConfig, Exclusion};

pub struct SetSettings {
    meta: ActionMeta,
}

impl SetSettings {
    pub fn new() -> Self {
        Self {
            meta: ActionMeta {
                id: "av.settings.set",
                title: "Change antivirus settings",
                domain: Domain::Software,
                targets: Targets::ALL.with(Targets::MACOS),
                description: "Changes the antivirus settings (schedule, automatic response, exclusions) given in the `settings` argument.",
                requires_admin: true,
                reversible: true,
            },
        }
    }
}

impl Default for SetSettings {
    fn default() -> Self {
        Self::new()
    }
}

/// Parses and validates the `settings` argument.
pub fn parse(args: &BTreeMap<String, String>) -> Result<AvConfig, CheckError> {
    let text = args.get("settings").ok_or_else(|| CheckError::Other("missing argument `settings`".into()))?;
    let mut cfg: AvConfig = serde_json::from_str(text).map_err(|e| CheckError::Other(format!("settings: {e}")))?;
    cfg.exclusions = cfg.exclusions.into_iter().map(Exclusion::normalised).collect();
    for e in &cfg.exclusions {
        e.validate().map_err(CheckError::Other)?;
    }
    if cfg.schedule.hour > 23 || cfg.schedule.weekday.is_some_and(|d| d > 6) || cfg.schedule.every_days > 60 {
        return Err(CheckError::Other("schedule: hour 0–23, weekday 0–6, at most every 60 days".into()));
    }
    if cfg.schedule.quiet_hours.is_some_and(|q| q.start > 23 || q.end > 23) {
        return Err(CheckError::Other("schedule: quiet hours must be 0–23".into()));
    }
    let mut seen = std::collections::HashSet::new();
    cfg.exclusions.retain(|e| seen.insert((e.kind, e.value.to_ascii_lowercase())));
    Ok(cfg)
}

/// One plan line per difference between `old` and `new`.
pub fn diff(old: &AvConfig, new: &AvConfig) -> Vec<PlanItem> {
    let mut items = Vec::new();
    let (Ok(Value::Object(a)), Ok(Value::Object(b))) = (serde_json::to_value(old), serde_json::to_value(new)) else { return items };
    for (k, nv) in &b {
        if k == "exclusions" {
            continue;
        }
        let ov = a.get(k).cloned().unwrap_or(Value::Null);
        match (&ov, nv) {
            (Value::Object(oo), Value::Object(no)) => {
                for (sk, sv) in no {
                    let o = oo.get(sk).cloned().unwrap_or(Value::Null);
                    if &o != sv {
                        items.push(PlanItem { name: format!("{k}.{sk}"), from: Some(o.to_string()), to: Some(sv.to_string()) });
                    }
                }
            }
            _ if &ov != nv => items.push(PlanItem { name: k.clone(), from: Some(ov.to_string()), to: Some(nv.to_string()) }),
            _ => {}
        }
    }
    let key = |e: &Exclusion| (e.kind, e.value.to_ascii_lowercase());
    for e in &new.exclusions {
        if !old.exclusions.iter().any(|o| key(o) == key(e)) {
            let why = if e.reason.is_empty() { String::new() } else { format!(" ({})", e.reason) };
            items.push(PlanItem {
                name: format!("exclusion: {} {}{why}", kind_str(e.kind), e.value),
                from: None,
                to: Some("added".into()),
            });
        }
    }
    for e in &old.exclusions {
        if !new.exclusions.iter().any(|n| key(n) == key(e)) {
            items.push(PlanItem {
                name: format!("exclusion: {} {}", kind_str(e.kind), e.value),
                from: Some("present".into()),
                to: Some("removed".into()),
            });
        }
    }
    items
}

fn kind_str(k: crate::config::ExclusionKind) -> &'static str {
    match k {
        crate::config::ExclusionKind::Path => "path",
        crate::config::ExclusionKind::Hash => "hash",
        crate::config::ExclusionKind::Rule => "rule",
    }
}

impl Action for SetSettings {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, _ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let new = parse(args)?;
        let old = AvConfig::load();
        let items = diff(&old, &new);
        let mut warnings = Vec::new();
        if items.iter().any(|i| i.name.starts_with("exclusion:") && i.to.as_deref() == Some("added")) {
            warnings.push("Excluded files, folders and rules are not scanned or reported. Exclude only what you trust.".into());
        }
        if !new.auto_response.quarantine_malicious && old.auto_response.quarantine_malicious {
            warnings.push("Malicious files found by the file watch or a scheduled scan will no longer be quarantined on their own.".into());
        }
        if new.behaviour.decoys && !old.behaviour.decoys {
            warnings.push(
                "Decoy credential files (~/.aws/credentials where none exists, ~/.khandaq-decoy/.env) will be created in each person's \
                 home folder (not on macOS, where file reads are not watched). Programs that read them are reported. Tools set to \
                 use every AWS profile (such as Steampipe or CloudQuery with profile = '*') will get a sign-in error for the decoy \
                 profile prod-admin-backup. Turning this off removes them again."
                    .into(),
            );
        }
        let mut args = args.clone();
        args.insert("settings".into(), serde_json::to_string(&new).map_err(|e| CheckError::Other(e.to_string()))?);
        Ok(ActionPlan {
            action_id: self.meta.id.into(),
            args,
            summary: if items.is_empty() {
                "No antivirus settings change".into()
            } else {
                format!("Change {} antivirus setting{}", items.len(), if items.len() == 1 { "" } else { "s" })
            },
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
        let started_at = UtcTimestamp::now();
        let mut new = parse(&plan.args)?;
        let old = AvConfig::load_local();
        // Managed keys keep the person's own value in av.json, so lifting the
        // policy gives back their choice; the policy applies on every load.
        let managed = khandaq_core::managed::current().av.clone();
        let (o, n) = (&old.auto_response, &mut new.auto_response);
        if managed.quarantine_malicious.is_some() {
            n.quarantine_malicious = o.quarantine_malicious;
        }
        if managed.quarantine_suspicious.is_some() {
            n.quarantine_suspicious = o.quarantine_suspicious;
        }
        if managed.kill_processes.is_some() {
            n.kill_processes = o.kill_processes;
        }
        if managed.schedule_enabled.is_some() {
            new.schedule.enabled = old.schedule.enabled;
        }
        if managed.schedule_every_days.is_some() {
            new.schedule.every_days = old.schedule.every_days;
        }
        if managed.schedule_weekday.is_some() {
            new.schedule.weekday = old.schedule.weekday;
        }
        if managed.schedule_hour.is_some() {
            new.schedule.hour = old.schedule.hour;
        }
        for e in &mut new.exclusions {
            let existing = old.exclusions.iter().find(|o| o.kind == e.kind && o.value.eq_ignore_ascii_case(&e.value));
            match existing {
                Some(o) => {
                    e.added_by = o.added_by.clone();
                    e.added_at = o.added_at;
                }
                None => {
                    e.added_by = approved_by.to_string();
                    e.added_at = Some(started_at);
                }
            }
        }
        progress(Progress { current: "av.json".into(), done: 0, total: 1 });
        let result = new.save();
        crate::engine::reload();
        let items: Vec<ItemOutcome> = match result {
            Ok(()) => plan.items.iter().map(|i| ItemOutcome { name: i.name.clone(), succeeded: true, detail: i.to.clone() }).collect(),
            Err(e) => vec![ItemOutcome { name: AvConfig::path().display().to_string(), succeeded: false, detail: Some(e.to_string()) }],
        };
        let items = if items.is_empty() {
            vec![ItemOutcome { name: "settings".into(), succeeded: true, detail: Some("unchanged".into()) }]
        } else {
            items
        };
        Ok(ActionOutcome {
            action_id: self.meta.id.into(),
            status: ActionOutcome::status_from(&items),
            started_at,
            finished_at: UtcTimestamp::now(),
            items,
            reboot_required: false,
            approved_by: approved_by.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ExclusionKind;

    fn args(cfg: &AvConfig) -> BTreeMap<String, String> {
        [("settings".to_string(), serde_json::to_string(cfg).unwrap())].into()
    }

    #[test]
    fn diff_lists_each_change_and_exclusion() {
        let old = AvConfig::default();
        let mut new = old.clone();
        new.schedule.hour = 3;
        new.auto_response.quarantine_suspicious = true;
        let dir = if cfg!(windows) { r"C:\Build\out" } else { "/srv/build" };
        new.exclusions.push(Exclusion { reason: "build output".into(), ..Exclusion::new(ExclusionKind::Path, dir) });
        let items = diff(&old, &new);
        let names: Vec<&str> = items.iter().map(|i| i.name.as_str()).collect();
        assert!(names.contains(&"schedule.hour"));
        assert!(names.contains(&"auto_response.quarantine_suspicious"));
        assert!(names.iter().any(|n| n.starts_with("exclusion: path ") && n.ends_with("(build output)")), "{names:?}");
        assert_eq!(diff(&new, &old).iter().filter(|i| i.to.as_deref() == Some("removed")).count(), 1);
        assert!(diff(&old, &old).is_empty());
    }

    #[test]
    fn parse_refuses_bad_values_and_dedups() {
        let mut c = AvConfig::default();
        c.exclusions.push(Exclusion::new(ExclusionKind::Hash, "nope"));
        assert!(parse(&args(&c)).is_err());
        let mut c = AvConfig::default();
        c.schedule.hour = 25;
        assert!(parse(&args(&c)).is_err());
        let mut c = AvConfig::default();
        let h = "AB".repeat(32);
        c.exclusions = vec![Exclusion::new(ExclusionKind::Hash, &h), Exclusion::new(ExclusionKind::Hash, &h.to_lowercase())];
        assert_eq!(parse(&args(&c)).unwrap().exclusions.len(), 1);
        assert!(parse(&BTreeMap::new()).is_err());
    }

    #[test]
    fn apply_writes_and_stamps_new_exclusions() {
        let dir = tempfile::tempdir().unwrap();
        // SAFETY of the test: KHANDAQ_AV_DIR is only read by this crate's config.
        unsafe { std::env::set_var("KHANDAQ_AV_DIR", dir.path()) };
        let a = SetSettings::new();
        let mut c = AvConfig::default();
        c.exclusions.push(Exclusion::new(ExclusionKind::Rule, "KQ_Coin_Miner_Config"));
        let ctx = CheckContext::detect();
        let plan = a.plan(&ctx, &args(&c)).unwrap();
        assert!(!plan.warnings.is_empty());
        let out = a.apply(&ctx, &plan, "PC\\admin", &|_| {}, &|| false).unwrap();
        assert_eq!(out.status, khandaq_core::OutcomeStatus::Succeeded, "{out:?}");
        let saved = AvConfig::load();
        unsafe { std::env::remove_var("KHANDAQ_AV_DIR") };
        assert_eq!(saved.exclusions[0].added_by, "PC\\admin");
        assert!(saved.exclusions[0].added_at.is_some());
    }
}
