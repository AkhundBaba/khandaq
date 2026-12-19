//! Fixing findings one setting at a time, or every safe one at once.
//!
//! - `fix.setting {setting, item?}`: one catalogue setting
//!   (`khandaq_core::expert::profiles`), for the item a finding named when
//!   the setting acts on one (a Defender exclusion, a Wi-Fi profile). The
//!   value written always comes from the catalogue.
//! - `fix.batch`: "Fix all safe". Every batchable setting linked to a check
//!   whose latest finding is an unaccepted problem; the agent writes those
//!   check ids into the args itself (`actions::plan`), whatever the client
//!   sent. Settings that could break something, need a person's judgement or
//!   a pre-check, or that Group Policy or MDM manages, are listed as skipped.
//!
//! Both journal every prior value in the profile journal before writing,
//! so `expert.profile.rollback {run}` undoes them like a profile run: one
//! Undo for a whole batch. The plan's `preview` arg (agent-written JSON,
//! one entry per plan item) carries the exact command or registry write and
//! the restart flag for the review panel.
//!
//! Windows also gets a few one-shot actions with no setting behind them
//! (Defender signatures and threats, BitLocker resume and suspend-once).

use std::collections::BTreeMap;
use std::sync::Arc;

use khandaq_core::expert::profiles::{self, ProfileRun, Setting, Target as Kind};
use khandaq_core::remedies::{FIX_BATCH, FIX_SETTING};
use khandaq_core::{
    Action, ActionMeta, ActionOutcome, ActionPlan, CheckContext, CheckError, Domain, OutcomeStatus, PlanItem, Progress, Targets,
};
use khandaq_time::UtcTimestamp;
use serde::Serialize;

use crate::actions::{is_valid_id, new_id};
use crate::profiles::{Journal, SettingStore, Target, item, journal_and_write, plan_of, rescan_of};

/// One preview line per plan item.
#[derive(Debug, Serialize)]
struct Preview<'a> {
    change: String,
    reboot: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    compat: Option<&'a str>,
}

fn preview(targets: &[Target]) -> String {
    let lines: Vec<Preview> =
        targets.iter().map(|(s, it)| Preview { change: s.change(it.as_deref()), reboot: s.reboot, compat: s.compat }).collect();
    serde_json::to_string(&lines).expect("previews serialize")
}

fn arg<'a>(args: &'a BTreeMap<String, String>, name: &str) -> Result<&'a str, CheckError> {
    args.get(name).map(String::as_str).ok_or_else(|| CheckError::Other(format!("missing argument `{name}`")))
}

fn err(e: impl Into<String>) -> CheckError {
    CheckError::Other(e.into())
}

/// Whether `item` is something this kind may act on: the right shape, no
/// control characters, bounded. The store re-reads it, so an item that
/// does not exist plans to nothing.
pub fn valid_item(kind: Kind, item: &str) -> bool {
    let plain = !item.is_empty() && item.len() <= 260 && !item.chars().any(char::is_control);
    plain
        && match kind {
            Kind::UserRegistry { .. } | Kind::UserRegistryDelete { .. } | Kind::UserRegistryValues { .. } => {
                let parts: Vec<&str> = item.split('-').collect();
                item.starts_with("S-1-5-21-")
                    && parts.len() == 8
                    && parts[1..].iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            }
            Kind::RootCertificate => item.len() == 40 && item.bytes().all(|b| b.is_ascii_hexdigit()),
            Kind::WifiProfile | Kind::WifiProfileRemove => item.len() <= 64 && !item.contains('"'),
            // A local account name; it reaches `net user` and a registry value name.
            Kind::AccountPasswordRequired | Kind::RegistryDeleteItem { .. } => {
                item.len() <= 104
                    && !item.starts_with(['-', '/'])
                    && !item.contains(['/', '\\', '[', ']', ':', ';', '|', '=', ',', '+', '*', '?', '<', '>', '"', '@'])
            }
            Kind::FirewallRule | Kind::MpExclusion { .. } => true,
            Kind::SearchScopeExclude => khandaq_os::search::excludable(item),
            Kind::DriverService => item.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
            _ => false,
        }
}

/// The setting and item named by `args`, checked against the catalogue
/// and this platform.
fn resolve(ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<Target, CheckError> {
    let id = arg(args, "setting")?;
    let s = profiles::setting(id)
        .filter(|s| s.family == ctx.platform.family && !s.retired())
        .ok_or_else(|| err(format!("{id} is not a setting on this system")))?;
    let item = args.get("item").filter(|i| !i.is_empty());
    match (s.target.per_item(), item) {
        (false, None) => Ok((s, None)),
        (true, Some(i)) if valid_item(s.target, i) => Ok((s, Some(i.clone()))),
        (true, Some(_)) => Err(err("that item cannot be changed by this fix")),
        (true, None) => Err(err(format!("{id} needs the item to change"))),
        (false, Some(_)) => Err(err(format!("{id} takes no item"))),
    }
}

pub fn actions(journal: Arc<Journal>, store: Arc<dyn SettingStore>) -> Vec<Box<dyn Action>> {
    let mut out: Vec<Box<dyn Action>> = vec![
        Box::new(FixSetting {
            meta: ActionMeta {
                id: FIX_SETTING,
                title: "Fix this setting",
                domain: Domain::Os,
                targets: Targets::ALL,
                description: "Changes one setting to the value in the hardening catalogue. Its prior value is recorded and can be put back.",
                requires_admin: true,
                reversible: true,
            },
            journal: journal.clone(),
            store: store.clone(),
        }),
        Box::new(FixBatch {
            meta: ActionMeta {
                id: FIX_BATCH,
                title: "Fix all safe problems",
                domain: Domain::Os,
                targets: Targets::ALL,
                description: "Changes every setting behind a current problem that has no known compatibility cost and no policy managing it, as one run with one Undo.",
                requires_admin: true,
                reversible: true,
            },
            journal,
            store,
        }),
    ];
    out.extend(one_shot::actions());
    out.extend(crate::driver_fix::actions());
    out
}

struct FixSetting {
    meta: ActionMeta,
    journal: Arc<Journal>,
    store: Arc<dyn SettingStore>,
}

struct FixBatch {
    meta: ActionMeta,
    journal: Arc<Journal>,
    store: Arc<dyn SettingStore>,
}

/// The common warnings of a plan touching `targets`.
fn warnings_of(store: &dyn SettingStore, targets: &[Target]) -> Vec<String> {
    let mut w = Vec::new();
    for (s, _) in targets {
        if let Some(c) = s.compat {
            w.push(format!("{}: {c}", s.title));
        }
        if store.managed(s) {
            w.push(format!("{}: Group Policy or MDM manages this setting; a policy refresh may change it back.", s.title));
        }
    }
    if !targets.is_empty() {
        w.push("Every value is recorded first; Undo puts it back.".into());
    }
    w
}

impl Action for FixSetting {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let (s, it) = resolve(ctx, args)?;
        if let Some(g) = s.guard {
            self.store.check(g).map_err(err)?;
        }
        let now = self.store.read(s, it.as_deref()).map_err(err)?;
        // Settings that only clear together: asked for as a group, or this one
        // is done and the finding stays because of the others.
        if it.is_none()
            && (args.contains_key("group") || s.satisfied(&now))
            && let Some(ids) = profiles::group_of(s.id)
        {
            return self.plan_group(s, ids);
        }
        let target = (s, it.clone());
        let targets: Vec<Target> = if s.satisfied(&now) { Vec::new() } else { vec![target] };
        let items: Vec<PlanItem> = targets.iter().map(|(s, it)| item(s, &now, &s.desired(it.as_deref()))).collect();
        let mut out = BTreeMap::from([
            ("setting".to_owned(), s.id.to_owned()),
            ("run".to_owned(), new_id()),
            ("rescan".to_owned(), rescan_of(std::iter::once(s))),
            ("preview".to_owned(), preview(&targets)),
        ]);
        if let Some(i) = it {
            out.insert("item".into(), i);
        }
        let warnings = warnings_of(self.store.as_ref(), &targets);
        let summary = if targets.is_empty() { format!("{}: already done", s.title) } else { s.title.to_owned() };
        Ok(plan_of(&self.meta, out, summary, items, s.reboot && !targets.is_empty(), warnings))
    }

    fn apply(
        &self,
        ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        progress: &dyn Fn(Progress),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        let target = resolve(ctx, &plan.args)?;
        let run_id = arg(&plan.args, "run")?;
        if !is_valid_id(run_id) {
            return Err(err("malformed run id"));
        }
        if plan.args.contains_key("settings") {
            return self.apply_group(target.0, plan, run_id, approved_by, progress, cancelled);
        }
        let targets = if plan.items.is_empty() { Vec::new() } else { vec![target.clone()] };
        let run = ProfileRun {
            id: run_id.into(),
            profile: None,
            title: Some(target.0.title.to_owned()),
            applied_at: UtcTimestamp::now(),
            applied_by: approved_by.into(),
            priors: Vec::new(),
            rolled_back_at: None,
            interrupted_at: None,
        };
        if targets.is_empty() {
            return Ok(empty_outcome(&self.meta, approved_by));
        }
        journal_and_write(&self.meta, &self.journal, self.store.as_ref(), run, &targets, approved_by, progress, cancelled)
    }
}

impl FixSetting {
    /// One plan, one Undo, for every member of `ids` still undone.
    fn plan_group(&self, s: &'static Setting, ids: &[&str]) -> Result<ActionPlan, CheckError> {
        let (mut targets, mut items): (Vec<Target>, _) = (Vec::new(), Vec::new());
        for m in ids.iter().filter_map(|id| profiles::setting(id)) {
            let now = self.store.read(m, None).map_err(err)?;
            if m.satisfied(&now) {
                continue;
            }
            if let Some(g) = m.guard {
                self.store.check(g).map_err(err)?;
            }
            items.push(item(m, &now, &m.desired(None)));
            targets.push((m, None));
        }
        let names: Vec<&str> = targets.iter().map(|(m, _)| m.id).collect();
        let out = BTreeMap::from([
            ("setting".to_owned(), s.id.to_owned()),
            ("group".to_owned(), "1".to_owned()),
            ("settings".to_owned(), names.join(",")),
            ("run".to_owned(), new_id()),
            ("rescan".to_owned(), rescan_of(std::iter::once(s))),
            ("preview".to_owned(), preview(&targets)),
        ]);
        let reboot = targets.iter().any(|(m, _)| m.reboot);
        let warnings = warnings_of(self.store.as_ref(), &targets);
        let summary = group_title(s, &targets);
        Ok(plan_of(&self.meta, out, summary, items, reboot, warnings))
    }

    fn apply_group(
        &self,
        s: &'static Setting,
        plan: &ActionPlan,
        run_id: &str,
        approved_by: &str,
        progress: &dyn Fn(Progress),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        // A tampered stored plan cannot reach outside the setting's own group.
        let allowed = profiles::group_of(s.id).ok_or_else(|| err(format!("{} has no group", s.id)))?;
        let targets = arg(&plan.args, "settings")?
            .split(',')
            .filter(|id| !id.is_empty())
            .map(|id| {
                allowed
                    .iter()
                    .find(|a| **a == id)
                    .and_then(|a| profiles::setting(a))
                    .map(|m| (m, None))
                    .ok_or_else(|| err(format!("{id} is not part of this fix")))
            })
            .collect::<Result<Vec<Target>, _>>()?;
        if targets.is_empty() {
            return Ok(empty_outcome(&self.meta, approved_by));
        }
        let run = ProfileRun {
            id: run_id.into(),
            profile: None,
            title: Some(group_title(s, &targets)),
            applied_at: UtcTimestamp::now(),
            applied_by: approved_by.into(),
            priors: Vec::new(),
            rolled_back_at: None,
            interrupted_at: None,
        };
        journal_and_write(&self.meta, &self.journal, self.store.as_ref(), run, &targets, approved_by, progress, cancelled)
    }
}

/// What a group plan or run is called.
fn group_title(s: &Setting, targets: &[Target]) -> String {
    match targets {
        [] => format!("{}: already done", s.title),
        [(only, _)] => only.title.to_owned(),
        [(first, _), rest @ ..] => format!("{} and {} related setting{}", first.title, rest.len(), if rest.len() == 1 { "" } else { "s" }),
    }
}

fn empty_outcome(meta: &ActionMeta, approved_by: &str) -> ActionOutcome {
    let now = UtcTimestamp::now();
    ActionOutcome {
        action_id: meta.id.into(),
        status: OutcomeStatus::Succeeded,
        started_at: now,
        finished_at: now,
        items: Vec::new(),
        reboot_required: false,
        approved_by: approved_by.into(),
    }
}

/// Fit for "Fix all safe" on this platform: no compatibility cost, no
/// person's judgement, no pre-check, one fixed target.
fn batchable(s: &Setting, ctx: &CheckContext) -> bool {
    s.batch_safe(ctx.platform.family)
}

/// Why a setting linked to a problem is left out of the batch, if it is.
fn skipped(s: &Setting, store: &dyn SettingStore) -> Option<&'static str> {
    if s.compat.is_some() {
        Some("could break something, so fix it on its own")
    } else if s.guard.is_some() || !s.batch {
        Some("needs your review, so fix it on its own")
    } else if store.managed(s) {
        Some("managed by Group Policy or MDM, skipped")
    } else {
        None
    }
}

impl Action for FixBatch {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        // Written by the agent from its latest findings; see `actions::plan`.
        let checks: Vec<&str> = args.get("checks").map(|c| c.split(',').filter(|c| !c.is_empty()).collect()).unwrap_or_default();
        let (mut targets, mut items, mut warnings, mut seen) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for check in &checks {
            for s in profiles::for_check(check).filter(|s| s.family == ctx.platform.family && !s.target.per_item()) {
                if seen.contains(&s.id) {
                    continue;
                }
                seen.push(s.id);
                let now = match self.store.read(s, None) {
                    Ok(p) => p,
                    Err(e) => {
                        warnings.push(format!("{} is left as it is: {e}", s.title));
                        continue;
                    }
                };
                if s.satisfied(&now) {
                    continue;
                }
                if let Some(why) = skipped(s, self.store.as_ref()) {
                    warnings.push(format!("{}: {why}.", s.title));
                    continue;
                }
                items.push(item(s, &now, &s.desired(None)));
                targets.push((s, None));
            }
        }
        if !targets.is_empty() {
            warnings.push("Every value is recorded first; one Undo puts them all back.".into());
        }
        let reboot = targets.iter().any(|(s, _)| s.reboot);
        let ids: Vec<&str> = targets.iter().map(|(s, _)| s.id).collect();
        let out = BTreeMap::from([
            ("settings".to_owned(), ids.join(",")),
            ("run".to_owned(), new_id()),
            ("rescan".to_owned(), rescan_of(targets.iter().map(|(s, _)| *s))),
            ("preview".to_owned(), preview(&targets)),
        ]);
        let summary = format!("Fix {} safe problem setting{}", items.len(), if items.len() == 1 { "" } else { "s" });
        Ok(plan_of(&self.meta, out, summary, items, reboot, warnings))
    }

    fn apply(
        &self,
        ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        progress: &dyn Fn(Progress),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        let run_id = arg(&plan.args, "run")?;
        if !is_valid_id(run_id) {
            return Err(err("malformed run id"));
        }
        let targets = arg(&plan.args, "settings")?
            .split(',')
            .filter(|id| !id.is_empty())
            .map(|id| {
                profiles::setting(id)
                    .filter(|s| batchable(s, ctx))
                    .map(|s| (s, None))
                    .ok_or_else(|| err(format!("{id} cannot be part of Fix all safe")))
            })
            .collect::<Result<Vec<Target>, _>>()?;
        // Policy may have arrived since the plan; leave those alone.
        let targets: Vec<Target> = targets.into_iter().filter(|(s, _)| !self.store.managed(s)).collect();
        if targets.is_empty() {
            return Ok(empty_outcome(&self.meta, approved_by));
        }
        let run = ProfileRun {
            id: run_id.into(),
            profile: None,
            title: Some(format!("Fix all safe ({} settings)", targets.len())),
            applied_at: UtcTimestamp::now(),
            applied_by: approved_by.into(),
            priors: Vec::new(),
            rolled_back_at: None,
            interrupted_at: None,
        };
        journal_and_write(&self.meta, &self.journal, self.store.as_ref(), run, &targets, approved_by, progress, cancelled)
    }
}

/// Fixed one-shot Windows actions: a fixed script each, nothing from the client.
mod one_shot {
    use super::*;
    use khandaq_core::ItemOutcome;
    use khandaq_core::remedies::{BITLOCKER_RESUME, BITLOCKER_SUSPEND_ONCE, DEFENDER_REMOVE_THREATS, DEFENDER_UPDATE};

    struct OneShot {
        meta: ActionMeta,
        /// What the plan shows as the change.
        shows: &'static str,
        /// Prints 1 when there is something to do, 0 when not.
        needed: Option<&'static str>,
        script: &'static str,
        reboot: bool,
        note: Option<&'static str>,
    }

    const fn meta(id: &'static str, title: &'static str, description: &'static str, reversible: bool) -> ActionMeta {
        ActionMeta { id, title, domain: Domain::Os, targets: Targets::WINDOWS, description, requires_admin: true, reversible }
    }

    pub fn actions() -> Vec<Box<dyn Action>> {
        vec![
            Box::new(OneShot {
                meta: meta(
                    DEFENDER_UPDATE,
                    "Update Microsoft Defender signatures",
                    "Downloads the latest Defender security intelligence.",
                    false,
                ),
                shows: "Update-MpSignature",
                // Signatures younger than a day are current; when Defender cannot say, offer it.
                needed: Some("try { [int]((Get-MpComputerStatus -ErrorAction Stop).AntivirusSignatureAge -ge 1) } catch { 1 }"),
                script: "Update-MpSignature",
                reboot: false,
                note: None,
            }),
            Box::new(OneShot {
                meta: meta(
                    DEFENDER_REMOVE_THREATS,
                    "Remove active threats",
                    "Has Microsoft Defender clean up every threat it still lists as active.",
                    false,
                ),
                shows: "Remove-MpThreat",
                needed: Some("[int](@(Get-MpThreat | Where-Object { -not $_.DidThreatExecute -or $_.IsActive }).Count -gt 0)"),
                script: "Remove-MpThreat",
                reboot: false,
                note: Some("Defender quarantines or removes each threat as its own policy says; check Protection history afterwards."),
            }),
            Box::new(OneShot {
                meta: meta(
                    BITLOCKER_RESUME,
                    "Resume BitLocker protection",
                    "Turns BitLocker protection of the system drive back on.",
                    false,
                ),
                shows: "Resume-BitLocker -MountPoint $env:SystemDrive",
                needed: Some("[int]([string](Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus -eq 'Off')"),
                script: "Resume-BitLocker -MountPoint $env:SystemDrive | Out-Null",
                reboot: false,
                note: None,
            }),
            Box::new(OneShot {
                meta: meta(
                    BITLOCKER_SUSPEND_ONCE,
                    "Pause BitLocker for one restart",
                    "Suspends BitLocker until the next restart, so a firmware change does not ask for the recovery key.",
                    false,
                ),
                shows: "Suspend-BitLocker -MountPoint $env:SystemDrive -RebootCount 1",
                needed: Some(
                    "[int]([string](Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction SilentlyContinue).ProtectionStatus -eq 'On')",
                ),
                script: "Suspend-BitLocker -MountPoint $env:SystemDrive -RebootCount 1 | Out-Null",
                reboot: false,
                note: Some(
                    "Protection turns itself back on after the next restart. Make sure you have the recovery key before changing firmware settings.",
                ),
            }),
        ]
    }

    #[cfg(windows)]
    fn ps(script: &str) -> Result<String, String> {
        crate::settings_win::ps(script, &[])
    }

    #[cfg(not(windows))]
    fn ps(_: &str) -> Result<String, String> {
        Err("Windows only".into())
    }

    impl Action for OneShot {
        fn meta(&self) -> &ActionMeta {
            &self.meta
        }

        fn plan(&self, _ctx: &CheckContext, _args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
            let needed = match self.needed {
                Some(probe) => ps(probe).map_err(err)?.lines().last().is_some_and(|l| l.trim() == "1"),
                None => true,
            };
            // The command goes in the preview, not in `to`: it is not a state the thing ends up in.
            let items = if needed { vec![PlanItem { name: self.meta.title.into(), from: None, to: None }] } else { Vec::new() };
            let summary = if needed { self.meta.title.to_owned() } else { format!("{}: nothing to do", self.meta.title) };
            let warnings = self.note.map(|n| vec![n.to_owned()]).unwrap_or_default();
            let args =
                BTreeMap::from([("preview".to_owned(), serde_json::json!([{ "change": self.shows, "reboot": self.reboot }]).to_string())]);
            Ok(plan_of(&self.meta, args, summary, items, self.reboot && needed, warnings))
        }

        fn apply(
            &self,
            _ctx: &CheckContext,
            plan: &ActionPlan,
            approved_by: &str,
            progress: &dyn Fn(Progress),
            _cancelled: &dyn Fn() -> bool,
        ) -> Result<ActionOutcome, CheckError> {
            if plan.items.is_empty() {
                return Ok(empty_outcome(&self.meta, approved_by));
            }
            let started_at = UtcTimestamp::now();
            progress(Progress { current: self.meta.title.into(), done: 0, total: 1 });
            let r = ps(self.script);
            let items = vec![ItemOutcome { name: self.meta.title.into(), succeeded: r.is_ok(), detail: r.err() }];
            Ok(ActionOutcome {
                action_id: self.meta.id.into(),
                status: ActionOutcome::status_from(&items),
                started_at,
                finished_at: UtcTimestamp::now(),
                reboot_required: self.reboot && items[0].succeeded,
                items,
                approved_by: approved_by.into(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::tests::{Memory, key};
    use khandaq_core::expert::profiles::{Guard, Prior};
    use std::sync::Mutex;

    fn ctx(family: khandaq_core::OsFamily) -> CheckContext {
        let mut platform = khandaq_core::PlatformInfo::detect();
        platform.family = family;
        CheckContext { is_elevated: true, platform }
    }

    fn win() -> CheckContext {
        ctx(khandaq_core::OsFamily::Windows)
    }

    fn args(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect()
    }

    fn setup(store: Memory) -> (Arc<Journal>, Arc<Memory>, Vec<Box<dyn Action>>) {
        let journal = Arc::new(Journal::in_memory());
        let store = Arc::new(store);
        let mut all = actions(journal.clone(), store.clone());
        all.extend(crate::profiles::actions(journal.clone(), store.clone()));
        (journal, store, all)
    }

    fn find<'a>(all: &'a [Box<dyn Action>], id: &str) -> &'a dyn Action {
        all.iter().find(|a| a.meta().id == id).unwrap().as_ref()
    }

    fn apply(a: &dyn Action, plan: &ActionPlan) -> ActionOutcome {
        a.apply(&win(), plan, "PC\\admin", &|_| {}, &|| false).unwrap()
    }

    fn seeded(values: &[(&str, Prior)]) -> Memory {
        Memory { values: Mutex::new(values.iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect()), ..Memory::default() }
    }

    fn prior(id: &str, stored: Option<u32>, live: Option<u32>) -> Prior {
        Prior { setting_id: id.into(), stored, live, ..Prior::default() }
    }

    #[test]
    fn one_setting_applies_and_undoes() {
        let (journal, store, all) = setup(seeded(&[("win.fw_public", prior("win.fw_public", Some(0), Some(2)))]));
        let fix = find(&all, FIX_SETTING);
        let plan = fix.plan(&win(), &args(&[("setting", "win.fw_public"), ("run", "evil")])).unwrap();
        assert_eq!(plan.items.len(), 1);
        assert_eq!(
            (plan.items[0].from.as_deref(), plan.items[0].to.as_deref()),
            (Some("off, inbound allowed"), Some("on, inbound blocked"))
        );
        assert!(is_valid_id(&plan.args["run"]), "the agent picks the run id");
        assert_eq!(plan.args["rescan"], "net.firewall.profiles");
        assert!(plan.args["preview"].contains("Set-NetFirewallProfile -Name Public"));
        assert_eq!(apply(fix, &plan).status, OutcomeStatus::Succeeded);
        assert_eq!(store.values.lock().unwrap()["win.fw_public"], Prior { live: Some(4), ..prior("win.fw_public", Some(1), None) });

        // Planned again: nothing left to do.
        assert!(fix.plan(&win(), &args(&[("setting", "win.fw_public")])).unwrap().items.is_empty());

        let run = &journal.runs(1).unwrap()[0];
        assert_eq!((run.profile, run.title.as_deref()), (None, Some("Turn on the Public firewall and block unsolicited inbound traffic")));
        let undo = find(&all, crate::profiles::ROLLBACK);
        let plan = undo.plan(&win(), &args(&[("run", &run.id)])).unwrap();
        assert_eq!(plan.args["rescan"], "net.firewall.profiles");
        assert_eq!(apply(undo, &plan).status, OutcomeStatus::Succeeded);
        assert_eq!(store.values.lock().unwrap()["win.fw_public"], prior("win.fw_public", Some(0), Some(2)));
    }

    #[test]
    fn per_item_settings_take_a_valid_item_only() {
        let path = r"C:\Tools\*";
        let (journal, store, all) = setup(seeded(&[(
            &key("win.defender_exclusion_path", Some(path)),
            Prior { item: Some(path.into()), ..prior("win.defender_exclusion_path", Some(1), None) },
        )]));
        let fix = find(&all, FIX_SETTING);
        assert!(fix.plan(&win(), &args(&[("setting", "win.defender_exclusion_path")])).is_err(), "needs an item");
        assert!(fix.plan(&win(), &args(&[("setting", "win.fw_public"), ("item", "x")])).is_err(), "takes no item");
        assert!(fix.plan(&win(), &args(&[("setting", "win.root_cert"), ("item", "../../x")])).is_err());
        assert!(fix.plan(&win(), &args(&[("setting", "win.user_proxy"), ("item", "S-1-5-18")])).is_err(), "user hives only");
        assert!(fix.plan(&win(), &args(&[("setting", "win.nope")])).is_err());

        let plan = fix.plan(&win(), &args(&[("setting", "win.defender_exclusion_path"), ("item", path)])).unwrap();
        assert_eq!(plan.items[0].to.as_deref(), Some("not excluded"));
        apply(fix, &plan);
        assert_eq!(store.values.lock().unwrap()[&key("win.defender_exclusion_path", Some(path))].stored, None);
        let run = &journal.runs(1).unwrap()[0];
        let undo = find(&all, crate::profiles::ROLLBACK);
        apply(undo, &undo.plan(&win(), &args(&[("run", &run.id)])).unwrap());
        assert_eq!(store.values.lock().unwrap()[&key("win.defender_exclusion_path", Some(path))].stored, Some(1), "the exclusion is back");
    }

    /// QA round 2: "Turn off RC4" planned "already done" while the four TLS values kept the finding.
    #[test]
    fn a_done_setting_plans_the_rest_of_its_group_with_one_undo() {
        let (journal, store, all) = setup(seeded(&[("win.rc4_off", prior("win.rc4_off", Some(0), None))]));
        let fix = find(&all, FIX_SETTING);
        let plan = fix.plan(&win(), &args(&[("setting", "win.rc4_off")])).unwrap();
        assert_eq!(plan.args["settings"], "win.tls10_server,win.tls10_client,win.tls11_server,win.tls11_client");
        assert_eq!(plan.items.len(), 4);
        assert_eq!(plan.args["rescan"], "os.legacy.schannel");
        assert!(plan.reboot_may_be_required);
        assert!(plan.warnings.iter().any(|w| w.contains("TLS 1.0")), "compatibility cost is shown");

        // A tampered stored plan cannot leave the group.
        let mut evil = plan.clone();
        evil.args.insert("settings".into(), "win.rdp_off".into());
        assert!(fix.apply(&win(), &evil, "a", &|_| {}, &|| false).is_err());

        assert_eq!(apply(fix, &plan).status, OutcomeStatus::Succeeded);
        assert_eq!(store.values.lock().unwrap()["win.tls11_client"].stored, Some(0));
        let runs = journal.runs(10).unwrap();
        assert_eq!((runs.len(), runs[0].priors.len()), (1, 4), "one run, four priors");
        let undo = find(&all, crate::profiles::ROLLBACK);
        apply(undo, &undo.plan(&win(), &args(&[("run", &runs[0].id)])).unwrap());
        assert_eq!(store.values.lock().unwrap()["win.tls11_client"].stored, None, "undo deletes what was not set");
        assert_eq!(store.values.lock().unwrap()["win.rc4_off"].stored, Some(0), "untouched");
    }

    #[test]
    fn the_group_argument_plans_all_and_an_undone_setting_alone_stays_alone() {
        let (_, _, all) = setup(Memory::default());
        let fix = find(&all, FIX_SETTING);
        let plan = fix.plan(&win(), &args(&[("setting", "win.wake_lock_ac"), ("group", "1")])).unwrap();
        assert_eq!(plan.args["settings"], "win.wake_lock_ac,win.wake_lock_dc");
        let plan = fix.plan(&win(), &args(&[("setting", "win.wake_lock_ac")])).unwrap();
        assert_eq!(plan.items.len(), 1, "one button, one setting");
        assert!(!plan.args.contains_key("settings"));
    }

    #[test]
    fn a_fully_done_group_says_so() {
        let done: Vec<(String, Prior)> =
            ["win.wake_lock_ac", "win.wake_lock_dc"].iter().map(|id| ((*id).to_owned(), prior(id, Some(1), None))).collect();
        let (_, _, all) = setup(Memory { values: Mutex::new(done.into_iter().collect()), ..Memory::default() });
        let fix = find(&all, FIX_SETTING);
        let plan = fix.plan(&win(), &args(&[("setting", "win.wake_lock_ac")])).unwrap();
        assert!(plan.items.is_empty());
        assert!(plan.summary.ends_with("already done"), "{}", plan.summary);
        assert!(apply(fix, &plan).items.is_empty());
    }

    #[test]
    fn retired_settings_cannot_be_applied() {
        let (_, _, all) = setup(Memory::default());
        assert!(find(&all, FIX_SETTING).plan(&win(), &args(&[("setting", "win.netbios_pnode")])).is_err());
    }

    #[test]
    fn netbios_and_new_per_item_fixes_apply_and_undo() {
        let (journal, store, all) =
            setup(seeded(&[("win.netbios_off", Prior { text: Some("Tcpip_{A}=0".into()), ..prior("win.netbios_off", Some(1), None) })]));
        let fix = find(&all, FIX_SETTING);
        let plan = fix.plan(&win(), &args(&[("setting", "win.netbios_off")])).unwrap();
        assert_eq!(plan.items[0].to.as_deref(), Some("all set"));
        apply(fix, &plan);
        assert_eq!(store.values.lock().unwrap()["win.netbios_off"].stored, Some(0));
        let run = &journal.runs(1).unwrap()[0];
        let undo = find(&all, crate::profiles::ROLLBACK);
        apply(undo, &undo.plan(&win(), &args(&[("run", &run.id)])).unwrap());
        assert_eq!(store.values.lock().unwrap()["win.netbios_off"].text.as_deref(), Some("Tcpip_{A}=0"), "per-interface values come back");
    }

    /// Wave 5: TRIM, the Balanced power plan and one folder out of the Search index, each planned, applied and undone.
    #[test]
    fn machine_health_fixes_plan_apply_and_undo() {
        let saver = "a1841308-3541-4fab-bc81-f71556f20b4a";
        let folder = r"C:\dev\app\node_modules";
        let (journal, store, all) = setup(seeded(&[
            ("win.trim", prior("win.trim", Some(1), None)),
            ("win.power_balanced", Prior { text: Some(saver.into()), ..prior("win.power_balanced", Some(0), None) }),
            (&format!("win.search_exclude|{folder}"), Prior { item: Some(folder.into()), ..prior("win.search_exclude", Some(1), None) }),
        ]));
        let (fix, undo) = (find(&all, FIX_SETTING), find(&all, crate::profiles::ROLLBACK));
        let key = |k: &str| store.values.lock().unwrap()[k].clone();

        let plan = fix.plan(&win(), &args(&[("setting", "win.trim")])).unwrap();
        assert_eq!((plan.items[0].from.as_deref(), plan.items[0].to.as_deref()), (Some("1"), Some("0")));
        apply(fix, &plan);
        assert_eq!(key("win.trim").stored, Some(0));

        let plan = fix.plan(&win(), &args(&[("setting", "win.power_balanced")])).unwrap();
        assert_eq!(plan.items[0].from.as_deref(), Some(format!("plan {saver} active").as_str()));
        assert_eq!(plan.items[0].to.as_deref(), Some("Balanced plan active"));
        apply(fix, &plan);
        assert_eq!(key("win.power_balanced").stored, Some(1));

        let plan = fix.plan(&win(), &args(&[("setting", "win.search_exclude"), ("item", folder)])).unwrap();
        assert_eq!((plan.items[0].from.as_deref(), plan.items[0].to.as_deref()), (Some("indexed"), Some("not indexed")));
        apply(fix, &plan);
        assert_eq!(key(&format!("win.search_exclude|{folder}")).stored, Some(0));
        assert!(fix.plan(&win(), &args(&[("setting", "win.search_exclude"), ("item", r"C:\Users\user\Documents")])).is_err());

        for run in journal.runs(10).unwrap() {
            apply(undo, &undo.plan(&win(), &args(&[("run", &run.id)])).unwrap());
        }
        assert_eq!(key("win.trim").stored, Some(1), "TRIM off again, as it was");
        assert_eq!(key("win.power_balanced").text.as_deref(), Some(saver), "the plan that was active comes back");
        assert_eq!(key(&format!("win.search_exclude|{folder}")).stored, Some(1), "indexed again");
    }

    /// Undo of the power plan refuses once the person picked another plan after the fix.
    #[test]
    fn power_plan_undo_leaves_a_later_choice_alone() {
        let (saver, high) = ("a1841308-3541-4fab-bc81-f71556f20b4a", "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c");
        let (journal, store, all) =
            setup(seeded(&[("win.power_balanced", Prior { text: Some(saver.into()), ..prior("win.power_balanced", Some(0), None) })]));
        let (fix, undo) = (find(&all, FIX_SETTING), find(&all, crate::profiles::ROLLBACK));
        apply(fix, &fix.plan(&win(), &args(&[("setting", "win.power_balanced")])).unwrap());
        // The person switches to High performance by hand.
        store
            .values
            .lock()
            .unwrap()
            .insert("win.power_balanced".into(), Prior { text: Some(high.into()), ..prior("win.power_balanced", Some(0), None) });
        let run = &journal.runs(1).unwrap()[0];
        let plan = undo.plan(&win(), &args(&[("run", &run.id)])).unwrap();
        assert!(plan.warnings.iter().any(|w| w.contains("Undo will leave it as it is")), "{:?}", plan.warnings);
        let out = apply(undo, &plan);
        assert_ne!(out.status, OutcomeStatus::Succeeded);
        assert!(out.items[0].detail.as_deref().unwrap_or("").contains("left as it is"), "{:?}", out.items);
        assert_eq!(store.values.lock().unwrap()["win.power_balanced"].text.as_deref(), Some(high), "the later choice stays");
    }

    /// Undo of a Search exclusion does nothing once the folder is indexed again by
    /// another rule: removing the rule by URL could remove the person's own.
    #[test]
    fn search_undo_leaves_a_later_rule_alone() {
        let folder = r"C:\dev\app\node_modules";
        let key = format!("win.search_exclude|{folder}");
        let (journal, store, all) =
            setup(seeded(&[(&key, Prior { item: Some(folder.into()), ..prior("win.search_exclude", Some(1), None) })]));
        let (fix, undo) = (find(&all, FIX_SETTING), find(&all, crate::profiles::ROLLBACK));
        apply(fix, &fix.plan(&win(), &args(&[("setting", "win.search_exclude"), ("item", folder)])).unwrap());
        // The person adds their own rule that indexes it again.
        let theirs = Prior { item: Some(folder.into()), text: Some("their rule".into()), ..prior("win.search_exclude", Some(1), None) };
        store.values.lock().unwrap().insert(key.clone(), theirs);
        let run = &journal.runs(1).unwrap()[0];
        apply(undo, &undo.plan(&win(), &args(&[("run", &run.id)])).unwrap());
        assert_eq!(store.values.lock().unwrap()[&key].text.as_deref(), Some("their rule"), "undo wrote nothing");
    }

    #[test]
    fn guards_refuse_before_planning() {
        let (_, _, all) = setup(Memory { refuse: Some(Guard::OtherAdminEnabled), ..Memory::default() });
        let e = find(&all, FIX_SETTING).plan(&win(), &args(&[("setting", "win.builtin_admin")])).unwrap_err();
        assert!(e.to_string().contains("refused"), "{e}");
    }

    #[test]
    fn batch_fixes_safe_settings_only_with_one_undo() {
        let mut store = seeded(&[]);
        store.managed = vec!["win.defender_realtime"];
        let (journal, store, all) = setup(store);
        let batch = find(&all, FIX_BATCH);
        // Problems: UAC (3 safe settings), SMB1 (one safe, one compat), Defender (managed), RDP (guarded), proxy (judgement).
        let checks = "os.hardening.uac,os.hardening.smb1,os.defender.realtime,net.remote.rdp,net.proxy.settings,os.accounts.guest";
        let plan = batch.plan(&win(), &args(&[("checks", checks)])).unwrap();
        let ids: Vec<&str> = plan.args["settings"].split(',').collect();
        assert_eq!(ids, ["win.uac", "win.uac_consent", "win.uac_secure_desktop", "win.smb1_server", "win.guest"]);
        assert!(plan.reboot_may_be_required, "EnableLUA and SMB1 need a restart");
        let w = plan.warnings.join("\n");
        assert!(w.contains("managed by Group Policy"), "{w}");
        assert!(w.contains("Remove the SMB 1.0 feature: could break something"), "{w}");
        assert!(w.contains("Turn off Remote Desktop: could break something") || w.contains("needs your review"), "{w}");
        let preview: Vec<serde_json::Value> = serde_json::from_str(&plan.args["preview"]).unwrap();
        assert_eq!(preview.len(), plan.items.len());
        assert!(preview[1]["change"].as_str().unwrap().contains("ConsentPromptBehaviorAdmin"));

        // A tampered stored plan cannot add an unsafe setting.
        let mut evil = plan.clone();
        evil.args.insert("settings".into(), "win.rdp_off".into());
        assert!(batch.apply(&win(), &evil, "a", &|_| {}, &|| false).is_err());

        assert_eq!(apply(batch, &plan).status, OutcomeStatus::Succeeded);
        assert_eq!(store.values.lock().unwrap()["win.uac_consent"].stored, Some(5));
        let runs = journal.runs(10).unwrap();
        assert_eq!(runs.len(), 1, "one journal run");
        assert_eq!(runs[0].priors.len(), 5);
        let undo = find(&all, crate::profiles::ROLLBACK);
        apply(undo, &undo.plan(&win(), &args(&[("run", &runs[0].id)])).unwrap());
        assert!(store.values.lock().unwrap().values().all(|p| p.stored.is_none() && p.text.is_none()), "one Undo puts all back");
    }

    #[test]
    fn batch_with_no_problems_plans_nothing() {
        let (_, _, all) = setup(Memory::default());
        let plan = find(&all, FIX_BATCH).plan(&win(), &args(&[])).unwrap();
        assert!(plan.items.is_empty());
        assert!(apply(find(&all, FIX_BATCH), &plan).items.is_empty());
    }

    #[test]
    fn items_are_validated_by_kind() {
        assert!(valid_item(Kind::UserRegistry { key: "k", name: "n" }, "S-1-5-21-1004336348-1177238915-682003330-1001"));
        assert!(!valid_item(Kind::UserRegistry { key: "k", name: "n" }, "S-1-5-21-1-2-3-x"));
        assert!(!valid_item(Kind::UserRegistry { key: "k", name: "n" }, r"S-1-5-21-1-2-3-1001\..\x"));
        assert!(valid_item(Kind::RootCertificate, "CDD4EEAE6000AC7F40C3802C171E30148030C072"));
        assert!(!valid_item(Kind::WifiProfile, "a\"b"));
        assert!(!valid_item(Kind::MpExclusion { list: "ExclusionPath" }, "C:\\a\nb"));
        assert!(!valid_item(Kind::HostsFile, "x"), "kinds without items take none");
        assert!(valid_item(Kind::AccountPasswordRequired, "John Smith"));
        for bad in ["/delete", "-x", r"a\b", "a:b"] {
            assert!(!valid_item(Kind::AccountPasswordRequired, bad), "{bad}");
            assert!(!valid_item(Kind::RegistryDeleteItem { key: "k" }, bad), "{bad}");
        }
        assert!(!valid_item(Kind::WifiProfileRemove, "a\"b"));
        assert!(!valid_item(Kind::UserRegistryValues { values: &[] }, "S-1-5-18"));
        assert!(valid_item(Kind::UserRegistryDelete { key: "k", name: "n" }, "S-1-5-21-1004336348-1177238915-682003330-1001"));
    }
}
