//! Hardening profiles as two ordinary actions:
//!
//! - `expert.profile.apply {profile}`: one combined plan of every catalogue
//!   setting (`khandaq_core::expert::profiles`) whose current value differs.
//!   The agent writes the setting ids and a fresh run id into the plan's args;
//!   whatever the client sent there is ignored. `apply` journals each
//!   setting's prior value, re-read at that moment, before it writes anything.
//! - `expert.profile.rollback {run}`: writes the journalled prior values back
//!   (deleting what was absent) and marks the run rolled back. A run rolls
//!   back once. Values go back last-changed first, and every one is read again
//!   at the end: settings can move each other (on macOS, turning block-all off
//!   turns the firewall on), so each write succeeding proves nothing about the
//!   final state. Anything not back as it was fails the run, which stays undoable.
//!   Something deleted since the run (a Wi-Fi profile, a firewall rule) has
//!   nothing to go back to: it is reported, and the run still finishes.
//!
//! Applying reads each setting back too: `Set-MpPreference` returns success
//! while Tamper Protection ignores it, so a write alone proves nothing.
//!
//! Values written come only from the catalogue or from the journal in the
//! agent's own database. Paths come only from the catalogue. Both actions
//! need an administrator like every other action (see `acl`), and plans,
//! approval, the audit row and the rescan are the existing action path.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex};

use khandaq_core::expert::profiles::{self, Guard, Prior, Profile, ProfileRun, Setting, Target as SettingTarget};
use khandaq_core::{
    Action, ActionMeta, ActionOutcome, ActionPlan, CheckContext, CheckError, Domain, ItemOutcome, OutcomeStatus, PlanItem, Progress,
    Targets,
};
use khandaq_time::{SecondsFormat, UtcTimestamp};
use rusqlite::{Connection, OptionalExtension, params};

use crate::actions::{is_valid_id, new_id};

pub const APPLY: &str = "expert.profile.apply";
pub const ROLLBACK: &str = "expert.profile.rollback";

/// Reads and writes catalogue settings. The real stores only ever touch the
/// location a [`Setting`] names (and, for per-item kinds, the item).
pub trait SettingStore: Send + Sync {
    /// The current state. `Err` when it cannot be read or is not what the
    /// kind expects (e.g. a registry value of another type), so it is left alone.
    fn read(&self, s: &Setting, item: Option<&str>) -> Result<Prior, String>;
    /// Makes the setting what `to` says: the desired state when applying, a
    /// journalled prior when rolling back.
    fn write(&self, s: &Setting, to: &Prior) -> Result<(), String>;
    /// Group Policy or MDM controls it: one of `s.policy` exists.
    fn managed(&self, _s: &Setting) -> bool {
        false
    }
    /// Runs a pre-check; `Err` says why the change is refused.
    fn check(&self, _guard: Guard) -> Result<(), String> {
        Ok(())
    }
    /// What `to` names that no longer exists, so an undo cannot restore it.
    /// A firewall group lists its deleted rules; other kinds name themselves.
    fn missing(&self, s: &Setting, to: &Prior) -> Vec<String> {
        item_gone(self, s, to)
    }
}

/// [`SettingStore::missing`] for kinds whose read says "not there" by
/// returning no value: it existed when journalled and does not any more.
pub(crate) fn item_gone<S: SettingStore + ?Sized>(store: &S, s: &Setting, to: &Prior) -> Vec<String> {
    let can_vanish = matches!(
        s.target,
        SettingTarget::FirewallRule | SettingTarget::WifiProfile | SettingTarget::LocalAccount { .. } | SettingTarget::Service { .. }
    );
    match store.read(s, to.item.as_deref()) {
        Ok(now) if can_vanish && to.stored.is_some() && now.stored.is_none() => vec![to.item.clone().unwrap_or_else(|| s.title.to_owned())],
        _ => Vec::new(),
    }
}

// ---------------------------------------------------------------- journal ----

/// Profile runs and their prior values, in the agent's database.
pub struct Journal {
    conn: Mutex<Connection>,
}

impl Journal {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        Self::init(Connection::open(path)?)
    }

    pub fn in_memory() -> Self {
        Self::init(Connection::open_in_memory().expect("in-memory SQLite works")).expect("schema")
    }

    fn init(mut conn: Connection) -> rusqlite::Result<Self> {
        crate::db::prepare(&mut conn)?;
        Ok(Self { conn: Mutex::new(conn) })
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn record(&self, run: &ProfileRun) -> rusqlite::Result<()> {
        let body = serde_json::to_string(run).expect("profile runs serialize");
        self.conn()
            .execute("INSERT INTO profile_runs (id, applied_at, run) VALUES (?1, ?2, ?3)", params![run.id, ts(run.applied_at), body])?;
        Ok(())
    }

    pub fn get(&self, id: &str) -> rusqlite::Result<Option<ProfileRun>> {
        let row: Option<(String, Option<String>)> = self
            .conn()
            .query_row("SELECT run, rolled_back_at FROM profile_runs WHERE id = ?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        Ok(row.and_then(|(body, rolled)| parse_run(&body, rolled)))
    }

    /// Newest first.
    pub fn runs(&self, limit: u32) -> rusqlite::Result<Vec<ProfileRun>> {
        let conn = self.conn();
        let mut stmt = conn.prepare("SELECT run, rolled_back_at FROM profile_runs ORDER BY applied_at DESC, rowid DESC LIMIT ?1")?;
        let rows = stmt.query_map([limit], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)))?;
        Ok(rows.filter_map(Result::ok).filter_map(|(body, rolled)| parse_run(&body, rolled)).collect())
    }

    /// Remembers checks to run again after the next restart.
    pub fn add_reverify(&self, checks: &[String], at: UtcTimestamp) -> rusqlite::Result<()> {
        let conn = self.conn();
        for c in checks {
            conn.execute("INSERT OR REPLACE INTO reverify_after_restart (check_id, since) VALUES (?1, ?2)", params![c, ts(at)])?;
        }
        Ok(())
    }

    /// The checks waiting for a restart that happened at `booted_at`, once.
    pub fn take_reverify(&self, booted_at: UtcTimestamp) -> rusqlite::Result<Vec<String>> {
        let conn = self.conn();
        let mut stmt = conn.prepare("SELECT check_id FROM reverify_after_restart WHERE since < ?1 ORDER BY check_id")?;
        let ids: Vec<String> = stmt.query_map([ts(booted_at)], |r| r.get(0))?.filter_map(Result::ok).collect();
        conn.execute("DELETE FROM reverify_after_restart WHERE since < ?1", [ts(booted_at)])?;
        Ok(ids)
    }

    /// Marks a run rolled back; false if it already was or does not exist.
    pub fn mark_rolled_back(&self, id: &str, at: UtcTimestamp) -> rusqlite::Result<bool> {
        let n = self
            .conn()
            .execute("UPDATE profile_runs SET rolled_back_at = ?2 WHERE id = ?1 AND rolled_back_at IS NULL", params![id, ts(at)])?;
        Ok(n == 1)
    }

    /// Marks a run cut off by a crash or restart; false if there is no such
    /// run still undoable. The first mark stands.
    pub fn mark_interrupted(&self, id: &str, at: UtcTimestamp) -> rusqlite::Result<bool> {
        let conn = self.conn();
        let body: Option<String> =
            conn.query_row("SELECT run FROM profile_runs WHERE id = ?1 AND rolled_back_at IS NULL", [id], |r| r.get(0)).optional()?;
        let Some(mut run) = body.and_then(|b| serde_json::from_str::<ProfileRun>(&b).ok()) else { return Ok(false) };
        if run.interrupted_at.is_none() {
            run.interrupted_at = Some(at);
            let body = serde_json::to_string(&run).expect("profile runs serialize");
            conn.execute("UPDATE profile_runs SET run = ?2 WHERE id = ?1", params![id, body])?;
        }
        Ok(true)
    }
}

fn parse_run(body: &str, rolled_back_at: Option<String>) -> Option<ProfileRun> {
    let mut run: ProfileRun = serde_json::from_str(body).ok()?;
    run.rolled_back_at = rolled_back_at.and_then(|t| UtcTimestamp::parse_from_rfc3339(&t).ok());
    Some(run)
}

fn ts(t: UtcTimestamp) -> String {
    t.to_rfc3339_opts(SecondsFormat::Millis, true)
}

// ---------------------------------------------------------------- actions ----

pub fn actions(journal: Arc<Journal>, store: Arc<dyn SettingStore>) -> Vec<Box<dyn Action>> {
    vec![
        Box::new(ApplyProfile {
            meta: ActionMeta {
                id: APPLY,
                title: "Apply a hardening profile",
                domain: Domain::Os,
                targets: Targets::EVERYWHERE,
                description: "Sets every Basic, Recommended or Strict setting that differs, as one plan. \
                              Prior values are recorded; undo the whole run with expert.profile.rollback.",
                requires_admin: true,
                reversible: true,
            },
            journal: journal.clone(),
            store: store.clone(),
        }),
        Box::new(RollbackProfile {
            meta: ActionMeta {
                id: ROLLBACK,
                title: "Undo a hardening profile",
                domain: Domain::Os,
                targets: Targets::EVERYWHERE,
                description: "Puts back every value a profile run changed, as it was before the run.",
                requires_admin: true,
                reversible: false,
            },
            journal,
            store,
        }),
    ]
}

struct ApplyProfile {
    meta: ActionMeta,
    journal: Arc<Journal>,
    store: Arc<dyn SettingStore>,
}

struct RollbackProfile {
    meta: ActionMeta,
    journal: Arc<Journal>,
    store: Arc<dyn SettingStore>,
}

fn arg<'a>(args: &'a BTreeMap<String, String>, name: &str) -> Result<&'a str, CheckError> {
    args.get(name).map(String::as_str).ok_or_else(|| CheckError::Other(format!("missing argument `{name}`")))
}

/// "Title (location)", with the item for per-item kinds.
pub(crate) fn label(s: &Setting, item: Option<&str>) -> String {
    match item {
        Some(i) => format!("{} ({}: {i})", s.title, s.location()),
        None => format!("{} ({})", s.title, s.location()),
    }
}

pub(crate) fn item(s: &Setting, from: &Prior, to: &Prior) -> PlanItem {
    PlanItem { name: label(s, to.item.as_deref().or(from.item.as_deref())), from: Some(s.show(from)), to: Some(s.show(to)) }
}

pub(crate) fn plan_of(
    meta: &ActionMeta,
    args: BTreeMap<String, String>,
    summary: String,
    items: Vec<PlanItem>,
    reboot: bool,
    warnings: Vec<String>,
) -> ActionPlan {
    ActionPlan {
        action_id: meta.id.into(),
        args,
        summary,
        items,
        reboot_may_be_required: reboot,
        warnings,
        planned_at: UtcTimestamp::now(),
    }
}

/// Whether `now` (as read) is the journalled state `want`. `missing` counts
/// members of a firewall group deleted since, which cannot come back.
fn restored(s: &Setting, now: &Prior, want: &Prior, missing: usize) -> bool {
    match s.target {
        // These writes leave the thing alone when nothing was journalled.
        SettingTarget::Service { .. }
        | SettingTarget::OptionalFeature { .. }
        | SettingTarget::LocalAccount { .. }
        | SettingTarget::DriverService
        | SettingTarget::MpPreferenceLevel { .. }
            if want.stored.is_none() =>
        {
            true
        }
        // A service's own running state can move by itself (trigger-start);
        // the start type is what the undo promises. `text` holds its dependents.
        SettingTarget::Service { .. }
        | SettingTarget::OptionalFeature { .. }
        | SettingTarget::LocalAccount { .. }
        | SettingTarget::DriverService => now.stored == want.stored,
        // The write caps levels at 2.
        SettingTarget::MpPreferenceLevel { .. } => now.stored == want.stored.map(|v| v.min(2)),
        // Every rule that was on is on again; someone may have enabled more.
        SettingTarget::FirewallRuleGroup { .. } => now.stored.unwrap_or(0) >= want.stored.unwrap_or(0).saturating_sub(missing as u32),
        // `text` / `stored` here also record which keys the run created (settings_win).
        SettingTarget::Registry { .. } | SettingTarget::UserRegistry { .. } => now.stored == want.stored,
        SettingTarget::RegistrySz { .. } => now.text == want.text && now.live == want.live,
        _ => now.stored == want.stored && now.live == want.live && now.text == want.text,
    }
}

/// Reads a setting just written; a write that reported success but changed
/// nothing (Tamper Protection, a policy) becomes the item's failure.
fn confirm_applied(store: &dyn SettingStore, s: &Setting, item: Option<&str>) -> Result<(), String> {
    let now = store.read(s, item).map_err(|e| format!("the change could not be confirmed: {e}"))?;
    if s.satisfied(&now) {
        return Ok(());
    }
    let hint = match s.target {
        SettingTarget::MpPreference { .. } | SettingTarget::MpPreferenceLevel { .. } | SettingTarget::MpExclusion { .. } => {
            " Tamper Protection or a policy may be blocking it."
        }
        _ => "",
    };
    Err(format!("The system accepted the change but it did not take effect: it still reads {}.{hint}", s.show(&now)))
}

/// A catalogue setting and, for per-item kinds, the item it acts on.
pub(crate) type Target = (&'static Setting, Option<String>);

/// Runs `f` over `targets`, one plan item each, with progress and cancellation.
pub(crate) fn run_items(
    meta: &ActionMeta,
    targets: &[Target],
    approved_by: &str,
    progress: &dyn Fn(Progress),
    cancelled: &dyn Fn() -> bool,
    reboot: bool,
    mut f: impl FnMut(&Setting, Option<&str>) -> Result<(), String>,
) -> ActionOutcome {
    let started_at = UtcTimestamp::now();
    let mut items = Vec::new();
    let mut was_cancelled = false;
    for (i, (s, it)) in targets.iter().enumerate() {
        if cancelled() {
            was_cancelled = true;
            break;
        }
        let name = label(s, it.as_deref());
        progress(Progress { current: name.clone(), done: i, total: targets.len() });
        let r = f(s, it.as_deref());
        items.push(ItemOutcome { name, succeeded: r.is_ok(), detail: r.err() });
    }
    ActionOutcome {
        action_id: meta.id.into(),
        status: if was_cancelled { OutcomeStatus::Cancelled } else { ActionOutcome::status_from(&items) },
        started_at,
        finished_at: UtcTimestamp::now(),
        reboot_required: reboot && items.iter().any(|i| i.succeeded),
        items,
        approved_by: approved_by.into(),
    }
}

impl Action for ApplyProfile {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let name = arg(args, "profile")?;
        let profile = Profile::parse(name).ok_or_else(|| CheckError::Other(format!("unknown profile {name:?}")))?;
        let (mut items, mut ids, mut warnings, mut reboot) = (Vec::new(), Vec::new(), Vec::new(), false);
        for s in profiles::settings(profile, ctx.platform.family) {
            match self.store.read(s, None) {
                Ok(prior) if s.satisfied(&prior) => {}
                Ok(prior) => {
                    items.push(item(s, &prior, &s.desired(None)));
                    ids.push(s.id);
                    reboot |= s.reboot;
                    if let Some(c) = s.compat {
                        warnings.push(format!("{}: {c}", s.title));
                    }
                    if self.store.managed(s) {
                        warnings
                            .push(format!("{}: Group Policy or MDM manages this setting; a policy refresh may change it back.", s.title));
                    }
                }
                Err(e) => warnings.push(format!("{} is left as it is: {e}", s.title)),
            }
        }
        if !items.is_empty() {
            warnings.push("Every value is recorded first; the whole run can be undone from Hardening.".into());
        }
        // Only what the agent decided goes into the stored plan.
        let args = BTreeMap::from([
            ("profile".to_owned(), profile.as_str().to_owned()),
            ("run".to_owned(), new_id()),
            ("settings".to_owned(), ids.join(",")),
            ("rescan".to_owned(), rescan_of(ids.iter().filter_map(|id| profiles::setting(id)))),
        ]);
        let summary = format!("Apply the {} hardening profile: change {} settings", profile.as_str(), items.len());
        Ok(plan_of(&self.meta, args, summary, items, reboot, warnings))
    }

    fn apply(
        &self,
        ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        progress: &dyn Fn(Progress),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        let profile = Profile::parse(arg(&plan.args, "profile")?).ok_or_else(|| CheckError::Other("unknown profile".into()))?;
        let run_id = arg(&plan.args, "run")?;
        if !is_valid_id(run_id) {
            return Err(CheckError::Other("malformed profile run id".into()));
        }
        let targets = arg(&plan.args, "settings")?
            .split(',')
            .filter(|id| !id.is_empty())
            .map(|id| {
                profiles::setting(id)
                    .filter(|s| s.family == ctx.platform.family && s.profile.is_some_and(|p| p <= profile))
                    .map(|s| (s, None))
                    .ok_or_else(|| CheckError::Other(format!("{id} is not part of this profile")))
            })
            .collect::<Result<Vec<Target>, _>>()?;
        if targets.is_empty() {
            return Ok(run_items(&self.meta, &[], approved_by, progress, cancelled, false, |_, _| Ok(())));
        }
        let run = ProfileRun {
            id: run_id.into(),
            profile: Some(profile),
            title: None,
            applied_at: UtcTimestamp::now(),
            applied_by: approved_by.into(),
            priors: Vec::new(),
            rolled_back_at: None,
            interrupted_at: None,
        };
        journal_and_write(&self.meta, &self.journal, self.store.as_ref(), run, &targets, approved_by, progress, cancelled)
    }
}

/// Journals each target's prior state, re-read now, then writes the
/// desired state. Nothing is written without a way back, and a guarded
/// setting is checked again right before its write.
#[allow(clippy::too_many_arguments)]
pub(crate) fn journal_and_write(
    meta: &ActionMeta,
    journal: &Journal,
    store: &dyn SettingStore,
    mut run: ProfileRun,
    targets: &[Target],
    approved_by: &str,
    progress: &dyn Fn(Progress),
    cancelled: &dyn Fn() -> bool,
) -> Result<ActionOutcome, CheckError> {
    run.priors = targets.iter().map(|(s, it)| store.read(s, it.as_deref()).map_err(CheckError::Other)).collect::<Result<Vec<_>, _>>()?;
    journal.record(&run).map_err(|e| CheckError::Other(format!("could not record prior values; nothing was changed: {e}")))?;
    let reboot = targets.iter().any(|(s, _)| s.reboot);
    Ok(run_items(meta, targets, approved_by, progress, cancelled, reboot, |s, it| {
        if let Some(g) = s.guard {
            store.check(g)?;
        }
        store.write(s, &s.desired(it))?;
        confirm_applied(store, s, it)
    }))
}

/// The checks some settings fix, comma-separated, for the rescan after a run.
pub(crate) fn rescan_of<'a>(settings: impl Iterator<Item = &'a Setting>) -> String {
    let mut ids: Vec<&str> = settings.filter_map(|s| s.check_id).collect();
    ids.sort_unstable();
    ids.dedup();
    ids.join(",")
}

/// Catalogue settings paired with their journalled prior values.
type Priors = Vec<(&'static Setting, Prior)>;

/// A journalled run's settings and priors, from the catalogue only.
fn journalled(journal: &Journal, id: &str) -> Result<(ProfileRun, Priors), CheckError> {
    if !is_valid_id(id) {
        return Err(CheckError::Other("malformed profile run id".into()));
    }
    let run = journal
        .get(id)
        .map_err(|e| CheckError::Other(format!("could not read the profile journal: {e}")))?
        .ok_or_else(|| CheckError::Other("unknown profile run".into()))?;
    if run.rolled_back_at.is_some() {
        return Err(CheckError::Other("this profile run was already undone".into()));
    }
    let pairs = run.priors.iter().filter_map(|p| profiles::setting(&p.setting_id).map(|s| (s, p.clone()))).collect();
    Ok((run, pairs))
}

fn is_group(s: &Setting) -> bool {
    matches!(s.target, SettingTarget::FirewallRuleGroup { .. })
}

/// What a person should know before this value is put back, if anything:
/// it no longer exists, or something else changed it after the run did.
/// A value still as it was before the run (an interrupted run never got to
/// it) has nothing to lose.
fn undo_warning(store: &dyn SettingStore, s: &Setting, now: &Prior, prior: &Prior) -> Option<String> {
    let missing = store.missing(s, prior);
    if !missing.is_empty() {
        return Some(format!("{}: no longer exists, so it will be reported and skipped ({}).", s.title, missing.join(", ")));
    }
    (!s.satisfied(now) && !restored(s, now, prior, 0)).then(|| {
        if keeps_later_change(s) {
            format!("{}: changed since this run wrote it (now {}). Undo will leave it as it is.", s.title, s.show(now))
        } else {
            format!("{}: changed since this run wrote it (now {}). Undo will overwrite that with {}.", s.title, s.show(now), s.show(prior))
        }
    })
}

/// Settings where putting the old value back would overrule a later choice
/// of the person's own: the active power plan, and a Search scope rule
/// (removing it by URL would also remove a rule they added). Undo leaves
/// these alone unless they are still exactly what the fix set.
fn keeps_later_change(s: &Setting) -> bool {
    matches!(s.target, SettingTarget::PowerScheme { .. } | SettingTarget::SearchScopeExclude)
}

/// For [`keeps_later_change`] settings: `Ok(true)` to write the old value,
/// `Ok(false)` when it is already back, an error when it changed since.
fn still_ours(store: &dyn SettingStore, s: &Setting, prior: &Prior) -> Result<bool, String> {
    let now = store.read(s, prior.item.as_deref())?;
    if restored(s, &now, prior, 0) {
        Ok(false)
    } else if s.satisfied(&now) {
        Ok(true)
    } else {
        Err(format!("changed since this run wrote it (now {}); left as it is", s.show(&now)))
    }
}

impl Action for RollbackProfile {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, _ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let (run, pairs) = journalled(&self.journal, arg(args, "run")?)?;
        let mut reboot = false;
        let mut warnings = Vec::new();
        if run.interrupted_at.is_some() {
            warnings.push(
                "This run was cut off by a crash or restart, so only some settings may have changed. Undo puts every recorded value back."
                    .to_owned(),
            );
        }
        let items = pairs
            .iter()
            .map(|(s, prior)| {
                reboot |= s.reboot;
                let read = self.store.read(s, prior.item.as_deref());
                if let Some(w) = read.as_ref().ok().and_then(|now| undo_warning(self.store.as_ref(), s, now, prior)) {
                    warnings.push(w);
                }
                if matches!(s.target, SettingTarget::OptionalFeature { .. }) && prior.stored.is_some_and(|v| v != 0) {
                    warnings.push(format!(
                        "{}: turning the feature back on also turns on any parent features it needs, even ones that were off. If its files were removed from this PC, Windows must download them from Windows Update.",
                        s.title
                    ));
                }
                let now = read.unwrap_or_else(|_| Prior { setting_id: s.id.into(), ..Prior::default() });
                item(s, &now, prior)
            })
            .collect::<Vec<_>>();
        let summary =
            format!("Undo {} applied {}: put back {} settings", run.describe(), run.applied_at.strftime("%d %b %Y %H:%M"), items.len());
        let args = BTreeMap::from([("run".to_owned(), run.id.clone()), ("rescan".to_owned(), rescan_of(pairs.iter().map(|(s, _)| *s)))]);
        Ok(plan_of(&self.meta, args, summary, items, reboot, warnings))
    }

    fn apply(
        &self,
        _ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        progress: &dyn Fn(Progress),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        // Values come from the journal, not from the plan text.
        let (run, pairs) = journalled(&self.journal, arg(&plan.args, "run")?)?;
        let targets: Vec<Target> = pairs.iter().map(|(s, p)| (*s, p.item.clone())).collect();
        let reboot = targets.iter().any(|(s, _)| s.reboot);
        // Undo goes in reverse order, so a setting written twice ends as it began.
        let mut rev = targets.clone();
        rev.reverse();
        let mut priors: Vec<&Prior> = pairs.iter().map(|(_, p)| p).collect();
        // What was deleted since the run, by plan-item name.
        let mut gone: HashMap<String, Vec<String>> = HashMap::new();
        let mut outcome = run_items(&self.meta, &rev, approved_by, progress, cancelled, reboot, |s, _| {
            let p = priors.pop().expect("one prior per target");
            debug_assert_eq!(p.setting_id, s.id);
            let missing = self.store.missing(s, p);
            let nothing_left = !missing.is_empty() && !is_group(s);
            if !missing.is_empty() {
                gone.insert(label(s, p.item.as_deref()), missing);
            }
            if nothing_left || (keeps_later_change(s) && !still_ours(self.store.as_ref(), s, p)?) { Ok(()) } else { self.store.write(s, p) }
        });
        for i in outcome.items.iter_mut().filter(|i| i.succeeded) {
            if let Some(names) = gone.get(&i.name) {
                i.detail = Some(format!("no longer exists, so it could not be put back: {}", names.join(", ")));
            }
        }
        // Settings can move each other (on macOS, turning block-all off turns
        // the firewall on), so a write succeeding proves nothing about the
        // final state: read the plain values back once everything is written.
        if outcome.status == OutcomeStatus::Succeeded {
            for (s, want) in &pairs {
                let name = label(s, want.item.as_deref());
                let missing = gone.get(&name).map_or(0, Vec::len);
                if missing > 0 && !is_group(s) {
                    continue;
                }
                let problem = match self.store.read(s, want.item.as_deref()) {
                    Ok(now) if restored(s, &now, want, missing) => continue,
                    Ok(now) => format!("is {} instead of {}", s.show(&now), s.show(want)),
                    Err(e) => format!("could not be read back: {e}"),
                };
                outcome.items.push(ItemOutcome { name, succeeded: false, detail: Some(problem) });
            }
            outcome.status = ActionOutcome::status_from(&outcome.items);
        }
        if outcome.status == OutcomeStatus::Succeeded {
            self.journal.mark_rolled_back(&run.id, UtcTimestamp::now()).map_err(|e| CheckError::Other(e.to_string()))?;
        }
        Ok(outcome)
    }
}

// ----------------------------------------------------------------- stores ----

/// The store for this machine. `backups` receives copies of files and
/// certificates a fix replaces (Windows).
pub fn system_store(backups: std::path::PathBuf) -> Arc<dyn SettingStore> {
    #[cfg(windows)]
    return Arc::new(crate::settings_win::System::new(backups));
    #[cfg(unix)]
    {
        let _ = backups;
        Arc::new(imp::System)
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod imp {
    use std::fs::{self, OpenOptions};
    use std::io::{Read, Write};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::PathBuf;

    use khandaq_core::expert::profiles::{Prior, Setting, Target};

    use super::SettingStore;

    pub struct System;

    const DROP_IN_DIR: &str = "/etc/sysctl.d";

    fn key(s: &Setting) -> Result<&'static str, String> {
        match s.target {
            Target::Sysctl { key } => Ok(key),
            _ => Err("not a Linux setting".into()),
        }
    }

    fn proc_path(key: &str) -> PathBuf {
        PathBuf::from("/proc/sys").join(key.replace('.', "/"))
    }

    fn drop_in(s: &Setting) -> PathBuf {
        PathBuf::from(DROP_IN_DIR).join(format!("60-khandaq-{}.conf", s.id.replace('.', "-")))
    }

    /// Opens without following a final symlink.
    fn open(path: &PathBuf, write: bool) -> std::io::Result<fs::File> {
        let mut o = OpenOptions::new();
        if write {
            o.write(true).create(true).truncate(true).mode(0o644);
        } else {
            o.read(true);
        }
        o.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)
    }

    /// `/etc/sysctl.d` must be a real root-owned directory nobody else can write.
    fn check_dir() -> Result<(), String> {
        let m = fs::symlink_metadata(DROP_IN_DIR).map_err(|e| format!("{DROP_IN_DIR}: {e}"))?;
        if !m.file_type().is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(format!("{DROP_IN_DIR} is not a root-owned directory only root can write; nothing was changed"));
        }
        Ok(())
    }

    fn parse(text: &str, key: &str) -> Option<u32> {
        text.lines().filter_map(|l| l.split_once('=')).find(|(k, _)| k.trim() == key).and_then(|(_, v)| v.trim().parse().ok())
    }

    impl SettingStore for System {
        fn read(&self, s: &Setting, _item: Option<&str>) -> Result<Prior, String> {
            let key = key(s)?;
            let live = fs::read_to_string(proc_path(key))
                .map_err(|e| format!("{key} is not available here ({e})"))?
                .trim()
                .parse::<u32>()
                .map_err(|_| format!("{key} is not a single number"))?;
            let stored = match open(&drop_in(s), false) {
                Ok(mut f) => {
                    let mut text = String::new();
                    f.read_to_string(&mut text).map_err(|e| e.to_string())?;
                    parse(&text, key)
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(format!("{}: {e}", drop_in(s).display())),
            };
            Ok(Prior { setting_id: s.id.into(), stored, live: Some(live), ..Prior::default() })
        }

        fn write(&self, s: &Setting, to: &Prior) -> Result<(), String> {
            let (stored, live) = (to.stored, to.live);
            let key = key(s)?;
            check_dir()?;
            let path = drop_in(s);
            match stored {
                Some(v) => open(&path, true)
                    .and_then(|mut f| {
                        f.write_all(format!("# Written by Al-Khandaq hardening profile ({})\n{key} = {v}\n", s.id).as_bytes())
                    })
                    .map_err(|e| format!("{}: {e}", path.display()))?,
                None => match fs::remove_file(&path) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(format!("{}: {e}", path.display())),
                    _ => {}
                },
            }
            if let Some(v) = live {
                let mut f = OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(proc_path(key))
                    .map_err(|e| format!("{key}: {e}"))?;
                f.write_all(format!("{v}\n").as_bytes()).map_err(|e| format!("{key}: {e}"))?;
            }
            Ok(())
        }
    }

    #[cfg(test)]
    #[test]
    fn drop_in_parses_our_line_only() {
        assert_eq!(parse("# c\nkernel.kptr_restrict = 1\n", "kernel.kptr_restrict"), Some(1));
        assert_eq!(parse("kernel.kptr_restrictx = 1\n", "kernel.kptr_restrict"), None);
    }
}

/// What macOS answers, read the same way on every platform so the tests
/// run anywhere. Tool output here is fixed English whatever the language.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) mod mac_parse {
    /// `spctl --status`: "assessments enabled" / "assessments disabled".
    pub fn gatekeeper(text: &str) -> Result<u32, String> {
        let t = text.trim();
        if t.contains("assessments enabled") {
            Ok(1)
        } else if t.contains("assessments disabled") {
            Ok(0)
        } else {
            Err(format!("cannot read Gatekeeper's state from {t:?}"))
        }
    }

    /// `launchctl print-disabled system` lists overrides as
    /// `"com.openssh.sshd" => disabled` (macOS 11+) or `=> true` (older).
    /// `None` when the label has no override (its plist decides).
    pub fn disabled_override(text: &str, label: &str) -> Option<bool> {
        let quoted = format!("\"{label}\"");
        text.lines().find_map(|l| {
            let (name, state) = l.trim().split_once("=>")?;
            (name.trim() == quoted).then(|| matches!(state.trim().trim_end_matches(','), "disabled" | "true"))
        })
    }

    /// Whether the job is loaded and allowed: loaded (from `launchctl print
    /// system/<label>`) and not disabled by an override.
    pub fn service_on(loaded: bool, disabled: Option<bool>) -> u32 {
        u32::from(loaded && disabled != Some(true))
    }
}

/// macOS: `defaults` for preferences, `socketfilterfw` for the firewall,
/// `spctl` for Gatekeeper and `launchctl` for sharing services, all at fixed
/// paths. Every write is read back, because macOS can refuse one without an
/// error (a configuration profile, for one).
#[cfg(target_os = "macos")]
mod imp {
    use std::process::{Command, Output};

    use khandaq_core::expert::profiles::{Prior, Setting, Target};

    use super::SettingStore;

    const DEFAULTS: &str = "/usr/bin/defaults";
    const SOCKETFILTERFW: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";
    const SPCTL: &str = "/usr/sbin/spctl";
    const LAUNCHCTL: &str = "/bin/launchctl";

    pub struct System;

    fn run(program: &str, args: &[&str]) -> Result<Output, String> {
        Command::new(program).args(args).output().map_err(|e| format!("{program}: {e}"))
    }

    fn checked(program: &str, args: &[&str]) -> Result<String, String> {
        let out = run(program, args)?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(format!("`{program} {}` failed: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()))
        }
    }

    /// `defaults read` prints 1 or 0 for a boolean; anything else is left alone.
    pub(super) fn parse_preference(text: &str) -> Result<u32, String> {
        match text.trim() {
            "1" => Ok(1),
            "0" => Ok(0),
            other => Err(format!("{other:?} is not a boolean")),
        }
    }

    /// The value of one firewall switch from `socketfilterfw`'s answer to its query.
    pub(super) fn parse_firewall(key: &str, text: &str) -> Result<u32, String> {
        let lower = text.to_ascii_lowercase();
        let found = match key {
            // "Firewall is enabled. (State = 1)"; 2 is on with everything blocked.
            "global" => text
                .split_once("(State = ")
                .and_then(|(_, r)| r.split(')').next())
                .and_then(|n| n.trim().parse::<u32>().ok())
                .map(|n| u32::from(n > 0)),
            "stealth" if lower.contains("stealth mode is on") || lower.contains("stealth mode enabled") => Some(1),
            "stealth" if lower.contains("stealth mode is off") || lower.contains("stealth mode disabled") => Some(0),
            // On, it says "Firewall is blocking all non-essential incoming connections."
            "block_all" if lower.contains("set to enabled") || lower.contains("is blocking all") => Some(1),
            "block_all" if lower.contains("set to disabled") => Some(0),
            _ => None,
        };
        found.ok_or_else(|| format!("cannot read the firewall's {key} state from {:?}", text.trim()))
    }

    fn firewall_flags(key: &str) -> Result<(&'static str, &'static str), String> {
        match key {
            "global" => Ok(("--getglobalstate", "--setglobalstate")),
            "stealth" => Ok(("--getstealthmode", "--setstealthmode")),
            "block_all" => Ok(("--getblockall", "--setblockall")),
            other => Err(format!("unknown firewall switch {other}")),
        }
    }

    fn read_value(s: &Setting) -> Result<Option<u32>, String> {
        match s.target {
            Target::MacPreference { domain, key } => {
                let out = run(DEFAULTS, &["read", domain, key])?;
                let stderr = String::from_utf8_lossy(&out.stderr);
                if out.status.success() {
                    parse_preference(&String::from_utf8_lossy(&out.stdout)).map(Some)
                } else if stderr.contains("does not exist") {
                    Ok(None)
                } else {
                    Err(format!("{}: {}", s.location(), stderr.trim()))
                }
            }
            Target::MacFirewall { key } => parse_firewall(key, &checked(SOCKETFILTERFW, &[firewall_flags(key)?.0])?).map(Some),
            Target::MacGatekeeper => {
                // spctl prints its status on stdout or stderr depending on the release.
                let out = run(SPCTL, &["--status"])?;
                let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
                super::mac_parse::gatekeeper(&text).map(Some)
            }
            Target::MacService { label, .. } => {
                let loaded = run(LAUNCHCTL, &["print", &format!("system/{label}")])?.status.success();
                let disabled = super::mac_parse::disabled_override(&checked(LAUNCHCTL, &["print-disabled", "system"])?, label);
                Ok(Some(super::mac_parse::service_on(loaded, disabled)))
            }
            _ => Err("not a macOS setting".into()),
        }
    }

    impl SettingStore for System {
        fn read(&self, s: &Setting, _item: Option<&str>) -> Result<Prior, String> {
            Ok(Prior { setting_id: s.id.into(), stored: read_value(s)?, ..Prior::default() })
        }

        fn write(&self, s: &Setting, to: &Prior) -> Result<(), String> {
            let stored = to.stored;
            match (s.target, stored) {
                (Target::MacPreference { domain, key }, Some(v)) => {
                    checked(DEFAULTS, &["write", domain, key, "-bool", if v == 0 { "false" } else { "true" }])?;
                }
                (Target::MacPreference { domain, key }, None) => {
                    checked(DEFAULTS, &["delete", domain, key])?;
                }
                (Target::MacFirewall { key }, Some(v)) => {
                    checked(SOCKETFILTERFW, &[firewall_flags(key)?.1, if v == 0 { "off" } else { "on" }])?;
                }
                (Target::MacFirewall { .. }, None) => return Err("a firewall switch cannot be removed".into()),
                (Target::MacGatekeeper, Some(v)) => {
                    checked(SPCTL, &[if v == 0 { "--master-disable" } else { "--master-enable" }])?;
                }
                (Target::MacService { label, .. }, Some(0)) => {
                    let job = format!("system/{label}");
                    checked(LAUNCHCTL, &["disable", &job])?;
                    // Not loaded already is fine: the override keeps it off.
                    let _ = run(LAUNCHCTL, &["bootout", &job]);
                }
                (Target::MacService { label, plist }, Some(_)) => {
                    checked(LAUNCHCTL, &["enable", &format!("system/{label}")])?;
                    // Already loaded is fine; the read-back decides.
                    let _ = run(LAUNCHCTL, &["bootstrap", "system", plist]);
                }
                (Target::MacGatekeeper | Target::MacService { .. }, None) => return Err("this switch cannot be removed".into()),
                _ => return Err("not a macOS setting".into()),
            }
            let now = read_value(s)?;
            if now == stored { Ok(()) } else { Err(format!("{} did not change: macOS still reports {now:?}", s.location())) }
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// In-memory settings, keyed by setting id and item (`id` or `id|item`).
    #[derive(Default)]
    pub struct Memory {
        pub values: Mutex<HashMap<String, Prior>>,
        pub fail_on: Option<&'static str>,
        /// Settings that read as managed by policy.
        pub managed: Vec<&'static str>,
        /// A pre-check that fails.
        pub refuse: Option<Guard>,
        /// Settings whose writes report success and change nothing.
        pub ignore: Vec<&'static str>,
        /// Firewall-group rules deleted since the run.
        pub gone_rules: Vec<String>,
    }

    pub fn key(id: &str, item: Option<&str>) -> String {
        match item {
            Some(i) => format!("{id}|{i}"),
            None => id.to_owned(),
        }
    }

    impl SettingStore for Memory {
        fn read(&self, s: &Setting, item: Option<&str>) -> Result<Prior, String> {
            let v = self.values.lock().unwrap();
            Ok(v.get(&key(s.id, item)).cloned().unwrap_or(Prior {
                setting_id: s.id.into(),
                item: item.map(str::to_owned),
                ..Prior::default()
            }))
        }
        fn write(&self, s: &Setting, to: &Prior) -> Result<(), String> {
            if self.fail_on == Some(s.id) {
                return Err("denied".into());
            }
            if self.ignore.contains(&s.id) {
                return Ok(());
            }
            let mut v = self.values.lock().unwrap();
            v.insert(key(s.id, to.item.as_deref()), Prior { setting_id: s.id.into(), ..to.clone() });
            Ok(())
        }
        fn managed(&self, s: &Setting) -> bool {
            self.managed.contains(&s.id)
        }
        fn check(&self, guard: Guard) -> Result<(), String> {
            if self.refuse == Some(guard) { Err("refused".into()) } else { Ok(()) }
        }
        fn missing(&self, s: &Setting, to: &Prior) -> Vec<String> {
            if is_group(s) { self.gone_rules.clone() } else { item_gone(self, s, to) }
        }
    }

    fn ctx() -> CheckContext {
        CheckContext { is_elevated: true, platform: khandaq_core::PlatformInfo::detect() }
    }

    fn setup(store: Memory) -> (Arc<Journal>, Arc<Memory>, Vec<Box<dyn Action>>) {
        let journal = Arc::new(Journal::in_memory());
        let store = Arc::new(store);
        let actions = actions(journal.clone(), store.clone());
        (journal, store, actions)
    }

    fn run(a: &dyn Action, plan: &ActionPlan) -> ActionOutcome {
        a.apply(&ctx(), plan, "PC\\admin", &|_| {}, &|| false).unwrap()
    }

    fn args(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect()
    }

    fn snapshot(store: &Memory) -> HashMap<String, Prior> {
        store.values.lock().unwrap().clone()
    }

    #[test]
    fn macos_gatekeeper_and_launchd_answers() {
        use super::mac_parse::{disabled_override, gatekeeper, service_on};
        assert_eq!(
            gatekeeper(
                "assessments enabled
"
            ),
            Ok(1)
        );
        assert_eq!(
            gatekeeper(
                "assessments disabled
"
            ),
            Ok(0)
        );
        assert!(gatekeeper("spctl: unknown option").is_err());
        let modern = "disabled services = {
	\"com.apple.ftp-proxy\" => disabled
	\"com.openssh.sshd\" => enabled
	\"com.apple.smbd\" => disabled
}
";
        assert_eq!(disabled_override(modern, "com.openssh.sshd"), Some(false));
        assert_eq!(disabled_override(modern, "com.apple.smbd"), Some(true));
        assert_eq!(disabled_override(modern, "com.apple.screensharing"), None);
        assert_eq!(disabled_override(modern, "com.apple"), None, "whole labels only");
        let old = "disabled services = {
	\"com.openssh.sshd\" => true
}
";
        assert_eq!(disabled_override(old, "com.openssh.sshd"), Some(true));
        assert_eq!(service_on(true, None), 1);
        assert_eq!(service_on(true, Some(true)), 0);
        assert_eq!(service_on(false, Some(false)), 0);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_values_are_parsed_strictly() {
        use super::imp::{parse_firewall, parse_preference};
        assert_eq!(parse_preference("1\n"), Ok(1));
        assert_eq!(parse_preference("0\n"), Ok(0));
        assert!(parse_preference("(\n)\n").is_err());
        assert_eq!(parse_firewall("global", "Firewall is disabled. (State = 0)\n"), Ok(0));
        assert_eq!(parse_firewall("global", "Firewall is enabled. (State = 1)\n"), Ok(1));
        assert_eq!(parse_firewall("global", "Firewall is blocking all. (State = 2)\n"), Ok(1));
        assert_eq!(parse_firewall("stealth", "Firewall stealth mode is off\n"), Ok(0));
        assert_eq!(parse_firewall("stealth", "Firewall stealth mode is on\n"), Ok(1));
        assert_eq!(parse_firewall("block_all", "Firewall has block all state set to disabled.\n"), Ok(0));
        assert_eq!(parse_firewall("block_all", "Firewall has block all state set to enabled.\n"), Ok(1));
        assert_eq!(parse_firewall("block_all", "Firewall is blocking all non-essential incoming connections.\n"), Ok(1));
        assert_eq!(parse_firewall("global", "Firewall is blocking all non-essential incoming connections. (State = 2)\n"), Ok(1));
        assert!(parse_firewall("global", "garbage").is_err());
        assert!(parse_firewall("stealth", "garbage").is_err());
    }

    #[test]
    fn apply_then_rollback_restores_every_value() {
        let family = ctx().platform.family;
        let first = profiles::settings(Profile::Basic, family).next().unwrap();
        let mut before = Memory::default();
        // One value already set differently, one already as the profile wants.
        let mut seeded = HashMap::new();
        seeded.insert(first.id.to_owned(), Prior { setting_id: first.id.into(), stored: Some(first.value + 7), ..Prior::default() });
        before.values = Mutex::new(seeded);
        let (journal, store, actions) = setup(before);
        let original = snapshot(&store);
        let (apply, rollback) = (&actions[0], &actions[1]);

        let plan = apply.plan(&ctx(), &args(&[("profile", "strict"), ("settings", "evil.id"), ("run", "x")])).unwrap();
        let n = profiles::settings(Profile::Strict, family).count();
        assert_eq!(plan.items.len(), n);
        assert_ne!(plan.args["settings"], "evil.id", "the agent decides what the plan touches");
        assert!(is_valid_id(&plan.args["run"]));
        assert!(plan.warnings.iter().any(|w| w.contains(':')), "Strict warns about compatibility");
        assert_eq!(run(apply.as_ref(), &plan).status, OutcomeStatus::Succeeded);
        for s in profiles::settings(Profile::Strict, family) {
            assert!(s.satisfied(&snapshot(&store)[s.id]), "{}", s.id);
        }

        let runs = journal.runs(10).unwrap();
        assert_eq!(runs.len(), 1);
        let undo = rollback.plan(&ctx(), &args(&[("run", &runs[0].id)])).unwrap();
        assert_eq!(undo.items.len(), n);
        assert_eq!(run(rollback.as_ref(), &undo).status, OutcomeStatus::Succeeded);
        // Absent values were deleted again, the seeded one restored.
        let after = snapshot(&store);
        for s in profiles::settings(Profile::Strict, family) {
            let want = original.get(s.id).and_then(|p| p.stored);
            assert_eq!(after[s.id].stored, want, "{}", s.id);
        }
        assert!(journal.get(&runs[0].id).unwrap().unwrap().rolled_back_at.is_some());
        assert!(rollback.plan(&ctx(), &args(&[("run", &runs[0].id)])).is_err(), "a run rolls back once");
    }

    #[test]
    fn reverify_waits_for_a_restart_after_the_fix() {
        let j = Journal::in_memory();
        let fixed_at = UtcTimestamp::now();
        j.add_reverify(&["hw.driver.blocklist".into(), "os.hardening.uac".into()], fixed_at).unwrap();
        // The agent restarted without a reboot: nothing yet.
        assert!(j.take_reverify(fixed_at - khandaq_time::Duration::hours(1)).unwrap().is_empty());
        let after = fixed_at + khandaq_time::Duration::minutes(5);
        assert_eq!(j.take_reverify(after).unwrap(), ["hw.driver.blocklist", "os.hardening.uac"]);
        assert!(j.take_reverify(after).unwrap().is_empty(), "once");
    }

    #[test]
    fn nothing_to_do_once_applied() {
        let (_, _, actions) = setup(Memory::default());
        let plan = actions[0].plan(&ctx(), &args(&[("profile", "basic")])).unwrap();
        run(actions[0].as_ref(), &plan);
        let again = actions[0].plan(&ctx(), &args(&[("profile", "basic")])).unwrap();
        assert!(again.items.is_empty(), "{:?}", again.items);
    }

    #[test]
    fn failed_rollback_can_be_retried() {
        let family = ctx().platform.family;
        let first = profiles::settings(Profile::Basic, family).next().unwrap().id;
        let (journal, store, actions) = setup(Memory::default());
        let plan = actions[0].plan(&ctx(), &args(&[("profile", "basic")])).unwrap();
        run(actions[0].as_ref(), &plan);
        let id = journal.runs(1).unwrap()[0].id.clone();
        // The rollback hits a write error: the run stays undoable.
        let failing = RollbackProfile {
            meta: actions[1].meta().clone(),
            journal: journal.clone(),
            store: Arc::new(Memory { fail_on: Some(first), ..Memory::default() }),
        };
        let undo = failing.plan(&ctx(), &args(&[("run", &id)])).unwrap();
        assert_ne!(run(&failing, &undo).status, OutcomeStatus::Succeeded);
        assert!(journal.get(&id).unwrap().unwrap().rolled_back_at.is_none());
        let undo = actions[1].plan(&ctx(), &args(&[("run", &id)])).unwrap();
        assert_eq!(run(actions[1].as_ref(), &undo).status, OutcomeStatus::Succeeded);
        assert!(store.values.lock().unwrap().values().all(|p| p.stored.is_none()));
    }

    /// Writing `trigger` also moves `victim`, as `socketfilterfw --setblockall
    /// off` turns the firewall on.
    struct Coupled {
        inner: Memory,
        trigger: &'static str,
        victim: &'static str,
    }

    impl SettingStore for Coupled {
        fn read(&self, s: &Setting, item: Option<&str>) -> Result<Prior, String> {
            self.inner.read(s, item)
        }

        fn write(&self, s: &Setting, to: &Prior) -> Result<(), String> {
            self.inner.write(s, to)?;
            if s.id == self.trigger {
                self.inner
                    .values
                    .lock()
                    .unwrap()
                    .insert(self.victim.into(), Prior { setting_id: self.victim.into(), stored: Some(99), ..Prior::default() });
            }
            Ok(())
        }
    }

    fn coupled_rollback(trigger_is_first: bool) -> (OutcomeStatus, bool) {
        let family = ctx().platform.family;
        let mut basic = profiles::settings(Profile::Basic, family);
        let (first, second) = (basic.next().unwrap().id, basic.next().unwrap().id);
        let (trigger, victim) = if trigger_is_first { (first, second) } else { (second, first) };
        let (journal, _, actions) = setup(Memory::default());
        let plan = actions[0].plan(&ctx(), &args(&[("profile", "basic")])).unwrap();
        run(actions[0].as_ref(), &plan);
        let id = journal.runs(1).unwrap()[0].id.clone();
        let coupled = RollbackProfile {
            meta: actions[1].meta().clone(),
            journal: journal.clone(),
            store: Arc::new(Coupled { inner: Memory::default(), trigger, victim }),
        };
        let undo = coupled.plan(&ctx(), &args(&[("run", &id)])).unwrap();
        (run(&coupled, &undo).status, journal.get(&id).unwrap().unwrap().rolled_back_at.is_some())
    }

    /// Regression: a real Mac ended with its firewall on after an undo that
    /// reported success. The later setting goes back first, so a side effect
    /// on the earlier one is overwritten...
    #[test]
    fn rollback_runs_last_changed_first() {
        assert_eq!(coupled_rollback(false), (OutcomeStatus::Succeeded, true));
    }

    /// ...and one that order cannot cure is reported, and the run stays undoable.
    #[test]
    fn rollback_fails_when_a_value_did_not_come_back() {
        let (status, undone) = coupled_rollback(true);
        assert_ne!(status, OutcomeStatus::Succeeded);
        assert!(!undone);
    }

    fn setting_of(pick: impl Fn(&Setting) -> bool) -> &'static Setting {
        profiles::SETTINGS.iter().find(|s| pick(s)).expect("the catalogue has one")
    }

    fn state(s: &Setting, stored: Option<u32>, item: Option<&str>) -> Prior {
        Prior { setting_id: s.id.into(), stored, item: item.map(str::to_owned), ..Prior::default() }
    }

    fn journalled_run(j: &Journal, priors: Vec<Prior>) -> String {
        let id = new_id();
        j.record(&ProfileRun {
            id: id.clone(),
            profile: None,
            title: Some("t".into()),
            applied_at: UtcTimestamp::now(),
            applied_by: "a".into(),
            priors,
            rolled_back_at: None,
            interrupted_at: None,
        })
        .unwrap();
        id
    }

    fn undo_with(journal: &Arc<Journal>, store: Memory) -> RollbackProfile {
        let meta = actions(journal.clone(), Arc::new(Memory::default())).remove(1).meta().clone();
        RollbackProfile { meta, journal: journal.clone(), store: Arc::new(store) }
    }

    fn seeded(values: &[(String, Prior)]) -> Memory {
        Memory { values: Mutex::new(values.iter().cloned().collect()), ..Memory::default() }
    }

    fn defender() -> &'static Setting {
        setting_of(|s| matches!(s.target, SettingTarget::MpPreference { .. }))
    }

    /// `Set-MpPreference` returns success while Tamper Protection ignores it.
    #[test]
    fn a_write_that_is_silently_ignored_is_a_failure() {
        let s = defender();
        let journal = Journal::in_memory();
        let store = Memory { ignore: vec![s.id], ..Memory::default() };
        let meta = ActionMeta {
            id: "t",
            title: "t",
            domain: Domain::Os,
            targets: Targets::ALL,
            description: "",
            requires_admin: false,
            reversible: true,
        };
        let run = ProfileRun {
            id: new_id(),
            profile: None,
            title: None,
            applied_at: UtcTimestamp::now(),
            applied_by: "a".into(),
            priors: vec![],
            rolled_back_at: None,
            interrupted_at: None,
        };
        let o = journal_and_write(&meta, &journal, &store, run, &[(s, None)], "a", &|_| {}, &|| false).unwrap();
        assert_ne!(o.status, OutcomeStatus::Succeeded);
        assert!(!o.items[0].succeeded);
        let why = o.items[0].detail.as_deref().unwrap();
        assert!(why.contains("did not take effect") && why.contains("Tamper Protection"), "{why}");
        assert_eq!(journal.runs(1).unwrap().len(), 1, "still journalled, so it can be undone");
    }

    #[test]
    fn an_undo_silently_ignored_keeps_the_run_undoable() {
        let s = defender();
        let journal = Arc::new(Journal::in_memory());
        let id = journalled_run(&journal, vec![state(s, Some(1 - s.value.min(1)), None)]);
        let undo = undo_with(&journal, Memory { ignore: vec![s.id], ..Memory::default() });
        let plan = undo.plan(&ctx(), &args(&[("run", &id)])).unwrap();
        assert_ne!(run(&undo, &plan).status, OutcomeStatus::Succeeded);
        assert!(journal.get(&id).unwrap().unwrap().rolled_back_at.is_none());
    }

    #[test]
    fn a_deleted_item_is_reported_and_the_run_finishes() {
        for s in [
            setting_of(|s| matches!(s.target, SettingTarget::WifiProfile)),
            setting_of(|s| matches!(s.target, SettingTarget::FirewallRule)),
        ] {
            let journal = Arc::new(Journal::in_memory());
            let id = journalled_run(&journal, vec![state(s, Some(1), Some("Cafe"))]);
            let undo = undo_with(&journal, Memory { fail_on: Some(s.id), ..Memory::default() });
            let plan = undo.plan(&ctx(), &args(&[("run", &id)])).unwrap();
            assert!(plan.warnings.join("\n").contains("no longer exists"), "{:?}", plan.warnings);
            let o = run(&undo, &plan);
            assert_eq!(o.status, OutcomeStatus::Succeeded, "{}: {:?}", s.id, o.items);
            assert!(o.items[0].detail.as_deref().unwrap().contains("Cafe"));
            assert!(journal.get(&id).unwrap().unwrap().rolled_back_at.is_some());
        }
    }

    #[test]
    fn a_firewall_group_with_a_deleted_rule_still_finishes() {
        let s = setting_of(|s| matches!(s.target, SettingTarget::FirewallRuleGroup { .. }));
        let journal = Arc::new(Journal::in_memory());
        let prior = Prior { text: Some("a\nb".into()), ..state(s, Some(2), None) };
        let id = journalled_run(&journal, vec![prior]);
        // The write puts back the one rule that is left.
        let store = Memory { ignore: vec![s.id], gone_rules: vec!["b".into()], ..seeded(&[(s.id.to_owned(), state(s, Some(1), None))]) };
        let undo = undo_with(&journal, store);
        let plan = undo.plan(&ctx(), &args(&[("run", &id)])).unwrap();
        let o = run(&undo, &plan);
        assert_eq!(o.status, OutcomeStatus::Succeeded, "{:?}", o.items);
        assert!(o.items[0].detail.as_deref().unwrap().ends_with(": b"));
        // Rules that should be on but are not still fail it.
        assert!(!restored(s, &state(s, Some(0), None), &state(s, Some(2), None), 1));
    }

    #[test]
    fn undo_warns_about_drift_only() {
        let s = setting_of(|s| matches!(s.target, SettingTarget::Registry { .. }) && s.family == khandaq_core::OsFamily::Windows);
        let journal = Arc::new(Journal::in_memory());
        let id = journalled_run(&journal, vec![state(s, None, None)]);
        let plan_with = |now: Option<u32>| {
            undo_with(&journal, seeded(&[(s.id.to_owned(), state(s, now, None))])).plan(&ctx(), &args(&[("run", &id)])).unwrap().warnings
        };
        assert!(plan_with(Some(s.value)).is_empty(), "still what the run wrote");
        assert!(plan_with(None).is_empty(), "never written, as after an interrupted run");
        let w = plan_with(Some(s.value + 3)).join("\n");
        assert!(w.contains("changed since this run wrote it"), "{w}");
    }

    #[test]
    fn undo_warns_about_parent_features_and_removed_payloads() {
        let s = setting_of(|s| matches!(s.target, SettingTarget::OptionalFeature { .. }));
        let journal = Arc::new(Journal::in_memory());
        let id = journalled_run(&journal, vec![state(s, Some(1), None)]);
        let w = undo_with(&journal, Memory::default()).plan(&ctx(), &args(&[("run", &id)])).unwrap().warnings.join("\n");
        assert!(w.contains("parent features") && w.contains("Windows Update"), "{w}");
    }

    #[test]
    fn profile_plans_warn_about_policy() {
        let family = ctx().platform.family;
        let first = profiles::settings(Profile::Basic, family).next().unwrap().id;
        let (_, _, actions) = setup(Memory { managed: vec![first], ..Memory::default() });
        let plan = actions[0].plan(&ctx(), &args(&[("profile", "basic")])).unwrap();
        assert!(plan.warnings.iter().any(|w| w.contains("Group Policy or MDM")), "{:?}", plan.warnings);
    }

    #[test]
    fn interrupted_runs_are_marked_and_say_so() {
        let s = defender();
        let journal = Arc::new(Journal::in_memory());
        let id = journalled_run(&journal, vec![state(s, Some(0), None)]);
        assert!(!journal.mark_interrupted(&new_id(), UtcTimestamp::now()).unwrap(), "unknown run");
        let at = UtcTimestamp::now();
        assert!(journal.mark_interrupted(&id, at).unwrap());
        assert!(journal.mark_interrupted(&id, at + khandaq_time::Duration::hours(1)).unwrap());
        let got = journal.get(&id).unwrap().unwrap();
        assert_eq!(got.interrupted_at.map(|t| t.timestamp()), Some(at.timestamp()), "the first mark stands");
        let plan = undo_with(&journal, Memory::default()).plan(&ctx(), &args(&[("run", &id)])).unwrap();
        assert!(plan.warnings[0].contains("cut off"), "{:?}", plan.warnings);
        journal.mark_rolled_back(&id, UtcTimestamp::now()).unwrap();
        assert!(!journal.mark_interrupted(&id, UtcTimestamp::now()).unwrap(), "already undone");
    }

    #[test]
    fn bad_input_is_refused() {
        let (_, _, actions) = setup(Memory::default());
        assert!(actions[0].plan(&ctx(), &args(&[("profile", "paranoid")])).is_err());
        assert!(actions[1].plan(&ctx(), &args(&[("run", "../../x")])).is_err());
        assert!(actions[1].plan(&ctx(), &args(&[("run", &new_id())])).is_err());
        // A tampered stored plan naming a setting outside the profile is refused.
        let mut plan = actions[0].plan(&ctx(), &args(&[("profile", "basic")])).unwrap();
        let strict_only =
            profiles::SETTINGS.iter().find(|s| s.profile == Some(Profile::Strict) && s.family == ctx().platform.family).unwrap();
        plan.args.insert("settings".into(), strict_only.id.into());
        assert!(actions[0].apply(&ctx(), &plan, "a", &|_| {}, &|| false).is_err());
    }
}
