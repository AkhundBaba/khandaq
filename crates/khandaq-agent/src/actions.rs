//! Hosting actions: plan, approve, apply on a worker thread, audit, rescan.
//!
//! - `plan` calls [`Action::plan`] (read-only) and keeps the plan for
//!   [`PLAN_TTL`] under a random 128-bit hex `plan_id`.
//! - `apply` takes a stored, unexpired plan (each id works once), records an
//!   audit row, and runs [`Action::apply`] on its own thread with progress and
//!   cancellation. It returns a `run_id` to poll.
//! - When a run ends its outcome completes the audit row, and the checks
//!   whose findings point at this action (`Finding::fix`) are rescanned.
//! - Update runs (`khandaq_patch::handles`) take one patching lock, so
//!   Windows Update and winget never install at once: a second run waits as
//!   `queued`. They report per-item progress, and their state is saved in
//!   `state/update-runs.json` so it survives an agent restart ([`restore`]).
//!
//! Actions run inside the agent, so with the service they run as SYSTEM or
//! root. Who may call `apply` and `cancel` is decided in `acl`.

use std::collections::{BTreeMap, HashMap};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use khandaq_core::ipc::{ActionInfo, PlannedAction, Planner, RunState, RunStatus};
use khandaq_core::updates::{ItemProgress, ItemState};
use khandaq_core::{Action, ActionOutcome, ActionPlan, ItemOutcome, OutcomeStatus, Progress};
use khandaq_time::UtcTimestamp;
use serde::{Deserialize, Serialize};

use crate::agent::{Command, Shared};

/// How long a plan stays approvable.
pub const PLAN_TTL: Duration = Duration::from_secs(10 * 60);
/// Plans kept at once; the oldest is dropped beyond this.
const MAX_PLANS: usize = 256;
/// How long a finished run stays queryable with `action_status`.
const KEEP_FINISHED_RUNS: Duration = Duration::from_secs(60 * 60);

/// A fresh random 128-bit id as 32 lowercase hex digits.
pub fn new_id() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("the OS random number generator is available");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Ids this agent issues: exactly 32 lowercase hex digits.
pub fn is_valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    Malformed,
    Unknown,
    Expired,
}

impl PlanError {
    pub fn message(&self) -> &'static str {
        match self {
            PlanError::Malformed => "plan_id is not one this agent issues",
            PlanError::Unknown => "unknown plan_id; plan the action again",
            PlanError::Expired => "this plan has expired; plan the action again",
        }
    }
}

/// Plans waiting for approval. Pure bookkeeping; the caller passes the time.
#[derive(Default)]
pub struct PlanStore {
    plans: HashMap<String, (ActionPlan, UtcTimestamp, Option<Planner>)>,
}

impl PlanStore {
    /// Keeps `plan` until `now + PLAN_TTL`; returns its id and expiry.
    #[cfg(test)]
    pub fn insert(&mut self, plan: ActionPlan, now: UtcTimestamp) -> (String, UtcTimestamp) {
        self.insert_by(plan, None, now)
    }

    /// [`PlanStore::insert`], remembering who planned it.
    pub fn insert_by(&mut self, plan: ActionPlan, planner: Option<Planner>, now: UtcTimestamp) -> (String, UtcTimestamp) {
        self.plans.retain(|_, (_, expires, _)| *expires > now);
        if self.plans.len() >= MAX_PLANS
            && let Some(oldest) = self.plans.iter().min_by_key(|(_, (_, e, _))| *e).map(|(k, _)| k.clone())
        {
            self.plans.remove(&oldest);
        }
        let id = new_id();
        let expires = now + khandaq_time::Duration::from_std(PLAN_TTL).expect("small duration");
        self.plans.insert(id.clone(), (plan, expires, planner));
        (id, expires)
    }

    /// The plan and its expiry, left in place (for review before approval).
    pub fn get(&self, id: &str, now: UtcTimestamp) -> Result<PlannedAction, String> {
        if !is_valid_id(id) {
            return Err(PlanError::Malformed.message().to_owned());
        }
        match self.plans.get(id) {
            None => Err(PlanError::Unknown.message().to_owned()),
            Some((_, expires, _)) if *expires <= now => Err(PlanError::Expired.message().to_owned()),
            Some((plan, expires, planner)) => {
                Ok(PlannedAction { plan_id: id.to_owned(), plan: plan.clone(), expires_at: *expires, planned_by: planner.clone() })
            }
        }
    }

    /// Removes and returns the plan: a plan id can be applied once.
    #[cfg(test)]
    pub fn take(&mut self, id: &str, now: UtcTimestamp) -> Result<ActionPlan, PlanError> {
        self.take_with_planner(id, now).map(|(plan, _)| plan)
    }

    /// [`PlanStore::take`], with who planned it.
    pub fn take_with_planner(&mut self, id: &str, now: UtcTimestamp) -> Result<(ActionPlan, Option<Planner>), PlanError> {
        if !is_valid_id(id) {
            return Err(PlanError::Malformed);
        }
        match self.plans.remove(id) {
            None => Err(PlanError::Unknown),
            Some((_, expires, _)) if expires <= now => Err(PlanError::Expired),
            Some((plan, _, planner)) => Ok((plan, planner)),
        }
    }
}

/// One action run, shared between its worker and IPC readers.
struct Run {
    action_id: String,
    plan: ActionPlan,
    approver: String,
    started_at: UtcTimestamp,
    state: Mutex<RunState>,
    progress: Mutex<Option<Progress>>,
    items: Mutex<Vec<ItemProgress>>,
    outcome: Mutex<Option<ActionOutcome>>,
    cancel: AtomicBool,
    finished_at: Mutex<Option<UtcTimestamp>>,
}

impl Run {
    fn new(plan: ActionPlan, approver: &str, state: RunState) -> Self {
        Self {
            action_id: plan.action_id.clone(),
            plan,
            approver: approver.to_owned(),
            started_at: UtcTimestamp::now(),
            state: Mutex::new(state),
            progress: Mutex::new(None),
            items: Mutex::default(),
            outcome: Mutex::new(None),
            cancel: AtomicBool::new(false),
            finished_at: Mutex::new(None),
        }
    }

    fn status(&self, run_id: &str) -> RunStatus {
        let outcome = lock(&self.outcome).clone();
        let finished = outcome.is_some();
        RunStatus {
            run_id: run_id.to_owned(),
            action_id: self.action_id.clone(),
            state: if finished { RunState::Finished } else { *lock(&self.state) },
            progress: lock(&self.progress).clone(),
            outcome,
            items: lock(&self.items).clone(),
            stopping: !finished && self.cancel.load(Ordering::SeqCst),
        }
    }

    fn record(&self, run_id: &str) -> RunRecord {
        RunRecord {
            run_id: run_id.to_owned(),
            plan: self.plan.clone(),
            approver: self.approver.clone(),
            started_at: self.started_at,
            state: *lock(&self.state),
            items: lock(&self.items).clone(),
            outcome: lock(&self.outcome).clone(),
            cancel: self.cancel.load(Ordering::SeqCst),
            finished_at: *lock(&self.finished_at),
        }
    }

    fn is_finished(&self) -> bool {
        lock(&self.outcome).is_some()
    }
}

/// An update run as saved in `state/update-runs.json`, so its state
/// survives an agent restart.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RunRecord {
    run_id: String,
    plan: ActionPlan,
    approver: String,
    started_at: UtcTimestamp,
    state: RunState,
    #[serde(default)]
    items: Vec<ItemProgress>,
    #[serde(default)]
    outcome: Option<ActionOutcome>,
    #[serde(default)]
    cancel: bool,
    #[serde(default)]
    finished_at: Option<UtcTimestamp>,
}

const RUNS_FILE: &str = "update-runs.json";
/// Progress is saved at most this often (item changes are saved at once).
const SAVE_EVERY: Duration = Duration::from_secs(2);
/// A run queued before a restart is started again if its plan is this new.
const RESUME_WITHIN: khandaq_time::TimeDelta = khandaq_time::TimeDelta::hours(24);
/// Detail of items an agent restart cut off.
const INTERRUPTED: &str = "not finished: the agent stopped while this ran; check the item, then try again";
/// Detail of settings runs cut off: the journal can put everything back.
const INTERRUPTED_SETTINGS: &str = "not finished: the computer or the agent stopped while this ran, so only some settings may have changed. Undo it from Hardening to put every recorded value back";

/// The agent's actions and their plans and runs.
pub struct ActionHost {
    actions: Vec<Arc<dyn Action>>,
    plans: Mutex<PlanStore>,
    runs: Mutex<HashMap<String, Arc<Run>>>,
    workers: Mutex<Vec<JoinHandle<()>>>,
    /// One update run at a time: Windows Update and winget (or apt and
    /// snap) never install at once. Held by the worker for its whole run.
    patch_lock: Mutex<()>,
    /// Where update runs are saved; unset in tests.
    dir: OnceLock<PathBuf>,
    last_save: Mutex<Option<Instant>>,
    /// The agent is stopping: queued update runs stay queued (and saved) for
    /// the next start instead of starting now.
    stopping: AtomicBool,
    /// How update runs apply (the patching crate; a fake in tests).
    update_apply: Mutex<UpdateApply>,
}

/// Applies an update plan with per-item progress.
pub type UpdateApply = fn(
    &khandaq_core::CheckContext,
    &ActionPlan,
    &str,
    khandaq_patch::update::Report<'_>,
    &dyn Fn() -> bool,
) -> Result<ActionOutcome, khandaq_core::CheckError>;

impl ActionHost {
    pub fn new(actions: Vec<Box<dyn Action>>) -> Self {
        Self {
            actions: actions.into_iter().map(Arc::from).collect(),
            plans: Mutex::default(),
            runs: Mutex::default(),
            workers: Mutex::default(),
            patch_lock: Mutex::new(()),
            dir: OnceLock::new(),
            last_save: Mutex::new(None),
            stopping: AtomicBool::new(false),
            update_apply: Mutex::new(khandaq_patch::apply_reporting),
        }
    }

    pub fn list(&self) -> Vec<ActionInfo> {
        self.actions
            .iter()
            .map(|a| {
                let m = a.meta();
                ActionInfo {
                    id: m.id.into(),
                    title: m.title.into(),
                    domain: m.domain,
                    description: m.description.into(),
                    requires_admin: m.requires_admin,
                    reversible: m.reversible,
                }
            })
            .collect()
    }

    fn find(&self, id: &str) -> Option<Arc<dyn Action>> {
        self.actions.iter().find(|a| a.meta().id == id).cloned()
    }

    /// Runs not finished yet: running, or queued behind another update run.
    pub fn running(&self) -> Vec<RunStatus> {
        lock(&self.runs).iter().filter(|(_, r)| !r.is_finished()).map(|(id, r)| r.status(id)).collect()
    }

    pub fn is_running(&self, action_id: &str) -> bool {
        self.running().iter().any(|r| r.action_id == action_id)
    }

    pub fn status(&self, run_id: &str) -> Result<RunStatus, String> {
        let runs = lock(&self.runs);
        runs.get(run_id).map(|r| r.status(run_id)).ok_or_else(|| UNKNOWN_RUN.into())
    }

    /// Asks a run to stop: between items, or by aborting a Windows Update
    /// batch. A queued run never starts. Finished runs are returned as they are.
    pub fn cancel(&self, run_id: &str) -> Result<RunStatus, String> {
        let status = {
            let runs = lock(&self.runs);
            let run = runs.get(run_id).ok_or(UNKNOWN_RUN)?;
            run.cancel.store(true, Ordering::SeqCst);
            run.status(run_id)
        };
        self.save(true);
        Ok(status)
    }

    /// Cancels every running run and waits up to `timeout` for the workers
    /// to end. Queued update runs are left queued for the next start.
    pub fn shutdown(&self, timeout: Duration) {
        self.stopping.store(true, Ordering::SeqCst);
        for run in lock(&self.runs).values() {
            if *lock(&run.state) != RunState::Queued {
                run.cancel.store(true, Ordering::SeqCst);
            }
        }
        self.save(true);
        let deadline = Instant::now() + timeout;
        let workers = std::mem::take(&mut *lock(&self.workers));
        for w in workers {
            while !w.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
            }
            if w.is_finished() {
                let _ = w.join();
            } else {
                tracing::warn!("an action did not stop in time; the agent exits anyway (its audit row is closed at next start)");
            }
        }
    }

    /// Saves update runs to `dir` from now on.
    pub fn persist_to(&self, dir: &Path) {
        let _ = self.dir.set(dir.to_path_buf());
    }

    /// Writes the update runs; `now` saves even if one was just written.
    fn save(&self, now: bool) {
        let Some(dir) = self.dir.get() else { return };
        {
            let mut last = lock(&self.last_save);
            if !now && last.is_some_and(|t| t.elapsed() < SAVE_EVERY) {
                return;
            }
            *last = Some(Instant::now());
        }
        let records: Vec<RunRecord> = lock(&self.runs)
            .iter()
            .filter(|(_, r)| khandaq_patch::handles(&r.action_id) || writes_settings(&r.action_id))
            .map(|(id, r)| r.record(id))
            .collect();
        let path = dir.join(RUNS_FILE);
        let tmp = path.with_extension("json.tmp");
        let written = serde_json::to_vec(&records)
            .map_err(std::io::Error::other)
            .and_then(|bytes| std::fs::write(&tmp, bytes))
            .and_then(|_| std::fs::rename(&tmp, &path));
        if let Err(e) = written {
            tracing::warn!(error = %e, "could not save the update runs");
        }
    }
}

/// Runs that change settings under a profile-journal entry (`args.run`).
fn writes_settings(action_id: &str) -> bool {
    use khandaq_core::remedies::{FIX_BATCH, FIX_SETTING};
    [FIX_SETTING, FIX_BATCH, crate::profiles::APPLY, crate::profiles::ROLLBACK].contains(&action_id)
}

/// Marks the journal run behind `plan` as cut off; false if it has none
/// (the run stopped before it journalled anything).
fn mark_interrupted(shared: &Shared, plan: &ActionPlan) -> bool {
    let Some(id) = plan.args.get("run").filter(|id| is_valid_id(id)) else { return false };
    match shared.journal.mark_interrupted(id, UtcTimestamp::now()) {
        Ok(marked) => marked,
        Err(e) => {
            tracing::error!(error = %e, run = %id, "could not mark an interrupted settings run");
            false
        }
    }
}

/// The error for a run id the agent does not know (finished long ago, or
/// from before a restart that lost it). Clients treat it as finished.
pub const UNKNOWN_RUN: &str = "unknown run_id";

/// Plans `action_id` with `args` and stores the plan for approval.
pub fn plan(shared: &Shared, action_id: &str, args: &BTreeMap<String, String>, planner: &Planner) -> Result<PlannedAction, String> {
    let action = shared.actions.find(action_id).ok_or_else(|| format!("unknown action {action_id:?}"))?;
    // "Fix all safe" works from the agent's own findings, never the client's list.
    let mut args = args.clone();
    if action_id == khandaq_core::remedies::FIX_BATCH {
        args.insert("checks".into(), problem_checks(shared).join(","));
    }
    guard_driver_args(shared, action_id, &args)?;
    let args = &args;
    let mut plan = match catch_unwind(AssertUnwindSafe(|| action.plan(&shared.ctx, args))) {
        Ok(Ok(p)) => p,
        Ok(Err(e)) => return Err(format!("could not plan {action_id}: {e}")),
        Err(_) => {
            tracing::error!(action = action_id, "action plan panicked");
            return Err(format!("could not plan {action_id}: the action crashed"));
        }
    };
    // A plan can only ever run the action it was made for.
    plan.action_id = action_id.to_owned();
    let (plan_id, expires_at) = lock(&shared.actions.plans).insert_by(plan.clone(), Some(planner.clone()), UtcTimestamp::now());
    tracing::info!(action = action_id, plan_id = %plan_id, items = plan.items.len(), by = %planner.account, "action planned");
    Ok(PlannedAction { plan_id, plan, expires_at, planned_by: Some(planner.clone()) })
}

/// Driver fixes act only on what the latest `sw.drivers.vulnerable` findings
/// name: a service (`win.driver_service_off`, item) or a package
/// (`sw.driver.remove_package`, inf). A client cannot point them at any other driver.
fn guard_driver_args(shared: &Shared, action_id: &str, args: &BTreeMap<String, String>) -> Result<(), String> {
    use khandaq_core::remedies::{FIX_SETTING, REMOVE_DRIVER_PACKAGE};
    let (arg, evidence) = if action_id == REMOVE_DRIVER_PACKAGE {
        ("inf", "driver_package")
    } else if action_id == FIX_SETTING && args.get("setting").is_some_and(|s| s == "win.driver_service_off") {
        ("item", "service")
    } else {
        return Ok(());
    };
    let wanted = args.get(arg).map(|v| v.to_ascii_lowercase()).ok_or_else(|| format!("missing argument `{arg}`"))?;
    let named = shared.with_snapshot(|snap| {
        snap.report
            .iter()
            .flat_map(|r| r.findings())
            .filter(|f| f.check_id == "sw.drivers.vulnerable")
            .filter_map(|f| f.evidence.get(evidence))
            .any(|v| v.eq_ignore_ascii_case(&wanted))
    });
    if named { Ok(()) } else { Err("that driver is not in the latest vulnerable-driver findings; scan again first".into()) }
}

/// A stored plan, still unused.
pub fn get_plan(shared: &Shared, plan_id: &str) -> Result<PlannedAction, String> {
    lock(&shared.actions.plans).get(plan_id, UtcTimestamp::now())
}

/// `planned` as `viewer` sees it: when someone else planned it, the first
/// note says who (and that a protection-lowering plan from a standard user
/// will be refused), so an administrator never approves a stranger's plan
/// unawares.
pub fn shown_to(mut planned: PlannedAction, viewer: &str) -> PlannedAction {
    if let Some(p) = planned.planned_by.as_ref().filter(|p| p.account != viewer) {
        let role = if p.admin { "an administrator" } else { "a standard user" };
        let mut note = format!("Planned by {} ({role}), not by you. Check every line before approving.", p.account);
        if refuse_weakening_by_other(&planned.plan, Some(p), viewer).is_err() {
            note.push_str(" It lowers protection, so it cannot be approved by you; plan it yourself instead.");
        }
        planned.plan.warnings.insert(0, note);
    }
    planned
}

/// Starts a stored plan. `approver` must already be verified (see `acl`).
pub fn apply(shared: &Arc<Shared>, plan_id: &str, approver: &str) -> Result<RunStatus, String> {
    let (plan, planner) = {
        let mut plans = lock(&shared.actions.plans);
        // Checked before the plan is used up, so a refusal leaves it pending.
        let pending = plans.get(plan_id, UtcTimestamp::now())?;
        refuse_weakening_by_other(&pending.plan, pending.planned_by.as_ref(), approver)?;
        plans.take_with_planner(plan_id, UtcTimestamp::now()).map_err(|e| e.message().to_owned())?
    };
    if let Some(p) = &planner
        && p.account != approver
    {
        tracing::info!(planned_by = %p.account, approved_by = %approver, "plan approved by someone other than its planner");
    }
    start_run(shared, plan, approver, planner.as_ref(), new_id(), false)
}

/// Actions that lower protection whatever their arguments: releasing a
/// contained process, lifting a network block, giving back a quarantined
/// file, and the undo actions that turn risky features back on.
const WEAKENING: &[&str] = &[
    "av.behaviour.release",
    "av.folder_access.undo",
    "av.net.block.undo",
    "av.restore",
    "os.persistence.enable",
    "sw.remote.enable",
    "hw.usb.allow_storage",
    "hw.privacy.allow_app",
    "expert.profile.rollback",
    "os.bitlocker.suspend_once",
    "sw.ai.fix.undo",
];

/// Does `plan` lower protection? `av.settings.set` does when it adds an
/// exclusion or switches something off (a `true` that changes, or a change
/// to `false`).
pub fn weakens_protection(plan: &ActionPlan) -> bool {
    if WEAKENING.contains(&plan.action_id.as_str()) {
        return true;
    }
    plan.action_id == "av.settings.set"
        && plan.items.iter().any(|i| {
            (i.name.starts_with("exclusion:") && i.to.as_deref() == Some("added"))
                || (i.from.as_deref() == Some("true") && i.to.as_deref() != Some("true"))
                || i.to.as_deref() == Some("false")
        })
}

/// A standard user may plan anything, but an administrator may not approve
/// a protection-lowering plan that a non-administrator made: that would let
/// the user talk an admin into "approve pending plan <id>". The admin must
/// plan it themselves, seeing the arguments.
pub fn refuse_weakening_by_other(plan: &ActionPlan, planner: Option<&Planner>, approver: &str) -> Result<(), String> {
    match planner {
        Some(p) if !p.admin && p.account != approver && weakens_protection(plan) => Err(format!(
            "This plan lowers protection and was planned by {}, who is not an administrator. \
             It cannot be approved by someone else; plan it again yourself to check what it does.",
            p.account
        )),
        _ => Ok(()),
    }
}

/// Runs `plan` on a worker thread. Also used by automatic policies.
pub fn start(shared: &Arc<Shared>, plan: ActionPlan, approver: &str) -> Result<RunStatus, String> {
    start_run(shared, plan, approver, None, new_id(), false)
}

/// Starts `plan` as run `run_id`; `resumed` runs already have their audit row.
fn start_run(
    shared: &Arc<Shared>,
    plan: ActionPlan,
    approver: &str,
    planner: Option<&Planner>,
    run_id: String,
    resumed: bool,
) -> Result<RunStatus, String> {
    let action = shared.actions.find(&plan.action_id).ok_or_else(|| format!("unknown action {:?}", plan.action_id))?;
    if action.meta().requires_admin && !shared.ctx.is_elevated {
        return Err("This action needs the agent to run as administrator (the service does)".into());
    }
    // Update runs wait their turn for the patching lock.
    let initial = if khandaq_patch::handles(&plan.action_id) { RunState::Queued } else { RunState::Running };
    let run = Arc::new(Run::new(plan.clone(), approver, initial));
    {
        // Checked and registered under one lock, so two approvals cannot race.
        let mut runs = lock(&shared.actions.runs);
        let keep = khandaq_time::Duration::from_std(KEEP_FINISHED_RUNS).expect("small duration");
        runs.retain(|_, r| lock(&r.finished_at).is_none_or(|t| UtcTimestamp::now() - t < keep));
        if runs.values().any(|r| r.action_id == plan.action_id && !r.is_finished()) {
            return Err(format!("{} is already running", action.meta().title));
        }
        runs.insert(run_id.clone(), run.clone());
    }
    let started_at = run.started_at;
    if !resumed && let Err(e) = shared.with_store(|s| s.audit_started(&run_id, &plan, approver, planner, started_at)) {
        // Nothing runs without its audit row.
        lock(&shared.actions.runs).remove(&run_id);
        tracing::error!(error = %e, "could not write the audit log; action refused");
        return Err("could not write the audit log; nothing was changed".into());
    }
    shared.actions.save(true);
    let mut affected = affected_checks(shared, &plan.action_id);
    if khandaq_patch::handles(&plan.action_id) {
        // Lists that change whenever anything is installed, whatever fix the findings point at.
        affected.extend(UPDATE_CHECKS.iter().map(|s| s.to_string()));
    }
    // Checks the action itself said it changes (agent-written plan args).
    if let Some(ids) = plan.args.get("rescan") {
        affected.extend(ids.split(',').filter(|i| !i.is_empty()).map(str::to_owned));
    }
    affected.sort();
    affected.dedup();
    tracing::info!(action = %plan.action_id, run_id = %run_id, approved_by = approver, items = plan.items.len(), resumed, "action started");

    let status = run.status(&run_id);
    let action_id = plan.action_id.clone();
    let (shared2, approver2, id) = (shared.clone(), approver.to_owned(), run_id.clone());
    let spawned = std::thread::Builder::new()
        .name(format!("action {action_id}"))
        .spawn(move || execute(&shared2, &action, &plan, &approver2, &id, &run, started_at, affected));
    let worker = match spawned {
        Ok(w) => w,
        Err(e) => {
            lock(&shared.actions.runs).remove(&run_id);
            let outcome = ActionOutcome {
                action_id,
                status: OutcomeStatus::Failed,
                started_at,
                finished_at: UtcTimestamp::now(),
                items: vec![ItemOutcome { name: "Run".into(), succeeded: false, detail: Some(format!("could not start: {e}")) }],
                reboot_required: false,
                approved_by: approver.to_owned(),
            };
            let _ = shared.with_store(|s| s.audit_finished(&run_id, &outcome));
            return Err(format!("could not start the action: {e}"));
        }
    };
    let mut workers = lock(&shared.actions.workers);
    workers.retain(|w| !w.is_finished());
    workers.push(worker);
    Ok(status)
}

/// Checks rescanned after every update run: the pending lists.
pub use khandaq_core::finding::UPDATE_CHECKS;

#[allow(clippy::too_many_arguments)]
fn execute(
    shared: &Shared,
    action: &Arc<dyn Action>,
    plan: &ActionPlan,
    approver: &str,
    run_id: &str,
    run: &Run,
    started_at: UtcTimestamp,
    affected: Vec<String>,
) {
    let is_update = khandaq_patch::handles(&plan.action_id);
    let cancelled = || run.cancel.load(Ordering::SeqCst);
    // An update run waits here while another one installs.
    let _turn = is_update.then(|| lock(&shared.actions.patch_lock));
    if is_update && shared.actions.stopping.load(Ordering::SeqCst) && *lock(&run.state) == RunState::Queued {
        // Saved as queued; the next start resumes it.
        tracing::info!(run_id, "agent stopping; the queued update run waits for the next start");
        return;
    }
    let failed = |detail: String| ActionOutcome {
        action_id: plan.action_id.clone(),
        status: OutcomeStatus::Failed,
        started_at,
        finished_at: UtcTimestamp::now(),
        items: vec![ItemOutcome { name: plan.summary.clone(), succeeded: false, detail: Some(detail) }],
        reboot_required: false,
        approved_by: approver.to_owned(),
    };
    let mut outcome = if cancelled() {
        // Stopped while queued: nothing ran.
        never_started(plan, approver, started_at)
    } else {
        *lock(&run.state) = RunState::Running;
        shared.actions.save(true);
        let report = |p: Progress, items: &[ItemProgress]| {
            *lock(&run.progress) = Some(p);
            let item_changed = {
                let mut stored = lock(&run.items);
                let changed = stored.len() != items.len() || stored.iter().zip(items).any(|(a, b)| a.state != b.state);
                *stored = items.to_vec();
                changed
            };
            shared.actions.save(item_changed);
        };
        let plain = |p: Progress| *lock(&run.progress) = Some(p);
        let result = catch_unwind(AssertUnwindSafe(|| {
            if is_update {
                let update_apply = *lock(&shared.actions.update_apply);
                update_apply(&shared.ctx, plan, approver, &report, &cancelled)
            } else {
                action.apply(&shared.ctx, plan, approver, &plain, &cancelled)
            }
        }));
        match result {
            Ok(Ok(o)) => o,
            Ok(Err(e)) => failed(e.to_string()),
            Err(_) => {
                tracing::error!(action = %plan.action_id, "action apply panicked");
                failed("The action crashed".into())
            }
        }
    };
    // The record names who the agent verified, whatever the action wrote.
    outcome.action_id = plan.action_id.clone();
    outcome.approved_by = approver.to_owned();
    if let Err(e) = shared.with_store(|s| s.audit_finished(run_id, &outcome)) {
        tracing::error!(error = %e, run_id, "could not complete the audit row");
    }
    tracing::info!(action = %plan.action_id, run_id, status = ?outcome.status, "action finished");
    // A restart stopped it between two settings: part-done, like a crash.
    if writes_settings(&plan.action_id) && outcome.status == OutcomeStatus::Cancelled && shared.actions.stopping.load(Ordering::SeqCst) {
        mark_interrupted(shared, plan);
    }
    crate::siem::emit(crate::siem::action_event(&outcome, run_id));
    // Settings that only take effect after a restart are checked again once
    // the agent starts after it.
    if outcome.reboot_required
        && !affected.is_empty()
        && let Err(e) = shared.journal.add_reverify(&affected, UtcTimestamp::now())
    {
        tracing::warn!(error = %e, "could not record the checks to verify after a restart");
    }
    *lock(&run.outcome) = Some(outcome);
    *lock(&run.finished_at) = Some(UtcTimestamp::now());
    *lock(&run.state) = RunState::Finished;
    shared.actions.save(true);
    if is_update {
        khandaq_patch::state::invalidate();
    }
    if !affected.is_empty() {
        let _ = shared.commands.send(Command::Rescan(affected));
    }
}

/// The outcome of a run stopped before it started.
fn never_started(plan: &ActionPlan, approver: &str, started_at: UtcTimestamp) -> ActionOutcome {
    ActionOutcome {
        action_id: plan.action_id.clone(),
        status: OutcomeStatus::Cancelled,
        started_at,
        finished_at: UtcTimestamp::now(),
        items: plan
            .items
            .iter()
            .map(|i| ItemOutcome { name: i.name.clone(), succeeded: false, detail: Some(khandaq_patch::update::NOT_STARTED.into()) })
            .collect(),
        reboot_required: false,
        approved_by: approver.to_owned(),
    }
}

/// What an update run cut off by an agent restart came to: items it
/// finished keep their result, the rest are marked as not finished.
fn interrupted(rec: &RunRecord, now: UtcTimestamp) -> ActionOutcome {
    let mut items: Vec<ItemOutcome> = rec
        .items
        .iter()
        .map(|i| match i.state {
            ItemState::Succeeded => ItemOutcome { name: i.name.clone(), succeeded: true, detail: i.detail.clone() },
            ItemState::Failed | ItemState::Skipped => ItemOutcome { name: i.name.clone(), succeeded: false, detail: i.detail.clone() },
            _ => ItemOutcome { name: i.name.clone(), succeeded: false, detail: Some(INTERRUPTED.into()) },
        })
        .collect();
    if items.is_empty() {
        items = rec
            .plan
            .items
            .iter()
            .map(|i| ItemOutcome { name: i.name.clone(), succeeded: false, detail: Some(INTERRUPTED.into()) })
            .collect();
    }
    let status = if items.iter().any(|i| i.succeeded) { OutcomeStatus::Partial } else { OutcomeStatus::Failed };
    ActionOutcome {
        action_id: rec.plan.action_id.clone(),
        status,
        started_at: rec.started_at,
        finished_at: now,
        items,
        reboot_required: false,
        approved_by: rec.approver.clone(),
    }
}

/// After a restart: update runs that had finished are queryable again,
/// runs cut off are closed with what they had done, and runs still queued
/// (approved, not started) start again if their plan is recent. Fix and
/// profile runs cut off are marked in the journal, which clients read as
/// `ProfileRun::interrupted_at`, so Undo can be offered for them.
pub fn restore(shared: &Arc<Shared>) {
    let Some(dir) = shared.actions.dir.get() else { return };
    let Ok(text) = std::fs::read_to_string(dir.join(RUNS_FILE)) else { return };
    let records: Vec<RunRecord> = match serde_json::from_str(&text) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "saved update runs are unreadable; ignored");
            return;
        }
    };
    let now = UtcTimestamp::now();
    let keep = khandaq_time::Duration::from_std(KEEP_FINISHED_RUNS).expect("small duration");
    for rec in records {
        let settings_run = writes_settings(&rec.plan.action_id);
        if !is_valid_id(&rec.run_id) || !(settings_run || khandaq_patch::handles(&rec.plan.action_id)) {
            continue;
        }
        let finished = |outcome: ActionOutcome, at: UtcTimestamp| {
            let run = Run::new(rec.plan.clone(), &rec.approver, RunState::Finished);
            *lock(&run.items) = rec.items.clone();
            *lock(&run.outcome) = Some(outcome);
            *lock(&run.finished_at) = Some(at);
            lock(&shared.actions.runs).insert(rec.run_id.clone(), Arc::new(run));
        };
        match (&rec.outcome, rec.state) {
            (Some(o), _) => {
                if rec.finished_at.is_some_and(|at| now - at < keep) {
                    finished(o.clone(), rec.finished_at.unwrap_or(now));
                }
            }
            (None, RunState::Queued) if !rec.cancel && now - rec.plan.planned_at < RESUME_WITHIN => {
                tracing::info!(run_id = %rec.run_id, action = %rec.plan.action_id, "resuming an update run queued before the restart");
                if let Err(e) = start_run(shared, rec.plan.clone(), &rec.approver, None, rec.run_id.clone(), true) {
                    let mut o = never_started(&rec.plan, &rec.approver, rec.started_at);
                    o.status = OutcomeStatus::Failed;
                    o.items.iter_mut().for_each(|i| i.detail = Some(format!("not started after the agent restarted: {e}")));
                    let _ = shared.with_store(|s| s.audit_finished(&rec.run_id, &o));
                    finished(o, now);
                }
            }
            // The audit row was closed at start (`audit_close_interrupted`).
            (None, _) if settings_run => {
                let mut o = interrupted(&rec, now);
                if mark_interrupted(shared, &rec.plan) {
                    tracing::warn!(run_id = %rec.run_id, action = %rec.plan.action_id, "a settings run was cut off; it can be undone from Hardening");
                    o.items.iter_mut().filter(|i| !i.succeeded).for_each(|i| i.detail = Some(INTERRUPTED_SETTINGS.into()));
                }
                finished(o, now);
            }
            (None, _) => {
                let o = if rec.cancel || rec.state == RunState::Queued {
                    never_started(&rec.plan, &rec.approver, rec.started_at)
                } else {
                    interrupted(&rec, now)
                };
                if let Err(e) = shared.with_store(|s| s.audit_finished(&rec.run_id, &o)) {
                    tracing::error!(error = %e, "could not close an interrupted update run");
                }
                finished(o, now);
            }
        }
    }
    shared.actions.save(true);
}

/// Checks whose latest findings name `action_id` as their fix, or among
/// their remedy's fix steps.
fn affected_checks(shared: &Shared, action_id: &str) -> Vec<String> {
    shared.with_snapshot(|snap| {
        let mut ids: Vec<String> = snap
            .report
            .iter()
            .flat_map(|r| r.findings())
            .filter(|f| {
                f.fix.as_ref().is_some_and(|fix| fix.action_id == action_id)
                    || f.remedy
                        .as_ref()
                        .is_some_and(|r| r.steps.iter().any(|s| matches!(s, khandaq_core::Step::Fix(x) if x.action_id == action_id)))
            })
            .map(|f| f.check_id.clone())
            .collect();
        ids.sort();
        ids.dedup();
        ids
    })
}

/// Checks whose latest findings are problems nobody accepted.
pub fn problem_checks(shared: &Shared) -> Vec<String> {
    let accepted = shared.acceptances();
    shared.with_snapshot(|snap| {
        let mut ids: Vec<String> = snap
            .report
            .iter()
            .flat_map(|r| r.findings())
            .filter(|f| f.is_problem() && !accepted.iter().any(|a| a.check_id == f.check_id && a.subject.is_none()))
            .map(|f| f.check_id.clone())
            .collect();
        ids.sort();
        ids.dedup();
        ids
    })
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan() -> ActionPlan {
        ActionPlan {
            action_id: "t.act".into(),
            args: BTreeMap::new(),
            summary: "s".into(),
            items: vec![],
            reboot_may_be_required: false,
            warnings: vec![],
            planned_at: UtcTimestamp::now(),
        }
    }

    fn plan_of(id: &str, items: Vec<khandaq_core::action::PlanItem>) -> ActionPlan {
        ActionPlan { action_id: id.into(), items, ..plan() }
    }
    fn item(name: &str, from: Option<&str>, to: Option<&str>) -> khandaq_core::action::PlanItem {
        khandaq_core::action::PlanItem { name: name.into(), from: from.map(Into::into), to: to.map(Into::into) }
    }
    fn standard_user(admin: bool) -> Planner {
        Planner { account: r"PC\user".into(), id: Some("S-1-5-21-1".into()), admin }
    }

    #[test]
    fn settings_that_lower_protection() {
        assert!(weakens_protection(&plan_of("av.settings.set", vec![item(r"exclusion: path C:\x", None, Some("added"))])));
        assert!(weakens_protection(&plan_of(
            "av.settings.set",
            vec![item("auto_response.quarantine_malicious", Some("true"), Some("false"))]
        )));
        assert!(weakens_protection(&plan_of("av.settings.set", vec![item("realtime", Some("null"), Some("false"))])));
        assert!(!weakens_protection(&plan_of("av.settings.set", vec![item(r"exclusion: path C:\x", Some("present"), Some("removed"))])));
        assert!(!weakens_protection(&plan_of("av.settings.set", vec![item("schedule.quick", Some("\"daily\""), Some("\"hourly\""))])));
        assert!(weakens_protection(&plan_of("av.behaviour.release", vec![])));
        assert!(weakens_protection(&plan_of("expert.profile.rollback", vec![])));
        assert!(weakens_protection(&plan_of("os.bitlocker.suspend_once", vec![])));
        assert!(!weakens_protection(&plan_of("av.behaviour.contain", vec![])));
    }

    #[test]
    fn someone_elses_plan_says_who_planned_it() {
        let planned = |by: Planner| PlannedAction {
            plan_id: "p".into(),
            plan: plan_of("av.behaviour.release", vec![]),
            expires_at: UtcTimestamp::now(),
            planned_by: Some(by),
        };
        let shown = shown_to(planned(standard_user(false)), r"PC\admin");
        assert!(shown.plan.warnings[0].starts_with(r"Planned by PC\user (a standard user)"), "{:?}", shown.plan.warnings);
        assert!(shown.plan.warnings[0].contains("cannot be approved"));
        assert!(shown_to(planned(standard_user(false)), r"PC\user").plan.warnings.is_empty());
    }

    #[test]
    fn a_non_admin_plan_that_lowers_protection_is_refused_for_others() {
        let release = plan_of("av.behaviour.release", vec![]);
        let err = refuse_weakening_by_other(&release, Some(&standard_user(false)), r"PC\admin").unwrap_err();
        assert!(err.contains(r"PC\user"), "{err}");
        // The planner themself, an admin planner, an agent plan or a harmless plan: fine.
        assert_eq!(refuse_weakening_by_other(&release, Some(&standard_user(false)), r"PC\user"), Ok(()));
        assert_eq!(refuse_weakening_by_other(&release, Some(&standard_user(true)), r"PC\admin"), Ok(()));
        assert_eq!(refuse_weakening_by_other(&release, None, r"PC\admin"), Ok(()));
        assert_eq!(refuse_weakening_by_other(&plan_of("av.scan.quick", vec![]), Some(&standard_user(false)), r"PC\admin"), Ok(()));
    }

    #[test]
    fn ids_are_128_bit_hex_and_unique() {
        let a = new_id();
        assert!(is_valid_id(&a));
        assert_ne!(a, new_id());
        assert!(!is_valid_id(&a.to_uppercase()));
        assert!(!is_valid_id(&a[1..]));
        assert!(!is_valid_id("../../../../etc/passwd/aaaaaaaaaaa"));
    }

    #[test]
    fn plans_expire_and_are_single_use() {
        let mut s = PlanStore::default();
        let t0 = UtcTimestamp::now();
        let (id, expires) = s.insert(plan(), t0);
        assert_eq!(expires - t0, khandaq_time::Duration::minutes(10));
        assert_eq!(s.take("nope", t0), Err(PlanError::Malformed));
        assert_eq!(s.take(&new_id(), t0), Err(PlanError::Unknown));
        assert!(s.take(&id, t0 + khandaq_time::Duration::minutes(9)).is_ok());
        assert_eq!(s.take(&id, t0), Err(PlanError::Unknown));

        let (id, _) = s.insert(plan(), t0);
        assert_eq!(s.take(&id, t0 + khandaq_time::Duration::minutes(10)), Err(PlanError::Expired));
    }

    #[test]
    fn get_shows_a_plan_without_using_it() {
        let mut s = PlanStore::default();
        let t0 = UtcTimestamp::now();
        let (id, expires) = s.insert(plan(), t0);
        let got = s.get(&id, t0).unwrap();
        assert_eq!((got.plan_id.as_str(), got.expires_at), (id.as_str(), expires));
        assert!(s.get("../x", t0).is_err());
        assert!(s.get(&id, t0 + khandaq_time::Duration::minutes(10)).is_err());
        assert!(s.take(&id, t0).is_ok(), "get must not consume the plan");
    }

    #[test]
    fn plan_store_is_bounded() {
        let mut s = PlanStore::default();
        let t0 = UtcTimestamp::now();
        let (first, _) = s.insert(plan(), t0);
        for i in 1..=MAX_PLANS {
            s.insert(plan(), t0 + khandaq_time::Duration::milliseconds(i as i64));
        }
        assert_eq!(s.plans.len(), MAX_PLANS);
        assert_eq!(s.take(&first, t0), Err(PlanError::Unknown));
    }

    /// Update runs, with a fake patching crate behind them.
    mod update_runs {
        use std::sync::atomic::AtomicUsize;
        use std::sync::mpsc;

        use khandaq_core::{ActionMeta, CheckContext, CheckError, Domain, PlanItem, Targets};

        use super::*;
        use crate::agent::Shared;
        use crate::store::Store;

        static RELEASE: AtomicBool = AtomicBool::new(false);
        static ACTIVE: AtomicUsize = AtomicUsize::new(0);
        static MAX_ACTIVE: AtomicUsize = AtomicUsize::new(0);

        /// The fakes share statics: one test at a time.
        fn serial() -> std::sync::MutexGuard<'static, ()> {
            static SERIAL: Mutex<()> = Mutex::new(());
            let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
            RELEASE.store(false, Ordering::SeqCst);
            ACTIVE.store(0, Ordering::SeqCst);
            MAX_ACTIVE.store(0, Ordering::SeqCst);
            g
        }

        /// Installs each item once RELEASE is set, reporting per-item progress.
        fn fake_apply(
            _: &CheckContext,
            plan: &ActionPlan,
            approved_by: &str,
            report: khandaq_patch::update::Report<'_>,
            cancelled: &dyn Fn() -> bool,
        ) -> Result<ActionOutcome, CheckError> {
            let now = ACTIVE.fetch_add(1, Ordering::SeqCst) + 1;
            MAX_ACTIVE.fetch_max(now, Ordering::SeqCst);
            let mut items: Vec<ItemProgress> = plan
                .items
                .iter()
                .map(|i| ItemProgress { name: i.name.clone(), state: ItemState::Pending, percent: None, detail: None })
                .collect();
            let mut out = Vec::new();
            for i in 0..items.len() {
                if cancelled() {
                    break;
                }
                items[i].state = ItemState::Installing;
                report(Progress { current: items[i].name.clone(), done: i, total: items.len() }, &items);
                let until = Instant::now() + Duration::from_secs(10);
                while !RELEASE.load(Ordering::SeqCst) && Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(5));
                }
                items[i].state = ItemState::Succeeded;
                report(Progress { current: String::new(), done: i + 1, total: items.len() }, &items);
                out.push(ItemOutcome { name: items[i].name.clone(), succeeded: true, detail: None });
            }
            ACTIVE.fetch_sub(1, Ordering::SeqCst);
            Ok(ActionOutcome {
                action_id: plan.action_id.clone(),
                status: if cancelled() { OutcomeStatus::Cancelled } else { OutcomeStatus::Succeeded },
                started_at: UtcTimestamp::now(),
                finished_at: UtcTimestamp::now(),
                items: out,
                reboot_required: false,
                approved_by: approved_by.into(),
            })
        }

        struct Fake(ActionMeta);

        impl Action for Fake {
            fn meta(&self) -> &ActionMeta {
                &self.0
            }
            fn plan(&self, _: &CheckContext, _: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
                unreachable!("tests start plans directly")
            }
            fn apply(
                &self,
                _: &CheckContext,
                _: &ActionPlan,
                _: &str,
                _: &dyn Fn(Progress),
                _: &dyn Fn() -> bool,
            ) -> Result<ActionOutcome, CheckError> {
                unreachable!("update runs go through the update path")
            }
        }

        fn fake(id: &'static str) -> Box<dyn Action> {
            Box::new(Fake(ActionMeta {
                id,
                title: id,
                domain: Domain::Os,
                targets: Targets::ALL,
                description: "",
                requires_admin: false,
                reversible: false,
            }))
        }

        fn shared() -> Arc<Shared> {
            let (tx, rx) = mpsc::channel();
            std::mem::forget(rx); // Rescans are not under test.
            let ctx = CheckContext { is_elevated: false, platform: khandaq_core::PlatformInfo::detect() };
            let actions = vec![fake(khandaq_patch::actions::OS_UPDATE_INSTALL), fake(khandaq_patch::actions::SW_PACKAGE_UPGRADE)];
            let s = Arc::new(Shared::new(tx, ctx, Store::in_memory().unwrap(), actions));
            *lock(&s.actions.update_apply) = fake_apply;
            s
        }

        fn update_plan(action_id: &str, names: &[&str]) -> ActionPlan {
            ActionPlan {
                action_id: action_id.into(),
                args: BTreeMap::new(),
                summary: format!("{} items", names.len()),
                items: names.iter().map(|n| PlanItem { name: n.to_string(), from: None, to: None }).collect(),
                reboot_may_be_required: false,
                warnings: vec![],
                planned_at: UtcTimestamp::now(),
            }
        }

        fn wait_for(what: &str, done: impl Fn() -> bool) {
            let until = Instant::now() + Duration::from_secs(10);
            while !done() {
                assert!(Instant::now() < until, "timed out waiting for {what}");
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        /// Windows Update and winget never install at once: the second run
        /// waits as queued, then runs.
        #[test]
        fn update_runs_take_turns_under_one_lock() {
            let _s = serial();
            let s = shared();
            let wu = start(&s, update_plan("os.update.install", &["KB1"]), "amr").unwrap();
            wait_for("the first run to install", || ACTIVE.load(Ordering::SeqCst) == 1);
            let apps = start(&s, update_plan("sw.package.upgrade", &["Git.Git", "7zip.7zip"]), "amr").unwrap();
            assert_eq!(apps.state, RunState::Queued);
            std::thread::sleep(Duration::from_millis(50));
            assert_eq!(s.actions.status(&apps.run_id).unwrap().state, RunState::Queued, "still waiting its turn");
            let running = s.actions.status(&wu.run_id).unwrap();
            assert_eq!(running.state, RunState::Running);
            assert_eq!(running.items[0].state, ItemState::Installing, "per-item progress is served");
            // The same action twice is refused, queued or not.
            assert!(start(&s, update_plan("sw.package.upgrade", &["x"]), "amr").unwrap_err().contains("already running"));
            RELEASE.store(true, Ordering::SeqCst);
            wait_for("both runs to finish", || s.actions.running().is_empty());
            assert_eq!(MAX_ACTIVE.load(Ordering::SeqCst), 1, "never two update runs at once");
            let done = s.actions.status(&apps.run_id).unwrap();
            assert_eq!(done.outcome.unwrap().status, OutcomeStatus::Succeeded);
            assert_eq!(done.items.iter().map(|i| i.state).collect::<Vec<_>>(), [ItemState::Succeeded; 2]);
        }

        /// Stop on a queued run: it never starts. Stop on a running one: it
        /// says it is stopping until the current item ends.
        #[test]
        fn stopping_a_queued_run_means_it_never_starts() {
            let _s = serial();
            let s = shared();
            let wu = start(&s, update_plan("os.update.install", &["KB1", "KB2"]), "amr").unwrap();
            wait_for("the first run to install", || ACTIVE.load(Ordering::SeqCst) == 1);
            let apps = start(&s, update_plan("sw.package.upgrade", &["Git.Git"]), "amr").unwrap();
            assert!(s.actions.cancel(&apps.run_id).unwrap().stopping);
            assert!(s.actions.cancel(&wu.run_id).unwrap().stopping);
            RELEASE.store(true, Ordering::SeqCst);
            wait_for("both runs to finish", || s.actions.running().is_empty());
            let wu = s.actions.status(&wu.run_id).unwrap();
            assert_eq!(wu.outcome.as_ref().unwrap().status, OutcomeStatus::Cancelled);
            assert_eq!(wu.outcome.unwrap().items.len(), 1, "stopped after the current item");
            let apps = s.actions.status(&apps.run_id).unwrap().outcome.unwrap();
            assert_eq!(apps.status, OutcomeStatus::Cancelled);
            assert_eq!(apps.items[0].detail.as_deref(), Some(khandaq_patch::update::NOT_STARTED));
            assert_eq!(MAX_ACTIVE.load(Ordering::SeqCst), 1);
            assert_eq!(s.actions.status(&new_id()).unwrap_err(), UNKNOWN_RUN);
        }

        fn temp_dir() -> PathBuf {
            let d = std::env::temp_dir().join(format!("kq-runs-{}", new_id()));
            std::fs::create_dir_all(&d).unwrap();
            d
        }

        fn record(run_id: &str, plan: ActionPlan, state: RunState, items: Vec<ItemProgress>) -> RunRecord {
            RunRecord {
                run_id: run_id.into(),
                plan,
                approver: "PC\\amr".into(),
                started_at: UtcTimestamp::now() - khandaq_time::TimeDelta::minutes(5),
                state,
                items,
                outcome: None,
                cancel: false,
                finished_at: None,
            }
        }

        /// Job state survives a restart: a run cut off keeps what it
        /// finished, a queued run starts again, a finished one stays readable.
        #[test]
        fn update_runs_survive_an_agent_restart() {
            let _s = serial();
            RELEASE.store(true, Ordering::SeqCst);
            let dir = temp_dir();
            let item = |name: &str, state| ItemProgress { name: name.into(), state, percent: None, detail: None };
            let (cut, queued, done) = (new_id(), new_id(), new_id());
            let mut finished = record(&done, update_plan("os.update.install", &["KB9"]), RunState::Finished, vec![]);
            finished.outcome = Some(never_started(&finished.plan, "PC\\amr", UtcTimestamp::now()));
            finished.finished_at = Some(UtcTimestamp::now());
            let records = vec![
                record(
                    &cut,
                    update_plan("os.update.install", &["KB1", "KB2"]),
                    RunState::Running,
                    vec![item("KB1", ItemState::Succeeded), item("KB2", ItemState::Installing)],
                ),
                record(&queued, update_plan("sw.package.upgrade", &["Git.Git"]), RunState::Queued, vec![]),
                finished,
            ];
            std::fs::write(dir.join(RUNS_FILE), serde_json::to_vec(&records).unwrap()).unwrap();

            let s = shared();
            s.actions.persist_to(&dir);
            restore(&s);
            let cut = s.actions.status(&cut).unwrap();
            assert_eq!(cut.state, RunState::Finished);
            let o = cut.outcome.unwrap();
            assert_eq!(o.status, OutcomeStatus::Partial);
            assert!(o.items[0].succeeded);
            assert_eq!(o.items[1].detail.as_deref(), Some(INTERRUPTED));
            assert_eq!(o.approved_by, "PC\\amr");
            wait_for("the queued run to run", || s.actions.status(&queued).is_ok_and(|r| r.state == RunState::Finished));
            assert_eq!(s.actions.status(&queued).unwrap().outcome.unwrap().status, OutcomeStatus::Succeeded);
            assert_eq!(s.actions.status(&done).unwrap().state, RunState::Finished);
            // And it was saved again for the next restart (the worker saves last).
            let saved = || -> Vec<RunRecord> { serde_json::from_str(&std::fs::read_to_string(dir.join(RUNS_FILE)).unwrap()).unwrap() };
            wait_for("the finished runs to be saved", || saved().iter().all(|r| r.outcome.is_some()));
            assert_eq!(saved().len(), 3);
            let _ = std::fs::remove_dir_all(dir);
        }

        fn settings_plan(run: &str) -> ActionPlan {
            let mut p = update_plan(khandaq_core::remedies::FIX_SETTING, &["Setting"]);
            p.args.insert("run".into(), run.into());
            p
        }

        fn journal_run(s: &Shared) -> String {
            let id = new_id();
            s.journal
                .record(&khandaq_core::expert::profiles::ProfileRun {
                    id: id.clone(),
                    profile: None,
                    title: Some("t".into()),
                    applied_at: UtcTimestamp::now(),
                    applied_by: "a".into(),
                    priors: vec![],
                    rolled_back_at: None,
                    interrupted_at: None,
                })
                .unwrap();
            id
        }

        /// A crash mid-fix leaves a saved run with no outcome: it comes back
        /// marked, with Undo offered. One that finished is left alone.
        #[test]
        fn settings_runs_cut_off_by_a_crash_are_marked() {
            let _s = serial();
            let dir = temp_dir();
            let s = shared();
            let (cut, fine, audit_id, done_id) = (journal_run(&s), journal_run(&s), new_id(), new_id());
            let mut finished = record(&done_id, settings_plan(&fine), RunState::Finished, vec![]);
            finished.outcome = Some(never_started(&finished.plan, "a", UtcTimestamp::now()));
            finished.finished_at = Some(UtcTimestamp::now());
            let records = vec![record(&audit_id, settings_plan(&cut), RunState::Running, vec![]), finished];
            std::fs::write(dir.join(RUNS_FILE), serde_json::to_vec(&records).unwrap()).unwrap();
            s.actions.persist_to(&dir);
            restore(&s);
            assert!(s.journal.get(&cut).unwrap().unwrap().interrupted_at.is_some());
            assert!(s.journal.get(&fine).unwrap().unwrap().interrupted_at.is_none());
            let o = s.actions.status(&audit_id).unwrap().outcome.unwrap();
            assert_eq!(o.status, OutcomeStatus::Failed);
            assert_eq!(o.items[0].detail.as_deref(), Some(INTERRUPTED_SETTINGS));
            let _ = std::fs::remove_dir_all(dir);
        }

        /// A crash before anything was journalled has nothing to undo.
        #[test]
        fn a_run_with_no_journal_entry_is_only_closed() {
            let _s = serial();
            let dir = temp_dir();
            let s = shared();
            let id = new_id();
            let records = vec![record(&id, settings_plan(&new_id()), RunState::Running, vec![])];
            std::fs::write(dir.join(RUNS_FILE), serde_json::to_vec(&records).unwrap()).unwrap();
            s.actions.persist_to(&dir);
            restore(&s);
            assert_eq!(s.actions.status(&id).unwrap().outcome.unwrap().items[0].detail.as_deref(), Some(INTERRUPTED));
            let _ = std::fs::remove_dir_all(dir);
        }

        /// Stops at once, as a run does when the agent shuts down mid-way.
        struct StopsPartWay(ActionMeta);

        impl Action for StopsPartWay {
            fn meta(&self) -> &ActionMeta {
                &self.0
            }
            fn plan(&self, _: &CheckContext, _: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
                unreachable!("tests start plans directly")
            }
            fn apply(
                &self,
                _: &CheckContext,
                plan: &ActionPlan,
                by: &str,
                _: &dyn Fn(Progress),
                _: &dyn Fn() -> bool,
            ) -> Result<ActionOutcome, CheckError> {
                Ok(ActionOutcome { status: OutcomeStatus::Cancelled, ..never_started(plan, by, UtcTimestamp::now()) })
            }
        }

        #[test]
        fn a_restart_between_settings_marks_the_run_but_a_cancel_does_not() {
            let _s = serial();
            for (stopping, marked) in [(true, true), (false, false)] {
                let (tx, rx) = mpsc::channel();
                std::mem::forget(rx);
                let ctx = CheckContext { is_elevated: false, platform: khandaq_core::PlatformInfo::detect() };
                let meta = ActionMeta {
                    id: khandaq_core::remedies::FIX_SETTING,
                    title: "t",
                    domain: Domain::Os,
                    targets: Targets::ALL,
                    description: "",
                    requires_admin: false,
                    reversible: true,
                };
                let s = Arc::new(Shared::new(tx, ctx, Store::in_memory().unwrap(), vec![Box::new(StopsPartWay(meta))]));
                let id = journal_run(&s);
                s.actions.stopping.store(stopping, Ordering::SeqCst);
                let run = start(&s, settings_plan(&id), "amr").unwrap();
                wait_for("the run to end", || s.actions.status(&run.run_id).is_ok_and(|r| r.state == RunState::Finished));
                s.actions.shutdown(Duration::from_secs(5));
                assert_eq!(s.journal.get(&id).unwrap().unwrap().interrupted_at.is_some(), marked);
            }
        }

        /// A graceful stop leaves a queued run queued (saved) instead of
        /// starting it on the way out.
        #[test]
        fn a_stopping_agent_leaves_queued_runs_for_the_next_start() {
            let _s = serial();
            let dir = temp_dir();
            let s = shared();
            s.actions.persist_to(&dir);
            let wu = start(&s, update_plan("os.update.install", &["KB1"]), "amr").unwrap();
            wait_for("the first run to install", || ACTIVE.load(Ordering::SeqCst) == 1);
            let apps = start(&s, update_plan("sw.package.upgrade", &["Git.Git"]), "amr").unwrap();
            let s2 = Arc::clone(&s);
            let stopper = std::thread::spawn(move || s2.actions.shutdown(Duration::from_secs(5)));
            std::thread::sleep(Duration::from_millis(50));
            RELEASE.store(true, Ordering::SeqCst);
            stopper.join().unwrap();
            assert_eq!(s.actions.status(&wu.run_id).unwrap().state, RunState::Finished);
            assert_eq!(s.actions.status(&apps.run_id).unwrap().state, RunState::Queued);
            assert_eq!(MAX_ACTIVE.load(Ordering::SeqCst), 1);
            let saved: Vec<RunRecord> = serde_json::from_str(&std::fs::read_to_string(dir.join(RUNS_FILE)).unwrap()).unwrap();
            let q = saved.iter().find(|r| r.run_id == apps.run_id).unwrap();
            assert_eq!((q.state, q.cancel), (RunState::Queued, false));
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}
