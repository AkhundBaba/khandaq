//! The update service: everything the Updates screen talks to besides the
//! plan/apply flow in `actions`.
//!
//! - **Settings** (`state/updates.json`): when updates install, ignored
//!   versions and pinned apps. Handed to `khandaq_patch::state` at start and
//!   on every change, so planning and the pending check use them.
//! - **Background planning**: `start_plan` returns a job id at once and plans
//!   on its own thread, so a slow plan never meets the app's call timeout.
//! - **Pending list**: what `os.update.pending` read last, plus the per-user
//!   apps the helpers in people's sessions report.
//! - **Restarts**: notice when one is needed, schedule it when the settings
//!   say so (automatic, or the deadline passed), never inside quiet hours.
//! - **Automatic installs**: [`UpdatesPolicy`] for the agent's policy hook.
//!
//! One update run at a time (the patching lock) lives in `actions`.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use khandaq_core::ipc::{PlanJob, PlanJobState};
use khandaq_core::updates::{Mode, PendingList, PendingUpdate, Scope, Source, SourceState, UpdateSettings};
use khandaq_core::{ActionOutcome, ActionPlan, FixRef, Report, Severity, Status, StopToken};
use khandaq_time::{UtcTimestamp, Zoned};
use serde::{Deserialize, Serialize};

use crate::actions::{self, new_id};
use crate::agent::Shared;
use crate::policy::AutoPolicy;

const SETTINGS_FILE: &str = "updates.json";
const STATE_FILE: &str = "updates-state.json";
/// Plan jobs are forgotten this long after they finish.
const KEEP_PLAN_JOBS: Duration = Duration::from_secs(15 * 60);
/// At most this many plans are made at once.
const MAX_PLANNING: usize = 4;
/// Per-user lists older than this are not shown (the helper stopped reporting).
const USER_LIST_TTL: khandaq_time::TimeDelta = khandaq_time::TimeDelta::days(2);
const MAX_USER_ITEMS: usize = 500;
/// Per-user runs one account may record per `USER_RUN_WINDOW`: plenty for a
/// helper, too few to flood the audit log.
const MAX_USER_RUNS: usize = 12;
const USER_RUN_WINDOW: Duration = Duration::from_secs(60 * 60);
/// Added to the approver of a per-user run: the user reported it about
/// themselves; the agent did not see it happen.
pub const SELF_REPORTED: &str = " (self-reported)";

/// Takes one of `account`'s recording slots at `now`, if it has one left.
fn take_user_run_slot(runs: &mut HashMap<String, Vec<Instant>>, account: &str, now: Instant) -> bool {
    runs.retain(|_, t| {
        t.retain(|at| now.saturating_duration_since(*at) < USER_RUN_WINDOW);
        !t.is_empty()
    });
    let times = runs.entry(account.to_owned()).or_default();
    if times.len() >= MAX_USER_RUNS {
        return false;
    }
    times.push(now);
    true
}
const MAX_USERS: usize = 64;
/// Restarts are scheduled at least this far ahead, so people can save their work.
pub const MIN_RESTART_NOTICE_MIN: u32 = 5;
const MAX_RESTART_DELAY_MIN: u32 = 7 * 24 * 60;
/// How often the restart watch looks.
const RESTART_WATCH_EVERY: Duration = Duration::from_secs(15 * 60);
/// Notice given when the agent schedules a restart by itself.
const AUTO_RESTART_NOTICE_MIN: u32 = 30;
/// The action id per-user helper runs are recorded under.
pub const USER_UPGRADE: &str = "sw.package.upgrade.user";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What survives a restart besides the settings.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Saved {
    #[serde(default)]
    first_seen: BTreeMap<String, UtcTimestamp>,
    /// Since when the machine has wanted a restart (for the deadline).
    #[serde(default)]
    reboot_since: Option<UtcTimestamp>,
    #[serde(default)]
    restart_at: Option<UtcTimestamp>,
}

struct UserList {
    at: UtcTimestamp,
    items: Vec<PendingUpdate>,
    error: Option<String>,
}

struct Job {
    job: PlanJob,
    args: BTreeMap<String, String>,
    planner: khandaq_core::ipc::Planner,
    finished: Option<Instant>,
}

#[derive(Default)]
pub struct UpdateService {
    dir: OnceLock<PathBuf>,
    settings: Mutex<UpdateSettings>,
    saved: Mutex<Saved>,
    jobs: Mutex<HashMap<String, Job>>,
    users: Mutex<BTreeMap<String, UserList>>,
    /// When each account last recorded its own runs (`record_user_run`).
    user_runs: Mutex<HashMap<String, Vec<Instant>>>,
    /// Restart-pending answer and when it was read (it is a COM call).
    reboot: Mutex<Option<(Instant, bool)>>,
    notified_restart: AtomicBool,
}

impl UpdateService {
    /// Loads the settings and saved state from `dir` (the agent's state dir).
    pub fn open(&self, dir: &Path) {
        let _ = self.dir.set(dir.to_path_buf());
        let settings: UpdateSettings = read_json(&dir.join(SETTINGS_FILE)).unwrap_or_default();
        let settings = match settings.validate() {
            Ok(()) => settings,
            Err(e) => {
                tracing::warn!(error = %e, "update settings are invalid; using the defaults");
                UpdateSettings::default()
            }
        };
        *lock(&self.settings) = settings;
        let _ = self.settings();
        let saved: Saved = read_json(&dir.join(STATE_FILE)).unwrap_or_default();
        khandaq_patch::state::import_first_seen(saved.first_seen.clone());
        *lock(&self.saved) = saved;
    }

    /// The settings in force: the local choice with organisation policy laid over it.
    pub fn settings(&self) -> UpdateSettings {
        let mut s = lock(&self.settings).clone();
        khandaq_core::managed::current().updates.apply(&mut s);
        khandaq_patch::state::set_settings(s.clone());
        s
    }

    /// Stores the local choice. Managed keys keep their managed value
    /// whatever a client sends (they are applied again on every read).
    pub fn set_settings(&self, mut settings: UpdateSettings) -> Result<UpdateSettings, String> {
        settings.validate()?;
        settings.prune_ignored(&khandaq_patch::state::snapshot().items);
        if let Some(dir) = self.dir.get() {
            write_json(&dir.join(SETTINGS_FILE), &settings).map_err(|e| format!("could not save the update settings: {e}"))?;
        }
        *lock(&self.settings) = settings;
        Ok(self.settings())
    }

    fn save_state(&self) {
        let Some(dir) = self.dir.get() else { return };
        let mut saved = lock(&self.saved);
        saved.first_seen = khandaq_patch::state::export_first_seen();
        if let Err(e) = write_json(&dir.join(STATE_FILE), &*saved) {
            tracing::warn!(error = %e, "could not save the update state");
        }
    }

    /// Whether Windows (or Ubuntu) waits for a restart; read at most once a minute.
    pub fn reboot_pending(&self) -> bool {
        let mut cached = lock(&self.reboot);
        if let Some((at, v)) = *cached
            && at.elapsed() < Duration::from_secs(60)
        {
            return v;
        }
        let v = if cfg!(windows) {
            khandaq_patch::wua_reboot_pending()
        } else if cfg!(target_os = "macos") {
            // macOS keeps no flag; this is set when an update we installed asked for one.
            khandaq_patch::softwareupdate::restart_needed()
        } else {
            khandaq_patch::apt::reboot_required()
        };
        *cached = Some((Instant::now(), v));
        v
    }

    /// The pending list: the service's own, plus each person's apps.
    pub fn pending(&self) -> PendingList {
        let mut list = khandaq_patch::state::snapshot();
        let settings = self.settings();
        let now = UtcTimestamp::now();
        let mut users = lock(&self.users);
        users.retain(|_, l| now - l.at < USER_LIST_TTL);
        for (user, l) in users.iter() {
            list.sources.push(SourceState {
                source: Source::Winget,
                scope: Scope::User,
                listed_at: Some(l.at),
                refreshed_at: None,
                stale: false,
                error: l.error.clone(),
                managed_by: None,
                unreadable: Vec::new(),
                user: Some(user.clone()),
            });
            for item in &l.items {
                // A per-user app the service also lists is the service's to update.
                if list.items.iter().any(|i| i.source == item.source && i.id == item.id && i.scope == Scope::Machine) {
                    continue;
                }
                let mut item = item.clone();
                item.ignored = settings.is_ignored(item.source, &item.id, item.to.as_deref());
                item.pinned = settings.is_pinned(item.source, &item.id);
                list.items.push(item);
            }
        }
        drop(users);
        list.reboot_pending = self.reboot_pending();
        list.restart_at = lock(&self.saved).restart_at.filter(|at| *at > now);
        list
    }

    /// Stores a person's per-user app list, as reported by their helper.
    pub fn report_user(&self, user: &str, items: Vec<PendingUpdate>, error: Option<String>) -> Result<usize, String> {
        if items.len() > MAX_USER_ITEMS {
            return Err(format!("at most {MAX_USER_ITEMS} items"));
        }
        let ok = |s: &str, max: usize| s.len() <= max && !s.chars().any(char::is_control);
        let items: Vec<PendingUpdate> = items
            .into_iter()
            .filter(|i| i.source == Source::Winget && khandaq_core::safe::ids::winget_id(&i.id))
            .filter(|i| ok(&i.name, 200) && i.from.as_deref().is_none_or(|v| ok(v, 64)) && i.to.as_deref().is_none_or(|v| ok(v, 64)))
            .map(|mut i| {
                // The helper speaks for its own profile only.
                i.scope = Scope::User;
                i.user = Some(user.to_string());
                i.security = false;
                i.first_seen = None;
                i
            })
            .collect();
        let mut users = lock(&self.users);
        if !users.contains_key(user) && users.len() >= MAX_USERS {
            return Err("too many people report per-user apps".into());
        }
        let n = items.len();
        let error = error.map(|e| e.chars().filter(|c| !c.is_control()).take(300).collect());
        users.insert(user.to_string(), UserList { at: UtcTimestamp::now(), items, error });
        Ok(n)
    }

    /// A restart the agent scheduled is due at `at`.
    fn set_restart(&self, at: Option<UtcTimestamp>) {
        lock(&self.saved).restart_at = at;
        self.save_state();
    }

    /// Starts planning `action_id` in the background; the same request
    /// while one is planning returns that job.
    pub fn start_plan(
        &self,
        shared: &Arc<Shared>,
        action_id: &str,
        args: &BTreeMap<String, String>,
        planner: &khandaq_core::ipc::Planner,
    ) -> Result<PlanJob, String> {
        if !shared.actions.list().iter().any(|a| a.id == action_id) {
            return Err(format!("unknown action {action_id:?}"));
        }
        let mut jobs = lock(&self.jobs);
        jobs.retain(|_, j| j.finished.is_none_or(|t| t.elapsed() < KEEP_PLAN_JOBS));
        let planning: Vec<&Job> = jobs.values().filter(|j| j.job.state == PlanJobState::Planning).collect();
        if let Some(same) = planning.iter().find(|j| j.job.action_id == action_id && &j.args == args && j.planner == *planner) {
            return Ok(same.job.clone());
        }
        if planning.len() >= MAX_PLANNING {
            return Err("the agent is already making several plans; try again in a moment".into());
        }
        let job = PlanJob { job_id: new_id(), action_id: action_id.to_string(), state: PlanJobState::Planning, planned: None, error: None };
        jobs.insert(job.job_id.clone(), Job { job: job.clone(), args: args.clone(), planner: planner.clone(), finished: None });
        drop(jobs);
        let (shared2, id, action, args2, planner) =
            (Arc::clone(shared), job.job_id.clone(), action_id.to_string(), args.clone(), planner.clone());
        let spawned = std::thread::Builder::new().name(format!("plan {action_id}")).spawn(move || {
            let result = actions::plan(&shared2, &action, &args2, &planner);
            let mut jobs = lock(&shared2.updates.jobs);
            if let Some(j) = jobs.get_mut(&id) {
                match result {
                    Ok(p) => (j.job.state, j.job.planned) = (PlanJobState::Ready, Some(p)),
                    Err(e) => (j.job.state, j.job.error) = (PlanJobState::Failed, Some(e)),
                }
                j.finished = Some(Instant::now());
            }
        });
        if let Err(e) = spawned {
            lock(&self.jobs).remove(&job.job_id);
            return Err(format!("could not start planning: {e}"));
        }
        Ok(job)
    }

    pub fn plan_status(&self, job_id: &str) -> Result<PlanJob, String> {
        if !actions::is_valid_id(job_id) {
            return Err("job_id is not one this agent issues".into());
        }
        lock(&self.jobs).get(job_id).map(|j| j.job.clone()).ok_or_else(|| "unknown job_id; plan again".into())
    }
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    let text = std::fs::read_to_string(path).ok()?;
    match serde_json::from_str(&text) {
        Ok(v) => Some(v),
        Err(e) => {
            tracing::warn!(file = %path.display(), error = %e, "unreadable; ignored");
            None
        }
    }
}

/// Writes next to the target, then renames over it.
fn write_json<T: Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(value).map_err(std::io::Error::other)?)?;
    std::fs::rename(&tmp, path)
}

/// Records a per-user helper's run in the audit log, as `approved_by`.
pub fn record_user_run(shared: &Shared, mut outcome: ActionOutcome, approved_by: &str) -> Result<(), String> {
    if outcome.items.len() > MAX_USER_ITEMS || outcome.items.iter().any(|i| i.name.len() > 300) {
        return Err("too many or too long items".into());
    }
    if !take_user_run_slot(&mut lock(&shared.updates.user_runs), approved_by, Instant::now()) {
        tracing::warn!(account = %approved_by, "per-user run reports rate-limited");
        return Err("too many update reports from this account; try again later".into());
    }
    let account = approved_by;
    let approved_by = &format!("{account}{SELF_REPORTED}");
    outcome.action_id = USER_UPGRADE.into();
    outcome.approved_by = approved_by.clone();
    let plan = ActionPlan {
        action_id: USER_UPGRADE.into(),
        args: BTreeMap::new(),
        summary: format!("Update {} of {account}'s own apps (reported by that user)", outcome.items.len()),
        items: outcome.items.iter().map(|i| khandaq_core::PlanItem { name: i.name.clone(), from: None, to: None }).collect(),
        reboot_may_be_required: outcome.reboot_required,
        warnings: Vec::new(),
        planned_at: outcome.started_at,
    };
    let run_id = new_id();
    shared
        .with_store(|s| {
            s.audit_started(&run_id, &plan, approved_by, None, outcome.started_at).and_then(|_| s.audit_finished(&run_id, &outcome))
        })
        .map_err(|e| {
            tracing::error!(error = %e, "could not record a per-user update run");
            "could not write the audit log".to_string()
        })?;
    // Those apps are updated now; the next report from the helper confirms it.
    let mut users = lock(&shared.updates.users);
    if let Some(l) = users.get_mut(account) {
        l.items.retain(|i| !outcome.items.iter().any(|o| o.succeeded && o.name == i.name));
    }
    Ok(())
}

/// The restart commands, by absolute path.
fn restart_command(in_minutes: u32) -> (PathBuf, Vec<String>) {
    let message = "Al-Khandaq: restarting to finish installing updates. Save your work.";
    if cfg!(windows) {
        let root = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        (
            root.join("System32").join("shutdown.exe"),
            vec!["/r".into(), "/t".into(), (in_minutes * 60).to_string(), "/c".into(), message.into()],
        )
    } else {
        (PathBuf::from("/sbin/shutdown"), vec!["-r".into(), format!("+{in_minutes}"), message.into()])
    }
}

fn cancel_command() -> (PathBuf, Vec<String>) {
    if cfg!(windows) {
        let root = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        (root.join("System32").join("shutdown.exe"), vec!["/a".into()])
    } else if cfg!(target_os = "macos") {
        // BSD shutdown has no -c: a scheduled shutdown waits as a process,
        // and ending that process cancels it.
        (PathBuf::from("/usr/bin/killall"), vec!["-TERM".into(), "shutdown".into()])
    } else {
        (PathBuf::from("/sbin/shutdown"), vec!["-c".into()])
    }
}

fn run_tool((program, args): (PathBuf, Vec<String>)) -> Result<(), String> {
    let out = std::process::Command::new(&program).args(&args).output().map_err(|e| format!("could not run {}: {e}", program.display()))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("{} failed: {}", program.display(), String::from_utf8_lossy(&out.stderr).trim()))
    }
}

/// Schedules a restart in `in_minutes`; signed-in people see the system's warning.
pub fn schedule_restart(shared: &Shared, in_minutes: u32, why: &str) -> Result<UtcTimestamp, String> {
    if !(MIN_RESTART_NOTICE_MIN..=MAX_RESTART_DELAY_MIN).contains(&in_minutes) {
        return Err(format!("a restart is scheduled {MIN_RESTART_NOTICE_MIN} minutes to 7 days ahead"));
    }
    if !shared.ctx.is_elevated {
        return Err("Restarting needs the agent to run as administrator (the service does)".into());
    }
    // A restart already scheduled (by us or someone) is replaced.
    let _ = run_tool(cancel_command());
    run_tool(restart_command(in_minutes))?;
    let at = UtcTimestamp::now() + khandaq_time::TimeDelta::minutes(in_minutes as i64);
    shared.updates.set_restart(Some(at));
    tracing::warn!(at = %at, why, "restart scheduled");
    Ok(at)
}

pub fn cancel_restart(shared: &Shared) -> Result<bool, String> {
    let had = lock(&shared.updates.saved).restart_at.is_some_and(|at| at > UtcTimestamp::now());
    let r = run_tool(cancel_command());
    shared.updates.set_restart(None);
    r.map(|_| had)
}

/// What the restart watch should do now.
#[derive(Debug, PartialEq, Eq)]
pub enum RestartStep {
    Nothing,
    /// Tell people a restart is needed (once).
    Notify,
    /// Schedule one, with this many minutes' notice.
    Schedule(u32),
}

/// The restart decision, from the settings and what is known.
pub fn restart_step(
    settings: &UpdateSettings,
    pending: bool,
    since: Option<UtcTimestamp>,
    scheduled: bool,
    notified: bool,
    now: khandaq_time::Zoned,
) -> RestartStep {
    if !pending || scheduled {
        return RestartStep::Nothing;
    }
    if khandaq_patch::policy::restart_allowed(settings, &now) {
        return RestartStep::Schedule(AUTO_RESTART_NOTICE_MIN);
    }
    if let Some(since) = since.and_then(|since| since.checked_to_zoned(now.time_zone().clone()))
        && khandaq_patch::policy::restart_overdue(settings, &since, &now)
    {
        return RestartStep::Schedule(AUTO_RESTART_NOTICE_MIN);
    }
    if notified { RestartStep::Nothing } else { RestartStep::Notify }
}

/// Every [`RESTART_WATCH_EVERY`]: notices a needed restart, and schedules
/// one when the settings allow (automatic outside quiet hours, or after the
/// deadline). Also saves the first-seen times for deferral.
pub fn spawn_restart_watch(shared: &Arc<Shared>, stop: &StopToken) -> Option<JoinHandle<()>> {
    let (shared, stop) = (Arc::clone(shared), stop.clone());
    std::thread::Builder::new()
        .name("restart watch".into())
        .spawn(move || {
            while !stop.wait(RESTART_WATCH_EVERY) {
                watch_once(&shared);
            }
        })
        .map_err(|e| tracing::error!(error = %e, "could not start the restart watch"))
        .ok()
}

fn watch_once(shared: &Shared) {
    let svc = &shared.updates;
    svc.save_state();
    let pending = svc.reboot_pending();
    let now = UtcTimestamp::now();
    let (since, scheduled) = {
        let mut saved = lock(&svc.saved);
        saved.reboot_since = if pending { Some(saved.reboot_since.unwrap_or(now)) } else { None };
        (saved.reboot_since, saved.restart_at.is_some_and(|at| at > now))
    };
    if !pending {
        svc.notified_restart.store(false, Ordering::SeqCst);
        return;
    }
    let local = Zoned::now();
    match restart_step(&svc.settings(), pending, since, scheduled, svc.notified_restart.load(Ordering::SeqCst), local) {
        RestartStep::Nothing => {}
        RestartStep::Notify => {
            svc.notified_restart.store(true, Ordering::SeqCst);
            notify(shared, "Restart the computer to finish installing updates.".into(), "sum.os.update.restart.notify", &[]);
        }
        RestartStep::Schedule(minutes) => match schedule_restart(shared, minutes, "update policy") {
            Ok(at) => {
                let time = at.strftime_local("%H:%M").to_string();
                notify(
                    shared,
                    format!("The computer restarts at {time} to finish installing updates. Save your work."),
                    "sum.os.update.restart.scheduled",
                    &[("time", &time)],
                )
            }
            Err(e) => tracing::error!(error = %e, "could not schedule the restart"),
        },
    }
}

/// A restart notice as a monitor-style event: History shows it and the tray
/// and app announce it as a new problem.
fn notify(shared: &Shared, summary: String, key: &str, args: &[(&str, &str)]) {
    let meta = khandaq_core::MonitorMeta {
        id: "os.update.restart",
        title: "Restart needed",
        domain: khandaq_core::Domain::Os,
        targets: khandaq_core::Targets::EVERYWHERE,
        description: "A restart finishes installing updates.",
        requires_admin: false,
    };
    let event = meta.event(Severity::Medium, Status::Warn, summary).key(key, args).remediation("Save your work and restart the computer.");
    if let Err(e) = shared.with_store(|s| s.insert_event(&event)) {
        tracing::warn!(error = %e, "could not record the restart notice");
    }
    shared.add_event_problem(event);
}

/// Installs updates without asking when the settings say so.
pub struct UpdatesPolicy;

impl AutoPolicy for UpdatesPolicy {
    fn name(&self) -> &str {
        "updates"
    }

    /// Both update actions, only when something may install automatically.
    fn candidates(&self, _report: &Report) -> Vec<FixRef> {
        let s = khandaq_patch::state::settings();
        let mut out = Vec::new();
        if s.security == Mode::Automatic || s.other == Mode::Automatic {
            out.push(FixRef::new(khandaq_patch::actions::OS_UPDATE_INSTALL));
        }
        if s.other == Mode::Automatic {
            out.push(FixRef::new(khandaq_patch::actions::SW_PACKAGE_UPGRADE));
        }
        out
    }

    fn decide(&self, plan: &ActionPlan, _now: UtcTimestamp) -> Option<ActionPlan> {
        let conditions =
            khandaq_patch::policy::Conditions { metered: khandaq_patch::wua_metered(), on_battery: khandaq_patch::policy::on_battery() };
        let settings = khandaq_patch::state::settings();
        match khandaq_patch::due_automatic(plan, &settings, &Zoned::now(), conditions) {
            Ok(p) => Some(p),
            Err(why) => {
                tracing::debug!(action = %plan.action_id, ?why, "no automatic updates now");
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn user_run_reports_are_rate_limited_per_account() {
        let mut runs = super::HashMap::new();
        let t0 = super::Instant::now();
        for _ in 0..super::MAX_USER_RUNS {
            assert!(super::take_user_run_slot(&mut runs, r"PC\a", t0));
        }
        assert!(!super::take_user_run_slot(&mut runs, r"PC\a", t0), "over the limit");
        assert!(super::take_user_run_slot(&mut runs, r"PC\b", t0), "another account has its own budget");
        let later = t0 + super::USER_RUN_WINDOW;
        assert!(super::take_user_run_slot(&mut runs, r"PC\a", later), "the window moves on");
    }

    use khandaq_time::TimeDelta;

    use super::*;
    use khandaq_core::updates::{RestartPolicy, Window};

    fn at(h: u32) -> khandaq_time::Zoned {
        UtcTimestamp::from_ymd_and_hms(2026, 11, 4, h, 0, 0).unwrap().to_zoned(khandaq_time::TimeZone::UTC)
    }

    fn settings(mode: Mode, deadline: Option<u32>) -> UpdateSettings {
        UpdateSettings {
            restart: RestartPolicy {
                mode,
                never_between: Some(Window { start: "08:00".into(), end: "20:00".into() }),
                deadline_days: deadline,
            },
            ..Default::default()
        }
    }

    #[test]
    fn restart_state_machine() {
        let ask = settings(Mode::Ask, Some(3));
        let auto = settings(Mode::Automatic, None);
        // Nothing pending, or already scheduled: nothing to do.
        assert_eq!(restart_step(&auto, false, None, false, false, at(22)), RestartStep::Nothing);
        assert_eq!(restart_step(&auto, true, None, true, false, at(22)), RestartStep::Nothing);
        // Automatic: outside quiet hours it is scheduled; inside, people are told.
        assert_eq!(restart_step(&auto, true, None, false, false, at(22)), RestartStep::Schedule(AUTO_RESTART_NOTICE_MIN));
        assert_eq!(restart_step(&auto, true, None, false, false, at(10)), RestartStep::Notify);
        // Ask: told once, then scheduled once the deadline passed (outside quiet hours).
        let since = Some(UtcTimestamp::from(at(22).timestamp()) - TimeDelta::days(1));
        assert_eq!(restart_step(&ask, true, since, false, false, at(22)), RestartStep::Notify);
        assert_eq!(restart_step(&ask, true, since, false, true, at(22)), RestartStep::Nothing);
        let overdue = Some(UtcTimestamp::from(at(22).timestamp()) - TimeDelta::days(4));
        assert_eq!(restart_step(&ask, true, overdue, false, true, at(22)), RestartStep::Schedule(AUTO_RESTART_NOTICE_MIN));
        assert_eq!(restart_step(&ask, true, overdue, false, true, at(12)), RestartStep::Nothing, "never inside quiet hours");
    }

    #[test]
    fn restart_commands_give_notice() {
        let (program, args) = restart_command(30);
        assert!(program.is_absolute());
        if cfg!(windows) {
            assert_eq!(args[..3], ["/r", "/t", "1800"]);
        } else {
            assert_eq!(args[..2], ["-r", "+30"]);
        }
    }

    fn item(id: &str) -> PendingUpdate {
        PendingUpdate {
            source: Source::Winget,
            id: id.into(),
            name: id.into(),
            from: Some("1".into()),
            to: Some("2".into()),
            scope: Scope::Machine,
            security: true,
            reboot: false,
            kb: None,
            size_bytes: None,
            major: false,
            ignored: false,
            pinned: false,
            first_seen: None,
            user: None,
        }
    }

    #[test]
    fn user_reports_are_scoped_to_the_reporter_and_bounded() {
        let svc = UpdateService::default();
        let mut bad_name = item("Spotify.Spotify");
        bad_name.name = "x\u{7}".into();
        let n = svc.report_user("PC\\amr", vec![item("Discord.Discord"), item("--all"), bad_name], None).unwrap();
        assert_eq!(n, 1, "invalid ids and control characters are dropped");
        let list = svc.pending();
        let d = list.items.iter().find(|i| i.id == "Discord.Discord").unwrap();
        assert_eq!((d.scope, d.user.as_deref(), d.security), (Scope::User, Some("PC\\amr"), false));
        assert!(list.sources.iter().any(|s| s.scope == Scope::User && s.user.as_deref() == Some("PC\\amr")));
        assert!(svc.report_user("x", (0..501).map(|i| item(&format!("A.B{i}"))).collect(), None).is_err());
    }

    struct Quick;

    impl khandaq_core::Action for Quick {
        fn meta(&self) -> &khandaq_core::ActionMeta {
            static META: khandaq_core::ActionMeta = khandaq_core::ActionMeta {
                id: "t.quick",
                title: "Quick",
                domain: khandaq_core::Domain::Os,
                targets: khandaq_core::Targets::ALL,
                description: "",
                requires_admin: false,
                reversible: false,
            };
            &META
        }
        fn plan(&self, _: &khandaq_core::CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, khandaq_core::CheckError> {
            std::thread::sleep(Duration::from_millis(50));
            if args.contains_key("fail") {
                return Err(khandaq_core::CheckError::Other("winget is busy".into()));
            }
            Ok(ActionPlan {
                action_id: "t.quick".into(),
                args: args.clone(),
                summary: "Nothing".into(),
                items: vec![],
                reboot_may_be_required: false,
                warnings: vec![],
                planned_at: UtcTimestamp::now(),
            })
        }
        fn apply(
            &self,
            _: &khandaq_core::CheckContext,
            _: &ActionPlan,
            _: &str,
            _: &dyn Fn(khandaq_core::Progress),
            _: &dyn Fn() -> bool,
        ) -> Result<ActionOutcome, khandaq_core::CheckError> {
            unreachable!()
        }
    }

    fn wait(shared: &Shared, id: &str) -> PlanJob {
        for _ in 0..400 {
            let j = shared.updates.plan_status(id).unwrap();
            if j.state != PlanJobState::Planning {
                return j;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("plan never finished");
    }

    /// Planning runs in the background: the call returns at once, the same
    /// request while planning gets the same job, and a failure is a state.
    #[test]
    fn background_plans() {
        let (tx, _rx) = std::sync::mpsc::channel();
        let ctx = khandaq_core::CheckContext { is_elevated: false, platform: khandaq_core::PlatformInfo::detect() };
        let shared = Arc::new(Shared::new(tx, ctx, crate::store::Store::in_memory().unwrap(), vec![Box::new(Quick)]));
        let started = Instant::now();
        let job = shared.updates.start_plan(&shared, "t.quick", &BTreeMap::new(), &khandaq_core::ipc::Planner::agent("test")).unwrap();
        assert!(started.elapsed() < Duration::from_millis(40), "returned before planning finished");
        assert_eq!(job.state, PlanJobState::Planning);
        assert_eq!(
            shared.updates.start_plan(&shared, "t.quick", &BTreeMap::new(), &khandaq_core::ipc::Planner::agent("test")).unwrap().job_id,
            job.job_id
        );
        let ready = wait(&shared, &job.job_id);
        assert_eq!(ready.state, PlanJobState::Ready);
        let planned = ready.planned.unwrap();
        assert!(actions::get_plan(&shared, &planned.plan_id).is_ok(), "the plan is stored for approval");
        let fail = [("fail".to_string(), "1".to_string())].into();
        let job = shared.updates.start_plan(&shared, "t.quick", &fail, &khandaq_core::ipc::Planner::agent("test")).unwrap();
        let failed = wait(&shared, &job.job_id);
        assert_eq!(failed.state, PlanJobState::Failed);
        assert!(failed.error.unwrap().contains("winget is busy"));
        assert!(shared.updates.start_plan(&shared, "t.nope", &BTreeMap::new(), &khandaq_core::ipc::Planner::agent("test")).is_err());
        assert!(shared.updates.plan_status(&new_id()).unwrap_err().contains("plan again"));
    }

    #[test]
    fn settings_and_restarts_need_an_administrator() {
        use khandaq_core::ipc::Request;
        assert!(crate::acl::requires_admin(&Request::SetUpdateSettings { settings: UpdateSettings::default() }));
        assert!(crate::acl::requires_admin(&Request::ScheduleRestart { in_minutes: 10 }));
        assert!(crate::acl::requires_admin(&Request::CancelRestart));
        for read in [Request::PendingUpdates, Request::UpdateSettings, Request::PlanStatus { job_id: "x".into() }] {
            assert!(!crate::acl::requires_admin(&read));
        }
        // A person's helper reports its own profile without elevation.
        assert!(!crate::acl::requires_admin(&Request::ReportUserUpdates { items: vec![], error: None }));
        assert!(!crate::acl::requires_admin(&Request::ReportFullscreen));
    }

    #[test]
    fn invalid_settings_are_refused_and_valid_ones_saved() {
        let dir = std::env::temp_dir().join(format!("kq-upd-{}", new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let svc = UpdateService::default();
        svc.open(&dir);
        let mut s = UpdateSettings { security: Mode::Automatic, ..Default::default() };
        s.defer_days = 999;
        assert!(svc.set_settings(s.clone()).is_err());
        s.defer_days = 3;
        svc.set_settings(s.clone()).unwrap();
        let again = UpdateService::default();
        again.open(&dir);
        assert_eq!(again.settings().defer_days, 3);
        assert_eq!(khandaq_patch::state::settings().security, Mode::Automatic, "handed to the patching crate");
        khandaq_patch::state::set_settings(UpdateSettings::default());
        let _ = std::fs::remove_dir_all(dir);
    }
}
