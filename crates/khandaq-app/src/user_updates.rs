//! The per-user update helper. The service runs as SYSTEM and updates only
//! machine-wide installs; apps installed into one person's profile (Chrome
//! per-user, VS Code user setup, Discord, Spotify, Cursor) can only be
//! updated as that person. This helper runs inside the app, which runs in
//! the person's session (the tray process), with no elevation:
//!
//! - every few hours, and when the Updates screen asks, it lists the
//!   person's user-scope winget upgrades and reports them to the agent
//!   (`report_user_updates`), which shows them on the Updates screen;
//! - when the person installs some, it runs `winget upgrade --scope user`
//!   for each, one at a time, with per-item progress, and records the run
//!   in the agent's History (`record_user_run`).
//!
//! The agent records the verified account it hears from, so a helper can
//! only report or record for its own profile.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use khandaq_core::ActionOutcome;
use khandaq_core::ipc::Request;
use khandaq_core::updates::{ItemProgress, PendingUpdate, Scope};
use khandaq_patch::update::{Update, make_plan};
use khandaq_time::UtcTimestamp;
use serde::Serialize;
use tauri::State;

use crate::{ErrorInfo, Shared};

/// How often the helper reports while the app runs.
const REPORT_EVERY: Duration = Duration::from_secs(6 * 60 * 60);
/// First report after the app starts, out of the way of its first poll.
const FIRST_REPORT_AFTER: Duration = Duration::from_secs(3 * 60);

/// The last list, so an install names exactly what was shown.
static LAST: Mutex<Vec<Update>> = Mutex::new(Vec::new());
static RUN: Mutex<Option<Arc<UserRun>>> = Mutex::new(None);

#[derive(Default)]
struct UserRun {
    items: Mutex<Vec<ItemProgress>>,
    outcome: Mutex<Option<ActionOutcome>>,
    stop: AtomicBool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserRunStatus {
    pub running: bool,
    pub stopping: bool,
    pub items: Vec<ItemProgress>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<ActionOutcome>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn to_pending(u: &Update) -> PendingUpdate {
    PendingUpdate {
        source: u.source,
        id: u.key.clone(),
        name: u.name.clone(),
        from: u.from.clone(),
        to: u.to.clone(),
        scope: Scope::User,
        security: false,
        reboot: false,
        kb: None,
        size_bytes: None,
        major: matches!((&u.from, &u.to), (Some(a), Some(b)) if khandaq_patch::winget::is_new_major(a, b)),
        ignored: false,
        pinned: false,
        first_seen: None,
        user: None,
    }
}

/// Lists the person's user-scope upgrades and reports them to the agent.
fn report(shared: &Shared) -> Result<Vec<PendingUpdate>, String> {
    let listed = khandaq_patch::winget::pending_for_user();
    let (items, error) = match &listed {
        Ok(Some(t)) => {
            let ups: Vec<Update> = t.upgrades.iter().map(|u| khandaq_patch::winget::to_update(u, Scope::User)).collect();
            let items = ups.iter().map(to_pending).collect();
            *lock(&LAST) = ups;
            (items, None)
        }
        Ok(None) => (Vec::new(), Some("winget is not installed for this account".to_string())),
        Err(e) => (Vec::new(), Some(e.clone())),
    };
    if let Err(e) = shared.backend.call(Request::ReportUserUpdates { items: items.clone(), error: error.clone() }) {
        tracing::info!(error = %e, "could not report per-user updates to the agent");
    }
    match error {
        Some(e) if listed.is_err() => Err(e),
        _ => Ok(items),
    }
}

/// Reports every few hours while the app runs. Skipped in demo mode.
pub fn spawn_background(shared: Arc<Shared>) {
    if !cfg!(windows) || matches!(shared.backend, crate::Backend::Demo(_)) {
        return;
    }
    let _ = thread::Builder::new().name("user-updates".into()).spawn(move || {
        thread::sleep(FIRST_REPORT_AFTER);
        loop {
            if lock(&RUN).as_ref().is_none_or(|r| lock(&r.outcome).is_some())
                && let Err(e) = report(&shared)
            {
                tracing::info!(error = %e, "per-user update list unavailable");
            }
            thread::sleep(REPORT_EVERY);
        }
    });
}

fn status_of(run: &UserRun) -> UserRunStatus {
    let outcome = lock(&run.outcome).clone();
    UserRunStatus {
        running: outcome.is_none(),
        stopping: outcome.is_none() && run.stop.load(Ordering::SeqCst),
        items: lock(&run.items).clone(),
        outcome,
    }
}

/// Lists (and reports) the person's own app updates now.
#[tauri::command]
pub async fn user_updates_refresh(shared: State<'_, Arc<Shared>>) -> Result<Vec<PendingUpdate>, ErrorInfo> {
    let shared = Arc::clone(&shared);
    tauri::async_runtime::spawn_blocking(move || report(&shared))
        .await
        .map_err(|e| ErrorInfo { code: "internal", message: e.to_string() })?
        .map_err(|message| ErrorInfo { code: "agent", message })
}

/// Updates the person's own apps with these winget ids, one at a time.
#[tauri::command]
pub fn user_updates_apply(shared: State<'_, Arc<Shared>>, ids: Vec<String>) -> Result<UserRunStatus, ErrorInfo> {
    let err = |message: &str| ErrorInfo { code: "agent", message: message.into() };
    let mut current = lock(&RUN);
    if current.as_ref().is_some_and(|r| lock(&r.outcome).is_none()) {
        return Err(err("your own apps are already being updated"));
    }
    let chosen: Vec<Update> = lock(&LAST).iter().filter(|u| ids.iter().any(|id| id.eq_ignore_ascii_case(&u.key))).cloned().collect();
    if chosen.is_empty() {
        return Err(err("none of these apps is waiting for an update in your account; refresh the list"));
    }
    let run = Arc::new(UserRun::default());
    *current = Some(Arc::clone(&run));
    drop(current);
    let shared = Arc::clone(&shared);
    let user = shared.user.clone();
    let worker = Arc::clone(&run);
    thread::Builder::new()
        .name("user-upgrade".into())
        .spawn(move || {
            let plan = make_plan(khandaq_patch::actions::SW_PACKAGE_UPGRADE, Default::default(), &chosen, String::new(), vec![]);
            let progress = |_: khandaq_core::Progress, items: &[ItemProgress]| *lock(&worker.items) = items.to_vec();
            let stop = || worker.stop.load(Ordering::SeqCst);
            let outcome =
                khandaq_patch::update::apply_each(&plan, &user, &progress, &stop, khandaq_patch::winget::upgrade).unwrap_or_else(|e| {
                    ActionOutcome {
                        action_id: plan.action_id.clone(),
                        status: khandaq_core::OutcomeStatus::Failed,
                        started_at: UtcTimestamp::now(),
                        finished_at: UtcTimestamp::now(),
                        items: vec![khandaq_core::ItemOutcome { name: "Run".into(), succeeded: false, detail: Some(e) }],
                        reboot_required: false,
                        approved_by: user.clone(),
                    }
                });
            if let Err(e) = shared.backend.call(Request::RecordUserRun { outcome: outcome.clone() }) {
                tracing::warn!(error = %e, "could not record the per-user update run in History");
            }
            *lock(&worker.outcome) = Some(outcome);
            // Read the list again, so updated apps leave it.
            let _ = report(&shared);
        })
        .map_err(|e| err(&e.to_string()))?;
    Ok(status_of(&run))
}

#[tauri::command]
pub fn user_updates_status() -> Option<UserRunStatus> {
    lock(&RUN).as_ref().map(|r| status_of(r))
}

/// Stops after the app being updated now.
#[tauri::command]
pub fn user_updates_stop() -> Option<UserRunStatus> {
    let run = lock(&RUN);
    run.as_ref().map(|r| {
        r.stop.store(true, Ordering::SeqCst);
        status_of(r)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_items_are_user_scope_and_never_security() {
        let u = khandaq_patch::winget::to_update(
            &khandaq_core::winget::Upgrade {
                name: "Discord".into(),
                id: "Discord.Discord".into(),
                installed: "1.0.9".into(),
                available: "2.0.1".into(),
                source: String::new(),
            },
            Scope::User,
        );
        let p = to_pending(&u);
        assert_eq!((p.scope, p.security, p.major), (Scope::User, false, true));
        assert_eq!(p.id, "Discord.Discord");
    }
}
