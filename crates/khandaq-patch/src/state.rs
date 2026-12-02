//! What the patching crate knows between calls, in this process:
//!
//! - the current [`UpdateSettings`], which the agent sets at start and when
//!   they change (planning and the pending check read them);
//! - the last list read from each source, which `os.update.pending` records
//!   and the agent serves as `pending_updates`, so the Updates screen shows a
//!   structured list instead of reading finding evidence;
//! - when each pending version was first seen, for deferral (the agent saves
//!   and restores it across restarts).

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, RwLock};

use khandaq_core::updates::{PendingList, PendingUpdate, Scope, SourceState, UpdateSettings};
use khandaq_time::UtcTimestamp;

use crate::update::{Source, Update};

static SETTINGS: RwLock<Option<UpdateSettings>> = RwLock::new(None);
static LISTS: Mutex<BTreeMap<Source, Listed>> = Mutex::new(BTreeMap::new());
/// "winget:Git.Git@2.56.0" → when it was first listed.
static FIRST_SEEN: Mutex<BTreeMap<String, UtcTimestamp>> = Mutex::new(BTreeMap::new());

#[derive(Debug, Clone)]
struct Listed {
    state: SourceState,
    updates: Vec<Update>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn settings() -> UpdateSettings {
    SETTINGS.read().unwrap_or_else(|e| e.into_inner()).clone().unwrap_or_default()
}

pub fn set_settings(s: UpdateSettings) {
    *SETTINGS.write().unwrap_or_else(|e| e.into_inner()) = Some(s);
}

fn seen_key(u: &Update) -> String {
    format!("{}@{}", khandaq_core::updates::settings_key(u.source, &u.key), u.to.as_deref().unwrap_or(""))
}

/// Records what `source` lists now (or why it could not be read).
pub fn record(state: SourceState, updates: Vec<Update>, now: UtcTimestamp) {
    {
        let mut seen = lock(&FIRST_SEEN);
        for u in &updates {
            seen.entry(seen_key(u)).or_insert(now);
        }
    }
    let source = state.source;
    let mut lists = lock(&LISTS);
    // A failed read keeps the previous list, marked with the error.
    let updates = match (&state.error, lists.get(&source)) {
        (Some(_), Some(prev)) if updates.is_empty() => prev.updates.clone(),
        _ => updates,
    };
    lists.insert(source, Listed { state, updates });
}

/// Marks the list just recorded for `source` as the last good one: winget (or
/// the source) did not answer this time, so it may be out of date.
pub fn mark_stale(source: Source, age_secs: u64, why: Option<String>) {
    if let Some(l) = lock(&LISTS).get_mut(&source) {
        l.state.stale = true;
        l.state.listed_at = Some(UtcTimestamp::now() - khandaq_time::TimeDelta::seconds(age_secs as i64));
        l.state.error = why;
    }
}

/// Takes installed updates off the lists at once, so the Updates screen does
/// not show them until the rescan after an install has finished.
pub fn forget_installed(installed: &[Update]) {
    let mut lists = lock(&LISTS);
    for listed in lists.values_mut() {
        listed.updates.retain(|u| !installed.iter().any(|i| i.source == u.source && i.key == u.key));
    }
}

/// The lists as of now, with ignore/pin flags from the settings.
pub fn snapshot() -> PendingList {
    let settings = settings();
    let seen = lock(&FIRST_SEEN).clone();
    let lists = lock(&LISTS);
    let mut out = PendingList::default();
    for listed in lists.values() {
        out.sources.push(listed.state.clone());
        for u in &listed.updates {
            out.items.push(PendingUpdate {
                source: u.source,
                id: u.key.clone(),
                name: u.name.clone(),
                from: u.from.clone(),
                to: u.to.clone(),
                scope: u.scope,
                security: u.security,
                reboot: u.reboot,
                kb: u.kb.clone(),
                size_bytes: u.size_bytes,
                major: matches!((&u.from, &u.to), (Some(a), Some(b)) if crate::winget::is_new_major(a, b)),
                ignored: settings.is_ignored(u.source, &u.key, u.to.as_deref()),
                pinned: settings.is_pinned(u.source, &u.key),
                first_seen: seen.get(&seen_key(u)).copied(),
                user: None,
            });
        }
    }
    out
}

/// When `u` was first listed, if it has been.
pub fn first_seen(u: &Update) -> Option<UtcTimestamp> {
    lock(&FIRST_SEEN).get(&seen_key(u)).copied()
}

/// For the agent to save across restarts.
pub fn export_first_seen() -> BTreeMap<String, UtcTimestamp> {
    lock(&FIRST_SEEN).clone()
}

/// Restores saved first-seen times, keeping only the last 5000.
pub fn import_first_seen(saved: BTreeMap<String, UtcTimestamp>) {
    let mut seen = lock(&FIRST_SEEN);
    for (k, at) in saved {
        seen.entry(k).or_insert(at);
    }
    if seen.len() > 5000 {
        let mut by_age: Vec<(String, UtcTimestamp)> = seen.iter().map(|(k, v)| (k.clone(), *v)).collect();
        by_age.sort_by_key(|(_, at)| std::cmp::Reverse(*at));
        *seen = by_age.into_iter().take(5000).collect();
    }
}

/// A source state with only what every source has.
pub fn source_state(source: Source, now: UtcTimestamp) -> SourceState {
    SourceState {
        source,
        scope: Scope::Machine,
        listed_at: Some(now),
        refreshed_at: None,
        stale: false,
        error: None,
        managed_by: None,
        unreadable: Vec::new(),
        user: None,
    }
}

/// Drops the cached package-manager listings, so the next scan reads fresh
/// ones (after an install).
pub fn invalidate() {
    khandaq_core::runner::forget(khandaq_core::winget::SHARED_KEY);
    // The remembered list is from before the install: not a fallback any more.
    for machine_only in [true, false] {
        khandaq_core::lastgood::clear(khandaq_core::winget::last_good_key(machine_only));
    }
}

#[cfg(test)]
pub(crate) fn reset() {
    lock(&LISTS).clear();
    lock(&FIRST_SEEN).clear();
    *SETTINGS.write().unwrap() = None;
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::update::tests::upd;

    /// Tests that use the process-wide state run one at a time.
    pub fn serial() -> MutexGuard<'static, ()> {
        static SERIAL: Mutex<()> = Mutex::new(());
        let g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset();
        g
    }

    #[test]
    fn lists_flags_and_first_seen() {
        let _s = serial();
        let t0: UtcTimestamp = "2026-11-01T00:00:00Z".parse().unwrap();
        let git = upd(Source::Winget, "Pinned.App", false, false);
        let mut settings = UpdateSettings::default();
        settings.pinned.insert("winget:pinned.app".into());
        set_settings(settings);
        record(source_state(Source::Winget, t0), vec![git.clone()], t0);
        record(
            source_state(Source::Winget, t0 + khandaq_time::TimeDelta::days(2)),
            vec![git.clone()],
            t0 + khandaq_time::TimeDelta::days(2),
        );
        let snap = snapshot();
        assert_eq!(snap.items.len(), 1);
        assert_eq!(snap.items[0].first_seen, Some(t0), "first seen stays the first time");
        assert!(snap.items[0].pinned, "key is the update key (lowercased by upd)");
        forget_installed(&[git]);
        assert!(snapshot().items.is_empty());
    }

    #[test]
    fn a_failed_read_keeps_the_last_list_and_says_why() {
        let _s = serial();
        let now = UtcTimestamp::now();
        record(source_state(Source::Apt, now), vec![upd(Source::Apt, "openssl", true, false)], now);
        let mut failed = source_state(Source::Apt, now);
        failed.error = Some("apt-get is locked".into());
        record(failed, vec![], now);
        let snap = snapshot();
        assert_eq!(snap.items.len(), 1);
        assert_eq!(snap.sources[0].error.as_deref(), Some("apt-get is locked"));
    }
}
