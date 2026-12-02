//! What the runner remembers about each check between scans: how long it
//! usually takes, and its last good result.
//!
//! A fixed time limit fails exactly when the machine is busy: a check that
//! takes 12 s on an idle PC takes 40 s while a scan, an update and a backup
//! run together. So a check's limit is a multiple of what it took before
//! ([`limit`], [`soft_budget`]), and when it is still not done in time its
//! last good findings are shown, marked stale ([`stale_findings`]), not an
//! "error: took too long". The abandoned thread keeps running and its late
//! answer becomes the new last good one ([`remember`]).
//!
//! Both are kept in the feed cache folder ([`crate::cache`]) between
//! processes and written at the end of a scan ([`save`]).

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use crate::finding::{Finding, Status};

const BASELINES: &str = "check-baselines";
const LAST_RUNS: &str = "check-last-runs";
/// A last good result older than this is no longer shown in place of a new one.
pub const LAST_GOOD_MAX_AGE: Duration = Duration::from_secs(3 * 24 * 60 * 60);
/// The runner limit is this many times the baseline (when that is larger than the floor).
const LIMIT_FACTOR: u32 = 3;
/// A check's own soft budget is this many times the baseline.
const SOFT_FACTOR: u32 = 2;
/// No scaled limit goes beyond this.
const CEILING: Duration = Duration::from_secs(300);
const SOFT_CEILING: Duration = Duration::from_secs(90);

#[derive(Default)]
struct State {
    loaded: bool,
    changed: bool,
    /// Check id -> typical milliseconds (rises at once, falls slowly).
    baselines: HashMap<String, u64>,
    /// Check id -> (unix seconds, findings) of the last run without an error.
    last: HashMap<String, (u64, Vec<Finding>)>,
}

static STATE: LazyLock<Mutex<State>> = LazyLock::new(Mutex::default);

fn state() -> std::sync::MutexGuard<'static, State> {
    let mut s = STATE.lock().unwrap_or_else(|e| e.into_inner());
    // Tests start empty and never write: they share the process with the runner's tests.
    if !s.loaded && !cfg!(test) {
        s.loaded = true;
        s.baselines = crate::lastgood::load(BASELINES, Duration::from_secs(30 * 24 * 3600)).map(|(v, _)| v).unwrap_or_default();
        s.last = crate::lastgood::load(LAST_RUNS, LAST_GOOD_MAX_AGE).map(|(v, _)| v).unwrap_or_default();
    }
    s
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// How long `id` usually takes, when it has run before.
pub fn baseline(id: &str) -> Option<Duration> {
    state().baselines.get(id).map(|ms| Duration::from_millis(*ms))
}

/// The runner's limit for `id`: `floor`, or three times the baseline when
/// that is longer, never beyond five minutes (or `floor` when that is longer).
pub fn limit(id: &str, floor: Duration) -> Duration {
    scaled(baseline(id), floor, LIMIT_FACTOR, CEILING)
}

/// The time a check may spend on its own optional work (scan files, ask
/// servers) before it stops and reports what it has: `floor`, or twice the baseline.
pub fn soft_budget(id: &str, floor: Duration) -> Duration {
    scaled(baseline(id), floor, SOFT_FACTOR, SOFT_CEILING)
}

fn scaled(baseline: Option<Duration>, floor: Duration, factor: u32, ceiling: Duration) -> Duration {
    let Some(b) = baseline else { return floor };
    (b * factor).min(ceiling.max(floor)).max(floor)
}

/// Records how long `id` took (a time-out records the limit it hit, so the
/// next limit is larger).
pub fn note_duration(id: &str, took: Duration) {
    let mut s = state();
    let ms = took.as_millis().min(u128::from(u64::MAX)) as u64;
    let e = s.baselines.entry(id.to_owned()).or_insert(ms);
    *e = if ms >= *e { ms } else { (*e * 3 + ms) / 4 };
    s.changed = true;
}

/// Keeps `findings` as the last good result of `id`, unless one is an error
/// (an error is not something to show again later).
pub fn remember(id: &str, findings: &[Finding]) {
    if findings.is_empty() || findings.iter().any(|f| f.status == Status::Error) {
        return;
    }
    let mut s = state();
    s.last.insert(id.to_owned(), (unix_now(), findings.to_vec()));
    s.changed = true;
}

/// The last good findings of `id`, marked stale with `why` and their age, in
/// place of a result that did not arrive. `None` when there is none, or it
/// is older than [`LAST_GOOD_MAX_AGE`].
pub fn stale_findings(id: &str, why: &str) -> Option<Vec<Finding>> {
    let (at, findings) = state().last.get(id).cloned()?;
    let age = unix_now().checked_sub(at).filter(|a| *a <= LAST_GOOD_MAX_AGE.as_secs())?;
    let note = format!(
        "this check did not finish in time ({why}); showing its last good result, {} old",
        crate::lastgood::age_words(Duration::from_secs(age))
    );
    Some(
        findings
            .into_iter()
            .map(|f| f.evidence("stale", "true").evidence("stale_reason", why).evidence("listed_secs_ago", age).evidence("note", &note))
            .collect(),
    )
}

/// Writes what changed to disk. Called at the end of a scan.
pub fn save() {
    if cfg!(test) {
        return;
    }
    let (baselines, last) = {
        let mut s = state();
        if !s.changed {
            return;
        }
        s.changed = false;
        let now = unix_now();
        s.last.retain(|_, (at, _)| now.saturating_sub(*at) <= LAST_GOOD_MAX_AGE.as_secs());
        (s.baselines.clone(), s.last.clone())
    };
    crate::lastgood::save(BASELINES, &baselines);
    crate::lastgood::save(LAST_RUNS, &last);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Domain, Severity};

    #[test]
    fn limits_scale_with_what_the_check_took() {
        let floor = Duration::from_secs(30);
        assert_eq!(scaled(None, floor, 3, CEILING), floor);
        assert_eq!(scaled(Some(Duration::from_secs(5)), floor, 3, CEILING), floor, "fast checks keep the floor");
        assert_eq!(scaled(Some(Duration::from_secs(20)), floor, 3, CEILING), Duration::from_secs(60));
        assert_eq!(scaled(Some(Duration::from_secs(500)), floor, 3, CEILING), CEILING);
        // A check whose own limit is already higher keeps it.
        let long = Duration::from_secs(600);
        assert_eq!(scaled(Some(Duration::from_secs(500)), long, 3, CEILING), long);
    }

    #[test]
    fn baselines_rise_at_once_and_fall_slowly() {
        let id = "adaptive.test.baseline";
        note_duration(id, Duration::from_secs(40));
        assert_eq!(baseline(id), Some(Duration::from_secs(40)));
        note_duration(id, Duration::from_secs(4));
        assert_eq!(baseline(id), Some(Duration::from_millis(31_000)));
        note_duration(id, Duration::from_secs(60));
        assert_eq!(baseline(id), Some(Duration::from_secs(60)));
    }

    #[test]
    fn a_missing_answer_is_replaced_by_the_last_good_one_marked_stale() {
        let id = "adaptive.test.last";
        assert!(stale_findings(id, "timeout").is_none());
        let bad = Finding::new(id, Domain::Os, Severity::High, Status::Error, "could not");
        remember(id, &[bad]);
        assert!(stale_findings(id, "timeout").is_none(), "an error is not remembered");
        let good = Finding::new(id, Domain::Os, Severity::Medium, Status::Warn, "5 programs start at boot");
        remember(id, &[good]);
        let shown = stale_findings(id, "timeout").unwrap();
        assert_eq!(shown[0].summary, "5 programs start at boot", "same text: not a new problem");
        assert_eq!(shown[0].status, Status::Warn);
        assert_eq!(shown[0].evidence["stale"], "true");
        assert_eq!(shown[0].evidence["stale_reason"], "timeout");
        assert!(shown[0].evidence["note"].contains("last good result"));
    }
}
