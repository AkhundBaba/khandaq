use std::collections::{HashMap, HashSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use khandaq_time::UtcTimestamp;
use serde::{Deserialize, Serialize};

use crate::adaptive;
use crate::check::{Check, CheckContext, CheckMeta};
use crate::finding::Finding;
use crate::platform::PlatformInfo;
use crate::score::{self, NOT_ELEVATED_REASON, Score};

/// Checks running at the same time.
pub const WORKERS: usize = 6;
/// A check still running after this long is reported as an `Error` ("took too
/// long") and abandoned: its thread is left to finish on its own and whatever
/// it returns is dropped.
pub const CHECK_TIMEOUT: Duration = Duration::from_secs(30);
/// Evidence `reason` on the finding of a check that hit [`CHECK_TIMEOUT`].
pub const TIMEOUT_REASON: &str = "timeout";
/// Evidence `reason` on the finding of a check not started because its
/// previous run (in this or another scan) is still going.
pub const STILL_RUNNING_REASON: &str = "still_running";
/// Evidence `reason` on the finding of a check not started because too many
/// abandoned check threads are still alive (see [`MAX_DETACHED`]).
pub const TOO_MANY_STUCK_REASON: &str = "too_many_stuck";
/// Most abandoned (timed-out, still alive) check threads the process keeps.
/// Once this many are stuck, checks that have timed out before are skipped
/// instead of started again.
pub const MAX_DETACHED: usize = 16;
/// Limits from this up are adaptive (see [`crate::adaptive`]); shorter ones
/// are used exactly as given (tests, quick probes).
pub const ADAPTIVE_FROM: Duration = Duration::from_secs(10);

/// Check threads alive in this process, by check id, across every scan (the
/// agent's scheduled scans and "Scan now" share it). A check whose previous
/// thread is still alive is never started again, so a hung WMI/COM call
/// costs one thread, not one per scan.
struct Flights {
    alive: HashMap<String, Flight>,
    /// Checks that have timed out and not completed in time since.
    timed_out: HashSet<String>,
}

struct Flight {
    started: UtcTimestamp,
    /// The runner stopped waiting for it (timed out); its thread is detached.
    abandoned: bool,
}

impl Flights {
    fn detached(&self) -> usize {
        self.alive.values().filter(|f| f.abandoned).count()
    }
}

static FLIGHTS: LazyLock<Mutex<Flights>> = LazyLock::new(|| Mutex::new(Flights { alive: HashMap::new(), timed_out: HashSet::new() }));

fn flights() -> MutexGuard<'static, Flights> {
    FLIGHTS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Number of timed-out check threads still alive in this process.
pub fn detached_threads() -> usize {
    flights().detached()
}

/// How long a [`shared`] result is reused: long enough to cover one scan,
/// short enough that the next scheduled scan asks again.
pub const SHARED_FOR: Duration = Duration::from_secs(120);

type Slot = Arc<Mutex<Option<(Instant, Box<dyn std::any::Any + Send>)>>>;

static SHARED: LazyLock<Mutex<HashMap<&'static str, Slot>>> = LazyLock::new(Mutex::default);

/// Runs a slow read-only probe (winget, `pro status`) once for every check in
/// a scan that needs it: the first caller runs `probe`, callers at the same
/// time wait for that run, and later callers within [`SHARED_FOR`] reuse it.
/// Every caller of one `key` must use the same `T`.
pub fn shared<T: Clone + Send + 'static>(key: &'static str, probe: impl FnOnce() -> T) -> T {
    let slot = Arc::clone(SHARED.lock().unwrap_or_else(|e| e.into_inner()).entry(key).or_default());
    let mut slot = slot.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, value)) = slot.as_ref()
        && at.elapsed() < SHARED_FOR
        && let Some(value) = value.downcast_ref::<T>()
    {
        return value.clone();
    }
    let value = probe();
    *slot = Some((Instant::now(), Box::new(value.clone())));
    value
}

/// Drops the reused result for `key`, so the next caller runs the probe
/// again: after installing updates, the list from before is wrong.
pub fn forget(key: &str) {
    let slot = SHARED.lock().unwrap_or_else(|e| e.into_inner()).get(key).cloned();
    if let Some(slot) = slot {
        *slot.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// Removes the check's in-flight entry when its thread finishes, panics included.
struct Landing(String);

impl Drop for Landing {
    fn drop(&mut self) {
        flights().alive.remove(&self.0);
    }
}

/// Why a check must not start now, as an `Error` finding; `None` registers it
/// as in flight.
fn take_off(meta: &CheckMeta) -> Option<Finding> {
    let mut f = flights();
    if let Some(prev) = f.alive.get(meta.id) {
        let since = prev.started.strftime_local("%H:%M");
        return Some(
            meta.error(format!("Still running since {since}; not started again until that run ends"))
                .evidence("reason", STILL_RUNNING_REASON)
                .evidence("running_since", prev.started.to_rfc3339()),
        );
    }
    let stuck = f.detached();
    if stuck >= MAX_DETACHED && f.timed_out.contains(meta.id) {
        return Some(
            meta.error(format!("Skipped: {stuck} earlier checks are stuck, and this one timed out before; it runs again once they end"))
                .evidence("reason", TOO_MANY_STUCK_REASON),
        );
    }
    f.alive.insert(meta.id.to_owned(), Flight { started: UtcTimestamp::now(), abandoned: false });
    None
}

/// Outcome of running one check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckRun {
    pub check_id: String,
    pub title: String,
    pub duration_ms: u64,
    pub findings: Vec<Finding>,
}

/// Result of one full scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub started_at: UtcTimestamp,
    pub duration_ms: u64,
    pub elevated: bool,
    pub platform: PlatformInfo,
    pub runs: Vec<CheckRun>,
    pub score: Score,
}

impl Report {
    pub fn findings(&self) -> impl Iterator<Item = &Finding> {
        self.runs.iter().flat_map(|r| r.findings.iter())
    }
}

/// Runs every check, isolating panics and errors so one broken check never
/// hides the others. Checks that do not target the current platform are
/// skipped entirely. Checks run [`WORKERS`] at a time from a queue, each
/// bounded by [`CHECK_TIMEOUT`]; `runs` keeps the order of `checks`.
pub fn run_checks(checks: &[Arc<dyn Check>], ctx: &CheckContext) -> Report {
    run_checks_with(checks, ctx, WORKERS, CHECK_TIMEOUT)
}

/// [`run_checks`] with an explicit worker count and per-check timeout.
///
/// Each check gets its own thread (WMI/COM is thread-affine, and a hung call
/// cannot be interrupted). A worker slot frees up as soon as a check finishes,
/// so one slow check never holds up the rest; a check that times out frees its
/// slot too and its thread is detached.
pub fn run_checks_with(checks: &[Arc<dyn Check>], ctx: &CheckContext, workers: usize, timeout: Duration) -> Report {
    run_checks_reporting(checks, ctx, workers, timeout, &mut |_| {})
}

/// [`run_checks_with`] that calls `progress` whenever a check starts or ends,
/// with how many have finished and one that is still running.
pub fn run_checks_reporting(
    checks: &[Arc<dyn Check>],
    ctx: &CheckContext,
    workers: usize,
    timeout: Duration,
    progress: &mut dyn FnMut(ScanProgress),
) -> Report {
    run_inner(checks, ctx, workers, timeout, progress, timeout >= ADAPTIVE_FROM)
}

/// [`run_checks_reporting`] with adaptive limits and last-good stand-ins on or off.
fn run_inner(
    checks: &[Arc<dyn Check>],
    ctx: &CheckContext,
    workers: usize,
    timeout: Duration,
    progress: &mut dyn FnMut(ScanProgress),
    adaptive_on: bool,
) -> Report {
    let started_at = UtcTimestamp::now();
    let start = Instant::now();

    let checks: Vec<&Arc<dyn Check>> = checks.iter().filter(|c| c.meta().targets.includes(&ctx.platform)).collect();
    let mut runs: Vec<Option<CheckRun>> = vec![None; checks.len()];
    let (tx, rx) = mpsc::channel::<(usize, CheckRun)>();
    let mut next = 0;
    // Index and deadline of every check whose thread is running and not yet abandoned.
    let mut running: Vec<(usize, Instant)> = Vec::new();

    loop {
        while running.len() < workers.max(1) && next < checks.len() {
            let i = next;
            next += 1;
            let meta = checks[i].meta();
            if let Some(refused) = take_off(meta) {
                tracing::warn!(check = meta.id, "{}", refused.summary);
                // Still running from an earlier scan: its last good result stands in.
                let why = refused.evidence.get("reason").cloned().unwrap_or_default();
                runs[i] = Some(match adaptive_on.then(|| adaptive::stale_findings(meta.id, &why)).flatten() {
                    Some(findings) => CheckRun { check_id: meta.id.to_string(), title: meta.title.to_string(), duration_ms: 0, findings },
                    None => single(meta, Duration::ZERO, refused),
                });
                continue;
            }
            let (check, ctx, tx) = (Arc::clone(checks[i]), ctx.clone(), tx.clone());
            let landing = Landing(meta.id.to_owned());
            let spawned = thread::Builder::new().name(format!("check {}", meta.id)).spawn(move || {
                let run = run_one(check.as_ref(), &ctx);
                if adaptive_on {
                    // Also when nobody waits any more: a late answer is the next scan's last good one.
                    adaptive::note_duration(&run.check_id, Duration::from_millis(run.duration_ms));
                    adaptive::remember(&run.check_id, &run.findings);
                }
                // Land before reporting, so the next scan can start it again.
                drop(landing);
                // The receiver is gone once the scan has finished without us.
                let _ = tx.send((i, run));
            });
            match spawned {
                Ok(_) => running.push((i, Instant::now() + limit(checks[i].as_ref(), timeout, adaptive_on))),
                // The closure (and the landing in it) was dropped: no longer in flight.
                Err(e) => runs[i] = Some(single(meta, Duration::ZERO, meta.error(format!("Could not start check: {e}")))),
            }
        }
        let done = runs.iter().filter(|r| r.is_some()).count();
        // The longest-running check is the one worth naming.
        let current = running.first().map(|&(i, _)| checks[i].meta());
        progress(ScanProgress {
            done,
            total: checks.len(),
            current_check: current.map(|m| m.id.to_owned()),
            current_title: current.map(|m| m.title.to_owned()),
        });
        let Some(nearest) = running.iter().map(|&(_, deadline)| deadline).min() else { break };

        match rx.recv_timeout(nearest.saturating_duration_since(Instant::now())) {
            Ok((i, run)) => {
                // A result for a check already reported as timed out is dropped.
                if let Some(pos) = running.iter().position(|&(r, _)| r == i) {
                    running.remove(pos);
                    flights().timed_out.remove(checks[i].meta().id);
                    runs[i] = Some(run);
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                let now = Instant::now();
                let mut f = flights();
                running.retain(|&(i, deadline)| {
                    if deadline > now {
                        return true;
                    }
                    let meta = checks[i].meta();
                    let timeout = limit(checks[i].as_ref(), timeout, adaptive_on);
                    // Gone already if the thread finished just after the deadline.
                    if let Some(flight) = f.alive.get_mut(meta.id) {
                        flight.abandoned = true;
                    }
                    f.timed_out.insert(meta.id.to_owned());
                    tracing::warn!(check = meta.id, timeout_s = timeout.as_secs(), detached = f.detached(), "check timed out; abandoning it");
                    if adaptive_on {
                        // The next limit is longer than the one just missed.
                        adaptive::note_duration(meta.id, timeout);
                    }
                    runs[i] = Some(match adaptive_on.then(|| adaptive::stale_findings(meta.id, TIMEOUT_REASON)).flatten() {
                        Some(findings) => CheckRun { check_id: meta.id.to_string(), title: meta.title.to_string(), duration_ms: millis(timeout), findings },
                        None => {
                            let finding = meta
                                .error(format!(
                                    "Took too long (over {} s) and there is no earlier result to show; it keeps running and its answer is used at the next scan",
                                    timeout.as_secs()
                                ))
                                .evidence("reason", TIMEOUT_REASON);
                            single(meta, timeout, finding)
                        }
                    });
                    false
                });
            }
            // We hold `tx`, so the channel cannot disconnect.
            Err(RecvTimeoutError::Disconnected) => unreachable!("runner keeps a sender"),
        }
    }

    let runs: Vec<CheckRun> = runs.into_iter().map(|r| r.expect("every check has a result")).collect();
    if adaptive_on {
        adaptive::save();
    }
    let score = score::compute(runs.iter().flat_map(|r| r.findings.iter()));
    Report { started_at, duration_ms: millis(start.elapsed()), elevated: ctx.is_elevated, platform: ctx.platform.clone(), runs, score }
}

/// How far a scan has got: `done` of `total` checks have a result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanProgress {
    pub done: usize,
    pub total: usize,
    /// A check still running (the one started first), by id.
    pub current_check: Option<String>,
    /// That check's title, as the agent names it.
    #[serde(default)]
    pub current_title: Option<String>,
}

/// The runner's limit, or a check's own longer one ([`Check::timeout`]).
fn limit(check: &dyn Check, timeout: Duration, adaptive_on: bool) -> Duration {
    let base = check.timeout().map_or(timeout, |own| own.max(timeout));
    if adaptive_on { adaptive::limit(check.meta().id, base) } else { base }
}

fn single(meta: &CheckMeta, took: Duration, finding: Finding) -> CheckRun {
    CheckRun { check_id: meta.id.to_string(), title: meta.title.to_string(), duration_ms: millis(took), findings: vec![finding] }
}

fn run_one(check: &dyn Check, ctx: &CheckContext) -> CheckRun {
    let meta = check.meta();
    let start = Instant::now();

    let findings = if meta.requires_admin && !ctx.is_elevated {
        vec![
            meta.error("Needs administrator rights; run Al-Khandaq elevated or as the service")
                .key("sum.core.not_elevated", &[])
                .evidence("reason", NOT_ELEVATED_REASON),
        ]
    } else {
        match catch_unwind(AssertUnwindSafe(|| check.run(ctx))) {
            Ok(Ok(findings)) if findings.is_empty() => {
                vec![meta.error("Check returned no findings").evidence("reason", "empty_result")]
            }
            Ok(Ok(findings)) => findings,
            Ok(Err(err)) => {
                tracing::warn!(check = meta.id, error = %err, "check failed");
                vec![meta.error(format!("Could not complete check: {err}"))]
            }
            Err(_) => {
                tracing::error!(check = meta.id, "check panicked");
                vec![meta.error("Check crashed").evidence("reason", "panic")]
            }
        }
    };

    CheckRun { check_id: meta.id.to_string(), title: meta.title.to_string(), duration_ms: millis(start.elapsed()), findings }
}

fn millis(d: Duration) -> u64 {
    d.as_millis().try_into().unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;
    use crate::check::CheckError;
    use crate::finding::{Domain, Severity, Status};
    use crate::platform::{Edition, OsFamily, Targets};

    type RunFn = dyn Fn(&CheckMeta) -> Result<Vec<Finding>, CheckError> + Send + Sync;

    struct Fixed(CheckMeta, Box<RunFn>);

    impl Check for Fixed {
        fn meta(&self) -> &CheckMeta {
            &self.0
        }
        fn run(&self, _: &CheckContext) -> Result<Vec<Finding>, CheckError> {
            (self.1)(&self.0)
        }
    }

    fn check(meta: CheckMeta, run: impl Fn(&CheckMeta) -> Result<Vec<Finding>, CheckError> + Send + Sync + 'static) -> Arc<dyn Check> {
        Arc::new(Fixed(meta, Box::new(run)))
    }

    fn meta(id: &'static str, requires_admin: bool) -> CheckMeta {
        CheckMeta {
            id,
            title: id,
            domain: Domain::Os,
            targets: Targets::WINDOWS,
            severity: Severity::High,
            description: "",
            requires_admin,
            interval: Duration::from_secs(60),
        }
    }

    fn ctx() -> CheckContext {
        CheckContext { is_elevated: false, platform: windows_laptop() }
    }

    #[test]
    fn isolates_errors_panics_and_privileges() {
        let checks = vec![
            check(meta("t.ok", false), |m| Ok(vec![m.pass("fine")])),
            check(meta("t.err", false), |_| Err(CheckError::Other("boom".into()))),
            check(meta("t.panic", false), |_| panic!("bug")),
            check(meta("t.admin", true), |m| Ok(vec![m.pass("unreachable")])),
            check(meta("t.empty", false), |_| Ok(vec![])),
        ];
        let report = run_checks(&checks, &ctx());

        let status: Vec<_> = report.runs.iter().map(|r| (r.check_id.as_str(), r.findings[0].status)).collect();
        assert_eq!(
            status,
            [
                ("t.ok", Status::Pass),
                ("t.err", Status::Error),
                ("t.panic", Status::Error),
                ("t.admin", Status::Error),
                ("t.empty", Status::Error),
            ]
        );
        assert_eq!(report.runs[3].findings[0].evidence["reason"], NOT_ELEVATED_REASON);
    }

    fn windows_laptop() -> PlatformInfo {
        PlatformInfo {
            family: OsFamily::Windows,
            edition: Edition::Workstation,
            name: "Windows 11 Pro".into(),
            version: "24H2".into(),
            build: Some(26100),
            distro: None,
            wsl: false,
        }
    }

    #[test]
    fn skips_checks_for_other_platforms() {
        let mut linux_meta = meta("t.linux", false);
        linux_meta.targets = Targets::LINUX;
        let checks = vec![check(meta("t.win", false), |m| Ok(vec![m.pass("fine")])), check(linux_meta, |m| Ok(vec![m.pass("fine")]))];
        let ids: Vec<_> = run_checks(&checks, &ctx()).runs.into_iter().map(|r| r.check_id).collect();
        assert_eq!(ids, ["t.win"]);
    }

    #[test]
    fn a_hung_check_times_out_without_holding_up_the_scan() {
        let checks = vec![
            check(meta("t.hang", false), |m| {
                thread::sleep(Duration::from_secs(60));
                Ok(vec![m.pass("too late")])
            }),
            check(meta("t.hang.next", false), |m| Ok(vec![m.pass("fine")])),
        ];
        let start = Instant::now();
        let report = run_checks_with(&checks, &ctx(), 1, Duration::from_millis(200));
        assert!(start.elapsed() < Duration::from_secs(10), "the scan waited for the hung check");

        let hang = &report.runs[0].findings[0];
        assert_eq!((hang.status, hang.evidence["reason"].as_str()), (Status::Error, TIMEOUT_REASON));
        assert!(hang.summary.starts_with("Took too long"), "{}", hang.summary);
        assert_eq!(report.runs[1].findings[0].status, Status::Pass, "the next check still ran on the freed slot");
        assert_eq!(report.score.verdict, crate::score::Verdict::Incomplete, "a High check that timed out");
    }

    /// Serialises the tests that depend on the process-wide detached count.
    fn serial() -> MutexGuard<'static, ()> {
        static SERIAL: Mutex<()> = Mutex::new(());
        SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A check that never returns is started once, however many scans follow:
    /// later scans report it as still running instead of leaking another
    /// thread each time. Check ids here are unique to this test, since the
    /// in-flight registry is process-wide.
    #[test]
    fn a_check_still_running_is_not_started_again() {
        let _serial = serial();
        let started = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(AtomicBool::new(false));
        let (count, wait) = (Arc::clone(&started), Arc::clone(&release));
        let checks = vec![
            check(meta("t.forever", false), move |m| {
                count.fetch_add(1, Ordering::SeqCst);
                while !wait.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_millis(5));
                }
                Ok(vec![m.pass("released")])
            }),
            check(meta("t.forever.neighbour", false), |m| Ok(vec![m.pass("fine")])),
        ];

        // 500 ms, not less: the neighbour must finish inside it even while a
        // workspace build loads the machine.
        let limit = Duration::from_millis(500);
        let first = run_checks_with(&checks, &ctx(), 2, limit);
        assert_eq!(first.runs[0].findings[0].evidence["reason"], TIMEOUT_REASON);
        for _ in 0..5 {
            let again = run_checks_with(&checks, &ctx(), 2, limit);
            let f = &again.runs[0].findings[0];
            assert_eq!((f.status, f.evidence["reason"].as_str()), (Status::Error, STILL_RUNNING_REASON));
            assert!(f.summary.starts_with("Still running since "), "{}", f.summary);
            assert_eq!(again.runs[1].findings[0].status, Status::Pass, "other checks still run");
        }
        assert_eq!(started.load(Ordering::SeqCst), 1, "the hung check was started again, leaking a thread per scan");
        assert!(flights().alive.get("t.forever").is_some_and(|f| f.abandoned));

        // Once the stuck run ends, the check runs normally again.
        release.store(true, Ordering::SeqCst);
        let until = Instant::now() + Duration::from_secs(10);
        while flights().alive.contains_key("t.forever") && Instant::now() < until {
            thread::sleep(Duration::from_millis(5));
        }
        let after = run_checks_with(&checks, &ctx(), 2, Duration::from_secs(10));
        assert_eq!(after.runs[0].findings[0].summary, "released");
        assert_eq!(started.load(Ordering::SeqCst), 2);
        assert!(!flights().timed_out.contains("t.forever"), "completing in time clears the timed-out mark");
    }

    #[test]
    fn past_the_detached_cap_checks_that_timed_out_before_are_skipped() {
        let _serial = serial();
        let id = "t.capped";
        {
            let mut f = flights();
            for n in 0..MAX_DETACHED {
                f.alive.insert(format!("t.capped.stuck{n}"), Flight { started: UtcTimestamp::now(), abandoned: true });
            }
            f.timed_out.insert(id.to_owned());
        }
        let ran = Arc::new(AtomicBool::new(false));
        let mark = Arc::clone(&ran);
        let checks = vec![
            check(meta(id, false), move |m| {
                mark.store(true, Ordering::SeqCst);
                Ok(vec![m.pass("ran")])
            }),
            check(meta("t.capped.fresh", false), |m| Ok(vec![m.pass("fine")])),
        ];
        let report = run_checks_with(&checks, &ctx(), 2, Duration::from_secs(10));
        {
            let mut f = flights();
            f.alive.retain(|k, _| !k.starts_with("t.capped.stuck"));
            f.timed_out.remove(id);
        }
        let skipped = &report.runs[0].findings[0];
        assert_eq!((skipped.status, skipped.evidence["reason"].as_str()), (Status::Error, TOO_MANY_STUCK_REASON));
        assert!(skipped.summary.contains("earlier checks are stuck"), "{}", skipped.summary);
        assert!(!ran.load(Ordering::SeqCst), "a check that hung before was started past the cap");
        assert_eq!(report.runs[1].findings[0].status, Status::Pass, "checks that never hung still run");
    }

    /// A check with its own longer limit (the winget checks while winget
    /// refreshes its source) is waited for past the runner's default.
    #[test]
    fn a_check_with_its_own_longer_timeout_is_waited_for() {
        struct Slow(CheckMeta);
        impl Check for Slow {
            fn meta(&self) -> &CheckMeta {
                &self.0
            }
            fn run(&self, _: &CheckContext) -> Result<Vec<Finding>, CheckError> {
                thread::sleep(Duration::from_millis(400));
                Ok(vec![self.0.pass("slow but done")])
            }
            fn timeout(&self) -> Option<Duration> {
                Some(Duration::from_secs(10))
            }
        }
        let checks: Vec<Arc<dyn Check>> = vec![Arc::new(Slow(meta("t.own.timeout", false)))];
        let report = run_checks_with(&checks, &ctx(), 1, Duration::from_millis(100));
        assert_eq!(report.runs[0].findings[0].summary, "slow but done");
        // A shorter one never cuts the runner's limit.
        assert_eq!(limit(checks[0].as_ref(), Duration::from_secs(30), false), Duration::from_secs(30));
    }

    /// QA on the owner's PC: under load a check missed its 30 s and the UI said
    /// "couldn't run". Now the last good result stands in, marked stale, with the
    /// same text (so it is not a new problem); with none, an honest error.
    #[test]
    fn a_check_that_misses_its_time_shows_its_last_good_result_marked_stale() {
        struct Sometimes(CheckMeta, AtomicBool);
        impl Check for Sometimes {
            fn meta(&self) -> &CheckMeta {
                &self.0
            }
            fn run(&self, _: &CheckContext) -> Result<Vec<Finding>, CheckError> {
                if self.1.swap(true, Ordering::SeqCst) {
                    // Second run: hangs past the limit.
                    thread::sleep(Duration::from_millis(600));
                }
                Ok(vec![self.0.warn("12 programs start by themselves")])
            }
        }
        let checks: Vec<Arc<dyn Check>> = vec![Arc::new(Sometimes(meta("t.adaptive.stale", false), AtomicBool::new(false)))];
        let short = Duration::from_millis(150);
        let first = run_inner(&checks, &ctx(), 1, short, &mut |_| {}, true);
        assert_eq!(first.runs[0].findings[0].status, Status::Warn);
        assert!(!first.runs[0].findings[0].evidence.contains_key("stale"));

        let second = run_inner(&checks, &ctx(), 1, short, &mut |_| {}, true);
        let f = &second.runs[0].findings[0];
        assert_eq!((f.status, f.summary.as_str()), (Status::Warn, "12 programs start by themselves"));
        assert_eq!((f.evidence["stale"].as_str(), f.evidence["stale_reason"].as_str()), ("true", TIMEOUT_REASON));
        assert!(f.evidence["note"].contains("did not finish in time"));
        assert!(!f.summary.contains("administrator"));
        // Let the abandoned thread end; its late answer is the new last good one.
        thread::sleep(Duration::from_millis(800));
        assert!(
            adaptive::baseline("t.adaptive.stale").is_some_and(|b| b >= Duration::from_millis(150)),
            "the missed limit raised the baseline"
        );

        // Without adaptive mode the same miss is an error, exactly as before.
        let third_checks: Vec<Arc<dyn Check>> = vec![Arc::new(Sometimes(meta("t.adaptive.off", false), AtomicBool::new(true)))];
        let off = run_inner(&third_checks, &ctx(), 1, short, &mut |_| {}, false);
        assert_eq!(off.runs[0].findings[0].status, Status::Error);
        assert!(off.runs[0].findings[0].summary.starts_with("Took too long"));
    }

    #[test]
    fn a_shared_probe_runs_once_for_concurrent_callers() {
        let runs = Arc::new(AtomicUsize::new(0));
        let callers: Vec<_> = (0..4)
            .map(|_| {
                let runs = Arc::clone(&runs);
                thread::spawn(move || {
                    shared("test.shared.once", || {
                        runs.fetch_add(1, Ordering::SeqCst);
                        thread::sleep(Duration::from_millis(50));
                        Ok::<_, String>(Some("output".to_string()))
                    })
                })
            })
            .collect();
        for c in callers {
            assert_eq!(c.join().unwrap(), Ok(Some("output".to_string())));
        }
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        // A caller with another type under the same key runs its own probe.
        assert_eq!(shared("test.shared.once", || 7u8), 7);
    }

    /// Upgraded apps stayed listed: after an install the old list is dropped.
    #[test]
    fn a_forgotten_shared_result_is_probed_again() {
        assert_eq!(shared("test.shared.forget", || 1u8), 1);
        assert_eq!(shared("test.shared.forget", || 2u8), 1, "reused");
        forget("test.shared.forget");
        forget("test.shared.never-used");
        assert_eq!(shared("test.shared.forget", || 3u8), 3);
    }

    /// With chunk barriers, `t.slow` (first chunk) waits for `t.last` (third
    /// chunk), which cannot start until the first chunk is done: deadlock until
    /// the timeout. A work queue runs `t.last` on the free worker.
    #[test]
    fn a_free_worker_takes_the_next_check_without_waiting_for_the_slow_one() {
        let released = Arc::new(AtomicBool::new(false));
        let (wait, release) = (Arc::clone(&released), Arc::clone(&released));
        let checks = vec![
            check(meta("t.slow", false), move |m| {
                let until = Instant::now() + Duration::from_secs(5);
                while !wait.load(Ordering::SeqCst) && Instant::now() < until {
                    thread::sleep(Duration::from_millis(5));
                }
                Ok(vec![if wait.load(Ordering::SeqCst) { m.pass("released") } else { m.fail("never released") }])
            }),
            check(meta("t.a", false), |m| Ok(vec![m.pass("fine")])),
            check(meta("t.b", false), |m| Ok(vec![m.pass("fine")])),
            check(meta("t.c", false), |m| Ok(vec![m.pass("fine")])),
            check(meta("t.last", false), move |m| {
                release.store(true, Ordering::SeqCst);
                Ok(vec![m.pass("fine")])
            }),
        ];
        let report = run_checks_with(&checks, &ctx(), 2, Duration::from_secs(10));
        assert_eq!(report.runs[0].findings[0].summary, "released");
    }

    #[test]
    fn never_runs_more_than_the_worker_count_at_once() {
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let ids = ["t.0", "t.1", "t.2", "t.3", "t.4", "t.5", "t.6", "t.7"];
        let checks: Vec<_> = ids
            .iter()
            .map(|&id| {
                let (active, peak) = (Arc::clone(&active), Arc::clone(&peak));
                check(meta(id, false), move |m| {
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    thread::sleep(Duration::from_millis(30));
                    active.fetch_sub(1, Ordering::SeqCst);
                    Ok(vec![m.pass("fine")])
                })
            })
            .collect();
        let report = run_checks_with(&checks, &ctx(), 3, Duration::from_secs(10));
        let order: Vec<_> = report.runs.iter().map(|r| r.check_id.as_str()).collect();
        assert_eq!(order, ids, "results keep the order of the checks");
        assert!(peak.load(Ordering::SeqCst) <= 3, "peak {}", peak.load(Ordering::SeqCst));
    }

    #[test]
    fn progress_counts_up_and_names_a_running_check() {
        // Ids no other test uses: a check still in flight elsewhere would not start here.
        let checks: Vec<_> =
            ["progress.0", "progress.1", "progress.2"].iter().map(|&id| check(meta(id, false), |m| Ok(vec![m.pass("fine")]))).collect();
        let mut seen = Vec::new();
        run_checks_reporting(&checks, &ctx(), 1, Duration::from_secs(10), &mut |p| seen.push(p));
        assert_eq!(seen.first().map(|p| (p.done, p.total, p.current_check.as_deref())), Some((0, 3, Some("progress.0"))));
        assert!(seen.windows(2).all(|w| w[0].done <= w[1].done), "never counts down");
        let last = seen.last().unwrap();
        assert_eq!((last.done, last.total, last.current_check.as_deref()), (3, 3, None));
    }
}
