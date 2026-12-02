//! `os.update.refresh`: keeps the Windows Update metadata fresh in the
//! background, so the `os.update.pending` check can search offline (seconds)
//! instead of making every scan wait on Windows Update or WSUS (minutes).
//!
//! It is a monitor, so only the agent runs it: never the CLI or a one-off
//! `--once` scan. It skips metered connections, reports a failed refresh as a
//! warning event (and retries at the next interval), and records when it last
//! succeeded so `os.update.pending` can tell how old the offline list is.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use khandaq_core::{CheckContext, CheckError, Domain, EventSink, Monitor, MonitorMeta, Severity, Status, StopToken, Targets};
use khandaq_time::UtcTimestamp;

use crate::wua::UpdateAgent;

/// At most one online search this often.
pub const REFRESH_EVERY: Duration = Duration::from_secs(6 * 60 * 60);
/// On a metered connection, look again this much sooner than a full interval.
const METERED_RETRY: Duration = Duration::from_secs(60 * 60);
/// Wait after the agent starts, so the refresh does not compete with the
/// startup scan.
const FIRST_REFRESH_AFTER: Duration = Duration::from_secs(2 * 60);

/// When this process last refreshed the Windows Update list online.
static LAST_SUCCESS: Mutex<Option<UtcTimestamp>> = Mutex::new(None);

/// When the agent's background refresh last succeeded, if it has in this process.
pub fn last_success() -> Option<UtcTimestamp> {
    *LAST_SUCCESS.lock().unwrap_or_else(|e| e.into_inner())
}

pub struct WuaRefresh {
    meta: MonitorMeta,
}

impl WuaRefresh {
    pub fn new() -> Self {
        Self {
            meta: MonitorMeta {
                id: "os.update.refresh",
                title: "Windows Update metadata refresh",
                domain: Domain::Os,
                targets: Targets::WINDOWS,
                description: "Asks Windows Update for new updates every 6 hours in the background, so scans \
                              can read the pending list from disk. Skips metered connections. Never downloads \
                              or installs.",
                requires_admin: false,
            },
        }
    }
}

impl Default for WuaRefresh {
    fn default() -> Self {
        Self::new()
    }
}

impl Monitor for WuaRefresh {
    fn meta(&self) -> &MonitorMeta {
        &self.meta
    }

    fn run(&self, _: &CheckContext, sink: &dyn EventSink, stop: &StopToken) -> Result<(), CheckError> {
        let agent = crate::wua_agent();
        let timing = Timing { first: FIRST_REFRESH_AFTER, every: REFRESH_EVERY, metered_retry: METERED_RETRY };
        refresh_loop(&self.meta, agent.as_ref(), sink, &StopClock(stop), timing, &LAST_SUCCESS);
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Timing {
    first: Duration,
    every: Duration,
    metered_retry: Duration,
}

/// The loop's sense of time: how it waits for the next refresh and what time
/// it records. Injected so tests drive the loop tick by tick, without sleeps.
trait Clock {
    /// Waits `d`; true when the loop should stop instead.
    fn wait(&self, d: Duration) -> bool;
    fn now(&self) -> UtcTimestamp;
}

/// The real clock: waits on the monitor's stop token.
struct StopClock<'a>(&'a StopToken);

impl Clock for StopClock<'_> {
    fn wait(&self, d: Duration) -> bool {
        self.0.wait(d)
    }
    fn now(&self) -> UtcTimestamp {
        UtcTimestamp::now()
    }
}

/// Refreshes after `first`, then every `every`, until the clock says stop,
/// recording each success in `last`.
fn refresh_loop(
    meta: &MonitorMeta,
    agent: &dyn UpdateAgent,
    sink: &dyn EventSink,
    clock: &dyn Clock,
    timing: Timing,
    last: &Mutex<Option<UtcTimestamp>>,
) {
    let mut wait = timing.first;
    while !clock.wait(wait) {
        wait = timing.every;
        match agent.metered() {
            Ok(true) => {
                tracing::info!("metered connection; not refreshing Windows Update metadata now");
                wait = timing.metered_retry;
                continue;
            }
            Ok(false) => {}
            // Not knowing the cost is no reason to leave the list stale.
            Err(e) => tracing::debug!(error = %e, "could not read the connection cost; refreshing anyway"),
        }
        let started = Instant::now();
        match agent.refresh_online() {
            Ok(found) => {
                *last.lock().unwrap_or_else(|e| e.into_inner()) = Some(clock.now());
                tracing::info!(found, took_ms = started.elapsed().as_millis() as u64, "refreshed Windows Update metadata");
            }
            Err(e) => {
                tracing::warn!(error = %e, "could not refresh Windows Update metadata; scans use the cached list");
                let since = last.lock().unwrap_or_else(|e| e.into_inner()).map(|t| t.to_rfc3339());
                sink.emit(
                    meta.event(
                        Severity::Medium,
                        Status::Warn,
                        format!("Could not refresh the Windows Update list: {e}. Scans keep using the older list."),
                    )
                    .key("sum.os.update.refresh.failed", &[("error", &e.to_string())])
                    .evidence("last_refresh", since.unwrap_or_else(|| "never (since the agent started)".into()))
                    .remediation("Check the internet connection, or open Settings > Windows Update and select Check for updates."),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use khandaq_core::Finding;

    use super::*;
    use crate::wua::{BatchEvent, WuInstallResult, WuUpdate};

    #[derive(Default)]
    struct Counting {
        refreshes: AtomicUsize,
        metered: AtomicBool,
        succeed: AtomicBool,
    }

    impl UpdateAgent for Counting {
        fn search(&self) -> Result<Vec<WuUpdate>, String> {
            Ok(Vec::new())
        }
        fn install_batch(&self, _: &[String], _: &dyn Fn(BatchEvent), _: &dyn Fn() -> bool) -> Result<Vec<WuInstallResult>, String> {
            Err("not in tests".into())
        }
        fn refresh_online(&self) -> Result<usize, String> {
            self.refreshes.fetch_add(1, Ordering::SeqCst);
            if self.succeed.load(Ordering::SeqCst) { Ok(3) } else { Err("offline in tests".into()) }
        }
        fn metered(&self) -> Result<bool, String> {
            Ok(self.metered.load(Ordering::SeqCst))
        }
    }

    #[derive(Default)]
    struct Events(Mutex<Vec<Finding>>);

    impl EventSink for Events {
        fn emit(&self, event: Finding) {
            self.0.lock().unwrap().push(event);
        }
    }

    fn timing() -> Timing {
        Timing { first: Duration::from_secs(120), every: Duration::from_secs(6 * 3600), metered_retry: Duration::from_secs(3600) }
    }

    /// A clock that lets the loop wait `ticks` times, records every wait, and
    /// then says stop. Its `now` is fixed.
    struct Ticks {
        left: AtomicUsize,
        waits: Mutex<Vec<Duration>>,
        now: UtcTimestamp,
    }

    impl Ticks {
        fn new(ticks: usize) -> Self {
            Self {
                left: AtomicUsize::new(ticks),
                waits: Mutex::new(Vec::new()),
                now: UtcTimestamp::from_timestamp(1_800_000_000, 0).unwrap(),
            }
        }
    }

    impl Clock for Ticks {
        fn wait(&self, d: Duration) -> bool {
            self.waits.lock().unwrap().push(d);
            let left = self.left.load(Ordering::SeqCst);
            self.left.store(left.saturating_sub(1), Ordering::SeqCst);
            left == 0
        }
        fn now(&self) -> UtcTimestamp {
            self.now
        }
    }

    /// Runs the loop for `ticks` waits and returns what it emitted and recorded.
    fn run_for(agent: &Counting, clock: &Ticks) -> (Vec<Finding>, Option<UtcTimestamp>) {
        let events = Events::default();
        let last = Mutex::new(None);
        refresh_loop(&WuaRefresh::new().meta, agent, &events, clock, timing(), &last);
        let found = std::mem::take(&mut *events.0.lock().unwrap());
        let at = *last.lock().unwrap();
        (found, at)
    }

    #[test]
    fn refreshes_on_its_interval_until_stopped_and_survives_failures() {
        let agent = Counting::default();
        let clock = Ticks::new(3);
        let (events, last) = run_for(&agent, &clock);
        assert_eq!(agent.refreshes.load(Ordering::SeqCst), 3);
        // The first wait lets the startup scan finish; the rest are the interval.
        let t = timing();
        assert_eq!(*clock.waits.lock().unwrap(), vec![t.first, t.every, t.every, t.every]);
        assert_eq!(last, None);
        // Each failure is a finding, not only a log line.
        assert_eq!(events.len(), 3);
        assert_eq!((events[0].status, events[0].check_id.as_str()), (Status::Warn, "os.update.refresh"));
        assert!(events[0].summary.starts_with("Could not refresh the Windows Update list: offline in tests"));
    }

    #[test]
    fn a_success_is_recorded_for_the_pending_check() {
        let agent = Counting::default();
        agent.succeed.store(true, Ordering::SeqCst);
        let clock = Ticks::new(1);
        let (events, last) = run_for(&agent, &clock);
        assert!(events.is_empty());
        assert_eq!(last, Some(clock.now));
    }

    #[test]
    fn skips_metered_connections() {
        let agent = Counting::default();
        agent.metered.store(true, Ordering::SeqCst);
        let clock = Ticks::new(3);
        let (events, _) = run_for(&agent, &clock);
        assert_eq!(agent.refreshes.load(Ordering::SeqCst), 0, "went online on a metered connection");
        assert!(events.is_empty());
        // A metered connection is looked at again sooner than a full interval.
        let t = timing();
        assert_eq!(*clock.waits.lock().unwrap(), vec![t.first, t.metered_retry, t.metered_retry, t.metered_retry]);
    }

    #[test]
    fn stopped_before_the_first_refresh_never_goes_online() {
        let agent = Counting::default();
        let (events, _) = run_for(&agent, &Ticks::new(0));
        assert_eq!(agent.refreshes.load(Ordering::SeqCst), 0);
        assert!(events.is_empty());
    }

    #[test]
    fn the_real_clock_stops_on_the_token() {
        let stop = StopToken::new();
        stop.stop();
        assert!(StopClock(&stop).wait(Duration::from_secs(60)));
    }

    #[test]
    fn is_an_agent_only_windows_monitor() {
        let m = WuaRefresh::new();
        assert_eq!(m.meta().id, "os.update.refresh");
        assert_eq!(m.meta().targets, Targets::WINDOWS);
    }
}
