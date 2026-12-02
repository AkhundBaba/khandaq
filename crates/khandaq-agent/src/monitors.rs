//! Hosting monitors: one supervised thread each, events fanned out.
//!
//! Each monitor runs on its own thread with a [`StopToken`]. If `run` returns
//! (an error, a clean return without a stop, or a panic) it is restarted after
//! an exponential backoff, 2 s doubling up to 5 minutes; a run that stayed up
//! for 5 minutes resets the backoff. Monitors that need administrator rights
//! are skipped when the agent is not elevated.
//!
//! Events pass a per-monitor token bucket ([`RateLimiter`]), so one noisy
//! monitor cannot crowd out the others, then a bounded queue to one
//! processor thread that:
//! - stores them in the `events` table (30 days / 10,000 rows),
//! - adds problems (Fail/Warn) to the status's `new_problems`,
//! - sends Fail events to the webhook, if one is configured.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use khandaq_core::{EventSink, Finding, Monitor, Status, StopToken};
use khandaq_time::UtcTimestamp;

use crate::agent::Shared;
use crate::webhook::{self, Webhook};

const BACKOFF_BASE: Duration = Duration::from_secs(2);
pub const BACKOFF_MAX: Duration = Duration::from_secs(5 * 60);
/// A run that lasted this long counts as healthy and resets the backoff.
const HEALTHY_RUN: Duration = Duration::from_secs(5 * 60);
/// Events a monitor may burst, and how fast its allowance refills.
const RATE_BURST: f64 = 20.0;
const RATE_PER_SEC: f64 = 1.0 / 3.0;
/// Events waiting for the processor; beyond this they are dropped.
const QUEUE: usize = 1024;
/// Prune the events table every this many events.
const PRUNE_EVERY: u32 = 200;

/// Delay before restart number `failures` (1-based): 2 s, 4 s, 8 s ... 5 min.
pub fn backoff(failures: u32) -> Duration {
    let exp = failures.saturating_sub(1).min(16);
    BACKOFF_BASE.saturating_mul(1 << exp).min(BACKOFF_MAX)
}

/// Token bucket: `burst` events at once, refilled at `per_sec`.
#[derive(Debug)]
pub struct RateLimiter {
    burst: f64,
    per_sec: f64,
    tokens: f64,
    last: Instant,
    /// Events dropped since the last one that passed.
    pub suppressed: u64,
}

impl RateLimiter {
    pub fn new(burst: f64, per_sec: f64, now: Instant) -> Self {
        Self { burst, per_sec, tokens: burst, last: now, suppressed: 0 }
    }

    pub fn allow(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.per_sec).min(self.burst);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            self.suppressed += 1;
            false
        }
    }
}

/// What a monitor's `EventSink` does: rate-limit, then queue.
struct Sink {
    monitor_id: &'static str,
    limiter: Mutex<RateLimiter>,
    queue: SyncSender<Finding>,
}

impl EventSink for Sink {
    fn emit(&self, event: Finding) {
        {
            let mut limiter = self.limiter.lock().unwrap_or_else(|e| e.into_inner());
            if !limiter.allow(Instant::now()) {
                if limiter.suppressed == 1 || limiter.suppressed.is_multiple_of(100) {
                    tracing::warn!(
                        monitor = self.monitor_id,
                        suppressed = limiter.suppressed,
                        "monitor is over its event rate; dropping events"
                    );
                }
                return;
            }
            if limiter.suppressed > 0 {
                tracing::info!(monitor = self.monitor_id, dropped = limiter.suppressed, "monitor back under its event rate");
                limiter.suppressed = 0;
            }
        }
        match self.queue.try_send(event) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => tracing::warn!(monitor = self.monitor_id, "event queue full; event dropped"),
            Err(TrySendError::Disconnected(_)) => {}
        }
    }
}

/// Running monitors and the event processor.
pub struct MonitorHost {
    stop: StopToken,
    supervisors: Vec<JoinHandle<()>>,
    processor: Option<JoinHandle<()>>,
}

impl MonitorHost {
    pub fn start(shared: &Arc<Shared>, monitors: Vec<Box<dyn Monitor>>, webhook: Option<Webhook>) -> Self {
        let stop = StopToken::new();
        let (tx, rx) = std::sync::mpsc::sync_channel(QUEUE);
        let mut supervisors = Vec::new();
        for monitor in monitors {
            let meta = monitor.meta();
            if meta.requires_admin && !shared.ctx.is_elevated {
                tracing::warn!(monitor = meta.id, "monitor needs administrator rights; not started");
                continue;
            }
            let sink = Sink {
                monitor_id: meta.id,
                limiter: Mutex::new(RateLimiter::new(RATE_BURST, RATE_PER_SEC, Instant::now())),
                queue: tx.clone(),
            };
            let (shared, stop) = (shared.clone(), stop.clone());
            match std::thread::Builder::new()
                .name(format!("monitor {}", meta.id))
                .spawn(move || supervise(&shared, monitor.as_ref(), &sink, &stop))
            {
                Ok(h) => supervisors.push(h),
                Err(e) => tracing::error!(error = %e, "could not start a monitor thread"),
            }
        }
        drop(tx);
        let shared = shared.clone();
        let processor = std::thread::Builder::new()
            .name("monitor events".into())
            .spawn(move || process_events(&shared, rx, webhook))
            .map_err(|e| tracing::error!(error = %e, "could not start the event processor"))
            .ok();
        tracing::info!(monitors = supervisors.len(), "monitors started");
        Self { stop, supervisors, processor }
    }

    /// Signals every monitor and waits up to `timeout` for them and the processor.
    pub fn stop(self, timeout: Duration) {
        self.stop.stop();
        let deadline = Instant::now() + timeout;
        for h in self.supervisors.into_iter().chain(self.processor) {
            while !h.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            if h.is_finished() {
                let _ = h.join();
            } else {
                tracing::warn!(thread = h.thread().name().unwrap_or("?"), "monitor did not stop in time");
            }
        }
    }
}

fn supervise(shared: &Shared, monitor: &dyn Monitor, sink: &dyn EventSink, stop: &StopToken) {
    let id = monitor.meta().id;
    let mut failures = 0u32;
    while !stop.is_stopped() {
        shared.set_monitor_running(id, true);
        let started = Instant::now();
        let result = catch_unwind(AssertUnwindSafe(|| monitor.run(&shared.ctx, sink, stop)));
        shared.set_monitor_running(id, false);
        if stop.is_stopped() {
            break;
        }
        match result {
            Ok(Ok(())) => tracing::warn!(monitor = id, "monitor returned without being stopped"),
            Ok(Err(e)) => tracing::warn!(monitor = id, error = %e, "monitor failed"),
            Err(_) => tracing::error!(monitor = id, "monitor panicked"),
        }
        failures = if started.elapsed() >= HEALTHY_RUN { 1 } else { failures + 1 };
        let delay = backoff(failures);
        tracing::info!(monitor = id, restart_in_s = delay.as_secs(), failures, "restarting monitor");
        if stop.wait(delay) {
            break;
        }
    }
    tracing::debug!(monitor = id, "monitor stopped");
}

fn process_events(shared: &Shared, rx: Receiver<Finding>, webhook: Option<Webhook>) {
    let host = webhook::host_name();
    let mut since_prune = 0u32;
    let r = shared.retention();
    let _ = shared.with_store(|s| s.prune_events(UtcTimestamp::now(), r.event_days.into(), r.event_rows.into()));
    for event in rx {
        if let Err(e) = shared.with_store(|s| s.insert_event(&event)) {
            tracing::error!(error = %e, "could not store a monitor event");
        }
        since_prune += 1;
        if since_prune >= PRUNE_EVERY {
            since_prune = 0;
            let r = shared.retention();
            if let Err(e) = shared.with_store(|s| s.prune_events(UtcTimestamp::now(), r.event_days.into(), r.event_rows.into())) {
                tracing::warn!(error = %e, "could not prune events");
            }
        }
        if event.is_problem() {
            tracing::warn!(monitor = %event.check_id, severity = ?event.severity, status = ?event.status, "monitor event: {}", event.summary);
            shared.add_event_problem(event.clone());
        } else {
            tracing::info!(monitor = %event.check_id, "monitor event: {}", event.summary);
        }
        if let Some(e) = crate::siem::monitor_event(&event) {
            crate::siem::emit(e);
        }
        if event.status == Status::Fail
            && let Some(hook) = &webhook
        {
            hook.send_in_background(webhook::build_event(&event, &shared.ctx.platform, &host));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_up_to_five_minutes() {
        let secs: Vec<u64> = (1..=10).map(|n| backoff(n).as_secs()).collect();
        assert_eq!(secs, [2, 4, 8, 16, 32, 64, 128, 256, 300, 300]);
        assert_eq!(backoff(0), BACKOFF_BASE);
        assert_eq!(backoff(u32::MAX), BACKOFF_MAX);
    }

    #[test]
    fn rate_limiter_allows_a_burst_then_the_refill_rate() {
        let t0 = Instant::now();
        let mut r = RateLimiter::new(3.0, 1.0, t0);
        assert!((0..3).all(|_| r.allow(t0)));
        assert!(!r.allow(t0));
        assert!(!r.allow(t0 + Duration::from_millis(500)));
        assert_eq!(r.suppressed, 2);
        assert!(r.allow(t0 + Duration::from_millis(1500)));
        assert!(!r.allow(t0 + Duration::from_millis(1600)));
        // A long quiet spell refills only up to the burst.
        let later = t0 + Duration::from_secs(60);
        assert!((0..3).all(|_| r.allow(later)));
        assert!(!r.allow(later));
    }

    #[test]
    fn a_noisy_sink_is_limited_without_touching_another() {
        let (tx, rx) = std::sync::mpsc::sync_channel(100);
        let sink = |id| Sink { monitor_id: id, limiter: Mutex::new(RateLimiter::new(5.0, 0.0, Instant::now())), queue: tx.clone() };
        let (noisy, quiet) = (sink("noisy"), sink("quiet"));
        let ev = |id: &str| Finding::new(id, khandaq_core::Domain::Software, khandaq_core::Severity::Low, Status::Warn, "x");
        for _ in 0..50 {
            noisy.emit(ev("noisy"));
        }
        quiet.emit(ev("quiet"));
        drop((noisy, quiet, tx));
        let got: Vec<String> = rx.iter().map(|f| f.check_id).collect();
        assert_eq!(got.iter().filter(|id| *id == "noisy").count(), 5);
        assert_eq!(got.last().map(String::as_str), Some("quiet"));
    }
}
