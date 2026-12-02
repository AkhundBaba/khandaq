//! Monitors: long-running watchers that react to events as they happen.
//!
//! Checks answer "what is the state now?" on a schedule. Monitors answer
//! "what just happened?": a file was written to Downloads and matched a
//! malware rule, a camera turned on, a USB drive was plugged in, a remote
//! access tool started. The agent runs each monitor on its own thread and
//! passes it an [`EventSink`]; every event is a [`Finding`] so it flows
//! through the same history, scoring and notification paths.
//!
//! Monitors observe only. Responding (e.g. quarantining a file) is an
//! [`crate::Action`], triggered by the user or by a policy they set.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::check::{CheckContext, CheckError};
use crate::finding::{Domain, Finding, Severity, Status};
use crate::platform::Targets;

#[derive(Debug, Clone)]
pub struct MonitorMeta {
    /// Stable dotted id, e.g. `av.realtime.files`, `hw.privacy.camera`.
    pub id: &'static str,
    pub title: &'static str,
    pub domain: Domain,
    pub targets: Targets,
    pub description: &'static str,
    pub requires_admin: bool,
}

impl MonitorMeta {
    /// An event attributed to this monitor.
    pub fn event(&self, severity: Severity, status: Status, summary: impl Into<String>) -> Finding {
        Finding::new(self.id, self.domain, severity, status, summary)
    }
}

/// Receives events from a monitor. Implementations must be cheap and non-blocking.
pub trait EventSink: Send + Sync {
    fn emit(&self, event: Finding);
}

/// Cooperative shutdown signal shared between the agent and a monitor.
#[derive(Debug, Clone, Default)]
pub struct StopToken(Arc<AtomicBool>);

impl StopToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn stop(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_stopped(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// Sleeps up to `timeout`, waking early when stopped. Returns `true` if stopped.
    pub fn wait(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.is_stopped() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50).min(deadline - Instant::now()));
        }
        self.is_stopped()
    }

    /// Blocks until stopped. For a monitor with nothing to watch on this
    /// machine: it must not return early, because the agent's supervisor
    /// counts a return as a failure and restarts it with a warning.
    pub fn wait_until_stopped(&self) {
        while !self.wait(Duration::from_secs(3600)) {}
    }
}

/// A long-running watcher. `run` blocks until `stop` is signalled or it fails.
pub trait Monitor: Send + Sync {
    fn meta(&self) -> &MonitorMeta;
    fn run(&self, ctx: &CheckContext, sink: &dyn EventSink, stop: &StopToken) -> Result<(), CheckError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stop_token_wakes_waiters() {
        let t = StopToken::new();
        assert!(!t.wait(Duration::from_millis(10)));
        let t2 = t.clone();
        let h = std::thread::spawn(move || t2.wait(Duration::from_secs(5)));
        t.stop();
        assert!(h.join().unwrap());
    }
}
