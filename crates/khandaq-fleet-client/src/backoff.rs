use std::time::{Duration, Instant};

/// Exponential backoff with jitter for failed uploads: 30 s, 1 min, 2 min …
/// capped at 30 min, each delay shortened by up to a quarter at random so a
/// fleet coming back after a server outage does not retry in lockstep.
#[derive(Debug, Clone)]
pub struct Backoff {
    base: Duration,
    cap: Duration,
    failures: u32,
    next_attempt: Option<Instant>,
}

impl Default for Backoff {
    fn default() -> Self {
        Self::new(Duration::from_secs(30), Duration::from_secs(30 * 60))
    }
}

impl Backoff {
    pub fn new(base: Duration, cap: Duration) -> Self {
        Self { base, cap, failures: 0, next_attempt: None }
    }

    /// True when a new attempt may be made at `now`.
    pub fn ready(&self, now: Instant) -> bool {
        self.next_attempt.is_none_or(|t| now >= t)
    }

    pub fn failures(&self) -> u32 {
        self.failures
    }

    /// Delay before the next attempt after `failures` consecutive failures, without jitter.
    pub fn delay_for(&self, failures: u32) -> Duration {
        let factor = 1u32.checked_shl(failures.saturating_sub(1)).unwrap_or(u32::MAX);
        self.base.saturating_mul(factor).min(self.cap)
    }

    pub fn record_failure(&mut self, now: Instant) -> Duration {
        self.failures = self.failures.saturating_add(1);
        let full = self.delay_for(self.failures);
        let delay = full.saturating_sub(full.mul_f64(jitter_fraction() * 0.25));
        self.next_attempt = Some(now + delay);
        delay
    }

    pub fn record_success(&mut self) {
        self.failures = 0;
        self.next_attempt = None;
    }
}

fn jitter_fraction() -> f64 {
    let mut b = [0u8; 2];
    if getrandom::fill(&mut b).is_err() {
        return 0.0;
    }
    f64::from(u16::from_le_bytes(b)) / f64::from(u16::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doubles_up_to_cap() {
        let b = Backoff::new(Duration::from_secs(30), Duration::from_secs(600));
        let d: Vec<u64> = (1..=7).map(|n| b.delay_for(n).as_secs()).collect();
        assert_eq!(d, [30, 60, 120, 240, 480, 600, 600]);
        assert_eq!(b.delay_for(200), Duration::from_secs(600));
    }

    #[test]
    fn waits_after_failure_and_resets() {
        let mut b = Backoff::new(Duration::from_secs(30), Duration::from_secs(600));
        let now = Instant::now();
        assert!(b.ready(now));
        let delay = b.record_failure(now);
        assert!(delay >= Duration::from_secs(22) && delay <= Duration::from_secs(30), "{delay:?}");
        assert!(!b.ready(now));
        assert!(b.ready(now + Duration::from_secs(31)));
        b.record_success();
        assert!(b.ready(now));
        assert_eq!(b.failures(), 0);
    }
}
