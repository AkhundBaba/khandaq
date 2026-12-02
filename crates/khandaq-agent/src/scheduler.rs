//! Due-time bookkeeping for per-check intervals. Pure logic, no clocks or threads,
//! so it is easy to test; the agent loop feeds it the time.
//!
//! Due times are wall-clock (`SystemTime`), not `Instant`: a monotonic clock
//! stops while the machine sleeps on Linux (and may on Windows), so a check
//! due every 6 hours would drift by the time spent suspended. A wall clock
//! that jumps back (someone sets the time) is handled too: every due time
//! moves back by the same step, so nothing waits the jump out.

use std::time::{Duration, SystemTime};

/// Intervals shorter than this are clamped up, so a misconfigured check cannot
/// turn the agent into a busy loop.
pub const MIN_INTERVAL: Duration = Duration::from_secs(60);

/// Checks due within this window of the earliest due check run in the same
/// batch. Batching keeps the number of wake-ups (and history rows) down.
pub const BATCH_SLACK: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct Schedule {
    intervals: Vec<Duration>,
    next_due: Vec<SystemTime>,
    last_ran: Vec<Option<SystemTime>>,
    /// The latest time the schedule was told, to notice the clock going back.
    seen: Option<SystemTime>,
}

/// A clock step back smaller than this is ignored (NTP slews, rounding).
const CLOCK_STEP: Duration = Duration::from_secs(60);

impl Schedule {
    /// Every check starts due at `first`: the startup scan.
    pub fn new(intervals: impl IntoIterator<Item = Duration>, first: SystemTime) -> Self {
        let intervals: Vec<Duration> = intervals.into_iter().map(|i| i.max(MIN_INTERVAL)).collect();
        let next_due = vec![first; intervals.len()];
        let last_ran = vec![None; intervals.len()];
        Self { intervals, next_due, last_ran, seen: None }
    }

    /// Indices of checks that should run at `now`, in check order.
    pub fn due(&mut self, now: SystemTime) -> Vec<usize> {
        self.clamp(now);
        if !self.next_due.iter().any(|&d| d <= now) {
            return Vec::new();
        }
        let horizon = now + BATCH_SLACK;
        (0..self.next_due.len()).filter(|&i| self.next_due[i] <= horizon).collect()
    }

    /// The clock went back: move every due time back by the same step.
    fn clamp(&mut self, now: SystemTime) {
        if let Some(seen) = self.seen
            && let Ok(back) = seen.duration_since(now)
            && back > CLOCK_STEP
        {
            for due in &mut self.next_due {
                *due = due.checked_sub(back).unwrap_or(now);
            }
        }
        self.seen = Some(self.seen.map_or(now, |s| if s.duration_since(now).is_ok_and(|b| b > CLOCK_STEP) { now } else { s.max(now) }));
    }

    /// Records that `ran` finished at `finished`; each becomes due one interval later.
    pub fn mark_ran(&mut self, ran: &[usize], finished: SystemTime) {
        for &i in ran {
            self.next_due[i] = finished + self.intervals[i];
            self.last_ran[i] = Some(finished);
        }
        self.seen = Some(self.seen.map_or(finished, |s| s.max(finished)));
    }

    /// When check `i` last finished, if it has run.
    pub fn last_ran(&self, i: usize) -> Option<SystemTime> {
        self.last_ran[i]
    }

    /// Moves the checks at `indices` to `until` (heavy checks on battery).
    pub fn postpone(&mut self, indices: &[usize], until: SystemTime) {
        for &i in indices {
            self.next_due[i] = until;
        }
    }

    /// Makes every check due at `now` (manual "scan now").
    pub fn force_all(&mut self, now: SystemTime) {
        self.next_due.fill(now);
    }

    /// Makes the checks at `indices` due at `now` (scan of a subset, rescan after an action).
    pub fn force(&mut self, indices: &[usize], now: SystemTime) {
        for &i in indices {
            self.next_due[i] = now;
        }
    }

    /// When the earliest check becomes due, or `None` if there are no checks.
    pub fn next_wakeup(&self) -> Option<SystemTime> {
        self.next_due.iter().min().copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: Duration = Duration::from_secs(60);

    fn t0() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    #[test]
    fn everything_is_due_at_startup() {
        let t0 = t0();
        let mut s = Schedule::new([MIN, 10 * MIN, 60 * MIN], t0);
        assert_eq!(s.due(t0), [0, 1, 2]);
        assert_eq!(s.next_wakeup(), Some(t0));
    }

    #[test]
    fn a_delayed_start_waits() {
        let t0 = t0();
        let mut s = Schedule::new([MIN, 60 * MIN], t0 + 7 * MIN);
        assert!(s.due(t0).is_empty());
        assert!(s.due(t0 + 6 * MIN).is_empty());
        assert_eq!(s.due(t0 + 7 * MIN), [0, 1]);
    }

    #[test]
    fn checks_follow_their_own_interval() {
        let t0 = t0();
        let mut s = Schedule::new([MIN, 10 * MIN], t0);
        s.mark_ran(&[0, 1], t0);

        assert!(s.due(t0 + Duration::from_secs(59)).is_empty());
        assert_eq!(s.next_wakeup(), Some(t0 + MIN));
        assert_eq!(s.due(t0 + MIN), [0]);

        s.mark_ran(&[0], t0 + MIN);
        assert_eq!(s.next_wakeup(), Some(t0 + 2 * MIN));
        assert_eq!(s.due(t0 + 10 * MIN), [0, 1]);
    }

    #[test]
    fn a_suspend_does_not_drift() {
        let t0 = t0();
        let mut s = Schedule::new([360 * MIN], t0);
        s.mark_ran(&[0], t0);
        // The machine slept for 8 hours: the check is overdue on waking.
        assert_eq!(s.due(t0 + 480 * MIN), [0]);
    }

    #[test]
    fn a_clock_set_back_does_not_postpone_checks_for_ever() {
        let t0 = t0();
        let mut s = Schedule::new([60 * MIN], t0);
        s.mark_ran(&[0], t0);
        // Clock set back a week: still due one interval from the new now.
        let back = t0 - Duration::from_secs(7 * 24 * 3600);
        assert!(s.due(back).is_empty());
        assert_eq!(s.next_wakeup(), Some(back + 60 * MIN));
    }

    #[test]
    fn interval_counts_from_when_the_run_finished() {
        let t0 = t0();
        let mut s = Schedule::new([MIN], t0);
        let finished = t0 + Duration::from_secs(20); // a slow check
        s.mark_ran(&[0], finished);
        assert!(s.due(t0 + MIN).is_empty());
        assert_eq!(s.due(finished + MIN), [0]);
        assert_eq!(s.last_ran(0), Some(finished));
    }

    #[test]
    fn nearly_due_checks_join_an_overdue_batch() {
        let t0 = t0();
        let mut s = Schedule::new([MIN, MIN], t0);
        s.mark_ran(&[0], t0);
        s.mark_ran(&[1], t0 + Duration::from_secs(20));
        // At t0+60 check 0 is due and check 1 is 20 s away: run both together.
        assert_eq!(s.due(t0 + MIN), [0, 1]);
        // But a check within the slack is never run on its own early.
        s.mark_ran(&[0], t0 + 10 * MIN);
        s.mark_ran(&[1], t0 + 10 * MIN);
        assert!(s.due(t0 + 11 * MIN - Duration::from_secs(10)).is_empty());
    }

    #[test]
    fn postponed_checks_wait() {
        let t0 = t0();
        let mut s = Schedule::new([MIN, MIN], t0);
        s.postpone(&[1], t0 + 30 * MIN);
        assert_eq!(s.due(t0), [0]);
    }

    #[test]
    fn tiny_intervals_are_clamped() {
        let t0 = t0();
        let mut s = Schedule::new([Duration::ZERO], t0);
        s.mark_ran(&[0], t0);
        assert!(s.due(t0 + Duration::from_secs(1)).is_empty());
        assert_eq!(s.next_wakeup(), Some(t0 + MIN_INTERVAL));
    }

    #[test]
    fn force_all_makes_everything_due() {
        let t0 = t0();
        let mut s = Schedule::new([MIN, 60 * MIN], t0);
        s.mark_ran(&[0, 1], t0);
        let later = t0 + Duration::from_secs(5);
        assert!(s.due(later).is_empty());
        s.force_all(later);
        assert_eq!(s.due(later), [0, 1]);
    }

    #[test]
    fn force_makes_only_those_due() {
        let t0 = t0();
        let mut s = Schedule::new([MIN, 60 * MIN, 60 * MIN], t0);
        s.mark_ran(&[0, 1, 2], t0);
        let later = t0 + Duration::from_secs(5);
        s.force(&[2], later);
        assert_eq!(s.due(later), [2]);
    }

    #[test]
    fn no_checks_means_no_wakeup() {
        let mut s = Schedule::new([], t0());
        assert_eq!(s.next_wakeup(), None);
        assert!(s.due(t0()).is_empty());
    }
}
