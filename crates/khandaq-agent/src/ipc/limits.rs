//! Rate limits for the requests any interactive user may send (review
//! 2026-11-11): a standard user can ask for scans, plans, update checks and
//! report their own apps, but not so often that the agent spends its time,
//! disk or network on one person's loop.
//!
//! Each limit is per account and per request kind, over a sliding window
//! ([`limit_for`]). Administrators (and a same-account client of an
//! unelevated agent, see `acl::may_change`) are not limited, except
//! `report_fullscreen`, which is about the person's session and is limited
//! for everyone.
//!
//! A refused request gets an error naming the wait, a warning in the log, a
//! `tamper.access_refused` SIEM event and an `ipc.refused` entry in the
//! signed audit log. Refusals are audited once per account, request and
//! window, so a client stuck in a loop cannot grow the audit log either.
//!
//! `report_fullscreen` is different: the tray reports every 30 s while a
//! game runs, so the extra reports are expected. They are answered
//! `{"noted": false}` and not audited; one report counts per
//! [`FULLSCREEN_EVERY`], and `khandaq_av::schedule` believes one for a little
//! longer than that. On Windows a report is honoured only from an account
//! that has an active, unlocked desktop session (`session.rs`); other
//! platforms never send it and it is refused there.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use khandaq_core::ipc::Request;

use crate::acl::Peer;

/// Audit log kind for a refused request.
pub const AUDIT_KIND: &str = "ipc.refused";

/// One counted fullscreen report per account per this long.
pub const FULLSCREEN_EVERY: Duration = Duration::from_secs(5 * 60);

/// At most `max` requests per `window`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    pub max: usize,
    pub window: Duration,
}

const fn per(max: usize, minutes: u64) -> Limit {
    Limit { max, window: Duration::from_secs(minutes * 60) }
}

/// The limited requests: their name in refusals, and their limit.
pub fn limit_for(req: &Request) -> Option<(&'static str, Limit)> {
    Some(match req {
        // A full scan takes minutes; a few requests cover every real use.
        Request::ScanNow { .. } => ("scan_now", per(6, 10)),
        // The app plans before showing a fix, so plans come more often.
        Request::PlanAction { .. } => ("plan_action", per(30, 10)),
        Request::StartPlan { .. } => ("start_plan", per(10, 10)),
        // Each one asks the update server.
        Request::CheckForUpdates => ("check_for_updates", per(6, 60)),
        // The helper reports every 6 h and after each run.
        Request::ReportUserUpdates { .. } => ("report_user_updates", per(12, 60)),
        // `updates::record_user_run` has its own, tighter limit (12 per hour);
        // this one only makes its refusals audited like the others.
        Request::RecordUserRun { .. } => ("record_user_run", per(20, 60)),
        Request::ReportFullscreen => ("report_fullscreen", Limit { max: 1, window: FULLSCREEN_EVERY }),
        // The tray reports once a minute.
        Request::TrayAlive { .. } => ("tray_alive", per(4, 1)),
        _ => return None,
    })
}

/// The legacy bare `scan-now` line counts as `scan_now`.
pub fn legacy_scan_now() -> (&'static str, Limit) {
    ("scan_now", per(6, 10))
}

/// Whether `peer` is limited at all for this request.
pub fn applies(name: &str, peer: &Peer, agent_elevated: bool) -> bool {
    name == "report_fullscreen" || !crate::acl::may_change(peer, agent_elevated)
}

/// The bucket a peer's requests count in: the account's id, else its name.
pub fn who(peer: &Peer) -> String {
    peer.id.clone().or_else(|| peer.account.clone()).unwrap_or_else(|| "unknown".into())
}

#[derive(Default)]
struct Bucket {
    times: Vec<Instant>,
    /// When a refusal from this bucket was last audited.
    audited: Option<Instant>,
}

/// What [`Limiter::take`] decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taken {
    Allowed,
    /// Over the limit: try again after this long; `audit` is true for the
    /// first refusal of the window.
    Refused {
        retry_after: Duration,
        audit: bool,
    },
}

/// Sliding-window counters per (account, request).
#[derive(Default)]
pub struct Limiter {
    buckets: HashMap<(String, &'static str), Bucket>,
}

/// Distinct (account, request) pairs kept; more are dropped oldest first.
const MAX_BUCKETS: usize = 4096;

impl Limiter {
    pub fn take(&mut self, who: &str, name: &'static str, limit: Limit, now: Instant) -> Taken {
        if self.buckets.len() >= MAX_BUCKETS {
            self.buckets.retain(|_, b| b.times.last().is_some_and(|t| now.saturating_duration_since(*t) < Duration::from_secs(3600)));
        }
        let b = self.buckets.entry((who.to_owned(), name)).or_default();
        b.times.retain(|t| now.saturating_duration_since(*t) < limit.window);
        if b.times.len() < limit.max {
            b.times.push(now);
            return Taken::Allowed;
        }
        let oldest = b.times.first().copied().unwrap_or(now);
        let retry_after = limit.window.saturating_sub(now.saturating_duration_since(oldest));
        let audit = b.audited.is_none_or(|t| now.saturating_duration_since(t) >= limit.window);
        if audit {
            b.audited = Some(now);
        }
        Taken::Refused { retry_after, audit }
    }
}

/// The client's error for a refused request.
pub fn refusal(retry_after: Duration) -> String {
    format!("too many requests from this account; try again in {} s", retry_after.as_secs().max(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_holds_max_requests_per_account_and_request() {
        let mut l = Limiter::default();
        let t0 = Instant::now();
        let lim = per(3, 10);
        for _ in 0..3 {
            assert_eq!(l.take("alice", "scan_now", lim, t0), Taken::Allowed);
        }
        let Taken::Refused { retry_after, audit } = l.take("alice", "scan_now", lim, t0 + Duration::from_secs(60)) else {
            panic!("fourth request allowed")
        };
        assert!(audit, "the first refusal is audited");
        assert_eq!(retry_after, Duration::from_secs(9 * 60));
        assert_eq!(
            l.take("alice", "scan_now", lim, t0 + Duration::from_secs(61)),
            Taken::Refused { retry_after: Duration::from_secs(9 * 60 - 1), audit: false }
        );
        // Other accounts and other requests have their own budget.
        assert_eq!(l.take("bob", "scan_now", lim, t0), Taken::Allowed);
        assert_eq!(l.take("alice", "plan_action", lim, t0), Taken::Allowed);
        // The window moves on.
        assert_eq!(l.take("alice", "scan_now", lim, t0 + lim.window), Taken::Allowed);
    }

    #[test]
    fn every_user_request_from_the_review_is_limited() {
        use khandaq_core::ipc::Request as R;
        let outcome = khandaq_core::ActionOutcome {
            action_id: "x".into(),
            status: khandaq_core::OutcomeStatus::Succeeded,
            started_at: khandaq_time::UtcTimestamp::now(),
            finished_at: khandaq_time::UtcTimestamp::now(),
            items: vec![],
            reboot_required: false,
            approved_by: String::new(),
        };
        let limited = [
            R::ReportFullscreen,
            R::ScanNow { only: None },
            R::PlanAction { action_id: "a".into(), args: Default::default() },
            R::StartPlan { action_id: "a".into(), args: Default::default() },
            R::CheckForUpdates,
            R::ReportUserUpdates { items: vec![], error: None },
            R::RecordUserRun { outcome },
            R::TrayAlive { muted: true },
        ];
        for r in &limited {
            assert!(limit_for(r).is_some(), "{r:?}");
        }
        assert!(limit_for(&R::Status).is_none());
        assert_eq!(limit_for(&R::ReportFullscreen).unwrap().1, Limit { max: 1, window: FULLSCREEN_EVERY });
    }

    #[test]
    fn administrators_are_not_limited_except_for_fullscreen() {
        let admin = Peer { account: Some("PC\\amr".into()), admin: true, ..Peer::default() };
        let user = Peer { account: Some("PC\\guest".into()), ..Peer::default() };
        assert!(!applies("scan_now", &admin, true));
        assert!(applies("scan_now", &user, true));
        assert!(applies("report_fullscreen", &admin, true));
        assert_eq!(who(&Peer { id: Some("S-1-5-21-1".into()), ..user.clone() }), "S-1-5-21-1");
        assert_eq!(who(&user), "PC\\guest");
    }
}
