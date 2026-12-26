//! The expert layer: prioritisation, framework coverage, machine role,
//! hardening profiles, drift and incident triage, on top of the checks'
//! findings. Design and weights: `docs/expert-layer.md`.
//!
//! Everything here is pure or read-only. The only part that changes the
//! machine is the agent's profile actions, which go through the ordinary
//! action plan/approve/apply path.

use std::collections::BTreeMap;

use khandaq_time::UtcTimestamp;
use serde::Serialize;

use crate::finding::Finding;
use crate::frameworks::{self, Mapping};
use crate::ipc::Acceptance;
use crate::platform::OsFamily;
use crate::runner::Report;

pub mod coverage;
pub mod drift;
pub mod priority;
pub mod profiles;
pub mod role;
pub mod triage;

/// The answer to `Request::Insights`.
#[derive(Debug, Clone, Serialize)]
pub struct Insights {
    pub role: role::RoleInfo,
    /// Problems in fix-first order.
    pub priorities: Vec<priority::Priority>,
    /// Framework references of every check in the report, by check id.
    pub frameworks: BTreeMap<String, &'static Mapping>,
    pub essential_eight: Vec<coverage::StrategyCoverage>,
    /// CIS Controls v8 IG1, NIST CSF 2.0, ISO/IEC 27001:2022 Annex A and
    /// Cyber Essentials, control by control (see `crate::controls`).
    pub controls: Vec<crate::controls::FrameworkCoverage>,
    pub profiles: Vec<profiles::ProfileSummary>,
    /// Profile runs, newest first, for review and rollback.
    pub profile_runs: Vec<profiles::ProfileRun>,
    /// Recent drift events, newest first.
    pub drift: Vec<Finding>,
    pub triage: triage::Triage,
}

/// What [`insights`] is built from.
pub struct Inputs<'a> {
    pub report: Option<&'a Report>,
    pub acceptances: &'a [Acceptance],
    pub role: role::RoleInfo,
    pub family: OsFamily,
    /// Whether the agent hosts an action id.
    pub has_action: &'a dyn Fn(&str) -> bool,
    /// Recent monitor and drift events, any order.
    pub events: &'a [Finding],
    pub profile_runs: Vec<profiles::ProfileRun>,
    pub now: UtcTimestamp,
}

pub fn insights(i: Inputs<'_>) -> Insights {
    let findings = i.report.into_iter().flat_map(|r| r.findings());
    let priorities = priority::rank(findings, i.acceptances, i.role.role, i.has_action);
    let frameworks = i
        .report
        .into_iter()
        .flat_map(|r| r.runs.iter())
        .filter_map(|run| frameworks::mapping(&run.check_id).map(|m| (run.check_id.clone(), m)))
        .collect();
    let essential_eight = i.report.map(|r| coverage::essential_eight(r, i.acceptances)).unwrap_or_default();
    let controls = i.report.map(|r| crate::controls::coverage(r, i.acceptances)).unwrap_or_default();
    // Older versions recorded changes in which nothing had changed.
    let empty = |e: &Finding| e.evidence.get("before").is_some_and(|b| Some(b) == e.evidence.get("after"));
    let mut drift: Vec<Finding> = i.events.iter().filter(|e| e.check_id == drift::EVENT_CHECK_ID && !empty(e)).cloned().collect();
    drift.sort_by_key(|e| std::cmp::Reverse(e.observed_at));
    Insights {
        role: i.role,
        priorities,
        frameworks,
        essential_eight,
        controls,
        profiles: profiles::summaries(i.family),
        profile_runs: i.profile_runs,
        drift,
        triage: triage::build(i.report, i.events, i.now),
    }
}
