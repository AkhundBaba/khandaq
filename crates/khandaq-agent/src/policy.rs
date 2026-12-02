//! Automatic approval: a hook that, every few minutes, plans the fixes the
//! latest report points at and applies whatever a policy allows.
//!
//! Off by default: it only runs when `registry::policies()` returns one. A
//! policy never sees the IPC; it gets a fresh plan and returns the plan to
//! run (possibly with fewer items) or `None`. The run is audited like any
//! other, with approver `policy:<name>`. A policy may narrow a plan but not
//! change which action it runs; such plans are ignored.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use khandaq_core::{ActionPlan, FixRef, Report, StopToken};
use khandaq_time::UtcTimestamp;

use crate::actions;
use crate::agent::Shared;

pub trait AutoPolicy: Send + Sync {
    /// Short name, recorded as approver `policy:<name>`.
    fn name(&self) -> &str;

    /// How often the hook asks this policy.
    fn every(&self) -> Duration {
        Duration::from_secs(15 * 60)
    }

    /// Fixes worth planning. Default: every distinct fix that a current
    /// Fail or Warn finding points at.
    fn candidates(&self, report: &Report) -> Vec<FixRef> {
        let mut seen = BTreeSet::new();
        report
            .findings()
            .filter(|f| f.is_problem())
            .filter_map(|f| f.fix.clone())
            .filter(|fix| seen.insert((fix.action_id.clone(), fix.args.clone())))
            .collect()
    }

    /// The plan to apply now, or `None` to leave it for a person.
    fn decide(&self, plan: &ActionPlan, now: UtcTimestamp) -> Option<ActionPlan>;

    /// Asked every couple of seconds: `true` runs this policy now, whatever
    /// its interval (the antivirus response after a new detection).
    fn urgent(&self) -> bool {
        false
    }

    /// Called with each run the policy started, and with the candidates
    /// it could not plan or start, so it can avoid retrying them.
    fn started(&self, _fix: &FixRef, _ok: bool) {}
}

/// One pass of `policy` over `report`; returns the run ids it started.
pub fn tick(shared: &Arc<Shared>, policy: &dyn AutoPolicy, report: &Report, now: UtcTimestamp) -> Vec<String> {
    let mut started = Vec::new();
    for fix in policy.candidates(report) {
        if shared.actions.is_running(&fix.action_id) {
            continue;
        }
        let planned = match actions::plan(shared, &fix.action_id, &fix.args, &khandaq_core::ipc::Planner::agent(policy.name())) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(policy = policy.name(), action = %fix.action_id, error = %e, "policy could not plan");
                policy.started(&fix, false);
                continue;
            }
        };
        // The stored copy is not needed: the policy approves the plan directly.
        let Some(plan) = policy.decide(&planned.plan, now) else { continue };
        if plan.action_id != planned.plan.action_id || plan.is_empty() {
            if plan.action_id != planned.plan.action_id {
                tracing::error!(policy = policy.name(), "policy changed the action of a plan; ignored");
            }
            continue;
        }
        match actions::start(shared, plan, &format!("policy:{}", policy.name())) {
            Ok(run) => {
                policy.started(&fix, true);
                started.push(run.run_id);
            }
            Err(e) => {
                policy.started(&fix, false);
                tracing::warn!(policy = policy.name(), action = %fix.action_id, error = %e, "policy could not start the action");
            }
        }
    }
    started
}

/// How often policies are asked whether they are urgent.
const URGENT_POLL: Duration = Duration::from_secs(2);

/// Runs every policy on its own interval until `stop`. `None` when there are none.
pub fn spawn(shared: &Arc<Shared>, policies: Vec<Box<dyn AutoPolicy>>, stop: &StopToken) -> Option<JoinHandle<()>> {
    if policies.is_empty() {
        return None;
    }
    let (shared, stop) = (shared.clone(), stop.clone());
    let tick_every = policies.iter().map(|p| p.every()).min().unwrap_or(Duration::from_secs(900)).max(Duration::from_secs(60));
    std::thread::Builder::new()
        .name("policies".into())
        .spawn(move || {
            let mut last: Vec<Option<std::time::Instant>> = vec![None; policies.len()];
            let mut since_tick = std::time::Instant::now();
            while !stop.wait(URGENT_POLL) {
                let urgent: Vec<bool> = policies.iter().map(|p| p.urgent()).collect();
                if since_tick.elapsed() < tick_every && !urgent.contains(&true) {
                    continue;
                }
                let regular = since_tick.elapsed() >= tick_every;
                if regular {
                    since_tick = std::time::Instant::now();
                }
                let Some(report) = shared.with_snapshot(|s| s.report.clone()) else { continue };
                for ((policy, last), urgent) in policies.iter().zip(last.iter_mut()).zip(urgent) {
                    let due = regular && last.is_none_or(|t| t.elapsed() >= policy.every());
                    if !urgent && !due {
                        continue;
                    }
                    *last = Some(std::time::Instant::now());
                    let runs = tick(&shared, policy.as_ref(), &report, UtcTimestamp::now());
                    if !runs.is_empty() {
                        tracing::info!(policy = policy.name(), runs = runs.len(), "policy started actions");
                    }
                }
            }
        })
        .map_err(|e| tracing::error!(error = %e, "could not start the policy thread"))
        .ok()
}
