//! What the checks on this machine say about each Essential Eight strategy.
//!
//! This is coverage, not an assessment: the checks are a small subset of the
//! maturity model's requirements, so nothing here computes or implies a
//! maturity level. Gaps are stated as data: a level no check on this platform
//! covers is listed with no checks, and a check that could not run is
//! `Unknown`, never counted as passing.

use serde::Serialize;

use crate::finding::Status;
use crate::frameworks::{E8, MAPPINGS};
use crate::ipc::Acceptance;
use crate::runner::Report;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckState {
    Pass,
    Problem,
    /// Every problem it reported was accepted by a person.
    Accepted,
    /// It errored or was skipped; says nothing either way.
    Unknown,
    NotApplicable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoveredCheck {
    pub check_id: String,
    pub title: String,
    pub state: CheckState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LevelCoverage {
    /// Maturity level 1–3.
    pub level: u8,
    /// Checks on this machine that map to this strategy at this level. Empty
    /// means Al-Khandaq checks nothing for this level here.
    pub checks: Vec<CoveredCheck>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StrategyCoverage {
    pub strategy: E8,
    pub title: &'static str,
    pub levels: Vec<LevelCoverage>,
}

/// Worst state of one check's findings.
fn state(statuses: &[(Status, bool)]) -> CheckState {
    if statuses.iter().any(|(s, accepted)| matches!(s, Status::Fail | Status::Warn) && !accepted) {
        CheckState::Problem
    } else if statuses.iter().any(|(s, _)| matches!(s, Status::Fail | Status::Warn)) {
        CheckState::Accepted
    } else if statuses.is_empty() || statuses.iter().any(|(s, _)| *s == Status::Error) {
        CheckState::Unknown
    } else if statuses.iter().all(|(s, _)| *s == Status::NotApplicable) {
        CheckState::NotApplicable
    } else {
        CheckState::Pass
    }
}

/// Coverage of every strategy by the checks in `report`.
pub fn essential_eight(report: &Report, acceptances: &[Acceptance]) -> Vec<StrategyCoverage> {
    E8::ALL
        .into_iter()
        .map(|strategy| StrategyCoverage {
            strategy,
            title: strategy.title(),
            levels: (1..=3)
                .map(|level| LevelCoverage {
                    level,
                    checks: report
                        .runs
                        .iter()
                        .filter(|run| {
                            MAPPINGS.iter().any(|m| {
                                m.check_id == run.check_id && m.essential_eight.iter().any(|r| r.strategy == strategy && r.level == level)
                            })
                        })
                        .map(|run| {
                            let statuses: Vec<(Status, bool)> =
                                run.findings.iter().map(|f| (f.status, acceptances.iter().any(|a| a.covers(f)))).collect();
                            CoveredCheck { check_id: run.check_id.clone(), title: run.title.clone(), state: state(&statuses) }
                        })
                        .collect(),
                })
                .collect(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Domain, Finding, Severity};
    use crate::platform::PlatformInfo;
    use crate::runner::CheckRun;
    use crate::score;

    fn run(id: &str, status: Status) -> CheckRun {
        CheckRun {
            check_id: id.into(),
            title: id.into(),
            duration_ms: 0,
            findings: vec![Finding::new(id, Domain::Os, Severity::High, status, "")],
        }
    }

    fn report(runs: Vec<CheckRun>) -> Report {
        let s = score::compute(runs.iter().flat_map(|r| r.findings.iter()));
        Report {
            started_at: khandaq_time::UtcTimestamp::now(),
            duration_ms: 0,
            elevated: true,
            platform: PlatformInfo::detect(),
            runs,
            score: s,
        }
    }

    #[test]
    fn every_strategy_is_listed_even_when_nothing_covers_it() {
        let c = essential_eight(&report(vec![]), &[]);
        assert_eq!(c.len(), 8);
        let macros = c.iter().find(|s| s.strategy == E8::OfficeMacros).unwrap();
        assert!(macros.levels.iter().all(|l| l.checks.is_empty()));
    }

    #[test]
    fn checks_land_on_their_level_with_honest_states() {
        let r = report(vec![
            run("os.update.pending", Status::Fail),
            run("os.update.build", Status::Pass),
            run("os.lifecycle.support", Status::Error),
            run("os.hardening.lsa_protection", Status::Pass),
        ]);
        let c = essential_eight(&r, &[]);
        let patch = c.iter().find(|s| s.strategy == E8::PatchOperatingSystems).unwrap();
        let ml1: Vec<_> = patch.levels[0].checks.iter().map(|x| (x.check_id.as_str(), x.state)).collect();
        assert!(ml1.contains(&("os.update.pending", CheckState::Problem)));
        assert!(ml1.contains(&("os.update.build", CheckState::Pass)));
        assert!(ml1.contains(&("os.lifecycle.support", CheckState::Unknown)));
        let admin = c.iter().find(|s| s.strategy == E8::RestrictAdminPrivileges).unwrap();
        assert_eq!(admin.levels[2].checks[0].check_id, "os.hardening.lsa_protection");
        assert!(admin.levels[1].checks.is_empty(), "ML2 has no check here and must say so");
    }

    #[test]
    fn accepted_is_not_pass() {
        assert_eq!(state(&[(Status::Fail, true)]), CheckState::Accepted);
        assert_eq!(state(&[(Status::Fail, true), (Status::Warn, false)]), CheckState::Problem);
        assert_eq!(state(&[]), CheckState::Unknown);
        assert_eq!(state(&[(Status::Pass, false), (Status::Error, false)]), CheckState::Unknown);
        assert_eq!(state(&[(Status::NotApplicable, false)]), CheckState::NotApplicable);
    }
}
