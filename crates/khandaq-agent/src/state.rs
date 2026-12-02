//! The merged "latest result per check" view and `latest.json`.
//!
//! Checks run on different intervals, so one scheduler tick only refreshes some
//! of them. `LatestState` keeps the newest `CheckRun` for every check and builds
//! a full `Report` (score over all checks) after each tick.

use std::io;

use crate::dir::Dir;
use khandaq_core::ipc::Acceptance;
use khandaq_core::score;
use khandaq_core::{CheckRun, PlatformInfo, Report};
use khandaq_time::UtcTimestamp;

#[derive(Debug, Default)]
pub struct LatestState {
    runs: Vec<Option<CheckRun>>,
}

impl LatestState {
    pub fn new(checks: usize) -> Self {
        Self { runs: vec![None; checks] }
    }

    pub fn update(&mut self, index: usize, run: CheckRun) {
        self.runs[index] = Some(run);
    }

    /// A full report from the newest result of every check that has run,
    /// scored with `acceptances` (accepted problems do not lower the score).
    /// `started_at` and `duration_ms` describe the tick that produced it.
    pub fn report(
        &self,
        started_at: UtcTimestamp,
        duration_ms: u64,
        elevated: bool,
        platform: &PlatformInfo,
        acceptances: &[Acceptance],
    ) -> Report {
        let runs: Vec<CheckRun> = self.runs.iter().flatten().cloned().collect();
        let score = score::compute_accepting(runs.iter().flat_map(|r| r.findings.iter()), acceptances);
        Report { started_at, duration_ms, elevated, platform: platform.clone(), runs, score }
    }
}

/// Writes `report` to `latest.json` in the open `state` folder atomically:
/// a temp file in the same folder, flushed, then renamed over the old file,
/// both relative to the folder's handle (see [`Dir::write_atomic`]). The
/// file is a [`khandaq_core::document::ReportDocument`] (`khandaq.report/1`).
pub fn write_latest_json(state: &Dir, report: &Report, install_id: Option<String>, hostname: String) -> io::Result<()> {
    let doc = khandaq_core::document::ReportDocument::new(report.clone(), install_id, hostname);
    let mut bytes = serde_json::to_vec_pretty(&doc)?;
    bytes.push(b'\n');
    state.write_atomic("latest.json", &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::{Domain, Finding, Severity, Status, Verdict};

    fn run(id: &str, status: Status) -> CheckRun {
        CheckRun {
            check_id: id.into(),
            title: id.into(),
            duration_ms: 1,
            findings: vec![Finding::new(id, Domain::Os, Severity::Critical, status, "x")],
        }
    }

    #[test]
    fn report_merges_newest_run_of_each_check() {
        let mut s = LatestState::new(3);
        s.update(0, run("a", Status::Fail));
        s.update(2, run("c", Status::Pass));
        let r = s.report(UtcTimestamp::now(), 5, false, &PlatformInfo::detect(), &[]);
        assert_eq!(r.runs.len(), 2);
        assert_eq!(r.score.verdict, Verdict::Critical);

        s.update(0, run("a", Status::Pass));
        let r = s.report(UtcTimestamp::now(), 5, false, &PlatformInfo::detect(), &[]);
        assert_eq!(r.score.verdict, Verdict::Safe);
        assert_eq!(r.score.passed, 2);
    }

    #[test]
    fn accepted_problems_do_not_lower_the_merged_score() {
        let mut s = LatestState::new(2);
        s.update(0, run("a", Status::Fail));
        s.update(1, run("b", Status::Pass));
        let accept =
            Acceptance { check_id: "a".into(), subject: None, by: "Amr".into(), at: UtcTimestamp::now(), note: None, review_on: None };
        let r = s.report(UtcTimestamp::now(), 1, false, &PlatformInfo::detect(), &[accept]);
        // `run` findings are Critical: accepted, they cost nothing but never read as Safe.
        assert_eq!((r.score.value, r.score.verdict, r.score.accepted, r.score.failed), (100, Verdict::AtRisk, 1, 0));
    }

    #[test]
    fn latest_json_round_trips_and_leaves_no_temp_file() {
        let dir = std::env::temp_dir().join(format!("khandaq-agent-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("latest.json");
        let mut s = LatestState::new(1);
        s.update(0, run("a", Status::Pass));
        let report = s.report(UtcTimestamp::now(), 1, false, &PlatformInfo::detect(), &[]);

        let state = crate::dir::open(&dir).unwrap();
        write_latest_json(&state, &report, Some("id".into()), "host".into()).unwrap();
        write_latest_json(&state, &report, Some("id".into()), "host".into()).unwrap(); // replacing an existing file works
        drop(state);
        let back: Report = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(back.score, report.score);
        assert!(!path.with_extension("json.tmp").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
