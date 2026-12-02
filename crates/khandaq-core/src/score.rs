use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::finding::{Finding, Severity, Status, WINGET_SUBJECT};
use crate::ipc::Acceptance;

/// Overall answer to "is this machine safe?".
///
/// Best to worst: `Safe`, `Incomplete`, `AtRisk`, `Critical` (see
/// [`Verdict::rank`]). A known problem outranks not knowing, so a run that is
/// both at risk and incomplete says `AtRisk`; the score still reports how many
/// checks could not run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Safe,
    AtRisk,
    Critical,
    /// Nothing known is wrong, but an important check could not run (a High
    /// or Critical check errored, or admin-only checks were skipped because
    /// the run was not elevated), so the machine cannot be called safe.
    Incomplete,
}

impl Verdict {
    /// 0 for `Safe` up to 3 for `Critical`; higher is worse.
    pub fn rank(self) -> u8 {
        match self {
            Verdict::Safe => 0,
            Verdict::Incomplete => 1,
            Verdict::AtRisk => 2,
            Verdict::Critical => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Score {
    /// 0..=100, higher is better.
    pub value: u8,
    pub verdict: Verdict,
    pub failed: usize,
    pub warnings: usize,
    pub passed: usize,
    /// Checks that could not run (privileges, missing APIs, timeouts): the
    /// number of distinct checks with an `Error` finding. Shown as "N checks
    /// couldn't run" whatever the verdict.
    pub unknown: usize,
    /// Problems a person accepted (◆); they do not lower the score.
    #[serde(default)]
    pub accepted: usize,
    /// THE number of problems every screen, the CLI, the reports and the JSON
    /// show: `failed + warnings`, accepted ones excluded (see the counting
    /// rule on [`compute_accepting`]).
    #[serde(default)]
    pub problems: usize,
    /// Failed or warned items of severity Info: shown as notes, never counted
    /// as problems.
    #[serde(default)]
    pub info: usize,
    /// Which findings are the `problems`: positions in the report's findings,
    /// flattened run by run (`runs[].findings[]`), one per problem, so
    /// `counted.len() == problems`. Every list of problems is drawn from this.
    #[serde(default)]
    pub counted: Vec<usize>,
    /// Likewise for the `accepted` problems.
    #[serde(default)]
    pub counted_accepted: Vec<usize>,
    /// Points the problems cost, before [`soften`] turned them into `value`.
    #[serde(default)]
    pub lost: u32,
    /// The checks that cost the most points, largest first (at most
    /// [`MAX_DRIVERS`]): what to say after "score N because".
    #[serde(default)]
    pub drivers: Vec<ScoreDriver>,
}

/// One check's share of the points lost.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoreDriver {
    pub check_id: String,
    pub severity: Severity,
    pub status: Status,
    /// Points this check cost.
    pub cost: u32,
    /// The finding that set the cost.
    pub summary: String,
}

/// Most [`ScoreDriver`]s a score lists.
pub const MAX_DRIVERS: usize = 5;

/// Points lost up to which `value` is simply `100 - lost`.
pub const LINEAR_LOSS: u32 = 60;
/// Past [`LINEAR_LOSS`] every further this-many points lost halve what is left.
const HALVING_LOSS: f64 = 60.0;

/// The score for `lost` points: `100 - lost` up to [`LINEAR_LOSS`], then the
/// remaining 40 halve with every further 60 points lost. A machine with many
/// problems keeps a score that still tells a bad one from a worse one, and 0
/// is never the sum of a long tail of small problems.
pub fn soften(lost: u32) -> u8 {
    if lost <= LINEAR_LOSS {
        return (100 - lost) as u8;
    }
    let left = f64::from(100 - LINEAR_LOSS) * 0.5f64.powf(f64::from(lost - LINEAR_LOSS) / HALVING_LOSS);
    left.floor() as u8
}

/// Why a score is what it is, in one line: `"score 34: 73 points lost, mostly
/// av.detection (critical, -30), ..."`. Empty for a clean machine.
pub fn explain(score: &Score) -> String {
    if score.lost == 0 {
        return String::new();
    }
    let top: Vec<String> = score
        .drivers
        .iter()
        .take(3)
        .map(|d| format!("{} ({}, -{})", d.check_id, format!("{:?}", d.severity).to_lowercase(), d.cost))
        .collect();
    let tail = if score.lost > LINEAR_LOSS { "; beyond the first 60 points lost, every further 60 halves the remaining score" } else { "" };
    format!("score {}: {} points lost, mostly {}{tail}", score.value, score.lost, top.join(", "))
}

/// Evidence `reason` the runner puts on admin-only checks it skipped.
pub const NOT_ELEVATED_REASON: &str = "not_elevated";

/// Evidence key on a Defender finding whose file no longer exists.
pub const FILE_GONE: &str = "file_gone";
/// The most a [`FILE_GONE`] finding can weigh: still a problem to look at,
/// but old history must not read as a live infection.
const FILE_GONE_CAP: Severity = Severity::Medium;

fn evidence_is_true(f: &Finding, key: &str) -> bool {
    f.evidence.get(key).is_some_and(|v| v == "true")
}

/// The severity a finding is scored at: its own, except that test-file
/// records are notes and a file that is gone and never ran is capped at
/// [`FILE_GONE_CAP`]. Malware that ran and deleted itself keeps its severity.
fn scored_severity(f: &Finding) -> Severity {
    if f.is_test_file() {
        Severity::Info
    } else if evidence_is_true(f, FILE_GONE) && !evidence_is_true(f, "did_execute") {
        f.severity.min(FILE_GONE_CAP)
    } else {
        f.severity
    }
}

fn penalty(severity: Severity) -> u32 {
    match severity {
        Severity::Info => 0,
        Severity::Low => 2,
        Severity::Medium => 6,
        Severity::High => 15,
        Severity::Critical => 30,
    }
}

/// Scores a set of findings. A warning costs half of a failure, and each check
/// costs at most its single worst finding, so a check that reports ten open
/// ports weighs the same as one reporting a single port. Winget's pending list
/// costs once, though two checks report it.
///
/// Verdict, worst first:
/// - `Critical`: any critical failure.
/// - `AtRisk`: any high failure, any high or critical warning, an accepted
///   high or critical problem, failure or warning (these are never accepted
///   into `Safe`), or a score under 80.
/// - `Incomplete`: a high or critical check errored, or admin-only checks were
///   skipped because the run was not elevated.
/// - `Safe`: none of the above.
pub fn compute<'a>(findings: impl IntoIterator<Item = &'a Finding>) -> Score {
    compute_accepting(findings, &[])
}

/// [`compute`], treating problems covered by an [`Acceptance`] as accepted:
/// counted separately and never penalised, though an accepted critical still
/// keeps the verdict at `AtRisk` or worse.
pub fn compute_accepting<'a>(findings: impl IntoIterator<Item = &'a Finding>, acceptances: &[Acceptance]) -> Score {
    // Counting rule: one unit per (check, item) = `Finding::count_key`, at its
    // worst status; failed/warnings/passed/accepted count units, so the same
    // finding listed twice (a re-run, two sources) or a file matched by two
    // rules counts once. Severity Info and test-file records are notes, not
    // problems. A finding is weighed at its `scored_severity`.
    let mut units: BTreeMap<(String, String), Unit> = BTreeMap::new();
    let mut errored_checks: HashSet<&str> = HashSet::new();
    let mut incomplete = false;
    let mut worst_cost_per_check: HashMap<&str, (u32, &Finding)> = HashMap::new();
    let rank = |status: Status, severity: Severity| match status {
        Status::Fail | Status::Warn if severity == Severity::Info => 1,
        Status::Fail => 3,
        Status::Warn => 2,
        _ => 0,
    };

    for (index, f) in findings.into_iter().enumerate() {
        if f.status == Status::Error {
            errored_checks.insert(f.check_id.as_str());
            incomplete |= f.severity >= Severity::High || f.evidence.get("reason").is_some_and(|r| r == NOT_ELEVATED_REASON);
            continue;
        }
        if f.status == Status::NotApplicable {
            continue;
        }
        let accepted = f.is_problem() && acceptances.iter().any(|a| a.covers(f));
        let severity = scored_severity(f);
        let unit = units.entry(f.count_key()).or_insert(Unit { status: f.status, severity, accepted, index });
        // Worst status wins; among equals the higher severity. The worst
        // finding is the one that stands for the unit in every list.
        let (candidate, standing) = ((rank(f.status, severity), severity), (rank(unit.status, unit.severity), unit.severity));
        // Of winget's two equal reports, list the one that can be fixed from here.
        if candidate > standing || (candidate == standing && f.reports_winget_updates() && f.fix.is_some()) {
            unit.status = f.status;
            unit.severity = severity;
            unit.index = index;
        }
        unit.accepted &= accepted;
        if f.is_problem() && !accepted {
            let cost = match f.status {
                Status::Fail => penalty(severity),
                _ => penalty(severity) / 2,
            };
            let group = if f.reports_winget_updates() { WINGET_SUBJECT } else { f.check_id.as_str() };
            let slot = worst_cost_per_check.entry(group).or_insert((0, f));
            if cost > slot.0 || (cost == slot.0 && f.summary < slot.1.summary) {
                *slot = (cost, f);
            }
        }
    }

    let (mut failed, mut warnings, mut passed, mut accepted, mut info) = (0, 0, 0, 0, 0);
    let (mut counted, mut counted_accepted) = (Vec::new(), Vec::new());
    let mut worst_fail: Option<Severity> = None;
    let mut at_risk = false;
    for u in units.values() {
        match (u.status, u.accepted) {
            (Status::Fail | Status::Warn, true) => {
                accepted += 1;
                counted_accepted.push(u.index);
                // Accepting a problem silences its penalty, never the verdict: an
                // accepted high or critical problem, failure or warning, still
                // means at risk, the same as it would unaccepted.
                at_risk |= u.severity >= Severity::High;
            }
            (Status::Fail | Status::Warn, false) if u.severity == Severity::Info => info += 1,
            (Status::Fail, false) => {
                failed += 1;
                counted.push(u.index);
                worst_fail = worst_fail.max(Some(u.severity));
            }
            (Status::Warn, false) => {
                warnings += 1;
                counted.push(u.index);
                at_risk |= u.severity >= Severity::High;
            }
            _ => passed += 1,
        }
    }

    counted.sort_unstable();
    counted_accepted.sort_unstable();

    let lost: u32 = worst_cost_per_check.values().map(|(c, _)| *c).sum();
    let value = soften(lost);
    let mut drivers: Vec<ScoreDriver> = worst_cost_per_check
        .into_values()
        .filter(|(cost, _)| *cost > 0)
        .map(|(cost, f)| ScoreDriver {
            check_id: f.check_id.clone(),
            severity: scored_severity(f),
            status: f.status,
            cost,
            summary: f.summary.clone(),
        })
        .collect();
    drivers.sort_by(|a, b| b.cost.cmp(&a.cost).then_with(|| a.check_id.cmp(&b.check_id)));
    drivers.truncate(MAX_DRIVERS);

    let verdict = match worst_fail {
        Some(Severity::Critical) => Verdict::Critical,
        Some(Severity::High) => Verdict::AtRisk,
        _ if at_risk || value < 80 => Verdict::AtRisk,
        _ if incomplete => Verdict::Incomplete,
        _ => Verdict::Safe,
    };

    Score {
        value,
        verdict,
        failed,
        warnings,
        passed,
        unknown: errored_checks.len(),
        accepted,
        problems: failed + warnings,
        info,
        counted,
        counted_accepted,
        lost,
        drivers,
    }
}

/// One (check, item) as counted.
struct Unit {
    status: Status,
    severity: Severity,
    accepted: bool,
    /// Position of the finding standing for this unit.
    index: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Domain;

    fn f(severity: Severity, status: Status) -> Finding {
        Finding::new("t", Domain::Os, severity, status, "")
    }

    fn fc(id: &str, severity: Severity, status: Status) -> Finding {
        Finding::new(id, Domain::Os, severity, status, "")
    }

    fn accept(check_id: &str) -> Acceptance {
        Acceptance {
            check_id: check_id.into(),
            subject: None,
            by: "Amr".into(),
            at: khandaq_time::UtcTimestamp::now(),
            note: None,
            review_on: None,
        }
    }

    #[test]
    fn each_check_costs_only_its_worst_finding() {
        let same_check: Vec<_> =
            (0..5).map(|i| Finding::new("t", Domain::Os, Severity::High, Status::Fail, format!("port {i} open"))).collect();
        let s = compute(&same_check);
        assert_eq!((s.value, s.failed, s.problems), (85, 5, 5));

        let s = compute(&[fc("a", Severity::High, Status::Fail), fc("b", Severity::High, Status::Fail)]);
        assert_eq!(s.value, 70);
    }

    /// The counting rule: one problem per (check, item); the same finding
    /// twice is one; fail and warn of one item count once, as the fail.
    #[test]
    fn a_problem_is_one_check_and_item_whatever_lists_it() {
        let twice = [fc("a", Severity::High, Status::Fail), fc("a", Severity::High, Status::Fail)];
        let s = compute(&twice);
        assert_eq!((s.failed, s.warnings, s.problems), (1, 0, 1));

        let item = |status| fc("a", Severity::High, status).evidence("subject", "x");
        let s = compute(&[item(Status::Warn), item(Status::Fail)]);
        assert_eq!((s.failed, s.warnings, s.problems), (1, 0, 1));

        let s = compute(&[
            fc("a", Severity::Low, Status::Fail).evidence("subject", "x"),
            fc("a", Severity::Low, Status::Warn).evidence("subject", "y"),
        ]);
        assert_eq!((s.failed, s.warnings, s.problems, s.passed), (1, 1, 2, 0));

        // Accepted problems are not problems, and not passes.
        let s = compute_accepting(&[fc("a", Severity::Medium, Status::Fail)], &[accept("a")]);
        assert_eq!((s.problems, s.accepted, s.passed), (0, 1, 0));
    }

    /// QA round 2: 81 in the CLI, 109 in the app. Info is a note, each file's
    /// detection is one problem, and `counted` names exactly the problems.
    #[test]
    fn counted_lists_exactly_the_problems() {
        let hit = |rule: &str, severity| {
            Finding::new("av.scan.detections", Domain::Software, severity, Status::Fail, format!("x.exe matched {rule}"))
                .evidence("path", r"C:\Temp\x.exe")
                .evidence("rule", rule)
        };
        let findings = [
            fc("a", Severity::High, Status::Pass),
            hit("One", Severity::Medium),
            hit("Two", Severity::Critical),
            fc("note", Severity::Info, Status::Warn),
            fc("b", Severity::Low, Status::Warn),
            fc("b", Severity::Low, Status::Warn),
            fc("c", Severity::Medium, Status::Fail),
        ];
        let s = compute_accepting(&findings, &[accept("c")]);
        assert_eq!((s.problems, s.failed, s.warnings, s.info, s.accepted), (2, 1, 1, 1, 1));
        assert_eq!(s.counted, [2, 4], "the worst detection and the first copy of b");
        assert_eq!(s.counted_accepted, [6]);
        assert_eq!(s.counted.len(), s.problems);
        let json: serde_json::Value = serde_json::to_value(&s).unwrap();
        assert_eq!(json["counted"].as_array().unwrap().len() as u64, json["problems"].as_u64().unwrap());
    }

    /// Full scan of 2026-11-09: the same 24 winget updates were two problems.
    #[test]
    fn winget_updates_count_once_and_windows_update_separately() {
        let update = |id: &str, subject: &str, severity, status| fc(id, severity, status).evidence("subject", subject);
        let winget = [
            update("os.update.pending", "winget", Severity::Low, Status::Warn),
            update("sw.winget.upgrades", "winget", Severity::Low, Status::Warn),
        ];
        let s = compute(&winget);
        assert_eq!((s.problems, s.warnings, s.lost, s.counted.len()), (1, 1, 1, 1));

        let with_wua = [update("os.update.pending", "Windows Update", Severity::High, Status::Fail), winget[0].clone(), winget[1].clone()];
        let s = compute(&with_wua);
        assert_eq!((s.problems, s.failed, s.warnings, s.lost), (2, 1, 1, 16));
        assert_eq!(s.drivers[0].check_id, "os.update.pending");

        // The report with the fix is the one listed, in either order.
        let fixable = winget[0].clone().fix(crate::action::FixRef::new("sw.package.upgrade"));
        assert_eq!(compute(&[winget[1].clone(), fixable]).counted, [1]);

        // Another source's list stays its own problem.
        let s = compute(&[update("os.update.pending", "apt", Severity::Low, Status::Warn), winget[1].clone()]);
        assert_eq!(s.problems, 2);
    }

    /// Accepting the list in one check leaves it open until the other is too.
    #[test]
    fn winget_list_is_accepted_only_when_both_checks_are() {
        let item = |id: &str| fc(id, Severity::Low, Status::Warn).evidence("subject", "winget");
        let both = [item("os.update.pending"), item("sw.winget.upgrades")];
        let s = compute_accepting(&both, &[accept("sw.winget.upgrades")]);
        assert_eq!((s.problems, s.accepted, s.lost), (1, 0, 1));
        let s = compute_accepting(&both, &[accept("sw.winget.upgrades"), accept("os.update.pending")]);
        assert_eq!((s.problems, s.accepted, s.lost), (0, 1, 0));
    }

    /// The EICAR self-test stays visible as a note and costs nothing.
    #[test]
    fn test_files_and_notes_are_not_problems() {
        for severity in [Severity::Info, Severity::Critical] {
            let eicar = fc("av.defender.detections", severity, Status::Warn).evidence("test_file", "true");
            assert!(!eicar.counts_as_problem());
            let s = compute(std::slice::from_ref(&eicar));
            assert_eq!((s.problems, s.info, s.value, s.verdict), (0, 1, 100, Verdict::Safe));
            assert!(s.counted.is_empty() && s.drivers.is_empty());
        }
        let s = compute(&[fc("n", Severity::Info, Status::Fail)]);
        assert_eq!((s.problems, s.info, s.value), (0, 1, 100));
    }

    /// Depends on the marker the Defender check writes (`file_gone=true`).
    #[test]
    fn a_detection_whose_file_is_gone_never_costs_critical_points() {
        let hit = |value: &str| fc("av.defender.detections", Severity::Critical, Status::Fail).evidence(FILE_GONE, value);
        let s = compute(&[hit("true")]);
        assert_eq!((s.problems, s.failed, s.lost, s.value, s.verdict), (1, 1, 6, 94, Verdict::Safe));
        assert_eq!(s.drivers[0].severity, Severity::Medium);

        let low = fc("a", Severity::Low, Status::Fail).evidence(FILE_GONE, "true");
        assert_eq!(compute(&[low]).lost, 2, "the cap never raises a severity");

        // An unresolved Critical beside it, or without the marker, is still Critical.
        let s = compute(&[hit("false")]);
        assert_eq!((s.lost, s.value, s.verdict), (30, 70, Verdict::Critical));
        let live = fc("av.detection", Severity::Critical, Status::Fail);
        assert_eq!(compute(&[hit("true"), live]).verdict, Verdict::Critical);
    }

    /// The file being gone only excuses a threat that never ran.
    #[test]
    fn a_gone_file_that_ran_keeps_its_severity() {
        let hit = |ran: &str| {
            fc("av.defender.detections", Severity::Critical, Status::Fail).evidence(FILE_GONE, "true").evidence("did_execute", ran)
        };
        let s = compute(&[hit("true")]);
        assert_eq!((s.lost, s.value, s.verdict), (30, 70, Verdict::Critical));
        assert_eq!(s.drivers[0].severity, Severity::Critical);

        let s = compute(&[hit("false")]);
        assert_eq!((s.lost, s.value, s.verdict), (6, 94, Verdict::Safe));

        let high_warn =
            fc("av.defender.detections", Severity::High, Status::Warn).evidence(FILE_GONE, "true").evidence("did_execute", "true");
        let s = compute(&[high_warn]);
        assert_eq!((s.warnings, s.lost, s.verdict), (1, 7, Verdict::AtRisk));
    }

    /// An informational finding never hides a real one on the same item.
    #[test]
    fn a_note_does_not_outrank_a_warning_on_the_same_item() {
        let item = |severity, status| fc("a", severity, status).evidence("subject", "x");
        let s = compute(&[item(Severity::Info, Status::Fail), item(Severity::Low, Status::Warn)]);
        assert_eq!((s.problems, s.warnings, s.info, s.counted.as_slice()), (1, 1, 0, &[1][..]));
    }

    /// QA: layer scores 98/4/72/100 next to a product score of 0.
    #[test]
    fn a_long_tail_of_problems_never_reads_zero_and_says_why() {
        assert_eq!((soften(0), soften(60), soften(61)), (100, 40, 39));
        assert!(soften(130) > 0 && soften(130) < soften(100) && soften(100) < soften(60));
        let many: Vec<Finding> = (0..12).map(|i| fc(&format!("c{i}"), Severity::High, Status::Fail)).collect();
        let s = compute(&many);
        assert_eq!(s.lost, 180);
        assert!(s.value > 0 && s.value <= 10, "{}", s.value);
        assert_eq!(s.drivers.len(), MAX_DRIVERS);
        let why = explain(&s);
        assert!(
            why.contains("180 points lost") && why.contains("(high, -15)") && why.contains("every further 60 halves the remaining score"),
            "{why}"
        );
        let one = compute(&[Finding::new("av.detection", Domain::Os, Severity::Critical, Status::Fail, "malware found")]);
        assert_eq!(one.value, 70);
        assert_eq!(one.drivers[0].check_id, "av.detection");
        assert!(explain(&one).starts_with("score 70: 30 points lost, mostly av.detection (critical, -30)"));
        assert_eq!(explain(&compute(&[])), "");
    }

    #[test]
    fn clean_machine_is_safe() {
        let s = compute(&[f(Severity::High, Status::Pass), f(Severity::Low, Status::Error)]);
        assert_eq!((s.value, s.verdict, s.unknown), (100, Verdict::Safe, 1));
    }

    #[test]
    fn all_errors_is_incomplete_not_safe() {
        let all_errored: Vec<_> = ["a", "b", "c"].map(|id| fc(id, Severity::High, Status::Error)).to_vec();
        let s = compute(&all_errored);
        assert_eq!((s.value, s.verdict, s.unknown), (100, Verdict::Incomplete, 3));
        assert_eq!(compute(&[fc("a", Severity::Critical, Status::Error)]).verdict, Verdict::Incomplete);
    }

    #[test]
    fn unknown_counts_checks_not_findings() {
        let s = compute(&[fc("a", Severity::Low, Status::Error), fc("a", Severity::Low, Status::Error)]);
        assert_eq!(s.unknown, 1);
    }

    #[test]
    fn skipped_admin_checks_make_it_incomplete() {
        let skipped = fc("a", Severity::Medium, Status::Error).evidence("reason", NOT_ELEVATED_REASON);
        assert_eq!(compute(&[f(Severity::High, Status::Pass), skipped]).verdict, Verdict::Incomplete);
    }

    #[test]
    fn known_problems_outrank_incomplete() {
        let s = compute(&[fc("a", Severity::High, Status::Fail), fc("b", Severity::High, Status::Error)]);
        assert_eq!((s.verdict, s.unknown), (Verdict::AtRisk, 1));
    }

    #[test]
    fn severity_drives_verdict() {
        assert_eq!(compute(&[f(Severity::Critical, Status::Fail)]).verdict, Verdict::Critical);
        assert_eq!(compute(&[f(Severity::High, Status::Fail)]).verdict, Verdict::AtRisk);
        assert_eq!(compute(&[f(Severity::Medium, Status::Fail)]).verdict, Verdict::Safe);
        let many_mediums: Vec<_> = ["a", "b", "c", "d"].map(|id| fc(id, Severity::Medium, Status::Fail)).to_vec();
        assert_eq!(compute(&many_mediums).verdict, Verdict::AtRisk);
    }

    #[test]
    fn high_warn_is_at_risk() {
        let s = compute(&[f(Severity::High, Status::Warn)]);
        assert_eq!((s.value, s.verdict), (93, Verdict::AtRisk));
        assert_eq!(compute(&[f(Severity::Critical, Status::Warn)]).verdict, Verdict::AtRisk);
        assert_eq!(compute(&[f(Severity::Medium, Status::Warn)]).verdict, Verdict::Safe);
    }

    #[test]
    fn accepted_problems_do_not_count() {
        let f = fc("sw.remote.installed", Severity::Medium, Status::Fail);
        let s = compute_accepting(&[f], &[accept("sw.remote.installed")]);
        assert_eq!((s.value, s.verdict, s.failed, s.accepted), (100, Verdict::Safe, 0, 1));
    }

    #[test]
    fn accepted_high_fail_is_still_at_risk() {
        let f = fc("sw.remote.installed", Severity::High, Status::Fail);
        let s = compute_accepting(&[f], &[accept("sw.remote.installed")]);
        assert_eq!((s.value, s.verdict, s.failed, s.accepted), (100, Verdict::AtRisk, 0, 1));
    }

    /// Second re-review: an accepted High Warn gave Safe while the same Warn
    /// unaccepted gave At risk.
    #[test]
    fn accepted_high_warn_is_still_at_risk() {
        let f = fc("os.update.pending", Severity::High, Status::Warn);
        let s = compute_accepting(&[f], &[accept("os.update.pending")]);
        assert_eq!((s.value, s.verdict, s.warnings, s.accepted), (100, Verdict::AtRisk, 0, 1));
        let medium = fc("os.update.pending", Severity::Medium, Status::Warn);
        assert_eq!(compute_accepting(&[medium], &[accept("os.update.pending")]).verdict, Verdict::Safe);
    }

    #[test]
    fn accepted_critical_is_still_at_risk() {
        let f = fc("av.detection", Severity::Critical, Status::Fail);
        let s = compute_accepting(&[f], &[accept("av.detection")]);
        assert_eq!((s.value, s.verdict, s.accepted), (100, Verdict::AtRisk, 1));
    }

    #[test]
    fn warnings_cost_half() {
        assert_eq!(compute(&[f(Severity::High, Status::Warn)]).value, 93);
    }

    #[test]
    fn verdict_serde_names_are_stable() {
        let names = [Verdict::Safe, Verdict::AtRisk, Verdict::Critical, Verdict::Incomplete].map(|v| serde_json::to_string(&v).unwrap());
        assert_eq!(names, ["\"safe\"", "\"at_risk\"", "\"critical\"", "\"incomplete\""]);
    }
}
