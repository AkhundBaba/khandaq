//! Report formats for other tools: the JSON document (`khandaq.report/1`),
//! SARIF 2.1.0 (code-scanning dashboards), CSV (spreadsheets) and the diff
//! against an earlier report (`--since FILE`).

use std::collections::BTreeSet;

use khandaq_core::document::ReportDocument;
use khandaq_core::{CheckRun, Finding, Report, Severity, Status, score};
use serde::Serialize;
use serde_json::{Value, json};

/// `schema` of the diff document.
pub const DIFF_SCHEMA: &str = "khandaq.diff/1";

/// A finding counts as a problem by the product's one definition.
fn is_problem(f: &Finding) -> bool {
    f.counts_as_problem()
}

/// Identity of a finding across reports (as the agent's history uses it).
pub fn key(f: &Finding) -> (String, String, String) {
    (f.check_id.clone(), word(&f.status), f.problem_key().1)
}

#[derive(Debug, Serialize)]
pub struct Diff<'a> {
    pub schema: &'static str,
    /// When the earlier report was made.
    pub since: khandaq_time::UtcTimestamp,
    pub now: khandaq_time::UtcTimestamp,
    /// Problems now that the earlier report did not have.
    pub new: Vec<&'a Finding>,
    /// Problems of the earlier report that are gone.
    pub resolved: Vec<&'a Finding>,
    /// Problems in both.
    pub unchanged: usize,
    /// Over the compared checks only, so a partial scan shows a fair change.
    pub score_before: u8,
    pub score_now: u8,
    /// Checks that completed in both reports; only these are compared.
    pub compared_checks: usize,
    /// Checks in either report that are left out of the comparison.
    pub skipped_checks: usize,
}

/// Whether a run says anything about the machine. A run that only errored
/// (timed out, could not start) has not looked, so its earlier problems
/// must not count as gone.
fn completed(run: &CheckRun) -> bool {
    run.findings.is_empty() || run.findings.iter().any(|f| f.status != Status::Error)
}

fn completed_ids(report: &Report) -> BTreeSet<&str> {
    report.runs.iter().filter(|r| completed(r)).map(|r| r.check_id.as_str()).collect()
}

/// `report`'s findings from the checks in `ids`.
fn findings_of<'a>(report: &'a Report, ids: &BTreeSet<&str>) -> impl Iterator<Item = &'a Finding> {
    report.runs.iter().filter(|r| ids.contains(r.check_id.as_str())).flat_map(|r| r.findings.iter())
}

pub fn diff<'a>(before: &'a Report, now: &'a Report) -> Diff<'a> {
    let before_ids = completed_ids(before);
    let now_ids = completed_ids(now);
    let compared: BTreeSet<&str> = before_ids.intersection(&now_ids).copied().collect();
    let every_check: BTreeSet<&str> = before.runs.iter().chain(&now.runs).map(|r| r.check_id.as_str()).collect();

    let before_keys: BTreeSet<_> = findings_of(before, &compared).filter(|f| is_problem(f)).map(key).collect();
    let now_keys: BTreeSet<_> = findings_of(now, &compared).filter(|f| is_problem(f)).map(key).collect();
    let new: Vec<&Finding> = findings_of(now, &compared).filter(|f| is_problem(f) && !before_keys.contains(&key(f))).collect();
    let resolved: Vec<&Finding> = findings_of(before, &compared).filter(|f| is_problem(f) && !now_keys.contains(&key(f))).collect();
    // The saved scores already count acceptances; recount only when they
    // would cover checks the comparison leaves out.
    let (score_before, score_now) = if compared.len() == every_check.len() {
        (before.score.value, now.score.value)
    } else {
        (score::compute(findings_of(before, &compared)).value, score::compute(findings_of(now, &compared)).value)
    };
    Diff {
        schema: DIFF_SCHEMA,
        since: before.started_at,
        now: now.started_at,
        unchanged: now_keys.intersection(&before_keys).count(),
        new,
        resolved,
        score_before,
        score_now,
        compared_checks: compared.len(),
        skipped_checks: every_check.len() - compared.len(),
    }
}

/// Text of a saved report: UTF-8 with or without a BOM, or UTF-16 with a BOM
/// (what `>` writes in Windows PowerShell 5.1).
fn decode(bytes: &[u8]) -> Result<String, String> {
    let utf8 = |b: &[u8]| std::str::from_utf8(b).map(str::to_owned).map_err(|e| format!("not valid UTF-8: {e}"));
    let utf16 = |rest: &[u8], unit: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = rest.as_chunks::<2>().0.iter().map(|c| unit(*c)).collect();
        String::from_utf16(&units).map_err(|e| format!("not valid UTF-16: {e}"))
    };
    match bytes {
        [0xEF, 0xBB, 0xBF, rest @ ..] => utf8(rest),
        [0xFF, 0xFE, rest @ ..] => utf16(rest, u16::from_le_bytes),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, u16::from_be_bytes),
        _ => utf8(bytes),
    }
}

/// Reads an earlier report: a `khandaq.report/1` document, `latest.json`, or
/// a bare report from older versions.
pub fn read_report(path: &std::path::Path) -> Result<Report, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let text = decode(&bytes).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    serde_json::from_str::<Report>(&text).map_err(|e| format!("{} is not an Al-Khandaq report: {e}", path.display()))
}

fn sarif_level(f: &Finding) -> &'static str {
    match f.status {
        Status::Fail if f.severity >= Severity::High => "error",
        Status::Fail | Status::Warn => "warning",
        _ => "note",
    }
}

/// SARIF 2.1.0: one rule per check, one result per Fail, Warn or Error finding.
/// Every result names the host as its logical location, since posture
/// findings have no source file.
pub fn sarif(doc: &ReportDocument) -> Value {
    // Exports are shared: findings that name people say it without the names.
    let doc = &doc.for_export();
    let r = &doc.report;
    let rules: Vec<Value> = r
        .runs
        .iter()
        .map(|run| {
            json!({
                "id": run.check_id,
                "name": run.check_id,
                "shortDescription": {"text": run.title},
            })
        })
        .collect();
    let results: Vec<Value> = r
        .findings()
        .filter(|f| matches!(f.status, Status::Fail | Status::Warn | Status::Error))
        .map(|f| {
            let mut message = f.summary.clone();
            if let Some(fix) = &f.remediation {
                message.push_str(&format!(" Fix: {fix}"));
            }
            let subject = f.evidence.get("subject").cloned().unwrap_or_default();
            json!({
                "ruleId": f.check_id,
                "level": sarif_level(f),
                "kind": if f.status == Status::Error { "review" } else { "fail" },
                "message": {"text": message},
                "locations": [{"logicalLocations": [{"name": doc.hostname, "kind": "module"}]}],
                "partialFingerprints": {"khandaq/v1": format!("{}|{}|{}", f.check_id, subject, f.summary)},
                "properties": {
                    "severity": f.severity,
                    "status": f.status,
                    "domain": f.domain,
                    "evidence": f.evidence,
                    "observed_at": f.observed_at,
                },
            })
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Al-Khandaq",
                "version": doc.product_version,
                "informationUri": "https://www.al-khandaq.com",
                "rules": rules,
            }},
            "invocations": [{"executionSuccessful": true, "startTimeUtc": r.started_at}],
            "properties": {
                "hostname": doc.hostname,
                "install_id": doc.install_id,
                "score": r.score.value,
                "verdict": r.score.verdict,
            },
            "results": results,
        }],
    })
}

/// RFC 4180 field: quoted when it holds a comma, quote or line break.
/// Cells that a spreadsheet would run as a formula get a leading `'`.
fn cell(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@']) { format!("'{s}") } else { s.to_owned() };
    if s.contains([',', '"', '\n', '\r']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s }
}

fn word<T: Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s,
        other => format!("{other:?}"),
    }
}

pub const CSV_HEADER: &str = "hostname,check_id,domain,severity,status,summary,subject,remediation,observed_at";

/// One row per finding (all of them; filter in the spreadsheet).
pub fn csv(doc: &ReportDocument) -> String {
    let doc = &doc.for_export();
    let mut out = String::from(CSV_HEADER);
    out.push_str("\r\n");
    for f in doc.report.findings() {
        let row = [
            cell(&doc.hostname),
            cell(&f.check_id),
            word(&f.domain),
            word(&f.severity),
            word(&f.status),
            cell(&f.summary),
            cell(f.evidence.get("subject").map(String::as_str).unwrap_or("")),
            cell(f.remediation.as_deref().unwrap_or("")),
            f.observed_at.to_rfc3339(),
        ];
        out.push_str(&row.join(","));
        out.push_str("\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Domain;

    fn report(findings: Vec<Finding>) -> Report {
        Report {
            started_at: khandaq_time::UtcTimestamp::now(),
            duration_ms: 1,
            elevated: true,
            platform: khandaq_core::PlatformInfo::detect(),
            score: score::compute(findings.iter()),
            runs: vec![CheckRun { check_id: "a".into(), title: "Check A".into(), duration_ms: 1, findings }],
        }
    }

    fn f(status: Status, summary: &str) -> Finding {
        Finding::new("a", Domain::Os, Severity::High, status, summary)
    }

    #[test]
    fn diff_lists_new_and_resolved_problems() {
        let before = report(vec![f(Status::Fail, "SMBv1 on"), f(Status::Warn, "port 8080"), f(Status::Pass, "ok")]);
        let now = report(vec![f(Status::Fail, "SMBv1 on"), f(Status::Fail, "RDP open")]);
        let d = diff(&before, &now);
        assert_eq!(d.new.iter().map(|f| f.summary.as_str()).collect::<Vec<_>>(), ["RDP open"]);
        assert_eq!(d.resolved.iter().map(|f| f.summary.as_str()).collect::<Vec<_>>(), ["port 8080"]);
        assert_eq!(d.unchanged, 1);
    }

    fn run(id: &str, findings: Vec<Finding>) -> CheckRun {
        CheckRun { check_id: id.into(), title: id.into(), duration_ms: 1, findings }
    }

    fn finding(id: &str, status: Status) -> Finding {
        Finding::new(id, Domain::Os, Severity::High, status, format!("{id} problem"))
    }

    fn report_of(runs: Vec<CheckRun>) -> Report {
        let score = score::compute(runs.iter().flat_map(|r| r.findings.iter()));
        Report {
            started_at: khandaq_time::UtcTimestamp::now(),
            duration_ms: 1,
            elevated: true,
            platform: khandaq_core::PlatformInfo::detect(),
            score,
            runs,
        }
    }

    /// QA: `scan --only ... --since full.json` listed every other check as
    /// RESOLVED and showed the score jump from 27 to 97.
    #[test]
    fn a_partial_scan_compares_only_what_ran() {
        let before = report_of(vec![
            run("os.a", vec![finding("os.a", Status::Fail)]),
            run("os.b", vec![finding("os.b", Status::Fail)]),
            run("os.c", vec![finding("os.c", Status::Fail)]),
        ]);
        let now = report_of(vec![run("os.a", vec![finding("os.a", Status::Fail)])]);
        let d = diff(&before, &now);
        assert!(d.resolved.is_empty(), "{:?}", d.resolved);
        assert!(d.new.is_empty());
        assert_eq!((d.unchanged, d.compared_checks, d.skipped_checks), (1, 1, 2));
        assert_eq!(d.score_before, d.score_now, "same problem, same score");
    }

    #[test]
    fn a_real_fix_in_a_partial_scan_is_resolved() {
        let before = report_of(vec![run("os.a", vec![finding("os.a", Status::Fail)]), run("os.b", vec![finding("os.b", Status::Fail)])]);
        let now = report_of(vec![run("os.a", vec![finding("os.a", Status::Pass)])]);
        let d = diff(&before, &now);
        assert_eq!(d.resolved.iter().map(|f| f.check_id.as_str()).collect::<Vec<_>>(), ["os.a"]);
        assert!(d.score_now > d.score_before);
    }

    #[test]
    fn a_full_scan_against_a_partial_report_invents_nothing_new() {
        let before = report_of(vec![run("os.a", vec![finding("os.a", Status::Pass)])]);
        let now = report_of(vec![run("os.a", vec![finding("os.a", Status::Pass)]), run("os.b", vec![finding("os.b", Status::Fail)])]);
        let d = diff(&before, &now);
        assert!(d.new.is_empty());
        assert_eq!(d.skipped_checks, 1);
    }

    #[test]
    fn a_check_that_errored_is_not_resolved() {
        let before = report_of(vec![run("os.a", vec![finding("os.a", Status::Fail)])]);
        let now = report_of(vec![run("os.a", vec![finding("os.a", Status::Error)])]);
        let d = diff(&before, &now);
        assert!(d.resolved.is_empty());
        assert_eq!((d.compared_checks, d.skipped_checks), (0, 1));
    }

    #[test]
    fn whole_reports_keep_their_saved_scores() {
        let mut before = report_of(vec![run("os.a", vec![finding("os.a", Status::Fail)])]);
        before.score.value = 42;
        let now = report_of(vec![run("os.a", vec![finding("os.a", Status::Fail)])]);
        let d = diff(&before, &now);
        assert_eq!(d.score_before, 42);
        assert_eq!(d.skipped_checks, 0);
    }

    #[test]
    fn reads_what_powershell_writes() {
        let json = "{\"schema\":\"caf\u{e9}\"}";
        let le: Vec<u8> = [0xFF, 0xFE].into_iter().chain(json.encode_utf16().flat_map(u16::to_le_bytes)).collect();
        let be: Vec<u8> = [0xFE, 0xFF].into_iter().chain(json.encode_utf16().flat_map(u16::to_be_bytes)).collect();
        let bom: Vec<u8> = [0xEF, 0xBB, 0xBF].into_iter().chain(json.bytes()).collect();
        for bytes in [le, be, bom, json.as_bytes().to_vec()] {
            assert_eq!(decode(&bytes).unwrap(), json);
        }
        assert!(decode(&[0xFF, 0xFE, 0x00, 0xD8]).is_err(), "lone surrogate");
        assert!(decode(&[0xC3]).is_err());
    }

    #[test]
    fn sarif_has_rules_results_and_levels() {
        let doc =
            ReportDocument::new(report(vec![f(Status::Fail, "bad"), f(Status::Pass, "fine"), f(Status::Warn, "meh")]), None, "PC1".into());
        let s = sarif(&doc);
        assert_eq!(s["version"], "2.1.0");
        let results = s["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 2, "passing findings are not results");
        assert_eq!(results[0]["level"], "error");
        assert_eq!(results[1]["level"], "warning");
        assert_eq!(results[0]["locations"][0]["logicalLocations"][0]["name"], "PC1");
        assert_eq!(s["runs"][0]["tool"]["driver"]["rules"][0]["id"], "a");
    }

    #[test]
    fn csv_quotes_and_defuses_formulas() {
        let mut bad = f(Status::Fail, "has, a \"comma\"");
        bad.remediation = Some("=HYPERLINK(\"x\")".into());
        let doc = ReportDocument::new(report(vec![bad]), None, "PC1".into());
        let text = csv(&doc);
        let mut lines = text.lines();
        assert_eq!(lines.next(), Some(CSV_HEADER));
        let row = lines.next().unwrap();
        assert!(row.starts_with("PC1,a,os,high,fail,\"has, a \"\"comma\"\"\",,"), "{row}");
        assert!(row.contains("\"'=HYPERLINK(\"\"x\"\")\""), "{row}");
    }
}
