//! EPSS (FIRST.org Exploit Prediction Scoring System): the probability that a
//! CVE is exploited in the next 30 days.
//!
//! Scores come from the content bundle's daily CSV (`role = "epss"`, FIRST's
//! own format: a `#model_version...,score_date:...` line, then
//! `cve,epss,percentile`). Only with the person's agreement, CVEs it does not
//! list are asked of the public API (`https://api.first.org/data/v1/epss?cve=...`),
//! 100 at a time, cached a day. The order is decided in [`super`].
//! EPSS is published by FIRST; see <https://www.first.org/epss/user-guide>.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use khandaq_time::UtcTimestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::Aged;
use crate::cache;

pub const FILE_NAME: &str = "epss_scores.csv";
pub const API: &str = khandaq_core::privacy::connections::EPSS.url;
const API_CACHE: &str = "epss_api.json";
const API_MAX_AGE: u64 = 24 * 60 * 60;
const BATCH: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Score {
    pub epss: f32,
    pub percentile: f32,
}

/// Parses FIRST's CSV, keeping only `wanted` CVEs (all when empty).
pub fn parse_csv(body: &str, wanted: &[&str]) -> HashMap<String, Score> {
    let mut out = HashMap::new();
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("cve,") {
            continue;
        }
        let mut cols = line.split(',');
        let (Some(cve), Some(e), Some(p)) = (cols.next(), cols.next(), cols.next()) else { continue };
        if !wanted.is_empty() && !wanted.contains(&cve) {
            continue;
        }
        if let (Ok(epss), Ok(percentile)) = (e.parse(), p.parse()) {
            out.insert(cve.to_string(), Score { epss, percentile });
        }
    }
    out
}

/// Installs the bundle's CSV. Refused unless it holds at least one score.
pub fn install_snapshot(body: &str) -> Result<PathBuf, String> {
    let mut lines = body.lines().filter(|l| !l.starts_with('#'));
    if lines.next().map(str::trim) != Some("cve,epss,percentile") {
        return Err("EPSS file has no `cve,epss,percentile` header".into());
    }
    if parse_csv(body, &[]).is_empty() {
        return Err("EPSS file lists no scores".into());
    }
    cache::store(FILE_NAME, body).ok_or_else(|| "no writable cache folder for the EPSS scores".into())
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct ApiCache {
    /// CVE -> (score, unix seconds fetched).
    scores: BTreeMap<String, (Option<Score>, u64)>,
}

/// What one API lookup found.
#[derive(Debug, Default)]
pub struct Lookup {
    pub scores: HashMap<String, Score>,
    pub api_calls: usize,
    pub error: Option<String>,
}

/// FIRST's `score_date` from the CSV's first line
/// (`#model_version:v2025.03.14,score_date:2026-11-04T00:00:00+0000`).
pub fn score_date(body: &str) -> Option<UtcTimestamp> {
    let first = body.lines().next()?.trim();
    let rest = first.strip_prefix('#')?;
    let date = rest.split(',').find_map(|kv| kv.trim().strip_prefix("score_date:"))?;
    super::parse_date(date)
}

/// The installed CSV whatever its age; the age is the older of the file's
/// and its `score_date`.
pub fn snapshot() -> Option<Aged<String>> {
    let (path, file_age) = cache::newest(FILE_NAME)?;
    let text = std::fs::read_to_string(path).ok()?;
    Some(snapshot_from(text, file_age, UtcTimestamp::now()))
}

/// [`snapshot`] from a file's text and age, for tests.
pub fn snapshot_from(text: String, file_age: Duration, now: UtcTimestamp) -> Aged<String> {
    let age = super::older(file_age, score_date(&text), now);
    Aged { data: text, age }
}

/// Scores for `cves` from FIRST's API (`api.first.org`): answers cached
/// within a day as they are, the rest asked, 100 at a time. Network: reached
/// only through the check's opt-in guard, and asks the privacy registry again.
pub fn api_lookup(cves: &[&str]) -> Lookup {
    let mut out = Lookup::default();
    if cves.is_empty() || !khandaq_core::privacy::allowed(&khandaq_core::privacy::connections::EPSS) {
        return out;
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let mut api: ApiCache = cache::newest(API_CACHE)
        .and_then(|(p, _)| std::fs::read_to_string(p).ok())
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    let mut missing: Vec<&str> = Vec::new();
    for c in cves {
        match api.scores.get(*c) {
            Some((s, at)) if now.saturating_sub(*at) < API_MAX_AGE => {
                if let Some(s) = s {
                    out.scores.insert(c.to_string(), *s);
                }
            }
            _ => missing.push(c),
        }
    }
    if !missing.is_empty() {
        let agent = crate::http::agent(Duration::from_secs(30));
        for chunk in missing.chunks(BATCH) {
            out.api_calls += 1;
            match fetch(&agent, chunk) {
                Ok(found) => {
                    for c in chunk {
                        let s = found.get(*c).copied();
                        if let Some(s) = s {
                            out.scores.insert(c.to_string(), s);
                        }
                        api.scores.insert(c.to_string(), (s, now));
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, "EPSS lookup failed");
                    out.error = Some(e);
                    break;
                }
            }
        }
        api.scores.retain(|_, (_, at)| now.saturating_sub(*at) < 7 * API_MAX_AGE);
        if let Ok(body) = serde_json::to_string(&api) {
            cache::store(API_CACHE, &body);
        }
    }
    // The API failed: an expired answer (kept a week) still beats none. EPSS
    // decides a finding's severity, so a score that blinks in and out would
    // make the finding change between two scans.
    for c in cves {
        if !out.scores.contains_key(*c)
            && let Some((Some(s), _)) = api.scores.get(*c)
        {
            out.scores.insert(c.to_string(), *s);
        }
    }
    out
}

fn fetch(agent: &ureq::Agent, cves: &[&str]) -> Result<HashMap<String, Score>, String> {
    let mut resp = agent.get(API).query("cve", cves.join(",")).call().map_err(|e| format!("EPSS request failed: {e}"))?;
    let body =
        resp.body_mut().with_config().limit(8 * 1024 * 1024).read_to_string().map_err(|e| format!("EPSS response unreadable: {e}"))?;
    parse_api(&body)
}

/// The API's JSON: `{"data":[{"cve":"CVE-..","epss":"0.00043","percentile":"0.08"}]}`.
pub fn parse_api(body: &str) -> Result<HashMap<String, Score>, String> {
    let v: Value = serde_json::from_str(body).map_err(|e| format!("EPSS response did not parse: {e}"))?;
    let num = |x: &Value| x.as_str().and_then(|s| s.parse().ok()).or_else(|| x.as_f64().map(|f| f as f32));
    Ok(v["data"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|d| Some((d["cve"].as_str()?.to_string(), Score { epss: num(&d["epss"])?, percentile: num(&d["percentile"])? })))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_first_csv_and_api() {
        let csv = "#model_version:v2025.03.14,score_date:2026-11-04T00:00:00+0000\ncve,epss,percentile\nCVE-2025-0411,0.31102,0.96707\nCVE-2024-1,0.00043,0.0815\n";
        let all = parse_csv(csv, &[]);
        assert_eq!(all.len(), 2);
        assert_eq!(all["CVE-2025-0411"].epss, 0.31102);
        assert_eq!(parse_csv(csv, &["CVE-2024-1"]).len(), 1);
        let api = parse_api(
            r#"{"status":"OK","data":[{"cve":"CVE-2025-0411","epss":"0.311020000","percentile":"0.967070000","date":"2026-11-04"}]}"#,
        )
        .unwrap();
        assert!((api["CVE-2025-0411"].percentile - 0.96707).abs() < 1e-6);
        assert_eq!(score_date(csv).unwrap().to_rfc3339(), "2026-11-04T00:00:00+00:00");
        assert_eq!(
            score_date(
                "cve,epss,percentile
"
            ),
            None
        );
    }
}
