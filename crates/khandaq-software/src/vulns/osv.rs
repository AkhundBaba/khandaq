//! The content bundle's OSV subset: vulnerability records in the OSV schema
//! (<https://ossf.github.io/osv-schema/>) for the products in
//! [`super::catalog::PRODUCTS`], so the check works offline and without NVD.
//!
//! The file (`role = "osv"` in the signed bundle) is a JSON array of OSV
//! records, or `{"vulns": [...]}`. A record's `affected[].package` names the
//! product either by its CPE, `{"ecosystem": "CPE", "name": "<vendor>:<product>"}`,
//! or by a real OSV ecosystem where one exists (`Bitnami`/`node`, `python`, `git`,
//! `php`, ...). Ranges use `ECOSYSTEM` or `SEMVER` events. A CVSS base score is
//! read from `database_specific.cvss` or computed from a `CVSS_V3` vector; a
//! KEV date from `database_specific.kev`. The wrapped form may say when it was
//! made (`"generated": "2026-11-04T00:00:00Z"`); that date counts for its age.

use std::path::PathBuf;
use std::time::Duration;

use khandaq_time::UtcTimestamp;
use serde::Deserialize;
use serde_json::Value;

use super::{Aged, Vuln};
use crate::{cache, version};

pub const FILE_NAME: &str = "osv_apps.json";
/// Older than this, the subset is out of date (also used by the Ubuntu check).
pub const MAX_AGE: Duration = super::MAX_AGE;

#[derive(Debug, Clone, Deserialize)]
pub struct Record {
    pub id: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub affected: Vec<Affected>,
    #[serde(default)]
    pub severity: Vec<SeverityEntry>,
    #[serde(default)]
    pub database_specific: Value,
    #[serde(default)]
    pub withdrawn: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Affected {
    pub package: Package,
    #[serde(default)]
    pub ranges: Vec<Range>,
    #[serde(default)]
    pub versions: Vec<String>,
    /// Bitnami puts the CVSS vector here rather than on the record.
    #[serde(default)]
    pub severity: Vec<SeverityEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Package {
    pub ecosystem: String,
    pub name: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Range {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub events: Vec<Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SeverityEntry {
    #[serde(rename = "type")]
    pub kind: String,
    pub score: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum FileShape {
    List(Vec<Record>),
    Wrapped {
        vulns: Vec<Record>,
        /// When the subset was made (RFC 3339), if the publisher says.
        #[serde(default)]
        generated: Option<String>,
    },
}

pub fn parse(body: &str) -> Result<Vec<Record>, String> {
    parse_dated(body).map(|(r, _)| r)
}

/// The records and, for the wrapped form, the date the subset was made.
pub fn parse_dated(body: &str) -> Result<(Vec<Record>, Option<UtcTimestamp>), String> {
    match serde_json::from_str::<FileShape>(body).map_err(|e| format!("OSV subset does not parse: {e}"))? {
        FileShape::List(v) => Ok((v, None)),
        FileShape::Wrapped { vulns, generated } => Ok((vulns, generated.as_deref().and_then(super::parse_date))),
    }
}

/// The installed subset whatever its age. Its age is the older of the file's
/// (when it was installed) and the date inside it: an old bundle imported
/// today is still old data.
pub fn snapshot() -> Option<Aged<Vec<Record>>> {
    let (path, file_age) = cache::newest(FILE_NAME)?;
    let text = std::fs::read_to_string(&path).ok()?;
    snapshot_from(&text, file_age, UtcTimestamp::now())
}

/// [`snapshot`] from a file's text and age, for tests.
pub fn snapshot_from(text: &str, file_age: Duration, now: UtcTimestamp) -> Option<Aged<Vec<Record>>> {
    let (records, made) = parse_dated(text).ok()?;
    if records.is_empty() {
        return None;
    }
    Some(Aged { data: records, age: super::older(file_age, made, now) })
}

/// Installs the bundle's subset into the feed cache. Refused unless it parses.
pub fn install_snapshot(body: &str) -> Result<PathBuf, String> {
    let records = parse(body)?;
    if records.is_empty() {
        return Err("OSV subset lists no vulnerabilities".into());
    }
    cache::store(FILE_NAME, body).ok_or_else(|| "no writable cache folder for the OSV subset".into())
}

/// Whether `version` is inside one OSV range (events in ascending order).
pub fn in_range(range: &Range, version: &str) -> Option<Bound> {
    if range.kind != "ECOSYSTEM" && range.kind != "SEMVER" {
        return None;
    }
    let mut affected = false;
    for e in &range.events {
        if let Some(v) = e["introduced"].as_str() {
            if v == "0" || version::compare(version, v).is_ge() {
                affected = true;
            }
        } else if let Some(v) = e["fixed"].as_str() {
            if affected {
                if version::compare(version, v).is_ge() {
                    affected = false;
                } else {
                    // Below this fix: inside this interval; later events are higher.
                    return Some(Bound::Fixed(v.to_string()));
                }
            }
        } else if let Some(v) = e["last_affected"].as_str()
            && affected
        {
            if version::compare(version, v).is_gt() {
                affected = false;
            } else {
                return Some(Bound::LastAffected(v.to_string()));
            }
        }
    }
    affected.then_some(Bound::Open)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bound {
    Fixed(String),
    LastAffected(String),
    /// Affected with no fix published.
    Open,
}

/// Records affecting `version` of a product known by any of `packages`
/// (`(ecosystem, name)` pairs).
pub fn matching(records: &[Record], packages: &[(String, String)], version: &str) -> Vec<Vuln> {
    let mut out: Vec<Vuln> = Vec::new();
    for r in records.iter().filter(|r| r.withdrawn.is_none()) {
        let mut hit = false;
        let (mut fixed, mut last) = (None::<String>, None::<String>);
        for a in &r.affected {
            let pkg_ok = packages
                .iter()
                .any(|(eco, name)| a.package.ecosystem.eq_ignore_ascii_case(eco) && a.package.name.eq_ignore_ascii_case(name));
            if !pkg_ok {
                continue;
            }
            if a.versions.iter().any(|v| version::compare(v, version).is_eq()) {
                hit = true;
            }
            for range in &a.ranges {
                match in_range(range, version) {
                    Some(Bound::Fixed(v)) => {
                        hit = true;
                        fixed = Some(v);
                    }
                    Some(Bound::LastAffected(v)) => {
                        hit = true;
                        last = Some(v);
                    }
                    Some(Bound::Open) => hit = true,
                    None => {}
                }
            }
        }
        if !hit {
            continue;
        }
        let id = cve_id(r);
        if out.iter().any(|v| v.id == id) {
            continue;
        }
        out.push(Vuln {
            id,
            cvss: score(r),
            kev_added: r.database_specific["kev"].as_str().map(str::to_string),
            fixed,
            last_affected: last,
            summary: r.summary.clone(),
        });
    }
    out
}

/// The CVE id of a record: its id, or the first CVE alias, else its own id.
fn cve_id(r: &Record) -> String {
    if r.id.starts_with("CVE-") {
        return r.id.clone();
    }
    r.aliases.iter().find(|a| a.starts_with("CVE-")).cloned().unwrap_or_else(|| r.id.clone())
}

fn score(r: &Record) -> Option<f32> {
    if let Some(s) = r.database_specific["cvss"].as_f64() {
        return Some(s as f32);
    }
    r.severity
        .iter()
        .chain(r.affected.iter().flat_map(|a| a.severity.iter()))
        .find(|s| s.kind == "CVSS_V3")
        .and_then(|s| cvss3_base(&s.score))
}

/// CVSS 3.0/3.1 base score from a vector such as
/// `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (9.8).
pub fn cvss3_base(vector: &str) -> Option<f32> {
    let mut m = std::collections::HashMap::new();
    for part in vector.split('/').skip(1) {
        let (k, v) = part.split_once(':')?;
        m.insert(k, v);
    }
    let changed = *m.get("S")? == "C";
    let av = match *m.get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let ac = match *m.get("AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let pr = match (*m.get("PR")?, changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let ui = match *m.get("UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let cia = |k: &str| -> Option<f64> {
        Some(match *m.get(k)? {
            "H" => 0.56,
            "L" => 0.22,
            "N" => 0.0,
            _ => return None,
        })
    };
    let iss = 1.0 - (1.0 - cia("C")?) * (1.0 - cia("I")?) * (1.0 - cia("A")?);
    let impact = if changed { 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02f64).powi(15) } else { 6.42 * iss };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let expl = 8.22 * av * ac * pr * ui;
    let raw = if changed { (1.08 * (impact + expl)).min(10.0) } else { (impact + expl).min(10.0) };
    Some(roundup(raw) as f32)
}

/// CVSS 3.1 Roundup: the smallest one-decimal number not below `x`.
fn roundup(x: f64) -> f64 {
    let i = (x * 100_000.0).round() as i64;
    if i % 10_000 == 0 { i as f64 / 100_000.0 } else { ((i / 10_000) + 1) as f64 / 10.0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cvss_vectors() {
        assert_eq!(cvss3_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), Some(9.8));
        assert_eq!(cvss3_base("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"), Some(7.4));
        assert_eq!(cvss3_base("CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"), Some(7.8));
        assert_eq!(cvss3_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), Some(6.1));
        assert_eq!(cvss3_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), Some(0.0));
        assert_eq!(cvss3_base("garbage"), None);
    }

    #[test]
    fn bitnami_style_records_match_by_range() {
        let body = r#"[{"id":"BIT-node-2023-46809","aliases":["CVE-2023-46809"],
          "affected":[{"package":{"ecosystem":"Bitnami","name":"node"},"ranges":[{"type":"SEMVER","events":[
            {"introduced":"0"},{"fixed":"18.19.1"},{"introduced":"19.0.0"},{"fixed":"20.11.1"},{"introduced":"21.0.0"},{"fixed":"21.6.1"}]}],
            "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"}]}]},
          {"id":"CVE-2099-1","affected":[{"package":{"ecosystem":"CPE","name":"7-zip:7-zip"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"9.0"},{"last_affected":"24.09"}]}]}],
           "database_specific":{"cvss":5.5,"kev":"2099-01-01"}}]"#;
        let recs = parse(body).unwrap();
        let node = [("Bitnami".to_string(), "node".to_string())];
        let hit = matching(&recs, &node, "20.10.0");
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].id, "CVE-2023-46809");
        assert_eq!(hit[0].fixed.as_deref(), Some("20.11.1"));
        assert_eq!(hit[0].cvss, Some(7.4));
        assert!(matching(&recs, &node, "20.11.1").is_empty());
        assert!(matching(&recs, &node, "18.20.0").is_empty());
        assert_eq!(matching(&recs, &node, "21.0.0")[0].fixed.as_deref(), Some("21.6.1"));

        let zip = [("CPE".to_string(), "7-zip:7-zip".to_string())];
        let z = matching(&recs, &zip, "24.09.00.0");
        assert_eq!(z[0].last_affected.as_deref(), Some("24.09"));
        assert_eq!(z[0].kev_added.as_deref(), Some("2099-01-01"));
        assert!(matching(&recs, &zip, "25.00").is_empty());
        assert!(matching(&recs, &zip, "8.0").is_empty());
    }

    #[test]
    fn wrapped_files_parse_and_empty_ones_are_refused() {
        assert_eq!(parse(r#"{"vulns":[]}"#).unwrap().len(), 0);
        assert!(parse("[1]").is_err());
    }
}
