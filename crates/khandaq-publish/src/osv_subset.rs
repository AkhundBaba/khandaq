//! The content bundle's OSV subset (`role = "osv"`), built from NVD CVE API
//! 2.0 pages for the products in `khandaq_software::vulns::catalog::PRODUCTS`.
//!
//! The daily content workflow downloads, for every catalog CPE
//! (`khandaq-publish catalog-cpes`), the NVD pages of
//! `virtualMatchString=cpe:2.3:a:<vendor>:<product>` into a folder; this turns
//! them into OSV records the agent reads offline
//! (`khandaq_software::vulns::osv`): one record per CVE, one `affected` entry
//! per product with an `ECOSYSTEM` range per NVD criterion, the CVSS base
//! score and the CISA KEV date in `database_specific`.
//!
//! The rules follow the agent's own NVD reading (`vulns::nvd::matches`), so
//! the offline answer matches what an opted-in NVD lookup would say:
//! criteria for other platforms, "every version" criteria and lower bounds
//! alone are left out; "runs on" configurations that name operating systems
//! but not Windows are skipped; rejected CVEs are dropped.

use std::collections::BTreeMap;
use std::path::Path;

use khandaq_software::vulns::{catalog, nvd};
use khandaq_time::UtcTimestamp;
use serde_json::{Value, json};

/// `(vendor, product)` as NVD writes them (CPE-escaped), every catalog product.
pub fn catalog_cpes() -> Vec<(&'static str, &'static str)> {
    let mut out: Vec<(&str, &str)> = catalog::PRODUCTS.iter().flat_map(|p| p.cpes.iter().copied()).collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// The OSV package name the agent matches: `vendor:product` without CPE escapes.
fn package_name(vendor: &str, product: &str) -> String {
    format!("{vendor}:{}", product.replace('\\', ""))
}

/// Platforms (CPE `target_sw`) a Windows desktop program can be (as `nvd::matches`).
fn windows_target(target_sw: &str) -> bool {
    matches!(target_sw, "*" | "-" | "windows" | "windows_10" | "windows_11" | "x64" | "x86")
}

/// What one criterion contributes: an exact version or a range of events.
#[derive(Debug, PartialEq)]
enum Part {
    Version(String),
    Range(Vec<Value>),
}

/// One `cpeMatch` entry, for the catalog CPE it names (if any).
fn criterion(m: &Value, cpes: &[(&str, &str)]) -> Option<((String, String), Part)> {
    if m["vulnerable"].as_bool() != Some(true) {
        return None;
    }
    let f = nvd::cpe_fields(m["criteria"].as_str()?);
    if f.len() < 13 || f[2] != "a" || !windows_target(&f[10]) {
        return None;
    }
    let (vendor, product) = cpes.iter().find(|(v, p)| f[3].eq_ignore_ascii_case(v) && f[4].eq_ignore_ascii_case(p))?;
    let key = (vendor.to_string(), product.to_string());
    let (ver, update) = (f[5].as_str(), f[6].as_str());
    if ver != "*" && ver != "-" {
        // An exact version. With an update field (Java 8 update 431) the
        // agent's version string differs; leave those to NVD.
        return matches!(update, "*" | "-").then(|| (key, Part::Version(ver.replace('\\', ""))));
    }
    let s = |k: &str| m[k].as_str();
    // OSV has no "introduced, exclusive"; such criteria are rare, leave them out.
    if s("versionStartExcluding").is_some() {
        return None;
    }
    let introduced = s("versionStartIncluding").unwrap_or("0");
    let end = match (s("versionEndExcluding"), s("versionEndIncluding")) {
        (Some(x), _) => json!({ "fixed": x }),
        (None, Some(x)) => json!({ "last_affected": x }),
        // "Every version" or a lower bound alone: too vague (as the agent's NVD reading).
        (None, None) => return None,
    };
    Some((key, Part::Range(vec![json!({ "introduced": introduced }), end])))
}

/// Whether a configuration is a "runs on" (AND) one naming operating systems but not Windows.
fn other_os_only(config: &Value) -> bool {
    if config["operator"].as_str() != Some("AND") {
        return false;
    }
    let os: Vec<&str> = config["nodes"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|n| n["cpeMatch"].as_array().into_iter().flatten())
        .filter(|m| m["vulnerable"].as_bool() == Some(false))
        .filter_map(|m| m["criteria"].as_str())
        .filter(|c| c.starts_with("cpe:2.3:o:"))
        .collect();
    !os.is_empty() && !os.iter().any(|c| c.starts_with("cpe:2.3:o:microsoft:windows"))
}

/// One NVD `cve` object as an OSV record for the catalog products it affects.
pub fn record(cve: &Value, cpes: &[(&str, &str)]) -> Option<Value> {
    let id = cve["id"].as_str()?;
    if cve["vulnStatus"].as_str() == Some("Rejected") {
        return None;
    }
    let mut per_product: BTreeMap<(String, String), (Vec<Value>, Vec<String>)> = BTreeMap::new();
    for config in cve["configurations"].as_array().into_iter().flatten() {
        if other_os_only(config) {
            continue;
        }
        for node in config["nodes"].as_array().into_iter().flatten() {
            for m in node["cpeMatch"].as_array().into_iter().flatten() {
                let Some((key, part)) = criterion(m, cpes) else { continue };
                let (ranges, versions) = per_product.entry(key).or_default();
                match part {
                    Part::Version(v) if !versions.contains(&v) => versions.push(v),
                    Part::Version(_) => {}
                    Part::Range(events) => {
                        let r = json!({ "type": "ECOSYSTEM", "events": events });
                        if !ranges.contains(&r) {
                            ranges.push(r);
                        }
                    }
                }
            }
        }
    }
    if per_product.is_empty() {
        return None;
    }
    let affected: Vec<Value> = per_product
        .into_iter()
        .map(|((vendor, product), (ranges, versions))| {
            let mut a = json!({ "package": { "ecosystem": "CPE", "name": package_name(&vendor, &product) } });
            if !ranges.is_empty() {
                a["ranges"] = Value::Array(ranges);
            }
            if !versions.is_empty() {
                a["versions"] = json!(versions);
            }
            a
        })
        .collect();
    let mut db = json!({ "source": "NVD CVE API 2.0" });
    if let Some(score) = nvd::cvss(&cve["metrics"]) {
        // One decimal, as NVD publishes it (f32 -> f64 would print 9.800000190734863).
        db["cvss"] = json!((f64::from(score) * 10.0).round() / 10.0);
    }
    if let Some(kev) = cve["cisaExploitAdd"].as_str() {
        db["kev"] = json!(kev);
    }
    let mut r = json!({ "id": id, "affected": affected, "database_specific": db });
    if let Some(summary) =
        cve["descriptions"].as_array().into_iter().flatten().find(|d| d["lang"].as_str() == Some("en")).and_then(|d| d["value"].as_str())
    {
        r["summary"] = json!(summary.chars().take(200).collect::<String>());
    }
    if let Some(modified) = cve["lastModified"].as_str() {
        r["modified"] = json!(modified);
    }
    Some(r)
}

/// Every NVD page (`*.json`) in `dir` as the wrapped OSV subset, newest first
/// by CVE id. Fails when a page does not parse or nothing matched.
pub fn build(dir: &Path, now: UtcTimestamp) -> Result<(Value, usize), String> {
    let cpes = catalog_cpes();
    let mut pages: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    pages.sort();
    if pages.is_empty() {
        return Err(format!("{} holds no NVD pages (*.json)", dir.display()));
    }
    let mut records: BTreeMap<String, Value> = BTreeMap::new();
    let mut seen = 0usize;
    for page in &pages {
        let text = std::fs::read_to_string(page).map_err(|e| format!("{}: {e}", page.display()))?;
        let v: Value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", page.display()))?;
        let list = v["vulnerabilities"].as_array().ok_or_else(|| format!("{}: not an NVD CVE API 2.0 page", page.display()))?;
        for item in list {
            seen += 1;
            let cve = &item["cve"];
            let Some(r) = record(cve, &cpes) else { continue };
            let id = r["id"].as_str().unwrap_or_default().to_string();
            // The same CVE on two products' pages: one record with both.
            match records.get_mut(&id) {
                Some(existing) => merge(existing, &r),
                None => {
                    records.insert(id, r);
                }
            }
        }
    }
    if records.is_empty() {
        return Err(format!("no CVE in {} pages ({seen} entries) affects a catalog product", pages.len()));
    }
    let n = records.len();
    let vulns: Vec<Value> = records.into_values().rev().collect();
    Ok((
        json!({ "generated": now.to_rfc3339_opts(khandaq_time::SecondsFormat::Secs, true), "source": "NVD CVE API 2.0 (khandaq-publish osv-subset)", "vulns": vulns }),
        n,
    ))
}

fn merge(into: &mut Value, other: &Value) {
    let Some(list) = into["affected"].as_array_mut() else { return };
    for a in other["affected"].as_array().into_iter().flatten() {
        if !list.iter().any(|x| x["package"] == a["package"]) {
            list.push(a.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cve(id: &str, configs: Value) -> Value {
        json!({ "cve": {
            "id": id, "vulnStatus": "Analyzed", "lastModified": "2026-11-01T00:00:00.000",
            "cisaExploitAdd": "2026-10-01",
            "descriptions": [{ "lang": "en", "value": "Heap overflow in the thing" }],
            "metrics": { "cvssMetricV31": [{ "type": "Primary", "cvssData": { "baseScore": 9.8 } }] },
            "configurations": configs
        }})
    }

    fn m(criteria: &str, extra: Value) -> Value {
        let mut v = json!({ "vulnerable": true, "criteria": criteria });
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    }

    #[test]
    fn records_read_back_through_the_agents_parser() {
        let dir = tempfile::tempdir().unwrap();
        let page = json!({ "vulnerabilities": [
            cve("CVE-2026-0001", json!([{ "nodes": [{ "cpeMatch": [
                m("cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*", json!({ "versionEndExcluding": "24.07" })),
                m("cpe:2.3:a:7-zip:7-zip:23.01:*:*:*:*:*:*:*", json!({})),
            ]}]}])),
            // Every version: too vague, dropped.
            cve("CVE-2026-0002", json!([{ "nodes": [{ "cpeMatch": [m("cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*", json!({}))] }]}])),
            // Runs on macOS only.
            cve("CVE-2026-0003", json!([{ "operator": "AND", "nodes": [
                { "cpeMatch": [m("cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*", json!({ "versionEndExcluding": "30.0" }))] },
                { "cpeMatch": [{ "vulnerable": false, "criteria": "cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*" }] }
            ]}])),
            // Not a catalog product.
            cve("CVE-2026-0004", json!([{ "nodes": [{ "cpeMatch": [m("cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", json!({ "versionEndExcluding": "2" }))] }]}])),
        ]});
        std::fs::write(dir.path().join("7-zip_0.json"), page.to_string()).unwrap();
        let (subset, n) = build(dir.path(), UtcTimestamp::now()).unwrap();
        assert_eq!(n, 1, "{subset:#}");
        let text = subset.to_string();
        let (records, made) = khandaq_software::vulns::osv::parse_dated(&text).unwrap();
        assert!(made.is_some(), "the generated date counts for its age");
        let packages = vec![("CPE".to_string(), "7-zip:7-zip".to_string())];
        let hit = khandaq_software::vulns::osv::matching(&records, &packages, "23.01");
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].id, "CVE-2026-0001");
        assert_eq!(hit[0].fixed.as_deref(), Some("24.07"));
        assert_eq!(hit[0].cvss, Some(9.8));
        assert_eq!(hit[0].kev_added.as_deref(), Some("2026-10-01"));
        assert!(khandaq_software::vulns::osv::matching(&records, &packages, "24.07").is_empty(), "fixed version");
    }

    #[test]
    fn escaped_products_and_exact_versions() {
        let cpes = [("notepad-plus-plus", "notepad\\+\\+")];
        let r = record(
            &cve("CVE-2026-0005", json!([{ "nodes": [{ "cpeMatch": [
                m("cpe:2.3:a:notepad-plus-plus:notepad\\+\\+:8.6.1:*:*:*:*:*:*:*", json!({})),
                m("cpe:2.3:a:notepad-plus-plus:notepad\\+\\+:*:*:*:*:*:*:*:*", json!({ "versionStartIncluding": "8.0", "versionEndIncluding": "8.5" })),
                // Another platform.
                m("cpe:2.3:a:notepad-plus-plus:notepad\\+\\+:*:*:*:*:*:android:*:*", json!({ "versionEndExcluding": "9" })),
            ]}]}]))["cve"],
            &cpes,
        )
        .unwrap();
        let a = &r["affected"][0];
        assert_eq!(a["package"]["name"], "notepad-plus-plus:notepad++");
        assert_eq!(a["versions"], json!(["8.6.1"]));
        assert_eq!(a["ranges"].as_array().unwrap().len(), 1);
        assert_eq!(a["ranges"][0]["events"], json!([{ "introduced": "8.0" }, { "last_affected": "8.5" }]));
    }

    #[test]
    fn the_catalog_has_cpes_and_an_empty_folder_fails() {
        assert!(catalog_cpes().len() > 40);
        let dir = tempfile::tempdir().unwrap();
        assert!(build(dir.path(), UtcTimestamp::now()).is_err());
    }
}
