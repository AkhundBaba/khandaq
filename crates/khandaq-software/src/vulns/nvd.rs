//! NVD CVE API 2.0 fallback: CVEs whose CPE configurations include one
//! installed version (`virtualMatchString=cpe:2.3:a:<vendor>:<product>:<version>`).
//!
//! NVD matches the version ranges itself; every returned configuration is
//! still re-checked here ([`matches`]) so a CVE only counts when a vulnerable
//! CPE for this product and version, on Windows or any platform, is in it.
//!
//! Requests go through the shared HTTPS client, which honours
//! `HTTPS_PROXY`/`NO_PROXY` (the agent's `[network] proxy`). Without an API key
//! NVD allows 5 requests per 30 s, so requests are spaced 6.5 s apart; with
//! `KHANDAQ_NVD_API_KEY` (the agent's `[network] nvd_api_key`) 0.7 s. Answers
//! are cached for a day per product and version.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::Vuln;
use crate::{cache, version};

pub const API: &str = khandaq_core::privacy::connections::NVD.url;
pub const API_KEY_ENV: &str = "KHANDAQ_NVD_API_KEY";
const CACHE: &str = "nvd_apps.json";
const MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const KEEP: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const PAGE: usize = 2000;
const MAX_BYTES: u64 = 96 * 1024 * 1024;

/// A CPE to ask NVD about: `vendor:product:version[:update]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cpe {
    pub vendor: &'static str,
    pub product: &'static str,
    pub version: String,
    /// The CPE update field (`update_431` for Java 8u431), when the product uses it.
    pub update: Option<String>,
}

impl Cpe {
    pub fn match_string(&self) -> String {
        match &self.update {
            Some(u) => format!("cpe:2.3:a:{}:{}:{}:{u}", self.vendor, self.product, self.version),
            None => format!("cpe:2.3:a:{}:{}:{}", self.vendor, self.product, self.version),
        }
    }

    fn cache_key(&self) -> String {
        self.match_string()
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct CacheFile {
    entries: BTreeMap<String, Entry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    /// Unix seconds.
    fetched: u64,
    vulns: Vec<Vuln>,
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn load_cache() -> CacheFile {
    cache::newest(CACHE).and_then(|(p, _)| std::fs::read_to_string(p).ok()).and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

/// Results of one run: CVEs per CPE, plus what could not be fetched.
#[derive(Debug, Default)]
pub struct Fetched {
    pub by_cpe: BTreeMap<String, Vec<Vuln>>,
    pub errors: Vec<String>,
    pub requests: usize,
    pub from_cache: usize,
    /// CPEs whose answer is an expired cache entry because NVD could not be
    /// asked (or the time budget ran out), with its age in seconds. The
    /// findings built from them are the last good ones, not new ones.
    pub stale: BTreeMap<String, u64>,
    /// CPEs with no answer at all yet (never fetched, and NVD not asked or failing).
    pub unchecked: Vec<String>,
}

/// Spacing between requests, process-wide.
static LAST: Mutex<Option<Instant>> = Mutex::new(None);

fn api_key() -> Option<String> {
    std::env::var(API_KEY_ENV).ok().map(|k| k.trim().to_string()).filter(|k| !k.is_empty())
}

fn pace(keyed: bool) {
    let gap = if keyed { Duration::from_millis(700) } else { Duration::from_millis(6500) };
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(t) = *last {
        let since = t.elapsed();
        if since < gap {
            std::thread::sleep(gap - since);
        }
    }
    *last = Some(Instant::now());
}

/// Time one scan spends asking NVD. The keyless rate limit is one request
/// per 6.5 s, so a cold cache of 20 products would hold a scan for two
/// minutes; instead each scan fills what the budget allows (never-seen CPEs
/// first), the rest is reported as not looked up yet or served stale, and
/// the next scan continues where this one stopped.
pub const TIME_BUDGET: Duration = Duration::from_secs(20);

/// CVEs for each CPE: fresh cache entries as they are, the rest from NVD
/// (at most `budget` requests and [`TIME_BUDGET`]; the rest use a stale
/// entry, marked in [`Fetched::stale`], or are reported in [`Fetched::unchecked`]).
pub fn fetch(cpes: &[Cpe], budget: usize) -> Fetched {
    fetch_within(load_cache(), cpes, budget, TIME_BUDGET, query, save)
}

fn fetch_within(
    mut file: CacheFile,
    cpes: &[Cpe],
    budget: usize,
    time: Duration,
    mut ask: impl FnMut(&ureq::Agent, &Cpe, Option<&str>, &mut usize) -> Result<Vec<Vuln>, String>,
    mut persist: impl FnMut(&mut CacheFile, u64),
) -> Fetched {
    let now = now_secs();
    let started = Instant::now();
    let mut out = Fetched::default();
    let key = api_key();
    let agent = crate::http::agent(Duration::from_secs(30));
    // Fresh entries first; then what is missing, never-fetched before expired
    // (an expired answer is a fine stand-in; a missing one is nothing).
    let mut todo: Vec<(&Cpe, String, Option<Entry>)> = Vec::new();
    for cpe in cpes {
        let k = cpe.cache_key();
        if out.by_cpe.contains_key(&k) || todo.iter().any(|(_, tk, _)| *tk == k) {
            continue;
        }
        let cached = file.entries.get(&k).cloned();
        match cached {
            Some(e) if now.saturating_sub(e.fetched) < MAX_AGE.as_secs() => {
                out.by_cpe.insert(k, e.vulns);
                out.from_cache += 1;
            }
            other => todo.push((cpe, k, other)),
        }
    }
    todo.sort_by_key(|(_, _, cached)| cached.is_some());
    // After one failure (offline, throttled) the rest are not tried: each
    // would only wait for its own timeout.
    let mut broken = false;
    for (cpe, k, cached) in todo {
        let out_of_budget = out.requests >= budget || started.elapsed() >= time;
        if !broken && !out_of_budget {
            match ask(&agent, cpe, key.as_deref(), &mut out.requests) {
                Ok(vulns) => {
                    file.entries.insert(k.clone(), Entry { fetched: now, vulns: vulns.clone() });
                    out.by_cpe.insert(k, vulns);
                    // Saved at once: a scan that is stopped halfway keeps what it learned.
                    persist(&mut file, now);
                    continue;
                }
                Err(e) => {
                    tracing::warn!(cpe = %k, error = %e, "NVD lookup failed");
                    out.errors.push(format!("{k}: {e}"));
                    broken = true;
                }
            }
        } else if out_of_budget && !broken {
            out.errors.push(format!("{k}: not looked up yet (this scan's NVD time or request budget is used)"));
        }
        match cached {
            Some(e) => {
                out.stale.insert(k.clone(), now.saturating_sub(e.fetched));
                out.by_cpe.insert(k, e.vulns);
                out.from_cache += 1;
            }
            None => out.unchecked.push(k),
        }
    }
    out
}

fn save(file: &mut CacheFile, now: u64) {
    file.entries.retain(|_, e| now.saturating_sub(e.fetched) < KEEP.as_secs());
    if let Ok(body) = serde_json::to_string(file) {
        cache::store(CACHE, &body);
    }
}

fn query(agent: &ureq::Agent, cpe: &Cpe, key: Option<&str>, requests: &mut usize) -> Result<Vec<Vuln>, String> {
    let mut all = Vec::new();
    let mut start = 0usize;
    loop {
        pace(key.is_some());
        *requests += 1;
        let mut req = agent
            .get(API)
            .query("virtualMatchString", cpe.match_string())
            .query("noRejected", "")
            .query("resultsPerPage", PAGE.to_string())
            .query("startIndex", start.to_string());
        if let Some(k) = key {
            req = req.header("apiKey", k);
        }
        let mut resp = req.call().map_err(|e| format!("NVD request failed: {e}"))?;
        let body = resp.body_mut().with_config().limit(MAX_BYTES).read_to_string().map_err(|e| format!("NVD response unreadable: {e}"))?;
        let page: Value = serde_json::from_str(&body).map_err(|e| format!("NVD response did not parse: {e}"))?;
        let total = page["totalResults"].as_u64().unwrap_or(0) as usize;
        let items = page["vulnerabilities"].as_array().cloned().unwrap_or_default();
        let n = items.len();
        all.extend(items.iter().filter_map(|v| parse_cve(&v["cve"], cpe)));
        start += n;
        // At most five pages (10 000 CVEs) for one version; nothing real comes close.
        if n == 0 || start >= total || start >= 5 * PAGE {
            break;
        }
    }
    Ok(all)
}

/// One NVD `cve` object as a [`Vuln`], when one of its configurations really
/// covers `cpe` (see the module docs).
pub fn parse_cve(cve: &Value, cpe: &Cpe) -> Option<Vuln> {
    let id = cve["id"].as_str()?;
    if cve["vulnStatus"].as_str() == Some("Rejected") {
        return None;
    }
    let mut fixed: Option<String> = None;
    let mut last_affected: Option<String> = None;
    let mut hit = false;
    for config in cve["configurations"].as_array().into_iter().flatten() {
        let nodes: Vec<&Value> = config["nodes"].as_array().into_iter().flatten().collect();
        // "Runs on" platform nodes (AND configurations): skip when they name
        // operating systems and none of them is Windows.
        if config["operator"].as_str() == Some("AND") {
            let os: Vec<&str> = nodes
                .iter()
                .flat_map(|n| n["cpeMatch"].as_array().into_iter().flatten())
                .filter(|m| m["vulnerable"].as_bool() == Some(false))
                .filter_map(|m| m["criteria"].as_str())
                .filter(|c| c.starts_with("cpe:2.3:o:"))
                .collect();
            if !os.is_empty() && !os.iter().any(|c| c.starts_with("cpe:2.3:o:microsoft:windows")) {
                continue;
            }
        }
        for node in nodes {
            for m in node["cpeMatch"].as_array().into_iter().flatten() {
                if m["vulnerable"].as_bool() != Some(true) {
                    continue;
                }
                if let Some(range) = matches(m, cpe) {
                    hit = true;
                    match range {
                        Bound::Fixed(v) => keep_max(&mut fixed, v),
                        Bound::LastAffected(v) => keep_max(&mut last_affected, v),
                        Bound::Exact => {}
                    }
                }
            }
        }
    }
    if !hit {
        return None;
    }
    Some(Vuln {
        id: id.to_string(),
        cvss: cvss(&cve["metrics"]),
        kev_added: cve["cisaExploitAdd"].as_str().map(str::to_string),
        fixed,
        last_affected,
        summary: cve["descriptions"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|d| d["lang"].as_str() == Some("en"))
            .and_then(|d| d["value"].as_str())
            .map(|s| s.chars().take(200).collect()),
    })
}

fn keep_max(slot: &mut Option<String>, v: &str) {
    if slot.as_deref().is_none_or(|cur| version::compare(v, cur).is_gt()) {
        *slot = Some(v.to_string());
    }
}

/// What a matching CPE criterion says about the fix.
#[derive(Debug, PartialEq, Eq)]
pub enum Bound<'a> {
    /// `versionEndExcluding`: the first fixed version.
    Fixed(&'a str),
    /// `versionEndIncluding`: the last vulnerable one.
    LastAffected(&'a str),
    /// The criterion names this exact version.
    Exact,
}

/// Splits a CPE 2.3 formatted string at unescaped colons.
pub fn cpe_fields(criteria: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = criteria.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                cur.push(c);
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            ':' => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// Platforms (CPE `target_sw`) a Windows desktop program can be.
fn windows_target(target_sw: &str) -> bool {
    matches!(target_sw, "*" | "-" | "windows" | "windows_10" | "windows_11" | "x64" | "x86")
}

/// Whether one `cpeMatch` entry covers `cpe`. Criteria naming no version and no
/// range ("every version", common in old or unanalysed records) are ignored as too vague.
pub fn matches<'a>(m: &'a Value, cpe: &Cpe) -> Option<Bound<'a>> {
    let f = cpe_fields(m["criteria"].as_str()?);
    if f.len() < 13 || f[2] != "a" || !f[3].eq_ignore_ascii_case(cpe.vendor) || !f[4].eq_ignore_ascii_case(cpe.product) {
        return None;
    }
    if !windows_target(&f[10]) {
        return None;
    }
    let (ver, update) = (f[5].as_str(), f[6].as_str());
    if ver != "*" && ver != "-" {
        let same = version::compare(ver, &cpe.version).is_eq();
        let same_update = match (&cpe.update, update) {
            (_, "*" | "-") => true,
            (Some(u), x) => u.eq_ignore_ascii_case(x),
            (None, _) => false,
        };
        return (same && same_update).then_some(Bound::Exact);
    }
    let v = cpe.version.as_str();
    let s = |k: &str| m[k].as_str();
    let (start_inc, start_exc, end_inc, end_exc) =
        (s("versionStartIncluding"), s("versionStartExcluding"), s("versionEndIncluding"), s("versionEndExcluding"));
    if start_inc.is_none() && start_exc.is_none() && end_inc.is_none() && end_exc.is_none() {
        return None;
    }
    if start_inc.is_some_and(|x| version::compare(v, x).is_lt()) || start_exc.is_some_and(|x| version::compare(v, x).is_le()) {
        return None;
    }
    if let Some(x) = end_exc {
        return version::compare(v, x).is_lt().then_some(Bound::Fixed(x));
    }
    if let Some(x) = end_inc {
        return version::compare(v, x).is_le().then_some(Bound::LastAffected(x));
    }
    // Only a lower bound: every later version, which is just as vague.
    None
}

/// Base score: CVSS 3.1, then 4.0, 3.0, 2.0; the NVD ("Primary") score first.
pub fn cvss(metrics: &Value) -> Option<f32> {
    for key in ["cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"] {
        let Some(list) = metrics[key].as_array() else { continue };
        let pick = list.iter().find(|m| m["type"].as_str() == Some("Primary")).or_else(|| list.first());
        if let Some(score) = pick.and_then(|m| m["cvssData"]["baseScore"].as_f64()) {
            return Some(score as f32);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cpe(vendor: &'static str, product: &'static str, v: &str) -> Cpe {
        Cpe { vendor, product, version: v.into(), update: None }
    }

    fn entry(age: u64, ids: &[&str]) -> Entry {
        let vulns = ids
            .iter()
            .map(|id| Vuln { id: (*id).into(), cvss: None, kev_added: None, fixed: None, last_affected: None, summary: None })
            .collect();
        Entry { fetched: now_secs() - age, vulns }
    }

    /// A lookup that fails keeps the last good answer, marked stale; a CPE
    /// never looked up is reported, not silently dropped; one failure stops
    /// the rest from waiting for their own timeouts.
    #[test]
    fn failed_lookups_keep_the_last_good_answer() {
        let (a, b, c) = (cpe("v", "a", "1"), cpe("v", "b", "1"), cpe("v", "c", "1"));
        let mut file = CacheFile::default();
        file.entries.insert(a.cache_key(), entry(3 * 86_400, &["CVE-1"]));
        let mut asked = Vec::new();
        let out = fetch_within(
            file,
            &[a.clone(), b.clone(), c.clone()],
            10,
            Duration::from_secs(60),
            |_, cpe, _, n| {
                *n += 1;
                asked.push(cpe.product);
                Err("offline".into())
            },
            |_, _| {},
        );
        // Never-fetched CPEs are tried before expired ones; the first failure ends the attempts.
        assert_eq!(asked, ["b"]);
        assert_eq!(out.by_cpe[&a.cache_key()][0].id, "CVE-1");
        assert!(out.stale[&a.cache_key()] >= 3 * 86_400);
        assert_eq!(out.unchecked, [b.cache_key(), c.cache_key()]);
        assert_eq!(out.errors.len(), 1);
    }

    #[test]
    fn the_time_budget_defers_the_rest_to_the_next_scan() {
        let cpes: Vec<Cpe> = ["a", "b", "c"].iter().map(|p| cpe("v", p, "1")).collect();
        let mut saved = 0;
        let out = fetch_within(
            CacheFile::default(),
            &cpes,
            2,
            Duration::from_secs(60),
            |_, _, _, n| {
                *n += 1;
                Ok(vec![])
            },
            |_, _| saved += 1,
        );
        assert_eq!((out.requests, saved, out.by_cpe.len()), (2, 2, 2));
        assert_eq!(out.unchecked, [cpes[2].cache_key()]);
        assert!(out.errors[0].contains("not looked up yet"));
    }

    #[test]
    fn splits_escaped_cpes() {
        let f = cpe_fields(r"cpe:2.3:a:notepad-plus-plus:notepad\+\+:8.6:*:*:*:*:*:*:*");
        assert_eq!(f[4], r"notepad\+\+");
        assert_eq!(f.len(), 13);
    }

    #[test]
    fn ranges_and_exact_versions() {
        let m = json!({"vulnerable": true, "criteria": "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*", "versionStartIncluding": "9.34", "versionEndExcluding": "26.01"});
        assert_eq!(matches(&m, &cpe("7-zip", "7-zip", "24.09")), Some(Bound::Fixed("26.01")));
        assert_eq!(matches(&m, &cpe("7-zip", "7-zip", "26.01")), None);
        assert_eq!(matches(&m, &cpe("7-zip", "7-zip", "9.20")), None);
        let inc = json!({"vulnerable": true, "criteria": "cpe:2.3:a:putty:putty:*:*:*:*:*:*:*:*", "versionEndIncluding": "0.80"});
        assert_eq!(matches(&inc, &cpe("putty", "putty", "0.80.0.0")), Some(Bound::LastAffected("0.80")));
        assert_eq!(matches(&inc, &cpe("putty", "putty", "0.81")), None);
        let exact = json!({"vulnerable": true, "criteria": "cpe:2.3:a:oracle:jre:1.8.0:update_421:*:*:*:*:*:*"});
        let java = |u: &str| Cpe { vendor: "oracle", product: "jre", version: "1.8.0".into(), update: Some(u.into()) };
        assert_eq!(matches(&exact, &java("update_421")), Some(Bound::Exact));
        assert_eq!(matches(&exact, &java("update_431")), None);
        // Every version, no range: too vague to count.
        let vague = json!({"vulnerable": true, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*"});
        assert_eq!(matches(&vague, &cpe("google", "chrome", "142.0")), None);
        // Another platform's build of the same product.
        let android =
            json!({"vulnerable": true, "criteria": "cpe:2.3:a:mozilla:firefox:*:*:*:*:*:android:*:*", "versionEndExcluding": "200"});
        assert_eq!(matches(&android, &cpe("mozilla", "firefox", "132.0")), None);
        // Other vendor or product.
        assert_eq!(matches(&m, &cpe("igor_pavlov", "7-zip", "24.09")), None);
    }

    #[test]
    fn parses_an_nvd_record() {
        let cve = json!({
            "id": "CVE-2025-0411", "vulnStatus": "Analyzed", "cisaExploitAdd": "2025-02-06",
            "descriptions": [{"lang": "en", "value": "7-Zip Mark-of-the-Web bypass"}],
            "metrics": {"cvssMetricV31": [{"type": "Secondary", "cvssData": {"baseScore": 7.0}}, {"type": "Primary", "cvssData": {"baseScore": 7.5}}]},
            "configurations": [
                {"nodes": [{"operator": "OR", "cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:netapp:active_iq:-:*:*:*:*:windows:*:*"}]}]},
                {"nodes": [{"operator": "OR", "cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*", "versionEndExcluding": "24.09"}]}]}
            ]
        });
        let v = parse_cve(&cve, &cpe("7-zip", "7-zip", "24.08")).unwrap();
        assert_eq!(v.id, "CVE-2025-0411");
        assert_eq!(v.cvss, Some(7.5));
        assert_eq!(v.kev_added.as_deref(), Some("2025-02-06"));
        assert_eq!(v.fixed.as_deref(), Some("24.09"));
        assert!(parse_cve(&cve, &cpe("7-zip", "7-zip", "24.09")).is_none());
    }

    #[test]
    fn mac_only_platform_configurations_are_skipped() {
        let cve = json!({"id": "CVE-1", "configurations": [{"operator": "AND", "nodes": [
            {"operator": "OR", "cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:zoom:meetings:*:*:*:*:*:*:*:*", "versionEndExcluding": "6.0"}]},
            {"operator": "OR", "cpeMatch": [{"vulnerable": false, "criteria": "cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*"}]}
        ]}]});
        assert!(parse_cve(&cve, &cpe("zoom", "meetings", "5.9")).is_none());
        let win = cve.to_string().replace("apple:macos", "microsoft:windows");
        assert!(parse_cve(&serde_json::from_str(&win).unwrap(), &cpe("zoom", "meetings", "5.9")).is_some());
    }
}
