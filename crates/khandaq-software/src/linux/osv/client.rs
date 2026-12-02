//! OSV.dev API calls with an on-disk cache.
//!
//! Every request first asks [`khandaq_core::privacy::allowed`] for
//! [`OSV`]: the package list leaves only with the person's or
//! administrator's agreement.
//!
//! - `querybatch` answers are cached per (ecosystem, source package, version)
//!   for a day, so an unchanged machine makes no query at all between
//!   refreshes and an upgraded package is re-queried on the next scan.
//! - Full records are cached by id and re-downloaded only when the
//!   `modified` timestamp OSV reports changes.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use khandaq_core::privacy::connections::OSV;

use super::{SourcePackage, Vuln};
use crate::cache;

const API: &str = OSV.url;
const QUERY_CACHE: &str = "osv_queries.json";
const RECORD_CACHE: &str = "osv_records.json";
/// Query answers younger than this are reused without asking OSV.
const FRESH_SECS: u64 = 24 * 60 * 60;
/// Older answers are dropped from the cache file.
const KEEP_SECS: u64 = 7 * 24 * 60 * 60;
/// OSV accepts at most 1000 queries per batch.
const BATCH: usize = 1000;
const MAX_PAGES: usize = 20;
/// Upper bound on record downloads per scan; the rest show as unavailable.
const MAX_DOWNLOADS: usize = 5000;
const WORKERS: usize = 16;
const ATTEMPTS: u32 = 3;
const MAX_BODY: u64 = 32 * 1024 * 1024;

/// Vulnerability id as returned by `querybatch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdRef {
    pub id: String,
    #[serde(default)]
    pub modified: String,
}

/// `hits[ecosystem][package]`: ids OSV matched.
pub type Hits = Vec<Vec<Vec<IdRef>>>;

#[derive(Debug, Default)]
pub struct QueryInfo {
    pub queried: usize,
    pub cached: usize,
    pub cache_path: Option<PathBuf>,
}

#[derive(Debug, Default)]
pub struct Fetched {
    pub records: HashMap<String, Vuln>,
    pub downloaded: usize,
    pub errors: Vec<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct QueryCache {
    entries: BTreeMap<String, CachedQuery>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedQuery {
    /// Unix seconds.
    checked: u64,
    vulns: Vec<IdRef>,
}

#[derive(Serialize)]
struct BatchRequest<'a> {
    queries: Vec<QueryRequest<'a>>,
}

#[derive(Serialize)]
struct QueryRequest<'a> {
    package: PackageRequest<'a>,
    version: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    page_token: Option<&'a str>,
}

#[derive(Serialize)]
struct PackageRequest<'a> {
    name: &'a str,
    ecosystem: &'a str,
}

#[derive(Deserialize)]
struct BatchResponse {
    #[serde(default)]
    results: Vec<BatchResult>,
}

#[derive(Default, Deserialize)]
struct BatchResult {
    #[serde(default)]
    vulns: Vec<IdRef>,
    #[serde(default)]
    next_page_token: Option<String>,
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn load_cache<T: DeserializeOwned + Default>(name: &str) -> T {
    cache::newest(name)
        .and_then(|(path, _)| std::fs::read_to_string(path).ok())
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

fn query_key(ecosystem: &str, package: &SourcePackage) -> String {
    format!("{ecosystem}|{}|{}", package.name, package.version)
}

/// Whether a cached record (`cached` = its `modified`) is at least as new
/// as the `modified` querybatch reported. The two endpoints print different
/// sub-second precision (`.617971Z` vs `.617971846Z`), so compare instants
/// at microsecond resolution.
pub fn up_to_date(cached: &str, reported: &str) -> bool {
    if reported.is_empty() {
        return true;
    }
    let micros = |s: &str| khandaq_time::UtcTimestamp::parse_from_rfc3339(s).ok().map(|t| t.timestamp_micros());
    match (micros(cached), micros(reported)) {
        (Some(c), Some(r)) => c >= r,
        _ => cached == reported,
    }
}

/// Unique ids across all hits, keeping the newest `modified` seen.
pub fn unique_ids(hits: &Hits) -> Vec<IdRef> {
    let mut ids: BTreeMap<&str, &str> = BTreeMap::new();
    for r in hits.iter().flatten().flatten() {
        let m = ids.entry(&r.id).or_insert(&r.modified);
        if r.modified.as_str() > *m {
            *m = &r.modified;
        }
    }
    ids.into_iter().map(|(id, modified)| IdRef { id: id.to_string(), modified: modified.to_string() }).collect()
}

/// Runs a request up to [`ATTEMPTS`] times: OSV's front end occasionally
/// drops connections mid-response. HTTP status errors (4xx/5xx other than
/// 429/503) are not retried. Parses the body as JSON.
fn with_retries<T: DeserializeOwned>(what: &str, mut request: impl FnMut() -> Result<String, ureq::Error>) -> Result<T, String> {
    if !khandaq_core::privacy::allowed(&OSV) {
        return Err(format!("{what}: sending the package list to OSV.dev is not allowed"));
    }
    let mut last = String::new();
    for attempt in 0..ATTEMPTS {
        if attempt > 0 {
            thread::sleep(Duration::from_millis(500 << attempt));
        }
        match request() {
            Ok(text) => {
                return serde_json::from_str(&text).map_err(|e| format!("{what}: bad JSON: {e}"));
            }
            Err(ureq::Error::StatusCode(code)) if code != 429 && code != 503 => {
                return Err(format!("{what}: HTTP {code}"));
            }
            Err(e) => last = format!("{what}: {e}"),
        }
    }
    Err(last)
}

pub struct Client {
    agent: ureq::Agent,
}

impl Client {
    pub fn new() -> Self {
        Self { agent: crate::http::agent(Duration::from_secs(60)) }
    }

    /// Matches every package in every ecosystem, from cache where fresh.
    /// `Err` when OSV is needed but cannot be reached.
    pub fn query(&self, ecosystems: &[String], packages: &[SourcePackage]) -> Result<(Hits, QueryInfo), String> {
        let now = unix_now();
        let mut cache: QueryCache = load_cache(QUERY_CACHE);
        let mut hits: Hits = vec![vec![Vec::new(); packages.len()]; ecosystems.len()];
        let mut pending: Vec<(usize, usize)> = Vec::new();
        for (ei, ecosystem) in ecosystems.iter().enumerate() {
            for (pi, package) in packages.iter().enumerate() {
                match cache.entries.get(&query_key(ecosystem, package)) {
                    Some(c) if now.saturating_sub(c.checked) < FRESH_SECS => {
                        hits[ei][pi] = c.vulns.clone();
                    }
                    _ => pending.push((ei, pi)),
                }
            }
        }
        let mut info = QueryInfo { queried: pending.len(), cached: ecosystems.len() * packages.len() - pending.len(), cache_path: None };
        if pending.is_empty() {
            info.cache_path = cache::newest(QUERY_CACHE).map(|(p, _)| p);
            return Ok((hits, info));
        }

        let items: Vec<(&str, &SourcePackage)> = pending.iter().map(|&(ei, pi)| (ecosystems[ei].as_str(), &packages[pi])).collect();
        let results = self.querybatch(&items)?;
        for (&(ei, pi), vulns) in pending.iter().zip(results) {
            cache.entries.insert(query_key(&ecosystems[ei], &packages[pi]), CachedQuery { checked: now, vulns: vulns.clone() });
            hits[ei][pi] = vulns;
        }
        cache.entries.retain(|_, c| now.saturating_sub(c.checked) < KEEP_SECS);
        if let Ok(body) = serde_json::to_string(&cache) {
            info.cache_path = cache::store(QUERY_CACHE, &body);
        }
        Ok((hits, info))
    }

    /// One `querybatch` call per 1000 items, following page tokens.
    fn querybatch(&self, items: &[(&str, &SourcePackage)]) -> Result<Vec<Vec<IdRef>>, String> {
        let mut out = Vec::with_capacity(items.len());
        for chunk in items.chunks(BATCH) {
            let mut results: Vec<Vec<IdRef>> = vec![Vec::new(); chunk.len()];
            // (index in chunk, page token); `None` token = first page.
            let mut todo: Vec<(usize, Option<String>)> = (0..chunk.len()).map(|i| (i, None)).collect();
            for _ in 0..MAX_PAGES {
                if todo.is_empty() {
                    break;
                }
                let request = BatchRequest {
                    queries: todo
                        .iter()
                        .map(|(i, token)| QueryRequest {
                            package: PackageRequest { name: &chunk[*i].1.name, ecosystem: chunk[*i].0 },
                            version: &chunk[*i].1.version,
                            page_token: token.as_deref(),
                        })
                        .collect(),
                };
                let response: BatchResponse = self.post("querybatch", &request)?;
                if response.results.len() != todo.len() {
                    return Err(format!("querybatch returned {} results for {} queries", response.results.len(), todo.len()));
                }
                let mut next = Vec::new();
                for ((i, _), result) in todo.iter().zip(response.results) {
                    results[*i].extend(result.vulns);
                    if let Some(token) = result.next_page_token.filter(|t| !t.is_empty()) {
                        next.push((*i, Some(token)));
                    }
                }
                todo = next;
            }
            out.extend(results);
        }
        Ok(out)
    }

    fn post<T: DeserializeOwned>(&self, endpoint: &str, body: &impl Serialize) -> Result<T, String> {
        let body = serde_json::to_string(body).map_err(|e| e.to_string())?;
        let url = format!("{API}/{endpoint}");
        with_retries(&format!("OSV {endpoint}"), || {
            let mut response = self.agent.post(&url).header("Content-Type", "application/json").send(body.as_str())?;
            response.body_mut().with_config().limit(MAX_BODY).read_to_string()
        })
    }

    fn get_vuln(&self, id: &str) -> Result<Vuln, String> {
        let url = format!("{API}/vulns/{id}");
        with_retries(&format!("OSV vulns/{id}"), || {
            let mut response = self.agent.get(&url).call()?;
            response.body_mut().with_config().limit(MAX_BODY).read_to_string()
        })
    }

    /// Records for every id in `hits`: cached when `modified` is unchanged,
    /// else downloaded (in parallel). A failed refresh falls back to the
    /// cached copy.
    pub fn records(&self, hits: &Hits) -> Fetched {
        let wanted = unique_ids(hits);
        let mut cached: HashMap<String, Vuln> = load_cache(RECORD_CACHE);
        let mut fetched = Fetched::default();
        let mut download: Vec<&IdRef> = Vec::new();
        for r in &wanted {
            match cached.remove(&r.id) {
                Some(v) if up_to_date(&v.modified, &r.modified) => {
                    fetched.records.insert(r.id.clone(), v);
                }
                stale => {
                    if let Some(v) = stale {
                        fetched.records.insert(r.id.clone(), v);
                    }
                    download.push(r);
                }
            }
        }
        if download.len() > MAX_DOWNLOADS {
            fetched.errors.push(format!("{} records needed; only {MAX_DOWNLOADS} downloaded this scan", download.len()));
            download.truncate(MAX_DOWNLOADS);
        }

        let next = AtomicUsize::new(0);
        let results: Mutex<Vec<Result<Vuln, String>>> = Mutex::new(Vec::new());
        thread::scope(|scope| {
            for _ in 0..WORKERS.min(download.len()) {
                scope.spawn(|| {
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(r) = download.get(i) else { break };
                        let result = self.get_vuln(&r.id);
                        if let Ok(mut all) = results.lock() {
                            all.push(result);
                        }
                    }
                });
            }
        });
        for result in results.into_inner().unwrap_or_default() {
            match result {
                Ok(v) => {
                    fetched.downloaded += 1;
                    fetched.records.insert(v.id.clone(), v);
                }
                Err(e) => fetched.errors.push(e),
            }
        }
        if fetched.downloaded > 0 || !cached.is_empty() {
            // Keep only records still referenced so the file does not grow forever.
            if let Ok(body) = serde_json::to_string(&fetched.records) {
                cache::store(RECORD_CACHE, &body);
            }
        }
        fetched
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(id: &str, modified: &str) -> IdRef {
        IdRef { id: id.into(), modified: modified.into() }
    }

    /// Serial: the switch is process-wide.
    #[test]
    fn nothing_is_sent_without_agreement() {
        khandaq_core::privacy::set_nvd_lookups(false);
        let mut asked = false;
        let r: Result<serde_json::Value, String> = with_retries("OSV querybatch", || {
            asked = true;
            Ok("{}".into())
        });
        assert!(r.unwrap_err().contains("not allowed"));
        assert!(!asked, "no request may be made");
        let client = Client::new();
        let pkg = SourcePackage { name: "openssl".into(), version: "3.0.13-0ubuntu3.4".into(), binaries: vec![] };
        // Not cached: would need OSV.dev, which is refused before any connection.
        let unique = format!("Ubuntu:test-{}", unix_now());
        assert!(client.query(&[unique], &[pkg]).is_err());
    }

    #[test]
    fn unique_ids_keep_newest_modified() {
        let hits: Hits =
            vec![vec![vec![r("A", "2026-01-01"), r("B", "2026-01-01")], vec![]], vec![vec![r("A", "2026-02-01")], vec![r("C", "")]]];
        assert_eq!(unique_ids(&hits), [r("A", "2026-02-01"), r("B", "2026-01-01"), r("C", "")]);
    }

    #[test]
    fn modified_precision_does_not_force_downloads() {
        assert!(up_to_date("2026-09-10T16:30:20.617971846Z", "2026-09-10T16:30:20.617971Z"));
        assert!(up_to_date("2026-09-10T16:30:20.617971Z", "2026-09-10T16:30:20.617971Z"));
        assert!(!up_to_date("2026-09-10T16:30:20.617971Z", "2026-10-01T00:00:00Z"));
        assert!(up_to_date("anything", ""));
        assert!(!up_to_date("garbage", "2026-10-01T00:00:00Z"));
    }

    #[test]
    fn batch_request_shape() {
        let pkg = SourcePackage { name: "openssl".into(), version: "3.0.13-0ubuntu3.4".into(), binaries: vec![] };
        let req = BatchRequest {
            queries: vec![QueryRequest {
                package: PackageRequest { name: &pkg.name, ecosystem: "Ubuntu:24.04:LTS" },
                version: &pkg.version,
                page_token: None,
            }],
        };
        assert_eq!(
            serde_json::to_string(&req).unwrap(),
            r#"{"queries":[{"package":{"name":"openssl","ecosystem":"Ubuntu:24.04:LTS"},"version":"3.0.13-0ubuntu3.4"}]}"#
        );
        let resp: BatchResponse = serde_json::from_str(
            r#"{"results":[{"vulns":[{"id":"UBUNTU-CVE-2024-1","modified":"2026-10-05T19:20:09Z"}],"next_page_token":"t"},{}]}"#,
        )
        .unwrap();
        assert_eq!(resp.results.len(), 2);
        assert_eq!(resp.results[0].next_page_token.as_deref(), Some("t"));
        assert!(resp.results[1].vulns.is_empty());
    }
}
