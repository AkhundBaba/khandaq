//! Download and on-disk cache of the CISA KEV catalog (CC0).
//!
//! The catalog is cached (see [`crate::cache`]) and refreshed at most once a day.
//! When the download fails, a stale cache is used for up to [`MAX_STALE`].

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::Catalog;
use crate::cache;

pub const KEV_URL: &str = khandaq_core::privacy::connections::KEV.url;
const FILE_NAME: &str = "cisa_kev.json";
const MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_BYTES: u64 = 64 * 1024 * 1024;
/// Oldest cached catalog used when the download fails. Past this it says too
/// little about what is being exploited now to be presented as a result.
pub const MAX_STALE: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Whether a cached catalog of this age may stand in for a failed download.
fn stale_usable(age: Duration) -> bool {
    age <= MAX_STALE
}

/// Where the catalog came from.
#[derive(Debug, Clone)]
pub struct FeedInfo {
    pub path: Option<PathBuf>,
    /// Age of the cached copy when it was used instead of a fresh download.
    pub cache_age: Option<Duration>,
    /// The download failed and an older cache was used.
    pub stale: bool,
    pub download_error: Option<String>,
}

/// Cached catalog if fresh, else a new download, else a stale cache.
pub fn load() -> Result<(Catalog, FeedInfo), String> {
    let cached = cache::newest(FILE_NAME);
    if let Some((path, age)) = &cached
        && *age < MAX_AGE
        && let Ok(catalog) = read(path)
    {
        let info = FeedInfo { path: Some(path.clone()), cache_age: Some(*age), stale: false, download_error: None };
        return Ok((catalog, info));
    }

    let download_error = match download() {
        Ok(body) => match serde_json::from_str::<Catalog>(&body) {
            Ok(catalog) => {
                let path = cache::store(FILE_NAME, &body);
                return Ok((catalog, FeedInfo { path, cache_age: None, stale: false, download_error: None }));
            }
            Err(err) => format!("catalog did not parse: {err}"),
        },
        Err(err) => err,
    };

    if let Some((path, age)) = cached
        && stale_usable(age)
        && let Ok(catalog) = read(&path)
    {
        tracing::warn!(error = %download_error, "using stale KEV cache");
        let info = FeedInfo { path: Some(path), cache_age: Some(age), stale: true, download_error: Some(download_error) };
        return Ok((catalog, info));
    }
    Err(download_error)
}

/// Installs a KEV snapshot from the signed content bundle as the cached
/// catalog, so `sw.vuln.kev` uses it without downloading (and on machines
/// that cannot reach CISA). Refused unless it parses as a catalog.
pub fn install_snapshot(body: &str) -> Result<PathBuf, String> {
    let catalog: Catalog = serde_json::from_str(body).map_err(|e| format!("KEV snapshot does not parse: {e}"))?;
    if catalog.vulnerabilities.is_empty() {
        return Err("KEV snapshot lists no vulnerabilities".into());
    }
    cache::store(FILE_NAME, body).ok_or_else(|| "no writable cache folder for the KEV snapshot".into())
}

fn download() -> Result<String, String> {
    if !khandaq_core::privacy::allowed(&khandaq_core::privacy::connections::KEV) {
        return Err("downloading the KEV catalog is turned off".into());
    }
    let mut response = crate::http::agent(Duration::from_secs(45)).get(KEV_URL).call().map_err(|e| format!("download failed: {e}"))?;
    response.body_mut().with_config().limit(MAX_BYTES).read_to_string().map_err(|e| format!("download failed: {e}"))
}

fn read(path: &Path) -> Result<Catalog, String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    serde_json::from_str(&text).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stale_cache_has_an_age_limit() {
        assert!(stale_usable(Duration::from_secs(29 * 86_400)));
        assert!(!stale_usable(Duration::from_secs(31 * 86_400)));
    }
}
