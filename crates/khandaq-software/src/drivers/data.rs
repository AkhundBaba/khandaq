//! The LOLDrivers dataset (<https://www.loldrivers.io>, magicsword-io/LOLDrivers,
//! Apache License 2.0), reduced to what matching needs.
//!
//! Licence check (2026-11-05): the repository's LICENSE is Apache-2.0, which
//! allows commercial use and redistribution with attribution and the licence
//! text; the app's third-party notices carry both. The full `drivers.json`
//! (about 36 MB) is never shipped: either the signed content bundle carries it
//! (`role = "loldrivers"`) or it is downloaded at most once a week, and only
//! the compact [`Index`] is kept.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cache;

pub const SOURCE_URL: &str = khandaq_core::privacy::connections::LOLDRIVERS.url;
pub const SITE: &str = "https://www.loldrivers.io";
const INDEX: &str = "loldrivers_index.json";
const MAX_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const MAX_BYTES: u64 = 160 * 1024 * 1024;

/// One LOLDrivers entry (one driver, possibly many builds).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    /// `vulnerable driver` or `malicious`.
    pub category: String,
    /// First tag, usually the file name (`RTCore64.sys`).
    pub tag: String,
    /// Lower-case file names (`Filename`, `OriginalFilename`) of its builds.
    pub names: BTreeSet<String>,
    /// Lower-case SHA-256 of the files.
    pub sha256: BTreeSet<String>,
    /// Lower-case Authenticode (PE image) SHA-256 hashes.
    pub authentihash: BTreeSet<String>,
    /// Signer CNs, without Microsoft's generic hardware-compatibility signers.
    pub signers: BTreeSet<String>,
    /// Some build is marked as loading even with HVCI on.
    pub loads_despite_hvci: bool,
}

impl Entry {
    pub fn malicious(&self) -> bool {
        self.category.eq_ignore_ascii_case("malicious")
    }

    pub fn url(&self) -> String {
        format!("{SITE}/drivers/{}/", self.id)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Index {
    pub entries: Vec<Entry>,
}

/// `CN=` of an X.500 subject such as `C=US, O=Micro-Star, CN=Micro-Star International`.
/// Values may contain ", " themselves ("CO., LTD."), so the value runs to the
/// next ", <UPPER>=" attribute.
fn common_name(subject: &str) -> Option<String> {
    let start = if subject.starts_with("CN=") { 3 } else { subject.find(", CN=")? + 5 };
    let rest = &subject[start..];
    let mut end = rest.len();
    for (i, _) in rest.match_indices(", ") {
        let attr: String = rest[i + 2..].chars().take_while(|c| c.is_ascii_uppercase()).collect();
        if !attr.is_empty() && rest[i + 2 + attr.len()..].starts_with('=') {
            end = i;
            break;
        }
    }
    Some(rest[..end].trim_matches('"').trim().to_string()).filter(|cn| !cn.is_empty())
}

/// Signers that sign everyone's drivers and so identify nothing.
fn generic_signer(cn: &str) -> bool {
    let l = cn.to_ascii_lowercase();
    l.contains("microsoft")
        || l.contains("verisign")
        || l.contains("digicert")
        || l.contains("symantec")
        || l.contains("globalsign")
        || l.contains("root")
        || l.contains(" ca")
        || l.ends_with("certification authority")
}

fn lower_hex(v: &Value) -> Option<String> {
    v.as_str().map(|s| s.trim().to_ascii_lowercase()).filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Builds the index from the dataset's JSON (an array of entries).
pub fn build(body: &str) -> Result<Index, String> {
    let all: Value = serde_json::from_str(body).map_err(|e| format!("LOLDrivers data does not parse: {e}"))?;
    let list = all.as_array().ok_or("LOLDrivers data is not a list")?;
    let mut entries = Vec::new();
    for e in list {
        let Some(id) = e["Id"].as_str() else { continue };
        let mut entry = Entry {
            id: id.to_string(),
            category: e["Category"].as_str().unwrap_or("vulnerable driver").to_string(),
            tag: e["Tags"][0].as_str().unwrap_or("").to_string(),
            names: BTreeSet::new(),
            sha256: BTreeSet::new(),
            authentihash: BTreeSet::new(),
            signers: BTreeSet::new(),
            loads_despite_hvci: false,
        };
        for s in e["KnownVulnerableSamples"].as_array().into_iter().flatten() {
            entry.sha256.extend(lower_hex(&s["SHA256"]));
            entry.authentihash.extend(lower_hex(&s["Authentihash"]["SHA256"]));
            let ev = &s["ResearchEvidence"];
            for k in ["Filename", "OriginalFilename"] {
                if let Some(n) = ev[k].as_str().map(|n| n.trim().to_ascii_lowercase()).filter(|n| n.ends_with(".sys")) {
                    entry.names.insert(n);
                }
            }
            if ev["LoadsDespiteHVCI"].as_str().is_some_and(|v| v.eq_ignore_ascii_case("true")) {
                entry.loads_despite_hvci = true;
            }
            for sig in ev["Signatures"].as_array().into_iter().flatten() {
                for cert in sig["Certificates"].as_array().into_iter().flatten() {
                    if let Some(cn) = cert["Subject"].as_str().and_then(common_name).filter(|cn| !generic_signer(cn)) {
                        entry.signers.insert(cn);
                    }
                }
            }
        }
        if let Some(t) = Some(entry.tag.to_ascii_lowercase()).filter(|t| t.ends_with(".sys")) {
            entry.names.insert(t);
        }
        if !entry.sha256.is_empty() || !entry.authentihash.is_empty() || !entry.names.is_empty() {
            entries.push(entry);
        }
    }
    if entries.is_empty() {
        return Err("LOLDrivers data lists no drivers".into());
    }
    Ok(Index { entries })
}

/// Where the index came from.
#[derive(Debug, Clone)]
pub struct Loaded {
    pub index: Index,
    pub path: Option<PathBuf>,
    pub stale: bool,
    pub download_error: Option<String>,
}

fn read_index() -> Option<(Index, PathBuf, Duration)> {
    let (path, age) = cache::newest(INDEX)?;
    let index: Index = serde_json::from_str(&std::fs::read_to_string(&path).ok()?).ok()?;
    (!index.entries.is_empty()).then_some((index, path, age))
}

fn store(index: &Index) -> Option<PathBuf> {
    cache::store(INDEX, &serde_json::to_string(index).ok()?)
}

/// The cached index if younger than a week, else a fresh download, else a stale copy.
pub fn load() -> Result<Loaded, String> {
    let cached = read_index();
    if let Some((index, path, age)) = &cached
        && *age < MAX_AGE
    {
        return Ok(Loaded { index: index.clone(), path: Some(path.clone()), stale: false, download_error: None });
    }
    let err = match download().and_then(|b| build(&b)) {
        Ok(index) => {
            let path = store(&index);
            return Ok(Loaded { index, path, stale: false, download_error: None });
        }
        Err(e) => e,
    };
    match cached {
        Some((index, path, _)) => Ok(Loaded { index, path: Some(path), stale: true, download_error: Some(err) }),
        None => Err(err),
    }
}

/// Installs the bundle's copy of `drivers.json` (as the compact index).
pub fn install_snapshot(body: &str) -> Result<PathBuf, String> {
    let index = build(body)?;
    store(&index).ok_or_else(|| "no writable cache folder for the LOLDrivers index".into())
}

fn download() -> Result<String, String> {
    if !khandaq_core::privacy::allowed(&khandaq_core::privacy::connections::LOLDRIVERS) {
        return Err("downloading the LOLDrivers list is turned off".into());
    }
    let mut resp =
        crate::http::agent(Duration::from_secs(120)).get(SOURCE_URL).call().map_err(|e| format!("LOLDrivers download failed: {e}"))?;
    resp.body_mut().with_config().limit(MAX_BYTES).read_to_string().map_err(|e| format!("LOLDrivers download failed: {e}"))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const SAMPLE: &str = r#"[{"Id":"0ba3fbc4-b5f3-4f6a-9d5e-000000000001","Category":"vulnerable driver","Tags":["RTCore64.sys"],
      "KnownVulnerableSamples":[{"SHA256":"01AA278B07B58DC46C84BD0B1B5C8E9EE4E62EA0BF7A695862444AF32E87F1FD",
        "Authentihash":{"SHA256":"BBBB278B07B58DC46C84BD0B1B5C8E9EE4E62EA0BF7A695862444AF32E87F1FD"},
        "ResearchEvidence":{"Filename":"RTCore64.sys","OriginalFilename":"RTCore64.sys","LoadsDespiteHVCI":"TRUE",
          "Signatures":[{"Certificates":[{"Subject":"C=TW, O=Micro-Star International CO., LTD., CN=Micro-Star International CO., LTD."},
                                          {"Subject":"C=US, O=Microsoft Corporation, CN=Microsoft Windows Hardware Compatibility Publisher"},
                                          {"Subject":"C=US, O=VeriSign, CN=VeriSign Class 3 Code Signing 2010 CA"}]}]}}]},
      {"Id":"m-2","Category":"malicious","Tags":["evil.sys"],"KnownVulnerableSamples":[{"SHA256":"","ResearchEvidence":{}}]}]"#;

    #[test]
    fn builds_a_compact_index() {
        let idx = build(SAMPLE).unwrap();
        assert_eq!(idx.entries.len(), 2);
        let e = &idx.entries[0];
        assert!(e.sha256.contains("01aa278b07b58dc46c84bd0b1b5c8e9ee4e62ea0bf7a695862444af32e87f1fd"));
        assert_eq!(e.authentihash.len(), 1);
        assert!(e.names.contains("rtcore64.sys"));
        assert_eq!(e.signers.iter().collect::<Vec<_>>(), ["Micro-Star International CO., LTD."]);
        assert!(e.loads_despite_hvci && !e.malicious());
        assert!(idx.entries[1].malicious());
        assert!(build("[]").is_err());
        assert!(build("{}").is_err());
    }
}
