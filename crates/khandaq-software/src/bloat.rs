//! `sw.browser.bloat`: per user and browser, how many profiles and
//! extensions there are, how much disk the extensions take, and how big the
//! disk cache is.
//!
//! Profiles and extensions come from the same readers as
//! `sw.browser.extensions` (owner-checked, no links, size-capped). Sizes are
//! folder totals from `khandaq-os`'s storage walker: file sizes only, never
//! file contents, so no page, history, cookie or cache entry is read.
//! Advice only; the limits are data (`data/browser-bloat.json`).

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use khandaq_core::safe::userfile::Owner;
use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};
use khandaq_os::storage::walk::{self, Limits, Walker};
use serde::Deserialize;

use crate::extensions::{self, Root};

pub const ID: &str = "sw.browser.bloat";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BloatData {
    /// Documentation for people editing the file.
    #[serde(rename = "_about")]
    #[allow(dead_code)] // Read by people, not code.
    pub about: Vec<String>,
    pub schema: u32,
    pub cache_dirs: Vec<String>,
    pub cache_twins: Vec<(String, String)>,
    pub extensions_warn: usize,
    pub profiles_warn: usize,
    pub extension_mb_warn: u64,
    pub cache_mb_warn: u64,
}

pub fn data() -> &'static BloatData {
    static D: OnceLock<BloatData> = OnceLock::new();
    D.get_or_init(|| {
        let d: BloatData =
            serde_json::from_str(include_str!("../data/browser-bloat.json")).expect("data/browser-bloat.json parses (tested)");
        assert_eq!(d.schema, 1, "data/browser-bloat.json schema");
        d
    })
}

/// One browser for one user.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BrowserUse {
    pub browser: String,
    pub user: String,
    pub profiles: usize,
    pub extensions: usize,
    pub extension_bytes: u64,
    pub cache_bytes: u64,
}

/// The cache folder that belongs to a profile kept elsewhere: the first twin whose `from` is in the path.
pub fn cache_twin(profile: &str, twins: &[(String, String)]) -> Option<String> {
    twins.iter().find(|(from, _)| profile.contains(from.as_str())).map(|(from, to)| profile.replacen(from.as_str(), to, 1))
}

fn size(bytes: u64) -> String {
    const MB: f64 = (1u64 << 20) as f64;
    let mb = bytes as f64 / MB;
    if mb >= 1024.0 { format!("{:.1} GB", mb / 1024.0) } else { format!("{mb:.0} MB") }
}

pub fn assess(meta: &CheckMeta, items: &[BrowserUse], d: &BloatData) -> Vec<Finding> {
    if items.is_empty() {
        return vec![meta.not_applicable("No browser profiles found").key("sum.sw.browser.bloat.none", &[])];
    }
    items
        .iter()
        .map(|b| {
            let heavy = b.extensions >= d.extensions_warn
                || b.profiles >= d.profiles_warn
                || b.extension_bytes >= d.extension_mb_warn << 20
                || b.cache_bytes >= d.cache_mb_warn << 20;
            let (profiles, extensions, ext_size, cache) =
                (b.profiles.to_string(), b.extensions.to_string(), size(b.extension_bytes), size(b.cache_bytes));
            let text = format!("{} for {}: profiles {profiles}, extensions {extensions} ({ext_size}), cache {cache}", b.browser, b.user);
            let f = if heavy {
                meta.warn(text).key(
                    "sum.sw.browser.bloat.heavy",
                    &[
                    ("browser", b.browser.as_str()),
                    ("user", b.user.as_str()),
                    ("profiles", &profiles),
                    ("extensions", &extensions),
                    ("ext_size", &ext_size),
                    ("cache", &cache),
                ],
                ).remediation(
                    "Remove extensions you no longer use and profiles you do not need, and clear a very large cache from the browser's own settings. Al-Khandaq changes nothing in the browser.",
                )
            } else {
                meta.pass(text).key(
                    "sum.sw.browser.bloat.ok",
                    &[
                    ("browser", b.browser.as_str()),
                    ("user", b.user.as_str()),
                    ("profiles", &profiles),
                    ("extensions", &extensions),
                    ("ext_size", &ext_size),
                    ("cache", &cache),
                ],
                )
            };
            f.evidence("browser", &b.browser)
                .evidence("user", &b.user)
                .evidence("profiles", b.profiles)
                .evidence("extensions", b.extensions)
                .evidence("extension_bytes", b.extension_bytes)
                .evidence("cache_bytes", b.cache_bytes)
        })
        .collect()
}

fn measure(w: &mut Walker, dir: &Path, owner: &Owner) -> u64 {
    if !walk::is_dir(dir) || !walk::owned_by(dir, std::slice::from_ref(owner)) {
        return 0;
    }
    w.measure(dir, false).map_or(0, |u| u.bytes)
}

/// Extension and cache bytes of one profile.
fn profile_sizes(w: &mut Walker, profile: &Path, extensions_dir: &str, owner: &Owner, d: &BloatData) -> (u64, u64) {
    let ext = measure(w, &profile.join(extensions_dir), owner);
    let mut places: Vec<PathBuf> = vec![profile.to_path_buf()];
    places.extend(cache_twin(&profile.to_string_lossy(), &d.cache_twins).map(PathBuf::from));
    let cache = places.iter().flat_map(|p| d.cache_dirs.iter().map(move |c| p.join(c))).map(|c| measure(w, &c, owner)).sum();
    (ext, cache)
}

fn usage(roots: &[Root], d: &BloatData) -> Vec<BrowserUse> {
    let mut w = Walker::new(Limits::for_check());
    let mut out = Vec::new();
    for root in roots {
        let (extensions, profiles) = extensions::collect(std::slice::from_ref(root));
        if profiles == 0 {
            continue;
        }
        let (browser, user, paths, owner, ext_dir) = match root {
            Root::Chromium { browser, user, user_data, owner } => {
                (browser, user, extensions::chromium_profiles(user_data), owner, "Extensions")
            }
            Root::Firefox { browser, user, profiles, owner } => {
                (browser, user, extensions::firefox_profiles(profiles, owner), owner, "extensions")
            }
        };
        let mut b = BrowserUse {
            browser: browser.to_string(),
            user: user.clone(),
            profiles,
            extensions: extensions.len(),
            ..BrowserUse::default()
        };
        for p in &paths {
            let (e, c) = profile_sizes(&mut w, p, ext_dir, owner, d);
            b.extension_bytes += e;
            b.cache_bytes += c;
        }
        out.push(b);
    }
    out
}

pub struct BrowserBloat {
    meta: CheckMeta,
}

impl BrowserBloat {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: ID,
                title: "Browser extensions, profiles and cache",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                severity: Severity::Low,
                description: "For each user and browser: how many profiles and extensions there are, how much disk the extensions take and how big the cache is. Every extension runs in every window; advice only.",
                requires_admin: false,
                interval: Duration::from_secs(24 * 60 * 60),
            },
        }
    }
}

impl Default for BrowserBloat {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for BrowserBloat {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let d = data();
        Ok(assess(&self.meta, &usage(&extensions::platform_roots(), d), d))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    fn use_of(profiles: usize, extensions: usize, ext_mb: u64, cache_mb: u64) -> BrowserUse {
        BrowserUse {
            browser: "Chrome".into(),
            user: "user".into(),
            profiles,
            extensions,
            extension_bytes: ext_mb << 20,
            cache_bytes: cache_mb << 20,
        }
    }

    #[test]
    fn data_parses() {
        assert_eq!(data().schema, 1);
    }

    #[test]
    fn counts_and_sizes_decide() {
        let (m, d) = (BrowserBloat::new().meta, data());
        let f = &assess(&m, &[use_of(1, 4, 30, 300)], d)[0];
        assert_eq!((f.status, f.summary_key.as_ref().unwrap().key.as_str()), (Status::Pass, "sum.sw.browser.bloat.ok"));
        assert_eq!(f.summary_key.as_ref().unwrap().args["ext_size"], "30 MB");
        for heavy in [use_of(1, 25, 30, 300), use_of(6, 4, 30, 300), use_of(1, 4, 1024, 300), use_of(1, 4, 30, 5000)] {
            let f = &assess(&m, std::slice::from_ref(&heavy), d)[0];
            assert_eq!(f.status, Status::Warn, "{heavy:?}");
            assert!(f.fix.is_none(), "advice only");
        }
        assert_eq!(assess(&m, &[use_of(1, 4, 0, 5000)], d)[0].summary_key.as_ref().unwrap().args["cache"], "4.9 GB");
        assert_eq!(assess(&m, &[], d)[0].status, Status::NotApplicable);
        assert_eq!(assess(&m, &[use_of(1, 1, 0, 0), use_of(2, 1, 0, 0)], d).len(), 2, "one finding per user and browser");
    }

    #[test]
    fn cache_twins() {
        let t = &data().cache_twins;
        assert_eq!(
            cache_twin(r"C:\Users\user\AppData\Roaming\Mozilla\Firefox\Profiles\ab.default", t).as_deref(),
            Some(r"C:\Users\user\AppData\Local\Mozilla\Firefox\Profiles\ab.default")
        );
        assert_eq!(cache_twin("/home/user/.config/google-chrome/Default", t).as_deref(), Some("/home/user/.cache/google-chrome/Default"));
        assert_eq!(
            cache_twin("/home/user/.mozilla/firefox/ab.default", t).as_deref(),
            Some("/home/user/.cache/mozilla/firefox/ab.default")
        );
        assert_eq!(
            cache_twin("/Users/user/Library/Application Support/Google/Chrome/Default", t).as_deref(),
            Some("/Users/user/Library/Caches/Google/Chrome/Default")
        );
        assert_eq!(cache_twin(r"C:\Users\user\AppData\Local\Google\Chrome\User Data\Default", t), None);
    }

    #[test]
    fn measures_profile_folders_by_size_only() {
        let root = std::env::temp_dir().join(format!("khandaq-bloat-{}", std::process::id()));
        let profile = root.join("Default");
        for (dir, bytes) in [("Extensions/abc/1.0", 1000usize), ("Cache/Cache_Data", 3000), ("Code Cache/js", 500), ("History-like", 9999)]
        {
            std::fs::create_dir_all(profile.join(dir)).unwrap();
            std::fs::write(profile.join(dir).join("f"), vec![0u8; bytes]).unwrap();
        }
        // The walker's own rule: allocated blocks on Unix, the length on Windows.
        let on_disk = |dir: &str| {
            let m = std::fs::metadata(profile.join(dir).join("f")).unwrap();
            #[cfg(unix)]
            let size = std::os::unix::fs::MetadataExt::blocks(&m) * 512;
            #[cfg(not(unix))]
            let size = m.len();
            size
        };
        let want = (on_disk("Extensions/abc/1.0"), on_disk("Cache/Cache_Data") + on_disk("Code Cache/js"));
        let owner = crate::extensions::tests::me(&profile.join("Extensions/abc/1.0/f"));
        let sizes = profile_sizes(&mut Walker::new(Limits::for_check()), &profile, "Extensions", &owner, data());
        let _ = std::fs::remove_dir_all(&root);
        // "History-like" is not a cache folder: never counted.
        assert_eq!(sizes, want);
        #[cfg(windows)]
        assert_eq!(sizes, (1000, 3500));
    }
}
