//! macOS software checks. `sw.eol` and `sw.vuln.kev` are the Windows checks,
//! fed by this inventory; `sw.inventory` and `sw.browser.extensions` are here.
//!
//! The inventory is app bundles (`Info.plist`) and Homebrew's `Cellar`
//! folders, read directly: no `brew` (it refuses to run as root) and no
//! process per app. OSV does not cover Mac apps, so there is no general
//! vulnerability match; `sw.vuln.kev` covers the products it knows. Safari
//! extensions are not listed: they live inside app bundles and in containers
//! macOS protects, in another format.

// Off macOS the parsers are only reached from tests.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Status, Targets};

use crate::extensions::{BrowserExtensions, Root};
use crate::inventory::{InstalledApp, Origin, inventory};

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![Box::new(MacInventory::new()), Box::new(extensions())]
}

/// `/Applications/Safari.app` is a link, which [`bundles_in`] does not follow,
/// into this SIP-protected volume, where Apple updates it with the system.
const SAFARI: &str = "/System/Cryptexes/App/System/Applications/Safari.app";

/// Homebrew's package folders: Apple Silicon, then Intel.
const CELLARS: &[&str] = &["/opt/homebrew/Cellar", "/usr/local/Cellar"];

/// Chromium-based browsers: (name, user-data folder relative to `$HOME`).
const CHROMIUM: &[(&str, &str)] = &[
    ("Chrome", "Library/Application Support/Google/Chrome"),
    ("Chromium", "Library/Application Support/Chromium"),
    ("Edge", "Library/Application Support/Microsoft Edge"),
    ("Brave", "Library/Application Support/BraveSoftware/Brave-Browser"),
];

const FIREFOX_PROFILES: &str = "Library/Application Support/Firefox/Profiles";

/// The company in a reverse-DNS bundle id: `org.mozilla.firefox` -> `mozilla`.
/// Mac apps name no publisher, and the product table matches on one.
pub fn publisher_of(bundle_id: &str) -> Option<&str> {
    bundle_id.split('.').nth(1).filter(|p| !p.is_empty())
}

/// One app from the `Info.plist` values that identify it. Apps without a
/// name fall back on the bundle's folder name.
pub fn app_from(
    folder: &str,
    display: Option<&str>,
    name: Option<&str>,
    version: Option<&str>,
    bundle_id: Option<&str>,
    location: &str,
) -> InstalledApp {
    let label = display.or(name).filter(|n| !n.trim().is_empty()).unwrap_or(folder);
    let mut app = InstalledApp::new(label, version, bundle_id.and_then(publisher_of));
    app.install_location = Some(location.to_string());
    app.source = Origin::MacApp.as_str().to_string();
    app.origin = Origin::MacApp;
    app
}

/// One Homebrew formula from its `Cellar/<name>/<version>` folders. Several
/// versions can sit side by side; the newest is the one linked.
pub fn formula(name: &str, mut versions: Vec<String>) -> Option<InstalledApp> {
    versions.sort_by(|a, b| crate::version::compare(a, b));
    let mut app = InstalledApp::new(name, Some(versions.last()?), None);
    app.source = Origin::Homebrew.as_str().to_string();
    app.origin = Origin::Homebrew;
    Some(app)
}

/// Every account's home under `/Users` when `elevated`, else the caller's own.
pub fn homes(elevated: bool, users: &[String], home: Option<&str>) -> Vec<(String, PathBuf)> {
    if elevated {
        return users
            .iter()
            .filter(|u| !u.starts_with('.') && u.as_str() != "Shared" && u.as_str() != "Guest")
            .map(|u| (u.clone(), Path::new("/Users").join(u)))
            .collect();
    }
    home.map(|h| (std::env::var("USER").unwrap_or_default(), PathBuf::from(h))).into_iter().collect()
}

/// Browser data folders for each (user, home).
pub(crate) fn roots_for(users: &[(String, PathBuf)]) -> Vec<Root> {
    let mut roots = Vec::new();
    for (user, home) in users {
        let owner = khandaq_core::safe::userfile::owner_of_home(home);
        for (browser, rel) in CHROMIUM {
            roots.push(Root::Chromium { browser, user: user.clone(), user_data: home.join(rel), owner: owner.clone() });
        }
        roots.push(Root::Firefox { browser: "Firefox", user: user.clone(), profiles: home.join(FIREFOX_PROFILES), owner: owner.clone() });
    }
    roots
}

fn user_names() -> Vec<String> {
    std::fs::read_dir("/Users").map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default()
}

fn local_homes() -> Vec<(String, PathBuf)> {
    let home = std::env::var("HOME").ok();
    homes(khandaq_core::platform::is_elevated(), &user_names(), home.as_deref())
}

pub(crate) fn mac_roots() -> Vec<Root> {
    if cfg!(target_os = "macos") { roots_for(&local_homes()) } else { Vec::new() }
}

fn extensions() -> BrowserExtensions {
    BrowserExtensions::with_roots(
        CheckMeta {
            id: "sw.browser.extensions",
            title: "Browser extensions",
            domain: Domain::Software,
            targets: Targets::MACOS,
            severity: Severity::Low,
            description: "Lists Chrome, Chromium, Edge, Brave and Firefox extensions and warns on ones that can read every site or control the browser.",
            requires_admin: false,
            interval: Duration::from_secs(6 * 60 * 60),
        },
        mac_roots,
    )
}

/// `sw.inventory` on macOS: how many apps and Homebrew packages were found.
pub fn summarise(meta: &CheckMeta, apps: &[InstalledApp]) -> Finding {
    if apps.is_empty() {
        return meta.error("No installed apps could be read").key("sum.sw.inventory.mac_unreadable", &[]);
    }
    let mut by_source: BTreeMap<&str, usize> = BTreeMap::new();
    for app in apps {
        *by_source.entry(&app.source).or_default() += 1;
    }
    let mut finding = meta
        .finding(Status::Pass, format!("{} installed programs found", apps.len()))
        .key("sum.sw.inventory.count", &[("n", &apps.len().to_string())])
        .evidence("total", apps.len());
    for (source, count) in by_source {
        finding = finding.evidence(format!("source.{source}"), count);
    }
    finding
}

struct MacInventory {
    meta: CheckMeta,
}

impl MacInventory {
    fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "sw.inventory",
                title: "Installed software inventory",
                domain: Domain::Software,
                targets: Targets::MACOS,
                severity: Severity::Info,
                description: "Counts apps in the Applications folders and Homebrew packages; the basis for other software checks.",
                requires_admin: false,
                interval: Duration::from_secs(6 * 60 * 60),
            },
        }
    }
}

impl Check for MacInventory {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(vec![summarise(&self.meta, &inventory())])
    }
}

/// The app bundles in `dir`, and one level down for suites kept in a
/// folder (`/Applications/Adobe .../`). Links are not followed.
fn bundles_in(dir: &Path, depth: u8, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "app") {
            out.push(path);
        } else if depth > 0 {
            bundles_in(&path, depth - 1, out);
        }
    }
}

#[cfg(target_os = "macos")]
fn read_bundle(bundle: &Path) -> Option<InstalledApp> {
    let info = plist::Value::from_file(bundle.join("Contents/Info.plist")).ok()?;
    let dict = info.as_dictionary()?;
    let text = |key: &str| dict.get(key).and_then(plist::Value::as_string);
    let folder = bundle.file_stem()?.to_string_lossy();
    Some(app_from(
        &folder,
        text("CFBundleDisplayName"),
        text("CFBundleName"),
        text("CFBundleShortVersionString").or(text("CFBundleVersion")),
        text("CFBundleIdentifier"),
        &bundle.to_string_lossy(),
    ))
}

fn subfolders(dir: &Path) -> Vec<(String, PathBuf)> {
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    rd.flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .filter(|(name, _)| !name.starts_with('.'))
        .collect()
}

/// Everything installed: `/Applications`, each user's `~/Applications`, Homebrew.
#[cfg(target_os = "macos")]
pub fn read_all() -> Vec<InstalledApp> {
    let mut bundles = vec![PathBuf::from(SAFARI)];
    bundles_in(Path::new("/Applications"), 1, &mut bundles);
    for (_, home) in local_homes() {
        bundles_in(&home.join("Applications"), 1, &mut bundles);
    }
    let mut apps: Vec<InstalledApp> = bundles.iter().filter_map(|b| read_bundle(b)).collect();
    for cellar in CELLARS {
        for (name, dir) in subfolders(Path::new(cellar)) {
            let versions = subfolders(&dir).into_iter().map(|(v, _)| v).collect();
            apps.extend(formula(&name, versions));
        }
    }
    apps
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> CheckMeta {
        CheckMeta {
            id: "sw.inventory",
            title: "t",
            domain: Domain::Software,
            targets: Targets::MACOS,
            severity: Severity::Info,
            description: "",
            requires_admin: false,
            interval: Duration::from_secs(60),
        }
    }

    #[test]
    fn apps_and_publishers() {
        assert_eq!(publisher_of("org.mozilla.firefox"), Some("mozilla"));
        assert_eq!(publisher_of("com.google.Chrome"), Some("google"));
        assert_eq!(publisher_of("odd"), None);

        let app = app_from("Firefox", None, Some("Firefox"), Some("131.0.2"), Some("org.mozilla.firefox"), "/Applications/Firefox.app");
        assert_eq!((app.name.as_str(), app.version.as_deref(), app.publisher.as_deref()), ("Firefox", Some("131.0.2"), Some("mozilla")));
        assert_eq!(app.origin, Origin::MacApp);
        assert_eq!(app_from("Tool", None, Some(" "), None, None, "/x").name, "Tool");
    }

    /// The Windows product table has to recognise Mac apps, or KEV finds nothing.
    #[test]
    fn product_table_knows_mac_browsers() {
        use crate::kev::PRODUCTS;
        let find = |a: &InstalledApp| PRODUCTS.iter().find(|p| p.matches_app(a)).map(|p| p.name);
        let chrome = app_from("Google Chrome", Some("Google Chrome"), None, Some("120.0"), Some("com.google.Chrome"), "/x");
        let firefox = app_from("Firefox", None, Some("Firefox"), Some("120.0"), Some("org.mozilla.firefox"), "/x");
        let edge = app_from("Microsoft Edge", None, Some("Microsoft Edge"), Some("120.0"), Some("com.microsoft.edgemac"), "/x");
        assert_eq!(find(&chrome), Some("Google Chrome"));
        assert_eq!(find(&firefox), Some("Mozilla Firefox"));
        assert_eq!(find(&edge), Some("Microsoft Edge"));
    }

    #[test]
    fn homebrew_keeps_the_newest_version() {
        let app = formula("redis", vec!["7.2.4".into(), "8.0.1".into(), "7.10.0".into()]).unwrap();
        assert_eq!((app.name.as_str(), app.version.as_deref(), app.origin), ("redis", Some("8.0.1"), Origin::Homebrew));
        assert!(formula("empty", Vec::new()).is_none());
    }

    #[test]
    fn whose_homes_are_read() {
        let users: Vec<String> = ["Shared", ".localized", "mswr", "Guest", "ali"].iter().map(|s| s.to_string()).collect();
        let names: Vec<String> = homes(true, &users, Some("/var/root")).into_iter().map(|(u, _)| u).collect();
        assert_eq!(names, ["mswr", "ali"]);
        assert_eq!(homes(false, &users, Some("/Users/mswr")).len(), 1);
        assert!(homes(false, &users, None).is_empty());
    }

    #[test]
    fn browser_folders() {
        let roots = roots_for(&[("a".to_string(), PathBuf::from("/Users/a"))]);
        assert_eq!(roots.len(), CHROMIUM.len() + 1);
        assert!(roots.contains(&Root::Firefox {
            browser: "Firefox",
            user: "a".into(),
            profiles: PathBuf::from("/Users/a/Library/Application Support/Firefox/Profiles"),
            owner: khandaq_core::safe::userfile::Owner::Unknown,
        }));
    }

    #[test]
    fn summary() {
        assert_eq!(summarise(&meta(), &[]).status, Status::Error);
        let f = summarise(&meta(), &[app_from("A", None, None, None, None, "/a"), formula("b", vec!["1".into()]).unwrap()]);
        assert_eq!(f.status, Status::Pass);
        assert_eq!(f.evidence["source.mac-app"], "1");
        assert_eq!(f.evidence["source.homebrew"], "1");
    }
}
