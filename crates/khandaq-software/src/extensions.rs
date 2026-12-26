//! `sw.browser.extensions`: extensions installed in Chrome, Edge, Brave and
//! Firefox profiles, with a warning for very broad permissions, and for
//! Firefox add-ons that are unsigned or were put there by other software.
//!
//! Profile files are read with the user-file rules
//! ([`khandaq_core::safe::userfile`]): no links, owner checked, size capped.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use khandaq_core::safe::userfile::{self, Kind, Owner};
use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity};
use serde_json::Value;

use crate::version;

/// Chromium-based browsers: (name, path under `%LOCALAPPDATA%`).
pub(crate) const CHROMIUM_BROWSERS: &[(&str, &str)] =
    &[("Chrome", r"Google\Chrome\User Data"), ("Edge", r"Microsoft\Edge\User Data"), ("Brave", r"BraveSoftware\Brave-Browser\User Data")];

/// API permissions that let an extension read or rewrite all traffic, talk
/// to native programs, or drive the browser.
const POWERFUL_APIS: &[&str] = &["webRequest", "webRequestBlocking", "nativeMessaging", "debugger", "proxy", "management"];

/// Firefox add-on locations other software writes to (side-loading), as
/// opposed to `app-profile`, where the user's own installs go.
const FIREFOX_SIDELOAD: &[&str] =
    &["app-system-share", "app-system-local", "app-system-user", "app-global", "winreg-app-user", "winreg-app-global"];

/// Profile JSON files (Preferences, extensions.json, manifests) bigger than this are skipped.
pub(crate) const MAX_PROFILE_FILE: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct Extension {
    pub browser: &'static str,
    /// Windows user folder name or Linux user name.
    pub user: String,
    pub profile: String,
    pub id: String,
    pub name: String,
    pub version: String,
    /// Granted (non-optional) API and host permissions.
    pub permissions: Vec<String>,
    /// Firefox: the signature is missing or broken.
    pub unsigned: bool,
    /// Firefox: installed by other software, not from the browser.
    pub sideloaded: bool,
}

/// True for host patterns covering every site: `<all_urls>`, `*://*/*`, `https://*/`.
fn is_all_sites(pattern: &str) -> bool {
    if pattern == "<all_urls>" {
        return true;
    }
    pattern.split_once("://").is_some_and(|(_, rest)| rest.split('/').next() == Some("*"))
}

/// The permissions that make an extension worth a warning, in a stable order.
pub fn broad_permissions(permissions: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(all) = permissions.iter().find(|p| is_all_sites(p)) {
        out.push(all.clone());
    }
    out.extend(POWERFUL_APIS.iter().filter(|api| permissions.iter().any(|p| p == *api)).map(|api| api.to_string()));
    // Alone it only reaches a program already installed here that names this extension: not broad.
    if out == ["nativeMessaging"] {
        out.clear();
    }
    out
}

/// Strings from `manifest[key]`, ignoring the object-form permissions of MV2.
fn strings(value: &Value) -> impl Iterator<Item = String> + '_ {
    value.as_array().into_iter().flatten().filter_map(|v| v.as_str().map(str::to_string))
}

/// Granted permissions from a Chromium `manifest.json`: `permissions`,
/// `host_permissions` and content-script `matches` (optional ones excluded).
pub fn manifest_permissions(manifest: &Value) -> Vec<String> {
    let mut perms: Vec<String> = strings(&manifest["permissions"]).chain(strings(&manifest["host_permissions"])).collect();
    for script in manifest["content_scripts"].as_array().into_iter().flatten() {
        perms.extend(strings(&script["matches"]));
    }
    perms.sort();
    perms.dedup();
    perms
}

/// Resolves `__MSG_key__` names through `_locales/<locale>/messages.json`.
fn localized(raw: &str, ext_dir: &Path, default_locale: Option<&str>, owner: &Owner) -> String {
    let Some(key) = raw.strip_prefix("__MSG_").and_then(|k| k.strip_suffix("__")) else {
        return raw.to_string();
    };
    let locales = default_locale.into_iter().chain(["en", "en_US", "en_GB"]);
    for locale in locales {
        let Some(Value::Object(messages)) = read_json(&ext_dir.join("_locales").join(locale).join("messages.json"), owner) else {
            continue;
        };
        if let Some(msg) = messages.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).and_then(|(_, v)| v["message"].as_str()) {
            return msg.to_string();
        }
    }
    raw.to_string()
}

pub(crate) fn read_json(path: &Path, owner: &Owner) -> Option<Value> {
    serde_json::from_str(&userfile::read_text(path, owner, MAX_PROFILE_FILE)?).ok()
}

/// Real sub-folders of `dir` (links and junctions left out; on Windows
/// listed through handles, never past a link partway).
fn subdirs(dir: &Path) -> Vec<PathBuf> {
    userfile::list(dir).unwrap_or_default().into_iter().filter(|(_, k)| *k == Kind::Dir).map(|(n, _)| dir.join(n)).collect()
}

/// `Default` and `Profile N` directories of a Chromium user-data folder.
pub(crate) fn chromium_profiles(user_data: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = subdirs(user_data)
        .into_iter()
        .filter(|p| p.file_name().map(|n| n.to_string_lossy()).is_some_and(|n| n == "Default" || n.starts_with("Profile ")))
        .collect();
    out.sort();
    out
}

fn chromium_extensions(browser: &'static str, user: &str, profile: &Path, owner: &Owner) -> Vec<Extension> {
    let mut out = Vec::new();
    for id_dir in subdirs(&profile.join("Extensions")) {
        let id = id_dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if id == "Temp" {
            continue;
        }
        // One sub-folder per version; an update can briefly leave two.
        let Some(dir) =
            subdirs(&id_dir).into_iter().filter(|v| userfile::kind(&v.join("manifest.json")) == Some(Kind::File)).max_by(|a, b| {
                version::compare(&a.file_name().unwrap_or_default().to_string_lossy(), &b.file_name().unwrap_or_default().to_string_lossy())
            })
        else {
            continue;
        };
        let Some(manifest) = read_json(&dir.join("manifest.json"), owner) else {
            continue;
        };
        let raw_name = manifest["name"].as_str().unwrap_or(&id);
        out.push(Extension {
            browser,
            user: user.to_string(),
            profile: profile.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
            name: localized(raw_name, &dir, manifest["default_locale"].as_str(), owner),
            version: manifest["version"].as_str().unwrap_or("").to_string(),
            permissions: manifest_permissions(&manifest),
            id,
            unsigned: false,
            sideloaded: false,
        });
    }
    out
}

/// Add-ons from a Firefox profile's `extensions.json`, skipping themes,
/// dictionaries and the add-ons Firefox ships itself. Add-ons that other
/// software side-loaded (`app-system-share`, `app-system-local`, ...) are
/// kept and marked; `signedState` 0 (missing) or -2 (broken) marks unsigned.
pub fn firefox_addons(extensions_json: &Value, user: &str, profile: &str) -> Vec<Extension> {
    extensions_json["addons"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|a| a["type"].as_str() == Some("extension"))
        .filter(|a| !matches!(a["location"].as_str(), Some("app-builtin" | "app-system-defaults" | "app-system-addons")))
        .map(|a| {
            let mut permissions: Vec<String> =
                strings(&a["userPermissions"]["permissions"]).chain(strings(&a["userPermissions"]["origins"])).collect();
            permissions.sort();
            permissions.dedup();
            let id = a["id"].as_str().unwrap_or("").to_string();
            Extension {
                browser: "Firefox",
                user: user.to_string(),
                profile: profile.to_string(),
                name: a["defaultLocale"]["name"].as_str().unwrap_or(&id).to_string(),
                version: a["version"].as_str().unwrap_or("").to_string(),
                permissions,
                id,
                unsigned: matches!(a["signedState"].as_i64(), Some(0 | -2)),
                sideloaded: a["foreignInstall"].as_bool() == Some(true)
                    || a["location"].as_str().is_some_and(|l| FIREFOX_SIDELOAD.contains(&l)),
            }
        })
        .collect()
}

/// A Windows user whose browser data we can read: (folder name, Local, Roaming).
pub(crate) struct UserDirs {
    pub name: String,
    pub local: PathBuf,
    pub roaming: PathBuf,
}

/// The current user plus any other profile under `C:\Users` this process can
/// read (all of them when running as SYSTEM).
pub(crate) fn user_dirs() -> Vec<UserDirs> {
    let mut out = Vec::new();
    if let (Some(local), Some(roaming)) = (std::env::var_os("LOCALAPPDATA"), std::env::var_os("APPDATA")) {
        let name = std::env::var("USERNAME").unwrap_or_default();
        out.push(UserDirs { name, local: local.into(), roaming: roaming.into() });
    }
    let users_root = std::env::var_os("PUBLIC").map(PathBuf::from).and_then(|p| p.parent().map(Path::to_path_buf));
    let Some(Ok(entries)) = users_root.map(fs::read_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if matches!(name.as_str(), "Public" | "Default" | "Default User" | "All Users") {
            continue;
        }
        let local = entry.path().join(r"AppData\Local");
        // Listed through handles: a link at or above `AppData\Local` is not followed.
        if out.iter().any(|u| u.local == local) || userfile::list(&local).is_none() {
            continue;
        }
        out.push(UserDirs { name, roaming: entry.path().join(r"AppData\Roaming"), local });
    }
    out
}

/// A browser data folder to scan for profiles.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Root {
    /// Chromium "User Data" folder holding `Default` and `Profile N`.
    Chromium { browser: &'static str, user: String, user_data: PathBuf, owner: Owner },
    /// Folder whose sub-folders are Firefox profiles; `profiles.ini` here or
    /// one level up lists the rest.
    Firefox { browser: &'static str, user: String, profiles: PathBuf, owner: Owner },
}

/// Windows browser data folders for every readable user.
fn windows_roots() -> Vec<Root> {
    if !cfg!(windows) {
        return Vec::new();
    }
    let mut roots = Vec::new();
    for user in user_dirs() {
        let owner = user.local.parent().and_then(Path::parent).map_or(Owner::Unknown, userfile::owner_of_home);
        for (browser, rel) in CHROMIUM_BROWSERS {
            roots.push(Root::Chromium { browser, user: user.name.clone(), user_data: user.local.join(rel), owner: owner.clone() });
        }
        roots.push(Root::Firefox {
            browser: "Firefox",
            user: user.name.clone(),
            profiles: user.roaming.join(r"Mozilla\Firefox\Profiles"),
            owner,
        });
    }
    roots
}

/// Browser data folders on this platform.
pub(crate) fn platform_roots() -> Vec<Root> {
    if cfg!(windows) {
        windows_roots()
    } else if cfg!(target_os = "macos") {
        crate::macos::mac_roots()
    } else {
        crate::linux::extensions::linux_roots()
    }
}

/// Profile folders listed in a Firefox `profiles.ini`: (path, relative to the ini's folder).
pub fn parse_profiles_ini(text: &str) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let mut section: (Option<String>, bool, bool) = (None, true, false);
    let mut flush = |s: &mut (Option<String>, bool, bool)| {
        if let (Some(path), relative, true) = std::mem::replace(s, (None, true, false)) {
            out.push((path, relative));
        }
    };
    for line in text.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix('[') {
            flush(&mut section);
            section.2 = name.to_ascii_lowercase().starts_with("profile");
        } else if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "Path" => section.0 = Some(v.trim().to_string()),
                "IsRelative" => section.1 = v.trim() != "0",
                _ => {}
            }
        }
    }
    flush(&mut section);
    out
}

/// Firefox profile folders: sub-folders of `dir` that hold a profile, plus
/// any `profiles.ini` in `dir` or its parent lists (absolute paths included).
pub(crate) fn firefox_profiles(dir: &Path, owner: &Owner) -> Vec<PathBuf> {
    // Metadata of the name itself (links not followed), and only on a local path.
    let is_file = |p: &Path| userfile::kind(p) == Some(Kind::File);
    let is_profile = |p: &Path| userfile::local_path(p) && (is_file(&p.join("prefs.js")) || is_file(&p.join("extensions.json")));
    let mut out: Vec<PathBuf> = Vec::new();
    if userfile::dir_checked(dir, owner) {
        out.extend(subdirs(dir).into_iter().filter(|p| is_profile(p)));
    }
    for base in [Some(dir), dir.parent()].into_iter().flatten() {
        let Some(text) = userfile::read_text(&base.join("profiles.ini"), owner, 1024 * 1024) else { continue };
        for p in profile_paths(base, &text) {
            if !out.iter().any(|o| same_folder(o, &p)) && is_profile(&p) {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

/// The folders a `profiles.ini` in `base` lists, keeping only local paths
/// without `..` ([`userfile::local_path`]): a user-written `Path=\\host\share`
/// must never be touched. Pure: no I/O.
pub fn profile_paths(base: &Path, ini: &str) -> Vec<PathBuf> {
    parse_profiles_ini(ini)
        .into_iter()
        .map(|(path, relative)| {
            let path = path.replace(['/', '\\'], std::path::MAIN_SEPARATOR_STR);
            if relative { base.join(path) } else { PathBuf::from(path) }
        })
        .filter(|p| userfile::local_path(p))
        .collect()
}

/// Compares folders by name (Firefox mixes `/` and `\`; Windows ignores case).
/// No canonicalize: that would touch the path.
fn same_folder(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| {
        let s = p.to_string_lossy().replace('/', "\\");
        let s = s.trim_end_matches('\\').to_string();
        if cfg!(windows) { s.to_lowercase() } else { s }
    };
    norm(a) == norm(b)
}

/// Every extension in every readable browser profile under `roots`, and
/// the number of profiles seen.
pub(crate) fn collect(roots: &[Root]) -> (Vec<Extension>, usize) {
    let mut extensions = Vec::new();
    let mut profiles = 0;
    for root in roots {
        match root {
            Root::Chromium { browser, user, user_data, owner } => {
                if !userfile::dir_checked(user_data, owner) {
                    continue;
                }
                for profile in chromium_profiles(user_data) {
                    profiles += 1;
                    extensions.extend(chromium_extensions(browser, user, &profile, owner));
                }
            }
            Root::Firefox { browser, user, profiles: dir, owner } => {
                for profile in firefox_profiles(dir, owner) {
                    profiles += 1;
                    if let Some(json) = read_json(&profile.join("extensions.json"), owner) {
                        let name = profile.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                        extensions.extend(firefox_addons(&json, user, &name).into_iter().map(|mut e| {
                            e.browser = browser;
                            e
                        }));
                    }
                }
            }
        }
    }
    (extensions, profiles)
}

pub struct BrowserExtensions {
    meta: CheckMeta,
    roots: fn() -> Vec<Root>,
}

impl BrowserExtensions {
    pub fn new() -> Self {
        Self {
            roots: windows_roots,
            meta: CheckMeta {
                id: "sw.browser.extensions",
                title: "Browser extensions",
                domain: Domain::Software,
                // Browser use is a workstation activity; servers are not for browsing.
                targets: khandaq_core::Targets::WINDOWS_WORKSTATION,
                severity: Severity::Low,
                description: "Lists Chrome, Edge, Brave and Firefox extensions and warns on ones that can read every site or control the browser.",
                requires_admin: false,
                interval: Duration::from_secs(6 * 60 * 60),
            },
        }
    }

    /// The same check over other browser locations (Linux).
    pub(crate) fn with_roots(meta: CheckMeta, roots: fn() -> Vec<Root>) -> Self {
        Self { meta, roots }
    }

    fn findings(&self, extensions: &[Extension]) -> Vec<Finding> {
        let mut findings = Vec::new();
        let mut groups: Vec<(&str, &str, &str)> = extensions.iter().map(|e| (e.browser, e.user.as_str(), e.profile.as_str())).collect();
        groups.dedup();
        for (browser, user, profile) in groups {
            let in_profile: Vec<&Extension> =
                extensions.iter().filter(|e| (e.browser, e.user.as_str(), e.profile.as_str()) == (browser, user, profile)).collect();
            let mut f = self.meta.pass(format!("{browser} ({user}, {profile}): {} extension(s) installed", in_profile.len())).key(
                "sum.sw.browser.extensions.profile",
                &[("browser", browser), ("user", user), ("profile", profile), ("n", &in_profile.len().to_string())],
            );
            f.severity = Severity::Info;
            for e in in_profile {
                f = f.evidence(&e.id, format!("{} {}", e.name, e.version));
            }
            findings.push(f);
        }

        for e in extensions {
            let broad = broad_permissions(&e.permissions);
            if broad.is_empty() {
                continue;
            }
            let mut f = self
                .meta
                .warn(format!("{} extension \"{}\" has very broad permissions", e.browser, e.name))
                .key("sum.sw.browser.extensions.broad", &[("browser", e.browser), ("name", &e.name)])
                .evidence("browser", e.browser)
                .evidence("user", &e.user)
                .evidence("profile", &e.profile)
                .evidence("id", &e.id)
                .evidence("version", &e.version)
                .evidence("permissions", broad.join(" "))
                .remediation("Keep it only if you installed it on purpose and trust the publisher; remove it otherwise.");
            if broad.iter().any(|p| p == "debugger" || p == "nativeMessaging") {
                f.severity = Severity::Medium;
            }
            findings.push(f);
        }

        for e in extensions {
            let with = |f: Finding, sev| {
                let mut f = f
                    .evidence("browser", e.browser)
                    .evidence("user", &e.user)
                    .evidence("profile", &e.profile)
                    .evidence("id", &e.id)
                    .evidence("version", &e.version)
                    .remediation("Remove it unless you know which program added it and why; check that program too.");
                f.severity = sev;
                f
            };
            if e.unsigned {
                let f = self
                    .meta
                    .warn(format!("{} add-on \"{}\" is not signed", e.browser, e.name))
                    .key("sum.sw.browser.extensions.unsigned", &[("browser", e.browser), ("name", &e.name)]);
                findings.push(with(f, Severity::Medium));
            }
            if e.sideloaded {
                let f = self
                    .meta
                    .warn(format!("{} add-on \"{}\" was installed by other software, not from the browser", e.browser, e.name))
                    .key("sum.sw.browser.extensions.sideloaded", &[("browser", e.browser), ("name", &e.name)]);
                findings.push(with(f, Severity::Low));
            }
        }
        findings
    }
}

impl Check for BrowserExtensions {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let (mut extensions, profiles) = collect(&(self.roots)());
        if profiles == 0 {
            return Ok(vec![
                self.meta
                    .not_applicable("No Chrome, Edge, Brave or Firefox profile found")
                    .key("sum.sw.browser.extensions.no_profile", &[]),
            ]);
        }
        if extensions.is_empty() {
            return Ok(vec![
                self.meta
                    .pass(format!("No extensions in {profiles} browser profile(s)"))
                    .key("sum.sw.browser.extensions.none", &[("n", &profiles.to_string())]),
            ]);
        }
        extensions.sort_by(|a, b| {
            (a.browser, &a.user, &a.profile, a.name.to_lowercase()).cmp(&(b.browser, &b.user, &b.profile, b.name.to_lowercase()))
        });
        // Profiles reached through a link are said to be unchecked, never a silent pass.
        Ok(khandaq_core::safe::userfile::report_linked(&self.meta, self.findings(&extensions)))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use khandaq_core::Status;
    use serde_json::json;

    fn perms(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn detects_broad_permissions() {
        assert_eq!(broad_permissions(&perms(&["storage", "tabs", "https://example.com/*"])), Vec::<String>::new());
        assert_eq!(broad_permissions(&perms(&["<all_urls>", "webRequest", "storage"])), ["<all_urls>", "webRequest"]);
        assert_eq!(broad_permissions(&perms(&["*://*/*"])), ["*://*/*"]);
        assert_eq!(broad_permissions(&perms(&["https://*/"])), ["https://*/"]);
        // A wildcard sub-domain is not every site.
        assert!(broad_permissions(&perms(&["https://*.google.com/*"])).is_empty());
        assert!(broad_permissions(&perms(&["nativeMessaging", "storage"])).is_empty(), "talks to one installed program only");
        assert_eq!(broad_permissions(&perms(&["debugger", "nativeMessaging"])), ["nativeMessaging", "debugger"]);
    }

    #[test]
    fn reads_manifest_permissions() {
        let manifest = json!({
            "name": "Test",
            "permissions": ["storage", {"fileSystem": ["write"]}, "nativeMessaging"],
            "host_permissions": ["https://example.com/*"],
            "optional_permissions": ["debugger"],
            "content_scripts": [{"matches": ["<all_urls>"], "js": ["a.js"]}]
        });
        let p = manifest_permissions(&manifest);
        assert_eq!(p, ["<all_urls>", "https://example.com/*", "nativeMessaging", "storage"]);
        assert_eq!(broad_permissions(&p), ["<all_urls>", "nativeMessaging"]);
    }

    #[test]
    fn reads_firefox_addons() {
        let json = json!({"addons": [
            {"id": "uBlock0@raymondhill.net", "type": "extension", "location": "app-profile", "version": "1.60.0",
             "defaultLocale": {"name": "uBlock Origin"},
             "userPermissions": {"permissions": ["webRequest", "storage"], "origins": ["<all_urls>"]}},
            {"id": "formautofill@mozilla.org", "type": "extension", "location": "app-builtin", "version": "1.0"},
            {"id": "default-theme@mozilla.org", "type": "theme", "location": "app-profile", "version": "1.0"}
        ]});
        let addons = firefox_addons(&json, "alice", "abc.default-release");
        assert_eq!(addons.len(), 1);
        assert_eq!(addons[0].name, "uBlock Origin");
        assert_eq!(broad_permissions(&addons[0].permissions), ["<all_urls>", "webRequest"]);
    }

    /// A junction at `link` to `target` (any user can make one).
    #[cfg(windows)]
    fn junction(target: &std::path::Path, link: &std::path::Path) {
        std::fs::create_dir(link).unwrap();
        khandaq_core::safe::windows::set_mount_point(link, target).unwrap();
    }

    /// Windows: profiles, extensions and Firefox profiles behind a junction partway are not listed.
    #[cfg(windows)]
    #[test]
    fn never_lists_past_a_junction_partway() {
        let base = std::env::temp_dir().join(format!("khandaq-ext-partway-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let data = base.join("real").join("User Data");
        let ext = data.join("Default").join("Extensions").join("abc").join("1.0");
        fs::create_dir_all(&ext).unwrap();
        fs::write(ext.join("manifest.json"), r#"{"name":"x","version":"1.0"}"#).unwrap();
        fs::create_dir_all(base.join("real").join("ff").join("p1")).unwrap();
        fs::write(base.join("real").join("ff").join("p1").join("prefs.js"), "").unwrap();
        let owner = me(&ext.join("manifest.json"));
        junction(&base.join("real"), &base.join("link"));
        let via = base.join("link").join("User Data");
        assert_eq!(chromium_profiles(&data).len(), 1);
        assert!(via.join("Default").exists(), "the junction works");
        assert!(chromium_profiles(&via).is_empty());
        assert_eq!(chromium_extensions("Chrome", "alice", &data.join("Default"), &owner).len(), 1);
        assert!(chromium_extensions("Chrome", "alice", &via.join("Default"), &owner).is_empty());
        assert_eq!(firefox_profiles(&base.join("real").join("ff"), &owner).len(), 1);
        assert!(firefox_profiles(&base.join("link").join("ff"), &owner).is_empty());
        let _ = fs::remove_dir(base.join("link"));
        let _ = fs::remove_dir_all(&base);
    }

    /// The owner the test's own files have (the account running the tests).
    pub(crate) fn me(file: &Path) -> Owner {
        #[cfg(windows)]
        {
            let f = khandaq_core::safe::windows::open_no_follow(file, 0x0002_0000).unwrap();
            Owner::User(khandaq_core::safe::windows::owner_sid(&f).unwrap())
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Owner::User(fs::metadata(file).unwrap().uid())
        }
    }

    #[test]
    fn marks_unsigned_and_sideloaded_firefox_addons() {
        let json = json!({"addons": [
            {"id": "a@example", "type": "extension", "location": "app-profile", "signedState": 2},
            {"id": "b@example", "type": "extension", "location": "app-profile", "signedState": 0},
            {"id": "c@example", "type": "extension", "location": "app-system-share", "signedState": 2},
            {"id": "d@example", "type": "extension", "location": "app-profile", "foreignInstall": true, "signedState": -2}
        ]});
        let a = firefox_addons(&json, "alice", "p");
        let flags: Vec<(bool, bool)> = a.iter().map(|e| (e.unsigned, e.sideloaded)).collect();
        assert_eq!(flags, [(false, false), (true, false), (false, true), (true, true)]);
        let out = BrowserExtensions::new().findings(&a);
        let keys: Vec<(&str, Severity)> = out
            .iter()
            .filter(|f| f.status == Status::Warn)
            .map(|f| (f.summary_key.as_ref().map_or("", |m| m.key.as_str()), f.severity))
            .collect();
        assert_eq!(
            keys,
            [
                ("sum.sw.browser.extensions.unsigned", Severity::Medium),
                ("sum.sw.browser.extensions.sideloaded", Severity::Low),
                ("sum.sw.browser.extensions.unsigned", Severity::Medium),
                ("sum.sw.browser.extensions.sideloaded", Severity::Low),
            ]
        );
    }

    #[test]
    fn profiles_ini_paths_stay_local() {
        let base = if cfg!(windows) {
            PathBuf::from(r"C:\Users\alice\AppData\Roaming\Mozilla\Firefox")
        } else {
            PathBuf::from("/home/alice/.mozilla/firefox")
        };
        let ini = "[Profile0]\nIsRelative=0\nPath=\\\\example.invalid\\share\\p\n\
                   [Profile1]\nIsRelative=1\nPath=../../other/p\n\
                   [Profile3]\nIsRelative=1\nPath=Profiles/abc.default\n";
        let mut want = vec![base.join("Profiles").join("abc.default")];
        // Unix has no UNC: `\\host\share` is read as the local path `//host/share`.
        if cfg!(unix) {
            want.insert(0, PathBuf::from("//example.invalid/share/p"));
        }
        assert_eq!(profile_paths(&base, ini), want);
    }

    #[test]
    fn reads_profiles_ini() {
        let ini = "[General]\nStartWithLastProfile=1\n\n[Profile1]\nName=work\nIsRelative=0\nPath=/data/ff/work\n\n\
                   [Profile0]\nName=default\nIsRelative=1\nPath=Profiles/abc.default-release\nDefault=1\n\n\
                   [Install4F96D1932A9F858E]\nDefault=Profiles/abc.default-release\n";
        assert_eq!(parse_profiles_ini(ini), [("/data/ff/work".to_string(), false), ("Profiles/abc.default-release".to_string(), true)]);
    }

    #[test]
    fn finds_profiles_listed_in_profiles_ini() {
        let base = std::env::temp_dir().join(format!("khandaq-ffini-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let elsewhere = base.join("elsewhere");
        fs::create_dir_all(base.join("Firefox/Profiles/x.default")).unwrap();
        fs::create_dir_all(&elsewhere).unwrap();
        fs::write(base.join("Firefox/Profiles/x.default/prefs.js"), "").unwrap();
        fs::write(elsewhere.join("prefs.js"), "").unwrap();
        let ini = format!("[Profile0]\nIsRelative=1\nPath=Profiles/x.default\n[Profile1]\nIsRelative=0\nPath={}\n", elsewhere.display());
        fs::write(base.join("Firefox/profiles.ini"), ini).unwrap();
        let owner = me(&base.join("Firefox/profiles.ini"));
        let found = firefox_profiles(&base.join("Firefox/Profiles"), &owner);
        let _ = fs::remove_dir_all(&base);
        assert_eq!(found.len(), 2, "{found:?}");
    }

    #[test]
    fn findings_list_profiles_and_warn_on_broad() {
        let ext = |id: &str, permissions: &[&str]| Extension {
            browser: "Chrome",
            user: "alice".into(),
            profile: "Default".into(),
            id: id.into(),
            name: id.to_uppercase(),
            version: "1.0".into(),
            permissions: perms(permissions),
            unsigned: false,
            sideloaded: false,
        };
        let check = BrowserExtensions::new();
        let out = check.findings(&[ext("aaa", &["storage"]), ext("bbb", &["<all_urls>", "debugger"])]);
        assert_eq!(out.len(), 2);
        assert_eq!((out[0].status, out[0].severity), (Status::Pass, Severity::Info));
        assert_eq!(out[0].evidence.len(), 2);
        assert_eq!((out[1].status, out[1].severity), (Status::Warn, Severity::Medium));
        assert_eq!(out[1].evidence["permissions"], "<all_urls> debugger");
    }

    #[test]
    fn localizes_message_names() {
        let dir = std::env::temp_dir().join(format!("khandaq-ext-test-{}", std::process::id()));
        let loc = dir.join("_locales").join("en");
        fs::create_dir_all(&loc).unwrap();
        fs::write(loc.join("messages.json"), r#"{"AppName": {"message": "Real Name"}}"#).unwrap();
        let me = me(&dir.join("_locales/en/messages.json"));
        assert_eq!(localized("__MSG_appName__", &dir, None, &me), "Real Name");
        assert_eq!(localized("__MSG_missing__", &dir, None, &me), "__MSG_missing__");
        assert_eq!(localized("Plain", &dir, None, &me), "Plain");
        fs::remove_dir_all(&dir).unwrap();
    }
}
