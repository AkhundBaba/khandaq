//! `sw.browser.notifications`: sites allowed to show notifications, per
//! browser profile. Push-notification spam (fake virus alerts, "click allow
//! to prove you are not a robot") is a common route to scams and malware.
//!
//! Chromium: `Preferences` → `profile.content_settings.exceptions.notifications`
//! (`setting` 1 = allow). Firefox: `permissions.sqlite` → `moz_perms`
//! (`desktop-notification`, permission 1). The SQLite file is read like any
//! user file (no links, owner checked, size capped) and opened from memory,
//! so SQLite never opens a path a user controls and Firefox's lock does not
//! matter. Recent changes still in Firefox's `-wal` file are not seen.
//! Only counts and host names are reported.

use std::path::Path;
use std::time::Duration;

use khandaq_core::safe::userfile;
use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};
use serde_json::Value;

use crate::devtools::url_host;
use crate::extensions::{MAX_PROFILE_FILE, Root, chromium_profiles, firefox_profiles, platform_roots, read_json};

/// More allowed sites than this in one profile is worth a look.
const MANY: usize = 15;
/// Hosts named in a finding.
const TOP: usize = 10;

/// Spam signs, from `data/notification-spam.txt`.
const SPAM_RULES: &str = include_str!("../data/notification-spam.txt");

/// Whether a host looks like a push-spam site under `rules`.
pub fn looks_spammy(host: &str, rules: &str) -> bool {
    rules.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).any(|rule| match rule.split_once(':') {
        Some(("word", w)) => host.contains(w),
        Some(("tld", t)) => host.strip_suffix(t).is_some_and(|rest| rest.ends_with('.')),
        _ => false,
    })
}

/// Host of a Chromium content-settings pattern (`https://site:443,*`, `[*.]site`).
fn pattern_host(pattern: &str) -> Option<String> {
    let first = pattern.split(',').next()?.replace("[*.]", "");
    url_host(&first)
}

/// Hosts allowed to notify, from a Chromium `Preferences` document.
pub fn chromium_allowed(prefs: &Value) -> Vec<String> {
    let mut hosts: Vec<String> = prefs["profile"]["content_settings"]["exceptions"]["notifications"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, v)| v["setting"].as_i64() == Some(1))
        .filter_map(|(k, _)| pattern_host(k))
        .collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

/// Rows read from `moz_perms` at most; a real profile has a few hundred.
const MAX_ROWS: usize = 10_000;
/// Longest a permissions query may run.
const MAX_QUERY: std::time::Duration = std::time::Duration::from_secs(2);

/// Hosts allowed to notify, from the bytes of a Firefox `permissions.sqlite`.
/// The file is the user's: `moz_perms` must be a real table (a view could
/// recurse forever), rows are capped and the query is stopped after
/// [`MAX_QUERY`].
pub fn firefox_allowed(mut bytes: Vec<u8>) -> Option<Vec<String>> {
    use rusqlite::config::DbConfig;
    use rusqlite::{Connection, MAIN_DB};
    if bytes.len() < 100 || !bytes.starts_with(b"SQLite format 3\0") {
        return None;
    }
    // WAL mode (header bytes 18-19 = 2) cannot be opened from memory; read it as a plain file.
    bytes[18] = 1;
    bytes[19] = 1;
    let mut conn = Connection::open_in_memory().ok()?;
    // The file comes from a user: SQLite's settings for untrusted databases.
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true).ok()?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false).ok()?;
    conn.pragma_update(None, "temp_store", "MEMORY").ok()?;
    let len = bytes.len();
    conn.deserialize_read_exact(MAIN_DB, bytes.as_slice(), len, true).ok()?;
    drop(bytes);
    conn.pragma_update(None, "cell_size_check", true).ok()?;
    let started = std::time::Instant::now();
    conn.progress_handler(10_000, Some(move || started.elapsed() > MAX_QUERY)).ok()?;
    let kind: String = conn.query_row("SELECT type FROM sqlite_master WHERE name = 'moz_perms'", [], |r| r.get(0)).ok()?;
    if kind != "table" {
        return None;
    }
    let mut stmt = conn
        .prepare(&format!("SELECT origin FROM moz_perms WHERE type = 'desktop-notification' AND permission = 1 LIMIT {MAX_ROWS}"))
        .ok()?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0)).ok()?;
    let mut hosts: Vec<String> = rows.flatten().filter_map(|o| url_host(o.split('^').next().unwrap_or(&o))).collect();
    hosts.sort();
    hosts.dedup();
    Some(hosts)
}

/// Sites allowed in one profile.
#[derive(Debug, Clone, PartialEq)]
pub struct Profile {
    pub browser: &'static str,
    pub user: String,
    pub profile: String,
    pub hosts: Vec<String>,
}

pub fn assess(meta: &CheckMeta, profiles: &[Profile], rules: &str) -> Vec<Finding> {
    if profiles.is_empty() {
        return vec![meta.not_applicable("No browser profile found").key("sum.sw.browser.notifications.no_profile", &[])];
    }
    let mut out = Vec::new();
    for p in profiles.iter().filter(|p| !p.hosts.is_empty()) {
        let spammy: Vec<&String> = p.hosts.iter().filter(|h| looks_spammy(h, rules)).collect();
        // Suspicious hosts first, then the rest, capped.
        let top: Vec<&str> = spammy
            .iter()
            .map(|h| h.as_str())
            .chain(p.hosts.iter().map(String::as_str).filter(|h| !looks_spammy(h, rules)))
            .take(TOP)
            .collect();
        let n = p.hosts.len().to_string();
        let (browser, user, profile) = (p.browser, p.user.as_str(), p.profile.as_str());
        let (mut f, sev) = if !spammy.is_empty() {
            let hosts = spammy.iter().take(TOP).map(|h| h.as_str()).collect::<Vec<_>>().join(", ");
            let f = meta
                .warn(format!("{browser} ({user}, {profile}): sites that look like notification spam may send notifications: {hosts}"))
                .key(
                    "sum.sw.browser.notifications.suspicious",
                    &[("browser", browser), ("user", user), ("profile", profile), ("hosts", &hosts)],
                );
            (f, Severity::Medium)
        } else if p.hosts.len() > MANY {
            let f = meta
                .warn(format!("{browser} ({user}, {profile}): {n} sites may send notifications"))
                .key("sum.sw.browser.notifications.many", &[("browser", browser), ("user", user), ("profile", profile), ("n", &n)]);
            (f, Severity::Low)
        } else {
            let f = meta
                .pass(format!("{browser} ({user}, {profile}): {n} site(s) may send notifications"))
                .key("sum.sw.browser.notifications.profile", &[("browser", browser), ("user", user), ("profile", profile), ("n", &n)]);
            (f, Severity::Info)
        };
        f.severity = sev;
        f = f
            .evidence("browser", p.browser)
            .evidence("user", &p.user)
            .evidence("profile", &p.profile)
            .evidence("count", p.hosts.len())
            .evidence("top_sites", top.join(" "));
        if sev != Severity::Info {
            f = f.remediation("In the browser's site settings, remove notification permission from sites you do not know or need.");
        }
        out.push(f);
    }
    if out.is_empty() {
        out.push(
            meta.pass(format!("No site may send notifications in {} browser profile(s)", profiles.len()))
                .key("sum.sw.browser.notifications.none", &[("n", &profiles.len().to_string())]),
        );
    }
    out
}

fn name_of(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Allowed sites in every readable profile under `roots`.
pub(crate) fn collect(roots: &[Root]) -> Vec<Profile> {
    let mut out = Vec::new();
    for root in roots {
        match root {
            Root::Chromium { browser, user, user_data, owner } => {
                if !userfile::dir_checked(user_data, owner) {
                    continue;
                }
                for profile in chromium_profiles(user_data) {
                    let Some(prefs) = read_json(&profile.join("Preferences"), owner) else { continue };
                    out.push(Profile { browser, user: user.clone(), profile: name_of(&profile), hosts: chromium_allowed(&prefs) });
                }
            }
            Root::Firefox { browser, user, profiles, owner } => {
                for profile in firefox_profiles(profiles, owner) {
                    let hosts = match userfile::read_checked(&profile.join("permissions.sqlite"), owner, MAX_PROFILE_FILE) {
                        userfile::Got::Bytes(b) => firefox_allowed(b).unwrap_or_default(),
                        // No permissions file yet: a profile with nothing allowed.
                        _ if userfile::kind(&profile.join("permissions.sqlite")).is_none() => Vec::new(),
                        _ => continue,
                    };
                    out.push(Profile { browser, user: user.clone(), profile: name_of(&profile), hosts });
                }
            }
        }
    }
    out
}

pub struct Notifications {
    meta: CheckMeta,
}

impl Notifications {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "sw.browser.notifications",
                title: "Sites allowed to send notifications",
                domain: Domain::Software,
                // Browsing is a workstation activity, as for sw.browser.extensions.
                targets: Targets::WORKSTATIONS.with(Targets::MACOS),
                severity: Severity::Low,
                description: "Counts the sites each browser profile lets show notifications and flags ones that look like notification spam, a common route to scams and malware.",
                requires_admin: false,
                interval: Duration::from_secs(6 * 60 * 60),
            },
        }
    }
}

impl Check for Notifications {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        // Profiles reached through a link are said to be unchecked, never a silent pass.
        Ok(khandaq_core::safe::userfile::report_linked(&self.meta, assess(&self.meta, &collect(&platform_roots()), SPAM_RULES)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;
    use serde_json::json;

    #[test]
    fn matches_spam_rules() {
        let rules = "# c\nword:captcha\ntld:top\n";
        assert!(looks_spammy("best-captcha.example.net", rules));
        assert!(looks_spammy("news.example.top", rules));
        assert!(!looks_spammy("desktop.example.com", rules), "tld must be the last label");
        assert!(!looks_spammy("mail.example.com", rules));
        assert!(looks_spammy("allow-to-continue.example.com", SPAM_RULES));
    }

    #[test]
    fn reads_chromium_preferences() {
        let prefs = json!({"profile": {"content_settings": {"exceptions": {"notifications": {
            "https://mail.example.com:443,*": {"setting": 1, "last_modified": "1"},
            "https://blocked.example.org:443,*": {"setting": 2},
            "[*.]news.example.net,*": {"setting": 1}
        }}}}});
        assert_eq!(chromium_allowed(&prefs), ["mail.example.com", "news.example.net"]);
        assert!(chromium_allowed(&json!({})).is_empty());
    }

    #[test]
    fn reads_firefox_permissions_from_memory() {
        let path = std::env::temp_dir().join(format!("khandaq-perms-test-{}.sqlite", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let c = rusqlite::Connection::open(&path).unwrap();
            c.pragma_update(None, "journal_mode", "wal").unwrap();
            c.execute_batch(
                "CREATE TABLE moz_perms (id INTEGER PRIMARY KEY, origin TEXT, type TEXT, permission INTEGER, expireType INTEGER, expireTime INTEGER, modificationTime INTEGER);
                 INSERT INTO moz_perms (origin, type, permission) VALUES
                   ('https://mail.example.com', 'desktop-notification', 1),
                   ('https://news.example.top^userContextId=2', 'desktop-notification', 1),
                   ('https://denied.example.org', 'desktop-notification', 2),
                   ('https://cam.example.org', 'camera', 1);
                 PRAGMA wal_checkpoint(TRUNCATE);",
            )
            .unwrap();
        }
        let bytes = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite-wal"));
        let _ = std::fs::remove_file(path.with_extension("sqlite-shm"));
        assert_eq!(bytes[18], 2, "fixture is in WAL mode");
        assert_eq!(firefox_allowed(bytes).unwrap(), ["mail.example.com", "news.example.top"]);
        assert_eq!(firefox_allowed(b"not a database".to_vec()), None);
    }

    fn serialized(sql: &str) -> Vec<u8> {
        let mut c = rusqlite::Connection::open_in_memory().unwrap();
        c.execute_batch(sql).unwrap();
        c.serialize(rusqlite::MAIN_DB).unwrap().to_vec()
    }

    #[test]
    fn hostile_permission_files_are_bounded() {
        // A recursive view that never ends: refused because it is not a table.
        let view = serialized(
            "CREATE VIEW moz_perms AS WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n)
             SELECT 'https://s' || i || '.example.com' AS origin, 'desktop-notification' AS type, 1 AS permission FROM n;",
        );
        let started = std::time::Instant::now();
        assert_eq!(firefox_allowed(view), None);
        assert!(started.elapsed() < MAX_QUERY);
        // A huge table: capped at MAX_ROWS.
        let big = serialized(
            "CREATE TABLE moz_perms (origin TEXT, type TEXT, permission INTEGER);
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n LIMIT 12000)
             INSERT INTO moz_perms SELECT 'https://s' || i || '.example.com', 'desktop-notification', 1 FROM n;",
        );
        assert_eq!(firefox_allowed(big).unwrap().len(), MAX_ROWS);
    }

    #[test]
    fn findings() {
        let meta = Notifications::new().meta;
        let p = |hosts: Vec<String>| Profile { browser: "Chrome", user: "alice".into(), profile: "Default".into(), hosts };
        let rules = "word:captcha\n";
        let out = assess(&meta, &[p(vec!["a.example.com".into(), "x-captcha.example.net".into()])], rules);
        assert_eq!((out[0].status, out[0].severity), (Status::Warn, Severity::Medium));
        assert_eq!(out[0].evidence["top_sites"], "x-captcha.example.net a.example.com");
        let many: Vec<String> = (0..20).map(|i| format!("s{i}.example.com")).collect();
        let out = assess(&meta, &[p(many)], rules);
        assert_eq!((out[0].status, out[0].severity), (Status::Warn, Severity::Low));
        assert_eq!(out[0].evidence["top_sites"].split(' ').count(), TOP);
        let out = assess(&meta, &[p(vec!["a.example.com".into()])], rules);
        assert_eq!((out[0].status, out[0].severity), (Status::Pass, Severity::Info));
        assert_eq!(assess(&meta, &[p(vec![])], rules)[0].summary_key.as_ref().unwrap().key, "sum.sw.browser.notifications.none");
        assert_eq!(assess(&meta, &[], rules)[0].status, Status::NotApplicable);
    }
}
