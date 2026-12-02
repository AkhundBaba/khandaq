//! What leaves this computer about the people involved.
//!
//! A finding may name a person: the remote party of an incoming TeamViewer
//! session ("from Ahmad Karimi (1 234 567 890)") and the local account it
//! was accepted by. The person at this computer sees all of it (the app, the
//! CLI on this machine, `latest.json`). Everything that leaves the machine
//! (SIEM and syslog events, webhook alerts, the fleet, evidence reports,
//! SARIF and CSV exports) shows the finding as [`for_export`] makes it:
//! the `public_summary` in place of the summary, and no evidence the finding
//! lists in `private_keys`, unless the administrator turned
//! `[privacy] share_remote_party = true` on in `agent.toml`
//! ([`set_share_remote_party`]).
//!
//! A check opts a finding in with [`mark`]; nothing else changes for the
//! findings that name nobody.
//!
//! Two machine-wide choices live here too ([`PrivacySettings`]):
//! - `redact_identifiers`: every export (including the findings that name
//!   nobody) also loses user-profile paths, account names and this computer's
//!   name ([`redact_text`], [`export_host`]). Off by default, because analysts
//!   usually need them.
//! - `nvd_lookups`: whether the names and versions of installed programs may
//!   be sent for vulnerability lookups: to NVD and FIRST EPSS on Windows, to
//!   OSV.dev on Ubuntu. Nothing is sent until someone says yes ([`nvd_lookups`]).
//!
//! Every place the app connects to is listed in [`connections`], with what it
//! receives and whether it is on by default.

use std::borrow::Cow;
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::finding::Finding;

pub mod connections;
pub use connections::{Connection, Destination, allowed};

/// Evidence key holding the summary without personal details.
pub const PUBLIC_SUMMARY: &str = "public_summary";
/// Evidence key listing (comma-separated) the evidence keys that name people.
pub const PRIVATE_KEYS: &str = "private_keys";

/// What replaces a user name in an export.
pub const USER_PLACEHOLDER: &str = "<user>";
/// What replaces this computer's name in an export.
pub const HOST_PLACEHOLDER: &str = "<host>";

static SHARE: AtomicBool = AtomicBool::new(false);
static NVD: AtomicBool = AtomicBool::new(false);
static REDACT: AtomicBool = AtomicBool::new(false);
static IDENTIFIERS: RwLock<Option<Identifiers>> = RwLock::new(None);

/// The machine-wide privacy choices (agent: `state/privacy.json`, under
/// `[privacy]` in `agent.toml`, which wins).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PrivacySettings {
    /// Send installed programs' names and versions for vulnerability lookups
    /// (NVD and EPSS on Windows, OSV.dev on Ubuntu). `None`: nobody has
    /// decided, which means no.
    pub nvd_lookups: Option<bool>,
    /// Remove usernames, profile paths and the host name from exports.
    pub redact_identifiers: bool,
    /// `agent.toml` sets `nvd_lookups`, so the app cannot change it (replies only).
    pub nvd_managed: bool,
    /// `agent.toml` sets `redact_identifiers` (replies only).
    pub redact_managed: bool,
}

/// May the names and versions of installed programs leave this computer
/// (NVD, EPSS, OSV.dev: [`connections::Switch::SoftwareLookups`])?
pub fn nvd_lookups() -> bool {
    NVD.load(Ordering::Relaxed)
}

pub fn set_nvd_lookups(allowed: bool) {
    NVD.store(allowed, Ordering::Relaxed);
}

/// Whether exports lose usernames, paths and the host name.
pub fn redact_identifiers() -> bool {
    REDACT.load(Ordering::Relaxed)
}

/// Turns the redaction on or off; on, it learns this computer's names once.
pub fn set_redact_identifiers(on: bool) {
    if on {
        let mut known = IDENTIFIERS.write().unwrap_or_else(|e| e.into_inner());
        known.get_or_insert_with(Identifiers::detect);
    }
    REDACT.store(on, Ordering::Relaxed);
}

/// The names [`redact_text`] removes wherever they appear, beyond profile paths.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Identifiers {
    pub host: String,
    pub users: Vec<String>,
}

impl Identifiers {
    /// This computer's name and the people with a profile on it.
    fn detect() -> Self {
        let mut users = Vec::new();
        #[cfg(windows)]
        let (root, current) =
            (format!(r"{}\Users", std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into())), std::env::var("USERNAME").ok());
        #[cfg(not(windows))]
        let (root, current) = ("/home".to_string(), std::env::var("USER").ok());
        if let Ok(entries) = std::fs::read_dir(root) {
            users
                .extend(entries.filter_map(Result::ok).filter(|e| e.path().is_dir()).map(|e| e.file_name().to_string_lossy().into_owned()));
        }
        users.extend(current);
        users.retain(|u| !is_shared_profile(u) && !u.ends_with('$'));
        users.sort();
        users.dedup();
        Self { host: crate::document::hostname(), users }
    }
}

/// Profile folders that belong to nobody; "SYSTEM" is the account the agent runs as.
fn is_shared_profile(name: &str) -> bool {
    ["public", "default", "default user", "all users", "system", "defaultuser0"].contains(&name.to_ascii_lowercase().as_str())
}

/// `host` as an export shows it.
pub fn export_host(host: &str) -> String {
    if redact_identifiers() { HOST_PLACEHOLDER.to_owned() } else { host.to_owned() }
}

/// `text` as an export shows it: unchanged unless the redaction is on.
pub fn export_text(text: &str) -> String {
    if !redact_identifiers() {
        return text.to_owned();
    }
    let known = IDENTIFIERS.read().unwrap_or_else(|e| e.into_inner());
    redact_text(text, known.as_ref().unwrap_or(&Identifiers::default()))
}

/// Replaces the name in every user-profile path, then each known name where
/// it stands as a whole word. Prefers removing too much: an export with a
/// word missing is better than one that names someone.
pub fn redact_text(text: &str, known: &Identifiers) -> String {
    let mut out = redact_profile_paths(text);
    if known.host.chars().count() >= 2 {
        out = replace_word(&out, &known.host, HOST_PLACEHOLDER);
    }
    for user in known.users.iter().filter(|u| u.chars().count() >= 2) {
        out = replace_word(&out, user, USER_PLACEHOLDER);
    }
    out
}

fn redact_profile_paths(text: &str) -> String {
    const MARKERS: [&str; 3] = ["\\users\\", "/users/", "/home/"];
    // ASCII lowering keeps every byte offset valid for `text`.
    let lower = text.to_ascii_lowercase();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while let Some((start, marker)) = MARKERS.iter().filter_map(|m| lower[at..].find(m).map(|i| (at + i, *m))).min_by_key(|(i, _)| *i) {
        let name = start + marker.len();
        let len = text[name..].find(['\\', '/', '"', '\'', ';', ',', ':', '<', '>', '|', '\r', '\n', '\t']).unwrap_or(text.len() - name);
        out.push_str(&text[at..name]);
        if len == 0 || is_shared_profile(text[name..name + len].trim()) {
            out.push_str(&text[name..name + len]);
        } else {
            out.push_str(USER_PLACEHOLDER);
        }
        at = name + len;
    }
    out.push_str(&text[at..]);
    out
}

/// Replaces `word` (ASCII case ignored) where no letter or digit touches it.
fn replace_word(text: &str, word: &str, with: &str) -> String {
    let (lower, needle) = (text.to_ascii_lowercase(), word.to_ascii_lowercase());
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for (i, _) in lower.match_indices(&needle) {
        let end = i + needle.len();
        let whole = !text[..i].chars().next_back().is_some_and(char::is_alphanumeric)
            && !text[end..].chars().next().is_some_and(char::is_alphanumeric);
        if i >= at && whole {
            out.push_str(&text[at..i]);
            out.push_str(with);
            at = end;
        }
    }
    out.push_str(&text[at..]);
    out
}

/// Every text of `f` that could carry a name, with the names removed.
fn scrub(mut f: Finding, known: &Identifiers) -> Finding {
    f.summary = redact_text(&f.summary, known);
    if let Some(key) = &mut f.summary_key {
        for v in key.args.values_mut() {
            *v = redact_text(v, known);
        }
    }
    if let Some(r) = &mut f.remediation {
        *r = redact_text(r, known);
    }
    for v in f.evidence.values_mut() {
        *v = redact_text(v, known);
    }
    f
}

/// Whether exports include personal details (default: no).
pub fn share_remote_party() -> bool {
    SHARE.load(Ordering::Relaxed)
}

/// Sets what `[privacy] share_remote_party` says.
pub fn set_share_remote_party(share: bool) {
    SHARE.store(share, Ordering::Relaxed);
}

/// Marks `f` as naming people: exports show `public_summary` and drop the
/// evidence under `private` keys. The local summary and evidence stay.
pub fn mark(f: Finding, public_summary: impl Into<String>, private: &[&str]) -> Finding {
    f.evidence(PUBLIC_SUMMARY, public_summary.into()).evidence(PRIVATE_KEYS, private.join(","))
}

/// `f` as it may leave this computer; borrowed as it is when it names nobody
/// or sharing is on.
pub fn for_export(f: &Finding) -> Cow<'_, Finding> {
    let shown = if share_remote_party() || !f.evidence.contains_key(PRIVATE_KEYS) { Cow::Borrowed(f) } else { Cow::Owned(redacted(f)) };
    if !redact_identifiers() {
        return shown;
    }
    let known = IDENTIFIERS.read().unwrap_or_else(|e| e.into_inner());
    Cow::Owned(scrub(shown.into_owned(), known.as_ref().unwrap_or(&Identifiers::default())))
}

fn redacted(f: &Finding) -> Finding {
    let mut out = f.clone();
    if let Some(public) = out.evidence.remove(PUBLIC_SUMMARY) {
        out.summary = public;
        // The text is in English only: a translation key would carry the original arguments.
        out.summary_key = None;
    }
    if let Some(keys) = out.evidence.remove(PRIVATE_KEYS) {
        for k in keys.split(',').map(str::trim).filter(|k| !k.is_empty()) {
            out.evidence.remove(k);
        }
    }
    out
}

/// The summary of `f` for an export (see [`for_export`]).
pub fn export_summary(f: &Finding) -> String {
    for_export(f).summary.clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Domain, Severity, Status};

    fn session() -> Finding {
        mark(
            Finding::new(
                "sw.remote.sessions",
                Domain::Software,
                Severity::Medium,
                Status::Warn,
                "TeamViewer: 2 incoming sessions, the last from Ahmad (123 456 789)",
            )
            .evidence("from", "Ahmad (123 456 789)")
            .evidence("detail", "example3")
            .evidence("sessions", 2),
            "TeamViewer: 2 incoming sessions in the last 30 days",
            &["from", "detail"],
        )
    }

    fn known() -> Identifiers {
        Identifiers { host: "DESKTOP-7Q".into(), users: vec!["example3".into(), "Sara Khan".into()] }
    }

    #[test]
    fn paths_usernames_and_host_are_removed() {
        let k = known();
        assert_eq!(redact_text(r"C:\Users\example3\AppData\x.exe", &k), r"C:\Users\<user>\AppData\x.exe");
        assert_eq!(redact_text(r"c:\users\Someone Else\Desktop", &k), r"c:\users\<user>\Desktop");
        assert_eq!(redact_text("/home/bob/.ssh/id and /Users/example4/a", &k), "/home/<user>/.ssh/id and /Users/<user>/a");
        assert_eq!(redact_text(r"C:\Users\Public\run.exe", &k), r"C:\Users\Public\run.exe", "belongs to nobody");
        assert_eq!(
            redact_text(r"Account 'example3' on desktop-7q via DESKTOP-7Q\Sara Khan", &k),
            r"Account '<user>' on <host> via <host>\<user>"
        );
        assert_eq!(redact_text("framework hexample3 example32", &k), "framework hexample3 example32", "whole words only");
        assert_eq!(redact_text(r"C:\Users\علی\a", &k), r"C:\Users\<user>\a", "non-ASCII names");
        assert_eq!(redact_text("", &k), "");
    }

    #[test]
    fn a_scrubbed_finding_keeps_no_name_anywhere() {
        let mut f = Finding::new("av.x", Domain::Software, Severity::High, Status::Fail, r"Found C:\Users\example3\a.exe")
            .evidence("path", r"C:\Users\example3\a.exe")
            .evidence("sha256", "abc")
            .key("sum.x", &[("path", r"C:\Users\example3\a.exe")])
            .remediation("Ask example3 first");
        f = scrub(f, &known());
        let json = serde_json::to_string(&f).unwrap();
        assert!(!json.contains("example3"), "{json}");
        assert_eq!(f.evidence["sha256"], "abc");
    }

    #[test]
    fn nvd_lookups_are_off_until_someone_says_yes() {
        assert_eq!(PrivacySettings::default().nvd_lookups, None);
        let old: PrivacySettings = serde_json::from_str("{}").unwrap();
        assert!(!old.redact_identifiers && old.nvd_lookups.is_none());
    }

    /// Serial: the switch is process-wide.
    #[test]
    fn exports_redact_unless_configured() {
        let f = session();
        set_share_remote_party(false);
        let out = for_export(&f);
        assert_eq!(out.summary, "TeamViewer: 2 incoming sessions in the last 30 days");
        assert!(!out.evidence.contains_key("from") && !out.evidence.contains_key("detail"));
        assert!(!out.evidence.contains_key(PRIVATE_KEYS) && !out.evidence.contains_key(PUBLIC_SUMMARY));
        assert_eq!(out.evidence["sessions"], "2", "everything else stays");
        assert!(!serde_json::to_string(&*out).unwrap().contains("Ahmad"));
        // The local finding is untouched.
        assert!(f.summary.contains("Ahmad") && f.evidence["from"].contains("123 456 789"));

        set_share_remote_party(true);
        assert_eq!(for_export(&f).summary, f.summary);
        set_share_remote_party(false);
        // A finding that names nobody is never copied.
        let plain = Finding::new("a", Domain::Os, Severity::Low, Status::Pass, "ok");
        assert!(matches!(for_export(&plain), Cow::Borrowed(_)));
    }
}
