//! Per-user locations (HKCU, %APPDATA%) seen from the right account.
//!
//! The agent runs as LocalSystem, where HKCU and %APPDATA% are the SYSTEM
//! profile, not anyone who signs in. So an elevated probe walks every real
//! user instead: the loaded hives under `HKEY_USERS` and each profile folder
//! listed in `ProfileList`. An unelevated scan cannot open other users'
//! hives, so it keeps reading HKCU and labels its findings "current user only".

use khandaq_core::{CheckMeta, Finding, Severity, Status};

/// Whose per-user settings a probe read; goes into every finding's evidence.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Coverage {
    /// False when only the account running the scan was read.
    pub all_users: bool,
    /// Users with a profile on disk whose registry hive was not loaded (not signed in).
    pub hives_not_loaded: Vec<String>,
    /// Signed-out profiles nobody signs in with, `name (why)`: no gap, but never left out silently.
    pub skipped: Vec<String>,
}

impl Coverage {
    pub fn current_user_only() -> Self {
        Self::default()
    }

    /// Short scope label for evidence and summaries.
    pub fn label(&self) -> &'static str {
        if self.all_users { "all users" } else { "current user only" }
    }

    /// Adds `scope` (and, when relevant, the users whose registry was not read) to a finding.
    pub fn annotate(&self, finding: Finding) -> Finding {
        let f = finding.evidence("scope", self.label());
        let f = if self.skipped.is_empty() { f } else { f.evidence("profiles_skipped", self.skipped.join("; ")) };
        if self.hives_not_loaded.is_empty() { f } else { f.evidence("registry_not_read_for", self.hives_not_loaded.join("; ")) }
    }

    /// Makes the users whose registry was not read count: with any, a lone
    /// pass becomes a warning "N user profiles not checked (signed out)", and
    /// otherwise that warning is added. Never a plain pass while profiles
    /// went unread.
    pub fn report_gap(&self, meta: &CheckMeta, mut findings: Vec<Finding>) -> Vec<Finding> {
        let n = self.hives_not_loaded.len();
        if n == 0 {
            return findings;
        }
        let profiles = if n == 1 { "1 user profile".to_string() } else { format!("{n} user profiles") };
        let key = if n == 1 { "sum.common.profiles_not_checked.one" } else { "sum.common.profiles_not_checked.many" };
        let mut gap = meta
            .warn(format!("{profiles} not checked (signed out)"))
            .key(key, &[("n", &n.to_string())])
            .remediation("Run the scan again while those users are signed in; their registry is only readable then.");
        gap.severity = meta.severity.min(Severity::Medium);
        let gap = self.annotate(gap);
        match findings.as_mut_slice() {
            [only] if only.status == Status::Pass => {
                let checked = std::mem::replace(&mut only.summary, gap.summary.clone());
                only.summary_key = gap.summary_key.clone();
                only.status = Status::Warn;
                only.severity = gap.severity;
                only.remediation = gap.remediation.clone();
                only.evidence.insert("checked".into(), checked);
                for (k, v) in gap.evidence {
                    only.evidence.entry(k).or_insert(v);
                }
            }
            _ => findings.push(gap),
        }
        findings
    }
}

/// SIDs of real user hives among `HKEY_USERS` subkeys: local and domain
/// accounts (`S-1-5-21-…`) and Entra ID accounts (`S-1-12-1-…`), skipping the
/// `_Classes` companion hives and the service/default profiles.
pub fn user_hive_sids<'a>(subkeys: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    subkeys.into_iter().filter(|k| is_user_sid(k) && !k.to_ascii_lowercase().ends_with("_classes")).map(str::to_string).collect()
}

/// True for SIDs of interactive user accounts.
pub fn is_user_sid(sid: &str) -> bool {
    let s = sid.to_ascii_uppercase();
    s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-1-")
}

/// A `ProfileList` entry whose hive is not loaded, as far as deciding
/// whether anyone signs in with it.
#[derive(Debug, Clone, Copy)]
pub struct SignedOut<'a> {
    pub sid: &'a str,
    /// The account's name, not its folder's: `Users\app.PC` can belong to `app`.
    pub name: &'a str,
    /// `LocalProfileLoadTimeLow/High` present: the profile was loaded at least once.
    pub ever_loaded: bool,
    /// Listed with 0 under `Winlogon\SpecialAccounts\UserList`: not on the sign-in screen.
    pub hidden_from_sign_in: bool,
    /// A Windows service is set to log on with this local account.
    pub runs_a_service: bool,
}

/// Whether a service's `ObjectName` (`.\app`, `PC\app`) is the local account `account`.
/// Domain accounts (`CORP\app`) never match: they stay a coverage gap.
pub fn is_local_logon(object_name: &str, account: &str, computer: &str) -> bool {
    object_name
        .split_once('\\')
        .is_some_and(|(d, n)| n.eq_ignore_ascii_case(account) && (d == "." || (!computer.is_empty() && d.eq_ignore_ascii_case(computer))))
}

/// Accounts Windows creates and manages itself; nobody signs in with them.
const SYSTEM_MANAGED: [&str; 4] = ["wsiaccount", "wdagutilityaccount", "defaultaccount", "guest"];

/// Why a signed-out profile is not a person who signs in (so its unread
/// registry is no coverage gap), or `None` when it is one. Service and
/// sandbox accounts (postgres, Codex sandboxes, Web Sign-in) otherwise gave
/// a permanent "profiles not checked" warning whose advice, "run the scan
/// while they are signed in", cannot be followed.
pub fn not_a_person(p: &SignedOut) -> Option<&'static str> {
    let name = p.name.to_ascii_lowercase();
    if !is_user_sid(p.sid) {
        Some("service account")
    } else if !p.ever_loaded {
        Some("never signed in")
    } else if p.hidden_from_sign_in {
        Some("hidden from the sign-in screen")
    } else if p.runs_a_service {
        Some("account a service runs as")
    } else if SYSTEM_MANAGED.contains(&name.as_str())
        || name.strip_prefix("defaultuser").is_some_and(|n| n.chars().all(|c| c.is_ascii_digit()))
    {
        Some("account managed by Windows")
    } else {
        None
    }
}

/// Account name from a `ProfileImagePath` such as `C:\Users\bob` (the folder
/// name, which is the user name at profile creation). Falls back to the SID.
pub fn user_name(profile_path: Option<&str>, sid: &str) -> String {
    profile_path
        .map(|p| p.trim_end_matches(['\\', '/']))
        .and_then(|p| p.rsplit(['\\', '/']).next())
        .filter(|n| !n.is_empty())
        .map_or_else(|| sid.to_string(), str::to_string)
}

/// `subject` evidence for a per-user item: `user\item`.
pub fn subject(user: &str, item: &str) -> String {
    format!(r"{user}\{item}")
}

#[cfg(windows)]
pub use live::*;

#[cfg(windows)]
mod live {
    use std::path::PathBuf;

    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ};

    use super::{Coverage, SignedOut, is_local_logon, is_user_sid, not_a_person, user_hive_sids, user_name};

    const PROFILE_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    const SHELL_FOLDERS: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders";
    const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";
    const HIDDEN_USERS: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList";

    /// One user whose per-user settings a probe should read.
    pub struct UserContext {
        /// Account name for summaries and `subject` evidence.
        pub name: String,
        /// Their SID; `None` in current-user mode (unelevated scans).
        pub sid: Option<String>,
        /// Their HKCU: `HKEY_USERS\<sid>`, or HKCU itself in current-user mode.
        /// `None` when the hive is not loaded.
        pub hive: Option<RegKey>,
        /// Their roaming AppData folder, when known.
        pub app_data: Option<PathBuf>,
    }

    /// Every user with a profile, read from `HKEY_USERS` and `ProfileList`
    /// when the scan is elevated; otherwise the current user via HKCU.
    pub fn users(is_elevated: bool) -> (Vec<UserContext>, Coverage) {
        if is_elevated && let Some(all) = all_users() {
            return all;
        }
        let me = UserContext {
            name: std::env::var("USERNAME").unwrap_or_else(|_| "current user".into()),
            sid: None,
            hive: Some(RegKey::predef(HKEY_CURRENT_USER)),
            app_data: std::env::var_os("APPDATA").map(PathBuf::from),
        };
        (vec![me], Coverage::current_user_only())
    }

    fn all_users() -> Option<(Vec<UserContext>, Coverage)> {
        let hku = RegKey::predef(HKEY_USERS);
        let names: Vec<String> = hku.enum_keys().filter_map(Result::ok).collect();
        let loaded = user_hive_sids(names.iter().map(String::as_str));
        let profiles = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(PROFILE_LIST, KEY_READ).ok()?;

        let hidden = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(HIDDEN_USERS, KEY_READ).ok();
        let hidden_from_sign_in = |name: &str| hidden.as_ref().and_then(|k| k.get_value::<u32, _>(name).ok()) == Some(0);

        // (sid, ProfileImagePath, profile ever loaded)
        let mut sids: Vec<(String, Option<String>, bool)> = profiles
            .enum_keys()
            .filter_map(Result::ok)
            .filter(|sid| is_user_sid(sid))
            .map(|sid| {
                let key = profiles.open_subkey_with_flags(&sid, KEY_READ).ok();
                let path = key.as_ref().and_then(|k| k.get_value::<String, _>("ProfileImagePath").ok());
                let ever_loaded = key.as_ref().is_some_and(|k| k.get_raw_value("LocalProfileLoadTimeLow").is_ok());
                (sid, path, ever_loaded)
            })
            .collect();
        // A loaded hive without a ProfileList entry (rare) is still a user to read.
        for sid in &loaded {
            if !sids.iter().any(|(s, _, _)| s.eq_ignore_ascii_case(sid)) {
                sids.push((sid.clone(), None, true));
            }
        }

        let mut out = Vec::new();
        let mut coverage = Coverage { all_users: true, ..Default::default() };
        // Read once, and only when a signed-out profile needs it.
        let mut logons: Option<Vec<String>> = None;
        for (sid, profile_path, ever_loaded) in sids {
            let name = user_name(profile_path.as_deref(), &sid);
            let hive =
                loaded.iter().any(|l| l.eq_ignore_ascii_case(&sid)).then(|| hku.open_subkey_with_flags(&sid, KEY_READ).ok()).flatten();
            if hive.is_none() {
                let account = crate::accounts::account_name(&sid).unwrap_or_else(|| name.clone());
                let computer = std::env::var("COMPUTERNAME").unwrap_or_default();
                let runs_a_service =
                    logons.get_or_insert_with(service_logons).iter().any(|logon| is_local_logon(logon, &account, &computer));
                let hidden_from_sign_in = hidden_from_sign_in(&account);
                let profile = SignedOut { sid: &sid, name: &account, ever_loaded, hidden_from_sign_in, runs_a_service };
                // Either way the profile folder on disk is still read (Startup folder, app data).
                match not_a_person(&profile) {
                    Some(why) => coverage.skipped.push(format!("{account} ({why})")),
                    None => coverage.hives_not_loaded.push(name.clone()),
                }
            }
            // Shell Folders holds the expanded (possibly redirected) path while the user is signed in.
            let redirected = hive
                .as_ref()
                .and_then(|h| h.open_subkey_with_flags(SHELL_FOLDERS, KEY_READ).ok())
                .and_then(|k| k.get_value::<String, _>("AppData").ok());
            let app_data = redirected
                .map(PathBuf::from)
                .or_else(|| profile_path.as_ref().map(|p| PathBuf::from(expand_system_root(p)).join(r"AppData\Roaming")));
            out.push(UserContext { name, sid: Some(sid), hive, app_data });
        }
        Some((out, coverage))
    }

    /// The accounts Windows services log on with (`ObjectName`).
    fn service_logons() -> Vec<String> {
        let Ok(root) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(SERVICES, KEY_READ) else { return Vec::new() };
        root.enum_keys()
            .filter_map(Result::ok)
            .filter_map(|s| root.open_subkey_with_flags(&s, KEY_READ).ok()?.get_value::<String, _>("ObjectName").ok())
            .collect()
    }

    /// `ProfileImagePath` is REG_EXPAND_SZ, usually `%SystemDrive%\Users\x`.
    fn expand_system_root(path: &str) -> String {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        path.replace("%SystemDrive%", &drive).replace("%systemdrive%", &drive).replace("%SystemRoot%", &root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_real_user_hives() {
        // HKEY_USERS on a machine with one local, one domain-joined and one Entra ID user signed in.
        let hku = [
            ".DEFAULT",
            "S-1-5-18",
            "S-1-5-19",
            "S-1-5-20",
            "S-1-5-21-1111-2222-3333-1001",
            "S-1-5-21-1111-2222-3333-1001_Classes",
            "S-1-5-21-9999-8888-7777-500",
            "S-1-12-1-123-456-789-012",
            "S-1-12-1-123-456-789-012_Classes",
        ];
        assert_eq!(user_hive_sids(hku), vec!["S-1-5-21-1111-2222-3333-1001", "S-1-5-21-9999-8888-7777-500", "S-1-12-1-123-456-789-012"]);
    }

    /// Second re-review: postgres, WsiAccount and a Codex sandbox account gave
    /// a permanent "profiles not checked (signed out)" warning on every
    /// agent scan. People who sign in still count.
    #[test]
    fn service_and_sandbox_profiles_are_not_a_coverage_gap() {
        let p =
            |sid, name, ever_loaded, hidden_from_sign_in| SignedOut { sid, name, ever_loaded, hidden_from_sign_in, runs_a_service: false };
        let service = SignedOut { runs_a_service: true, ..p("S-1-5-21-1-2-3-1002", "dbservice", true, false) };
        assert_eq!(not_a_person(&service), Some("account a service runs as"));
        let local = "S-1-5-21-1111111111-2222222222-3333333333-1011";
        assert_eq!(not_a_person(&p(local, "postgres", true, true)), Some("hidden from the sign-in screen"));
        assert_eq!(not_a_person(&p(local, "CodexSandboxOffline", true, true)), Some("hidden from the sign-in screen"));
        assert_eq!(not_a_person(&p(local, "WsiAccount", true, false)), Some("account managed by Windows"));
        assert_eq!(not_a_person(&p(local, "defaultuser0", true, false)), Some("account managed by Windows"));
        assert_eq!(not_a_person(&p(local, "carol", false, false)), Some("never signed in"));
        assert_eq!(not_a_person(&p("S-1-5-80-1549978933-2891762758", "SSASTELEMETRY", true, false)), Some("service account"));
        assert_eq!(not_a_person(&p(local, "carol", true, false)), None);
        assert_eq!(not_a_person(&p("S-1-12-1-123-456-789-012", "dave", true, false)), None, "Entra ID users sign in");
        assert_eq!(not_a_person(&p(local, "defaultuserx", true, false)), None);
    }

    #[test]
    fn service_logon_names() {
        assert!(is_local_logon(r".\dbservice", "DBService", "PC"));
        assert!(is_local_logon(r"pc\dbservice", "dbservice", "PC"));
        assert!(!is_local_logon(r"CORP\dbservice", "dbservice", "PC"), "a domain account of the same name");
        assert!(!is_local_logon("LocalSystem", "LocalSystem", "PC"));
        assert!(!is_local_logon(r"\dbservice", "dbservice", ""));
    }

    #[test]
    fn names_from_profile_paths() {
        assert_eq!(user_name(Some(r"C:\Users\bob"), "S-1-5-21-1"), "bob");
        assert_eq!(user_name(Some(r"%SystemDrive%\Users\أحمد\"), "S-1-5-21-1"), "أحمد");
        assert_eq!(user_name(None, "S-1-5-21-1"), "S-1-5-21-1");
        assert_eq!(subject("bob", "OneDrive"), r"bob\OneDrive");
    }

    fn test_meta() -> CheckMeta {
        CheckMeta {
            id: "os.test",
            title: "t",
            domain: khandaq_core::Domain::Os,
            targets: khandaq_core::Targets::WINDOWS,
            severity: Severity::Info,
            description: "",
            requires_admin: false,
            interval: std::time::Duration::from_secs(60),
        }
    }

    #[test]
    fn coverage_labels() {
        let meta = khandaq_core::CheckMeta {
            id: "os.test",
            title: "t",
            domain: khandaq_core::Domain::Os,
            targets: khandaq_core::Targets::WINDOWS,
            severity: khandaq_core::Severity::Info,
            description: "",
            requires_admin: false,
            interval: std::time::Duration::from_secs(60),
        };
        let f = Coverage::current_user_only().annotate(meta.pass("x"));
        assert_eq!(f.evidence["scope"], "current user only");
        assert!(!f.evidence.contains_key("registry_not_read_for"));
        let all = Coverage { all_users: true, hives_not_loaded: vec!["carol".into()], ..Default::default() };
        let f = all.annotate(meta.pass("x"));
        assert_eq!((f.evidence["scope"].as_str(), f.evidence["registry_not_read_for"].as_str()), ("all users", "carol"));
        let skipped = Coverage { all_users: true, skipped: vec!["app (service account)".into()], ..Default::default() };
        let f = skipped.report_gap(&meta, vec![skipped.annotate(meta.pass("x"))]);
        assert_eq!((f[0].status, f[0].evidence["profiles_skipped"].as_str()), (Status::Pass, "app (service account)"));
    }

    /// Re-review: signed-out users' Run keys were never read and the check still passed.
    #[test]
    fn unread_profiles_are_never_a_pass() {
        let mut meta = test_meta();
        meta.severity = Severity::High;
        let gap = Coverage { all_users: true, hives_not_loaded: vec!["carol".into(), "dave".into()], ..Default::default() };
        let f = gap.report_gap(&meta, vec![meta.pass("No Run entry found")]);
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].status, f[0].summary.as_str()), (Status::Warn, "2 user profiles not checked (signed out)"));
        assert_eq!(f[0].severity, Severity::Medium, "a coverage gap is not a high-severity problem");
        assert_eq!(f[0].evidence["checked"], "No Run entry found");
        assert_eq!(f[0].evidence["registry_not_read_for"], "carol; dave");

        let f = gap.report_gap(&meta, vec![meta.pass("a"), meta.pass("b")]);
        assert_eq!(f.iter().map(|f| f.status).collect::<Vec<_>>(), [Status::Pass, Status::Pass, Status::Warn]);

        let full = Coverage { all_users: true, hives_not_loaded: vec![], ..Default::default() };
        assert_eq!(full.report_gap(&meta, vec![meta.pass("a")])[0].status, Status::Pass);
    }
}
