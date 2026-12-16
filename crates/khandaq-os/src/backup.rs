//! `os.backup.recent` (Essential Eight "Regular backups", ML1): is there a
//! backup the operating system knows about, and did it run recently?
//!
//! Only backups the OS itself tracks can be seen: File History, Windows
//! Backup (wbengine) and OneDrive folder backup on Windows; Timeshift,
//! restic, Borg and similar timers or cron jobs, and Déjà Dup on Linux.
//! Third-party agents (Veeam, Acronis, a NAS client, cloud backup) are
//! invisible, so finding nothing is a warning that says exactly that, never
//! a failure claiming there is no backup.

use khandaq_core::{Check, CheckMeta, Finding, Severity};
use khandaq_time::UtcTimestamp;

use crate::util::{Spec, probe, with_severity};

/// A backup older than this is stale.
pub const MAX_AGE_DAYS: i64 = 30;

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![spec().build(probe!(live::recent))]
}

/// Shared with the Linux check, which uses the same id.
pub(crate) fn spec_fields() -> (&'static str, &'static str, Severity, &'static str) {
    (
        "os.backup.recent",
        "Backups present and recent",
        Severity::Medium,
        "A recent backup is what gets your files back after ransomware, theft or a failed disk.",
    )
}

fn spec() -> Spec {
    let (id, title, severity, description) = spec_fields();
    Spec { id, title, severity, description, requires_admin: false, interval_mins: 12 * 60 }
}

/// One backup the scan found.
#[derive(Debug, Clone, PartialEq)]
pub struct Source {
    pub name: String,
    /// When it last completed, if that could be read.
    pub last: Option<UtcTimestamp>,
    /// Folder sync (OneDrive): copies changes as they happen, deletions
    /// included, so it has no "last run" and is not a backup on its own.
    pub continuous: bool,
}

impl Source {
    pub fn at(name: impl Into<String>, last: Option<UtcTimestamp>) -> Self {
        Self { name: name.into(), last, continuous: false }
    }

    fn age_days(&self, now: UtcTimestamp) -> Option<i64> {
        self.last.map(|t| (now - t).num_days().max(0))
    }

    fn describe(&self, now: UtcTimestamp) -> String {
        match (self.continuous, self.age_days(now)) {
            (true, _) => format!("{} (sync, not a backup)", self.name),
            (_, Some(0)) => format!("{} (today)", self.name),
            (_, Some(d)) => format!("{} ({d} days ago)", self.name),
            (_, None) => format!("{} (last run unknown)", self.name),
        }
    }
}

/// `unread`: places that could not be read (log access denied, another
/// user's settings), listed so a warning can say what was not looked at.
///
/// Folder sync (`continuous`, OneDrive) is not a backup: a deletion or
/// ransomware encryption syncs too, and only the provider's version history
/// and recycle bin (about 30 days, not checkable from here) can undo it. So
/// sync alone is a Low warning with the 3-2-1 advice, never a pass.
pub fn evaluate(meta: &CheckMeta, sources: &[Source], unread: &[String], now: UtcTimestamp) -> Finding {
    let fresh: Vec<&Source> = sources.iter().filter(|s| !s.continuous && s.age_days(now).is_some_and(|d| d <= MAX_AGE_DAYS)).collect();
    let synced: Vec<&Source> = sources.iter().filter(|s| s.continuous).collect();
    let newest = sources.iter().filter_map(|s| s.last.map(|t| (t, s))).max_by_key(|(t, _)| *t).map(|(_, s)| s);
    let unknown: Vec<&Source> = sources.iter().filter(|s| !s.continuous && s.last.is_none()).collect();
    let names = |list: &[&Source]| list.iter().map(|s| s.describe(now)).collect::<Vec<_>>().join(", ");
    let third_party = "Al-Khandaq cannot see third-party backup software (for example Veeam, Acronis, a NAS or cloud backup agent); if you use one, check it is running.";
    let three_two_one = "Keep 3 copies of important files, on 2 different kinds of storage, with 1 copy away from this computer (an external disk you unplug, or a backup service with version history).";
    let f = if !fresh.is_empty() {
        let list = names(&fresh);
        meta.pass(format!("Recent backup found: {list}")).key("sum.os.backup.recent.ok", &[("list", &list)])
    } else if let Some(s) = newest {
        let days = s.age_days(now).unwrap_or_default().to_string();
        let what = s.describe(now);
        meta.warn(format!("The newest backup found is {days} days old: {what}"))
            .key("sum.os.backup.recent.stale", &[("days", &days), ("list", &what)])
            .remediation(format!("Check why the backup stopped running and run it now. {third_party}"))
    } else if !unknown.is_empty() {
        let list = names(&unknown);
        with_severity(
            meta.warn(format!("A backup is set up, but when it last ran could not be read: {list}"))
                .key("sum.os.backup.recent.unknown", &[("list", &list)]),
            Severity::Low,
        )
        .remediation("Open the backup tool and confirm its last successful run.")
    } else if !synced.is_empty() {
        let list = names(&synced);
        with_severity(
            meta.warn(format!("Only folder sync was found ({list}); sync copies deletions and ransomware too, so it is not a backup"))
                .key("sum.os.backup.recent.sync_only", &[("list", &list)]),
            Severity::Low,
        )
        .evidence("variant", "sync_only")
        .evidence("versioning", "provider version history and recycle bin only (about 30 days)")
        .remediation(format!("{three_two_one} {third_party}"))
    } else {
        meta.warn("No backup was found that the operating system tracks")
            .key("sum.os.backup.recent.none", &[])
            .remediation(format!("Set up a regular backup to a separate disk or cloud service. {three_two_one} {third_party}"))
    };
    let f = f.evidence(
        "sources",
        if sources.is_empty() { "(none)".into() } else { sources.iter().map(|s| s.describe(now)).collect::<Vec<_>>().join("; ") },
    );
    let f = if unread.is_empty() { f } else { f.evidence("not_read", unread.join("; ")) };
    f.evidence("max_age_days", MAX_AGE_DAYS).evidence("third_party_backups", "not detectable")
}

/// Shell folders (Desktop, Documents, Pictures) stored inside one of the
/// user's OneDrive folders: Windows Backup / OneDrive folder backup.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn onedrive_backed_up(shell_folders: &[(&str, String)], onedrive_roots: &[String]) -> Vec<String> {
    let inside = |path: &str| {
        let p = path.trim_end_matches('\\').to_ascii_lowercase();
        onedrive_roots.iter().any(|root| {
            let r = root.trim_end_matches('\\').to_ascii_lowercase();
            !r.is_empty() && p.starts_with(&r) && p[r.len()..].starts_with('\\')
        })
    };
    shell_folders.iter().filter(|(_, path)| inside(path)).map(|(name, _)| name.to_string()).collect()
}

#[cfg(windows)]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use winreg::RegKey;

    use super::*;
    use crate::util::{filetime, win};

    const SHELL_FOLDERS: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";

    fn onedrive(name: &str, hive: &RegKey) -> Option<Source> {
        let accounts = win::open(hive, r"Software\Microsoft\OneDrive\Accounts")?;
        let roots: Vec<String> = accounts
            .enum_keys()
            .filter_map(Result::ok)
            .filter_map(|a| accounts.open_subkey(&a).ok()?.get_value::<String, _>("UserFolder").ok())
            .collect();
        let folders: Vec<(&str, String)> = [("Desktop", "Desktop"), ("Documents", "Personal"), ("Pictures", "My Pictures")]
            .into_iter()
            .filter_map(|(label, value)| Some((label, win::string(hive, SHELL_FOLDERS, value)?)))
            .collect();
        let backed = onedrive_backed_up(&folders, &roots);
        (!backed.is_empty()).then(|| Source {
            name: format!("OneDrive sync of {} for {name}", backed.join(", ")),
            last: None,
            continuous: true,
        })
    }

    /// File History: configured when its configuration folder exists;
    /// `ProtectedUpToTime` is when files were last fully backed up.
    fn file_history(name: &str, hive: &RegKey, app_data: Option<&std::path::Path>) -> Option<Source> {
        let last = win::qword(hive, r"Software\Microsoft\Windows\CurrentVersion\FileHistory", "ProtectedUpToTime").and_then(filetime);
        let configured = app_data.and_then(|roaming| roaming.parent()).is_some_and(|profile_appdata| {
            // Probed without following a link, even one partway (a user's AppData may hold one).
            let dir = profile_appdata.join(r"Local\Microsoft\Windows\FileHistory\Configuration");
            khandaq_core::safe::userfile::kind(&dir) == Some(khandaq_core::safe::userfile::Kind::Dir)
        });
        (configured || last.is_some()).then(|| Source::at(format!("File History for {name}"), last))
    }

    pub fn recent(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let mut sources = Vec::new();
        let mut unread = Vec::new();
        // wbengine event 4: "The backup operation has finished successfully" (Windows Server Backup, system image).
        match win::latest_event("Microsoft-Windows-Backup", &[4]) {
            Ok(Some(t)) => sources.push(Source::at("Windows Backup (wbadmin / system image)", Some(t))),
            Ok(None) => {}
            Err(e) => unread.push(format!("Windows Backup log ({e})")),
        }
        let (people, coverage) = crate::users::users(ctx.is_elevated);
        for u in &people {
            let Some(hive) = u.hive.as_ref() else { continue };
            sources.extend(file_history(&u.name, hive, u.app_data.as_deref()));
            sources.extend(onedrive(&u.name, hive));
        }
        if !coverage.hives_not_loaded.is_empty() {
            unread.push(format!("File History and OneDrive settings of {} (signed out)", coverage.hives_not_loaded.join(", ")));
        }
        Ok(vec![coverage.annotate(evaluate(meta, &sources, &unread, UtcTimestamp::now()))])
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;
    use khandaq_time::Duration;

    use super::*;

    fn meta() -> CheckMeta {
        checks().remove(0).meta().clone()
    }

    fn now() -> UtcTimestamp {
        UtcTimestamp::from_ymd_and_hms(2026, 11, 1, 12, 0, 0).unwrap()
    }

    #[test]
    fn recent_backup_passes() {
        let m = meta();
        let s = [Source::at("File History for bob", Some(now() - Duration::days(2)))];
        let f = evaluate(&m, &s, &[], now());
        assert_eq!(f.status, Status::Pass);
        assert_eq!(f.summary, "Recent backup found: File History for bob (2 days ago)");
        // A real backup plus OneDrive sync passes on the backup.
        let both = [s[0].clone(), Source { name: "OneDrive sync of Documents for bob".into(), last: None, continuous: true }];
        assert_eq!(evaluate(&m, &both, &[], now()).status, Status::Pass);
    }

    /// Review 2026-11 §5: OneDrive sync is not a backup (deletions and ransomware sync too).
    #[test]
    fn sync_alone_is_not_a_backup() {
        let m = meta();
        let od = [Source { name: "OneDrive sync of Documents for bob".into(), last: None, continuous: true }];
        let f = evaluate(&m, &od, &[], now());
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Low));
        assert_eq!(f.evidence["variant"], "sync_only");
        assert!(f.remediation.unwrap().contains("3 copies"));
        assert_eq!(f.summary_key.unwrap().key, "sum.os.backup.recent.sync_only");
    }

    #[test]
    fn stale_or_unknown_is_a_warning() {
        let m = meta();
        let stale = [Source::at("Timeshift", Some(now() - Duration::days(45))), Source::at("restic-backup.timer", None)];
        let f = evaluate(&m, &stale, &[], now());
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Medium));
        assert!(f.summary.contains("45 days old"), "{}", f.summary);
        let f = evaluate(&m, &[Source::at("restic-backup.timer", None)], &[], now());
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Low));
    }

    /// Nothing found is never a failure: a third-party product may be doing the job.
    #[test]
    fn nothing_found_is_never_a_fail() {
        let m = meta();
        let f = evaluate(&m, &[], &["Windows Backup log (access denied)".into()], now());
        assert_eq!(f.status, Status::Warn);
        assert!(f.remediation.unwrap().contains("third-party"));
        assert_eq!(f.evidence["not_read"], "Windows Backup log (access denied)");
        assert_eq!(f.evidence["third_party_backups"], "not detectable");
    }

    #[test]
    fn onedrive_folders() {
        let roots = vec![r"C:\Users\bob\OneDrive".to_string(), String::new()];
        let folders = [
            ("Desktop", r"%USERPROFILE%\Desktop".to_string()),
            ("Documents", r"C:\Users\bob\OneDrive\Documents".to_string()),
            ("Pictures", r"C:\Users\bob\OneDrive - Contoso\Pictures".to_string()),
        ];
        assert_eq!(onedrive_backed_up(&folders, &roots), vec!["Documents"]);
        assert!(onedrive_backed_up(&folders, &[]).is_empty());
    }
}
