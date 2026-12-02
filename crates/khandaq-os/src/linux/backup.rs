//! `os.backup.recent` on Linux: Timeshift snapshots, backup timers and cron
//! jobs (restic, Borg, borgmatic, Kopia, Duplicity, rsnapshot…) and Déjà Dup.
//! Decisions are shared with Windows in `crate::backup`.

use khandaq_core::Check;
use khandaq_time::{CivilDateTime, UtcTimestamp};

use super::{Spec, probe};

pub fn checks() -> Vec<Box<dyn Check>> {
    let (id, title, severity, description) = crate::backup::spec_fields();
    vec![
        Spec {
            id,
            title,
            severity,
            description,
            requires_admin: false,
            interval_mins: 12 * 60,
            wsl_skip: Some("back up WSL distributions from Windows (wsl --export) or with the Windows backup"),
        }
        .build(probe!(live::recent)),
    ]
}

/// Backup tools whose name in a timer, service or cron job means a backup.
const TOOLS: &[&str] = &[
    "restic",
    "borg",
    "borgmatic",
    "kopia",
    "duplicity",
    "duplicati",
    "rsnapshot",
    "rdiff-backup",
    "timeshift",
    "deja-dup",
    "urbackup",
    "bacula",
    "backup",
];

/// Units with "backup" in the name that do not back up user data.
const NOT_BACKUPS: &[&str] = &["dpkg-db-backup"];

/// A systemd timer whose name names a backup tool.
pub fn is_backup_timer(file_name: &str) -> bool {
    let Some(unit) = file_name.strip_suffix(".timer") else { return false };
    let unit = unit.to_ascii_lowercase();
    let base = unit.split('@').next().unwrap_or(&unit);
    !NOT_BACKUPS.contains(&base) && TOOLS.iter().any(|t| unit.contains(t))
}

/// A cron file that runs a backup tool: a non-comment line naming one as a word.
pub fn cron_runs_backup(text: &str) -> bool {
    text.lines().map(super::strip_comment).filter(|l| !l.is_empty()).any(|line| {
        line.split(|c: char| c.is_whitespace() || matches!(c, '/' | ';' | '|' | '&' | '(' | ')' | '"' | '\''))
            .any(|word| TOOLS.iter().any(|t| *t != "backup" && word == *t))
    })
}

/// `systemctl show -p LastTriggerUSec --value`: `@1730250000` with
/// `--timestamp=unix`, otherwise `Thu 2026-10-30 02:00:01 UTC`; empty or
/// `n/a` when the timer never fired.
pub fn parse_last_trigger(value: &str) -> Option<UtcTimestamp> {
    let v = value.trim();
    if let Some(secs) = v.strip_prefix('@') {
        return UtcTimestamp::from_timestamp(secs.split('.').next()?.parse().ok()?, 0);
    }
    // Weekday, date, time, zone; the zone is ignored (at most a day off for a 30-day limit).
    let mut parts = v.split_whitespace().skip(1);
    let (date, time) = (parts.next()?, parts.next()?);
    CivilDateTime::strptime("%Y-%m-%d %H:%M:%S", format!("{date} {time}")).ok().and_then(|t| UtcTimestamp::from_civil(t).ok())
}

/// Timeshift is set up when its config names a backup device.
pub fn timeshift_configured(config: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(config)
        .ok()
        .and_then(|v| v.get("backup_device_uuid").and_then(|u| u.as_str()).map(|u| !u.trim().is_empty()))
        .unwrap_or(false)
}

/// Newest snapshot from Timeshift's folder names (`2026-10-30_02-00-01`).
pub fn newest_timeshift_snapshot(names: &[String]) -> Option<UtcTimestamp> {
    names.iter().filter_map(|n| CivilDateTime::strptime("%Y-%m-%d_%H-%M-%S", n).ok()).max().and_then(|t| UtcTimestamp::from_civil(t).ok())
}

/// `gsettings get org.gnome.DejaDup last-backup`: `'2026-10-30T10:00:00.123456Z'`, or `''` before the first backup.
pub fn parse_dejadup_last(value: &str) -> Option<UtcTimestamp> {
    let v = value.trim().trim_matches('\'');
    UtcTimestamp::parse_from_rfc3339(v).ok()
}

#[cfg(target_os = "linux")]
mod live {
    use std::path::Path;
    use std::time::Duration;

    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use khandaq_time::UtcTimestamp;

    use super::*;
    use crate::backup::{Source, evaluate};
    use crate::linux::sys;

    const UNIT_DIRS: &[&str] = &["/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"];
    const CRON: &[&str] = &["/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"];

    fn last_trigger(timer: &str) -> Option<UtcTimestamp> {
        let show = |extra: &[&str]| {
            let mut args = vec!["show", timer, "-p", "LastTriggerUSec", "--value"];
            args.extend_from_slice(extra);
            sys::run("systemctl", &args, Duration::from_secs(10)).ok().filter(|o| o.ok()).map(|o| o.stdout)
        };
        // --timestamp=unix needs systemd 251 (Ubuntu 24.04); 22.04 prints local text.
        show(&["--timestamp=unix"]).or_else(|| show(&[])).and_then(|v| parse_last_trigger(&v))
    }

    fn timers(sources: &mut Vec<Source>) {
        let mut seen = Vec::new();
        for dir in UNIT_DIRS {
            for name in sys::list_dir(dir).into_iter().filter(|n| is_backup_timer(n)) {
                if !seen.contains(&name) {
                    sources.push(Source::at(format!("systemd timer {name}"), last_trigger(&name)));
                    seen.push(name);
                }
            }
        }
    }

    fn cron(sources: &mut Vec<Source>) {
        let mut files: Vec<String> = vec!["/etc/crontab".into()];
        for dir in CRON {
            files.extend(sys::list_dir(dir).into_iter().map(|n| format!("{dir}/{n}")));
        }
        for file in files {
            if sys::read(&file).is_some_and(|t| cron_runs_backup(&t)) {
                sources.push(Source::at(format!("cron job {file}"), None));
            }
        }
    }

    fn timeshift(sources: &mut Vec<Source>, unread: &mut Vec<String>) {
        let Some(config) = ["/etc/timeshift/timeshift.json", "/etc/timeshift.json"].iter().find_map(sys::read) else { return };
        if !timeshift_configured(&config) {
            return;
        }
        // rsync snapshots on the system disk; on another disk they are only mounted during a run.
        let dir = Path::new("/timeshift/snapshots");
        let last = newest_timeshift_snapshot(&sys::list_dir(dir));
        if last.is_none() && dir.exists() {
            unread.push("Timeshift snapshot folder".into());
        }
        sources.push(Source::at("Timeshift", last));
    }

    /// Déjà Dup keeps its state in each user's dconf; only our own user's is readable.
    fn deja_dup(sources: &mut Vec<Source>, unread: &mut Vec<String>) {
        if sys::which("deja-dup").is_none() {
            return;
        }
        if khandaq_core::safe::unix::is_root() {
            unread.push("Déjà Dup (per-user settings; run the scan as the user)".into());
            return;
        }
        let get = |key: &str| {
            sys::run("gsettings", &["get", "org.gnome.DejaDup", key], Duration::from_secs(10)).ok().filter(|o| o.ok()).map(|o| o.stdout)
        };
        match get("last-backup") {
            Some(v) => {
                let last = parse_dejadup_last(&v);
                if last.is_some() || get("periodic").is_some_and(|p| p.trim() == "true") {
                    sources.push(Source::at("Déjà Dup", last));
                }
            }
            None => unread.push("Déjà Dup settings".into()),
        }
    }

    pub fn recent(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let mut sources = Vec::new();
        let mut unread = Vec::new();
        timeshift(&mut sources, &mut unread);
        timers(&mut sources);
        cron(&mut sources);
        deja_dup(&mut sources, &mut unread);
        Ok(vec![evaluate(meta, &sources, &unread, UtcTimestamp::now())])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_timers() {
        assert!(is_backup_timer("restic-backup.timer"));
        assert!(is_backup_timer("borgmatic.timer"));
        assert!(is_backup_timer("backup@home.timer"));
        assert!(!is_backup_timer("dpkg-db-backup.timer"), "Ubuntu's package database copy is not a backup");
        assert!(!is_backup_timer("restic-backup.service"));
        assert!(!is_backup_timer("apt-daily.timer"));
    }

    #[test]
    fn cron_jobs() {
        assert!(cron_runs_backup("0 2 * * * root /usr/bin/restic backup /home\n"));
        assert!(cron_runs_backup("#!/bin/sh\nexec borg create ::{now} /etc\n"));
        assert!(!cron_runs_backup("# restic backup disabled\n"));
        assert!(!cron_runs_backup("0 3 * * * root /usr/sbin/logrotate /etc/logrotate.conf\n"));
        // "backup" alone is too vague in a script body.
        assert!(!cron_runs_backup("test -x /usr/sbin/dpkg-backup && echo backup\n"));
    }

    #[test]
    fn trigger_times() {
        assert_eq!(parse_last_trigger("@1793448000\n").unwrap().to_rfc3339(), "2026-10-31T12:00:00+00:00");
        assert_eq!(parse_last_trigger("Thu 2026-10-29 02:00:01 UTC").unwrap().to_rfc3339(), "2026-10-29T02:00:01+00:00");
        assert_eq!(parse_last_trigger("n/a"), None);
        assert_eq!(parse_last_trigger(""), None);
    }

    #[test]
    fn timeshift() {
        assert!(timeshift_configured(r#"{"backup_device_uuid" : "5b6e-41", "schedule_daily" : "true"}"#));
        assert!(!timeshift_configured(r#"{"backup_device_uuid" : ""}"#));
        assert!(!timeshift_configured("not json"));
        let names = vec!["2026-10-01_02-00-01".to_string(), "2026-10-30_02-00-01".to_string(), "lost+found".to_string()];
        assert_eq!(newest_timeshift_snapshot(&names).unwrap().to_rfc3339(), "2026-10-30T02:00:01+00:00");
    }

    #[test]
    fn dejadup() {
        assert_eq!(parse_dejadup_last("'2026-10-30T10:00:00.123456Z'\n").unwrap().to_rfc3339(), "2026-10-30T10:00:00.123456+00:00");
        assert_eq!(parse_dejadup_last("''"), None);
    }
}
