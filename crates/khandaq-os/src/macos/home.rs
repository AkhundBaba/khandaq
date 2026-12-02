//! Home basics on a Mac: Time Machine as `os.backup.recent` and Find My Mac
//! as `os.device.find_my_device`, with the Windows and Linux checks' ids,
//! decisions and summary keys.
//!
//! - Time Machine: `tmutil destinationinfo` says whether a backup disk is
//!   set; `tmutil latestbackup` names the newest backup, a folder called by
//!   its date (`2026-11-04-101010`, sometimes with `.backup`). tmutil prints
//!   the same in every language. It needs Full Disk Access to list backups;
//!   without it the backup counts as set up, last run unknown.
//! - Find My Mac: while it is on, macOS keeps its token in NVRAM
//!   (`fmm-mobileme-token-FMM`); `nvram -p` lists variable names without
//!   needing root. It matters for laptops, so a Mac without a battery is
//!   not applicable, as on Windows.

use khandaq_core::{Check, Severity};
use khandaq_time::{CivilDateTime, UtcTimestamp};

use super::{Spec, probe};

pub fn checks() -> Vec<Box<dyn Check>> {
    let (id, title, severity, description) = crate::backup::spec_fields();
    vec![
        Spec { id, title, severity, description, requires_admin: false, interval_mins: 12 * 60 }.build(probe!(live::time_machine)),
        Spec {
            id: "os.device.find_my_device",
            title: "Find My Mac",
            severity: Severity::Low,
            description: "Find My Mac lets you locate, lock or erase a lost or stolen Mac.",
            requires_admin: false,
            interval_mins: 12 * 60,
        }
        .build(probe!(live::find_my)),
    ]
}

/// `tmutil destinationinfo`: whether any backup disk is configured.
pub fn has_destination(text: &str) -> bool {
    text.lines().any(|l| l.trim_start().starts_with("Name") || l.trim_start().starts_with("ID"))
}

/// The date in a `tmutil latestbackup` path:
/// `/Volumes/.timemachine/…/2026-11-04-101010.backup` or `…/Latest/2026-11-04-101010`.
pub fn parse_latest(text: &str) -> Option<UtcTimestamp> {
    let last = text.trim().trim_end_matches('/').rsplit('/').next()?;
    let stamp = last.split('.').next()?;
    CivilDateTime::strptime("%Y-%m-%d-%H%M%S", stamp).ok().and_then(|t| UtcTimestamp::from_civil(t).ok())
}

/// Find My Mac's token among `nvram -p` lines ("name<TAB>value").
pub fn find_my_on(nvram: &str) -> bool {
    nvram.lines().any(|l| l.split_whitespace().next() == Some("fmm-mobileme-token-FMM"))
}

/// `pmset -g batt` lists an internal battery on laptops.
pub fn has_battery(pmset: &str) -> bool {
    pmset.contains("InternalBattery")
}

#[cfg(target_os = "macos")]
mod live {
    use std::time::Duration;

    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::{find_my_on, has_battery, has_destination, parse_latest};
    use crate::backup::{Source, evaluate};
    use crate::macos::sys;

    fn out(program: &str, args: &[&str]) -> Option<String> {
        sys::run(program, args, Duration::from_secs(20)).ok().filter(|o| o.ok()).map(|o| o.stdout)
    }

    pub fn time_machine(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let configured = out("/usr/bin/tmutil", &["destinationinfo"]).is_some_and(|t| has_destination(&t));
        let mut sources = Vec::new();
        let mut unread = Vec::new();
        if configured {
            match out("/usr/bin/tmutil", &["latestbackup"]) {
                Some(t) => sources.push(Source::at("Time Machine", parse_latest(&t))),
                None => {
                    sources.push(Source::at("Time Machine", None));
                    unread.push("Time Machine backups (Full Disk Access needed to list them)".to_string());
                }
            }
        }
        Ok(vec![evaluate(meta, &sources, &unread, khandaq_time::UtcTimestamp::now())])
    }

    pub fn find_my(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let portable = out("/usr/bin/pmset", &["-g", "batt"]).is_some_and(|t| has_battery(&t));
        let enabled = out("/usr/sbin/nvram", &["-p"]).map(|t| find_my_on(&t));
        Ok(vec![crate::consumer::evaluate_find_my_device(meta, portable, enabled, None)])
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;
    use crate::macos::tests::meta;

    #[test]
    fn time_machine_outputs() {
        assert!(has_destination(
            "====================================================\nName          : Backup Disk\nKind          : Local\nMount Point   : /Volumes/Backup Disk\nID            : 1A2B3C4D-0000\n"
        ));
        assert!(!has_destination("tmutil: No destinations configured.\n"));
        let t = parse_latest("/Volumes/.timemachine/1A2B3C4D/2026-11-04-101010.backup/2026-11-04-101010.backup\n").unwrap();
        assert_eq!(t.to_rfc3339(), "2026-11-04T10:10:10+00:00");
        assert!(parse_latest("/Volumes/Backup Disk/Backups.backupdb/Mac/2025-01-02-030405\n").is_some());
        assert!(parse_latest("Failed to mount backup destination\n").is_none());
    }

    #[test]
    fn time_machine_decisions_use_the_shared_rules() {
        let now = parse_latest("x/2026-11-05-120000").unwrap();
        let recent = crate::backup::Source::at("Time Machine", parse_latest("x/2026-11-04-101010"));
        assert_eq!(crate::backup::evaluate(&meta(Severity::Medium), &[recent], &[], now).status, Status::Pass);
        let none = crate::backup::evaluate(&meta(Severity::Medium), &[], &[], now);
        assert_eq!(none.status, Status::Warn);
    }

    #[test]
    fn find_my_token() {
        assert!(find_my_on("SystemAudioVolume\t%80\nfmm-mobileme-token-FMM\tbplist00%d4...\n"));
        assert!(!find_my_on("SystemAudioVolume\t%80\nfmm-computer-name\tMac\n"));
        assert!(has_battery("Now drawing from 'AC Power'\n -InternalBattery-0 (id=1)\t100%; charged; 0:00 remaining present: true\n"));
        assert!(!has_battery("Now drawing from 'AC Power'\n"));
        let off = crate::consumer::evaluate_find_my_device(&meta(Severity::Low), true, Some(false), None);
        assert_eq!(off.status, Status::Warn);
    }
}
