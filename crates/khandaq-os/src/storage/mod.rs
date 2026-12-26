//! Storage health: `os.storage.free_space`, `os.storage.auto_cleanup`,
//! `os.storage.caches`, developer leftovers (`os.storage.dev`, [`dev`]) and
//! memory dumps as a security finding (`os.storage.dumps`, [`dumps`]).
//! `khandaq-ai` adds `os.storage.ai` with the same [`walk`] helpers.
//!
//! Only the security side of disk hygiene: a nearly full system drive makes
//! operating system and antivirus definition updates fail, and the operating
//! system's own cleanup keeps it from filling up. Al-Khandaq deletes nothing
//! here. The checks only read; the one fix (catalogue setting
//! `win.storage_sense`, applied by the agent's `fix.setting` and undoable)
//! switches on Windows' own Storage Sense, and all other advice is the
//! operating system's own clean command for a person to run.
//!
//! Decisions are plain functions over fixed inputs (tested on every
//! platform); the live reads are in `windows.rs` and `unix.rs`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};

use crate::util::with_severity;

pub(crate) mod dev;
mod dumps;
pub mod places;
pub mod walk;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as sys;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as sys;

pub const FREE_SPACE_ID: &str = "os.storage.free_space";
pub const AUTO_CLEANUP_ID: &str = "os.storage.auto_cleanup";
pub const CACHES_ID: &str = "os.storage.caches";
pub const DEV_ID: &str = "os.storage.dev";
pub const DUMPS_ID: &str = "os.storage.dumps";

pub const GB: u64 = 1 << 30;
/// Below this, Windows feature updates and large definition updates fail to stage.
pub const MIN_FREE: u64 = 10 * GB;
pub const MIN_FREE_PERCENT: u64 = 10;
/// From here on updates fit whatever the drive's size, so the percentage no longer matters.
pub const AMPLE_FREE: u64 = 50 * GB;
/// Temporary files and caches above this get a Low warning.
pub const CACHES_WARN: u64 = 5 * GB;
/// Directory entries counted per place before giving up, so a huge temp folder cannot stall a scan.
const MAX_ENTRIES: usize = 200_000;

type Probe = fn(&CheckMeta, &CheckContext) -> Result<Vec<Finding>, CheckError>;

struct StorageCheck {
    meta: CheckMeta,
    probe: Probe,
}

impl Check for StorageCheck {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        (self.probe)(&self.meta, ctx)
    }
}

fn check(
    id: &'static str,
    title: &'static str,
    severity: Severity,
    description: &'static str,
    targets: Targets,
    interval_mins: u64,
    probe: Probe,
) -> Box<dyn Check> {
    Box::new(StorageCheck {
        meta: CheckMeta {
            id,
            title,
            domain: Domain::Os,
            targets,
            severity,
            description,
            requires_admin: false,
            interval: Duration::from_secs(interval_mins * 60),
        },
        probe,
    })
}

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        check(
            FREE_SPACE_ID,
            "Free space on the system drive",
            Severity::Medium,
            "When the system drive is nearly full, operating system updates and antivirus definition updates fail to install.",
            Targets::EVERYWHERE,
            60,
            free_space,
        ),
        check(
            AUTO_CLEANUP_ID,
            "Automatic cleanup",
            Severity::Low,
            "The operating system's own cleanup removes old temporary files and logs before they fill the system drive.",
            // Storage Sense does not exist on Windows Server; macOS manages its caches itself.
            Targets::WINDOWS_WORKSTATION.with(Targets::LINUX),
            12 * 60,
            sys::auto_cleanup,
        ),
        check(
            CACHES_ID,
            "Temporary files and caches",
            Severity::Info,
            "How much space temporary files, update downloads, crash dumps and package caches take, and the operating system's own command to clear them.",
            Targets::EVERYWHERE,
            24 * 60,
            caches,
        ),
        check(
            DEV_ID,
            "Developer caches and build folders",
            Severity::Info,
            "How much space package caches, Docker build data and old build folders (Rust target, node_modules) take, what would really come back, and each tool's own clean command. Al-Khandaq deletes nothing.",
            Targets::EVERYWHERE,
            24 * 60,
            dev::dev,
        ),
        check(
            DUMPS_ID,
            "Memory dumps on disk",
            Severity::Medium,
            "Crash dumps and the hibernation file hold a copy of memory, including passwords and keys. Reports where they are, their size and age, never their contents; more serious on a drive without encryption.",
            Targets::EVERYWHERE,
            24 * 60,
            dumps::dumps,
        ),
    ]
}

fn free_space(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
    let (drive, free, total) = sys::system_drive()?;
    Ok(vec![evaluate_free(meta, &drive, free, total)])
}

fn caches(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
    let sizes: Vec<(&str, Option<(u64, bool)>)> = sys::cache_places().into_iter().map(|(id, p)| (id, dir_size(&p))).collect();
    Ok(vec![evaluate_caches(meta, &sizes, sys::CLEAN_ADVICE)])
}

/// Size in gigabytes with one decimal, as Explorer and `df -h` show it.
pub fn gb(bytes: u64) -> String {
    format!("{:.1} GB", bytes as f64 / GB as f64)
}

fn percent(part: u64, whole: u64) -> u64 {
    if whole == 0 { 0 } else { (part as u128 * 100 / whole as u128) as u64 }
}

/// Low under 10 GB (Medium: updates fail) or under 10% of the drive (Low), unless [`AMPLE_FREE`].
pub fn evaluate_free(meta: &CheckMeta, drive: &str, free: u64, total: u64) -> Finding {
    let (f, p) = (gb(free), percent(free, total).to_string());
    let low = || {
        meta.warn(format!("Only {f} free on {drive} ({p}% of the drive); updates and antivirus definition updates can fail"))
            .key("sum.os.storage.free_space.low", &[("drive", drive), ("free", &f), ("percent", &p)])
            .remediation("Free some space: empty the Recycle Bin or Trash, remove apps you no longer use and move large files to another disk, then run the operating system's own cleanup.")
    };
    let finding = if free < MIN_FREE {
        low()
    } else if free < AMPLE_FREE && percent(free, total) < MIN_FREE_PERCENT {
        with_severity(low(), Severity::Low)
    } else {
        meta.pass(format!("{f} free on {drive} ({p}% of the drive)"))
            .key("sum.os.storage.free_space.ok", &[("drive", drive), ("free", &f), ("percent", &p)])
    };
    finding
        .evidence("drive", drive)
        .evidence("free", &f)
        .evidence("total", gb(total))
        .evidence("threshold", "10 GB, or 10% when under 50 GB")
}

/// Bytes under `dir`, not following links or junctions; `None` when it does
/// not exist. `false` when it stopped after [`MAX_ENTRIES`] entries.
/// On Windows through [`walk::Walker`], so a junction or link partway along
/// a user's path (such as `AppData`) is not followed either.
#[cfg(windows)]
pub fn dir_size(dir: &Path) -> Option<(u64, bool)> {
    let limits = walk::Limits {
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(3600),
        max_entries: MAX_ENTRIES,
        max_depth: usize::MAX,
    };
    walk::Walker::new(limits).measure(dir, false).map(|u| (u.bytes, u.complete))
}

#[cfg(not(windows))]
pub fn dir_size(dir: &Path) -> Option<(u64, bool)> {
    // path-ok: Unix: links above the last name are followed by design (`userfile.rs`); the folder and its entries never are.
    std::fs::symlink_metadata(dir).ok().filter(|m| m.is_dir())?;
    let (mut stack, mut total, mut seen) = (vec![dir.to_path_buf()], 0u64, 0usize);
    while let Some(d) = stack.pop() {
        // path-ok: as above.
        let Ok(entries) = std::fs::read_dir(&d) else { continue };
        for e in entries.flatten() {
            seen += 1;
            if seen > MAX_ENTRIES {
                return Some((total, false));
            }
            match e.file_type() {
                Ok(t) if t.is_symlink() => {}
                // path-ok: listing entries, never followed.
                Ok(t) if t.is_dir() => stack.push(e.path()),
                Ok(_) => total += e.metadata().map(|m| m.len()).unwrap_or(0), // path-ok: a non-link entry's own size
                Err(_) => {}
            }
        }
    }
    Some((total, true))
}

/// `sizes`: place id and its size (`None`: not present). Places sharing an
/// id (every user's temp folder) are added up. Report only: a Low warning
/// from [`CACHES_WARN`] on, with the OS's own clean command as advice.
pub fn evaluate_caches(meta: &CheckMeta, sizes: &[(&str, Option<(u64, bool)>)], advice: &str) -> Finding {
    let mut by_place: BTreeMap<&str, u64> = BTreeMap::new();
    let mut partial = Vec::new();
    for (id, size) in sizes {
        let Some((bytes, complete)) = size else { continue };
        *by_place.entry(id).or_default() += bytes;
        if !complete && !partial.contains(id) {
            partial.push(*id);
        }
    }
    let total = gb(by_place.values().sum());
    let f = if by_place.values().sum::<u64>() >= CACHES_WARN {
        with_severity(
            meta.warn(format!("Temporary files and caches take {total}")).key("sum.os.storage.caches.large", &[("total", &total)]),
            Severity::Low,
        )
        .remediation(advice)
    } else {
        meta.pass(format!("Temporary files and caches take {total}")).key("sum.os.storage.caches.ok", &[("total", &total)])
    };
    let f = by_place.iter().fold(f, |f, (id, bytes)| f.evidence(*id, gb(*bytes)));
    let f = if partial.is_empty() { f } else { f.evidence("partly_counted", partial.join(", ")) };
    f.evidence("deleted_by_khandaq", "nothing")
}

/// One user's Storage Sense switch (`StoragePolicy\01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SenseUser {
    pub name: String,
    /// Names their hive for the fix; `None` when only the current user was read.
    pub sid: Option<String>,
    pub on: bool,
}

/// `policy`: `AllowStorageSenseGlobal` from Group Policy (0 off, 1 on), which overrides each user's switch.
pub fn evaluate_storage_sense(meta: &CheckMeta, policy: Option<u32>, users: &[SenseUser]) -> Finding {
    let off: Vec<&SenseUser> = users.iter().filter(|u| !u.on).collect();
    let f = match policy {
        Some(0) => meta
            .warn("Storage Sense is turned off by Group Policy")
            .key("sum.os.storage.auto_cleanup.policy_off", &[])
            .remediation("Ask whoever manages this computer's policies to allow Storage Sense (Computer Configuration > Administrative Templates > System > Storage Sense)."),
        Some(_) => meta.pass("Storage Sense is turned on by Group Policy").key("sum.os.storage.auto_cleanup.policy_on", &[]),
        None if users.is_empty() => meta.not_applicable("No signed-in user to check").key("sum.os.storage.auto_cleanup.no_users", &[]),
        None if off.is_empty() => meta.pass("Storage Sense is on").key("sum.os.storage.auto_cleanup.on", &[]),
        None => {
            let list = off.iter().map(|u| u.name.as_str()).collect::<Vec<_>>().join(", ");
            let sids: Vec<&str> = off.iter().filter_map(|u| u.sid.as_deref()).collect();
            meta.warn(format!("Storage Sense is off for: {list}"))
                .key("sum.os.storage.auto_cleanup.off", &[("list", &list)])
                .evidence("user_sids", sids.join(","))
                .remediation("Turn on Storage Sense in Settings > System > Storage. It is Windows' own cleanup: by default it removes temporary files and Recycle Bin items older than 30 days, and leaves Downloads alone. Al-Khandaq deletes nothing itself.")
        }
    };
    f.evidence("policy", policy.map_or_else(|| "not set".to_string(), |v| v.to_string()))
}

/// journald's own default for `SystemMaxUse`: 10% of the file system, at most 4 GB.
pub fn journald_default(fs_total: u64) -> u64 {
    (fs_total / 10).min(4 * GB)
}

/// A journald size such as `500M`, `4G` or `1073741824` (1024-based suffixes).
pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num, mult) = match s.chars().last()?.to_ascii_uppercase() {
        'K' => (&s[..s.len() - 1], 1u64 << 10),
        'M' => (&s[..s.len() - 1], 1 << 20),
        'G' => (&s[..s.len() - 1], 1 << 30),
        'T' => (&s[..s.len() - 1], 1 << 40),
        _ => (s, 1),
    };
    num.trim().parse::<u64>().ok()?.checked_mul(mult)
}

/// `SystemMaxUse` from journald.conf and its drop-ins, given in reading
/// order (the last one set wins; an empty value resets to the default).
pub fn journald_max_use<'a>(files: impl IntoIterator<Item = &'a str>) -> Option<u64> {
    let mut value = None;
    for text in files {
        for line in text.lines().map(str::trim) {
            if let Some(v) = line.strip_prefix("SystemMaxUse=") {
                value = parse_size(v);
            }
        }
    }
    value
}

/// Linux: the tmpfiles cleaner timer (`None`: no systemd to ask) and the
/// journal's size limit against journald's own default.
pub fn evaluate_linux_cleanup(meta: &CheckMeta, tmpfiles_timer: Option<bool>, max_use: Option<u64>, fs_total: u64) -> Vec<Finding> {
    let default = journald_default(fs_total);
    let mut out = Vec::new();
    if tmpfiles_timer == Some(false) {
        out.push(
            meta.warn("systemd-tmpfiles-clean.timer is not active, so old files in /tmp and /var/tmp are not cleaned")
                .key("sum.os.storage.auto_cleanup.tmpfiles_off", &[])
                .remediation("Turn the system's own cleaner back on: sudo systemctl enable --now systemd-tmpfiles-clean.timer"),
        );
    }
    if let Some(limit) = max_use.filter(|l| *l > default) {
        let (limit, default) = (gb(limit), gb(default));
        out.push(
            meta.warn(format!("The system journal may grow to {limit}, more than journald's default of {default}"))
                .key("sum.os.storage.auto_cleanup.journal_large", &[("limit", &limit), ("default", &default)])
                .remediation("Lower SystemMaxUse in /etc/systemd/journald.conf (for example SystemMaxUse=1G), then run: sudo systemctl restart systemd-journald"),
        );
    }
    if out.is_empty() {
        out.push(
            meta.pass("The system cleans temporary files and keeps the journal bounded").key("sum.os.storage.auto_cleanup.linux_ok", &[]),
        );
    }
    let timer = match tmpfiles_timer {
        Some(true) => "active",
        Some(false) => "inactive",
        None => "unknown (no systemd)",
    };
    let limit = max_use.map_or_else(|| format!("default ({})", gb(default)), gb);
    out.into_iter().map(|f| f.evidence("tmpfiles_timer", timer).evidence("journal_max_use", &limit)).collect()
}

/// `df -Pk /` output: (available, total) bytes.
pub fn parse_df(text: &str) -> Option<(u64, u64)> {
    let fields: Vec<&str> = text.lines().nth(1)?.split_whitespace().collect();
    // From the end, since a file system name may contain spaces: total, used, available, capacity, mount point.
    let n = fields.len().checked_sub(5)?;
    let kb = |i: usize| fields.get(i)?.parse::<u64>().ok()?.checked_mul(1024);
    Some((kb(n + 2)?, kb(n)?))
}

/// The directories of `parent` (each user's folder, for per-user places).
fn subdirs(parent: &Path) -> Vec<PathBuf> {
    // path-ok: the profiles root, machine-wide; entries are not followed.
    std::fs::read_dir(parent)
        .map(|rd| rd.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path()).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    fn meta(id: &'static str) -> CheckMeta {
        checks().into_iter().find(|c| c.meta().id == id).unwrap().meta().clone()
    }

    #[test]
    fn free_space_thresholds() {
        let m = meta(FREE_SPACE_ID);
        // 9.9 GB free on a 50 GB drive: under 10 GB, Medium.
        let f = evaluate_free(&m, "C:", MIN_FREE - 1, 50 * GB);
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Medium));
        // 30 GB free on 1 TB: over 10 GB but under 10%, Low.
        let f = evaluate_free(&m, "/", 30 * GB, 1024 * GB);
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Low));
        assert_eq!(f.evidence["free"], "30.0 GB");
        // 8% of a 1 TB drive is still 80 GB: updates do not fail.
        assert_eq!(evaluate_free(&m, "C:", 80 * GB, 1024 * GB).status, Status::Pass);
        // Exactly 10 GB and 10%: fine.
        let f = evaluate_free(&m, "C:", MIN_FREE, 100 * GB);
        assert_eq!(f.status, Status::Pass);
        // A small drive that is half free but under 10 GB still warns.
        assert_eq!(evaluate_free(&m, "C:", 8 * GB, 16 * GB).status, Status::Warn);
        // Unreadable size does not divide by zero.
        assert_eq!(evaluate_free(&m, "C:", 0, 0).status, Status::Warn);
    }

    #[test]
    fn caches_add_up_by_place_and_warn_from_5_gb() {
        let m = meta(CACHES_ID);
        let sizes = [("user_temp", Some((3 * GB, true))), ("user_temp", Some((GB, false))), ("error_reports", None)];
        let f = evaluate_caches(&m, &sizes, "advice");
        assert_eq!(f.status, Status::Pass);
        assert_eq!(f.evidence["user_temp"], "4.0 GB");
        assert_eq!(f.evidence["partly_counted"], "user_temp");
        assert!(!f.evidence.contains_key("error_reports"));
        let f = evaluate_caches(&m, &[("apt_cache", Some((CACHES_WARN, true)))], "advice");
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Low));
        assert_eq!(f.remediation.as_deref(), Some("advice"));
    }

    #[test]
    fn storage_sense() {
        let m = meta(AUTO_CLEANUP_ID);
        let user = |name: &str, sid: Option<&str>, on| SenseUser { name: name.into(), sid: sid.map(Into::into), on };
        let users = [user("ann", Some("S-1-5-21-1-2-3-1001"), false), user("bob", Some("S-1-5-21-1-2-3-1002"), true)];
        let f = evaluate_storage_sense(&m, None, &users);
        assert_eq!(f.status, Status::Warn);
        assert_eq!(f.evidence["user_sids"], "S-1-5-21-1-2-3-1001");
        assert_eq!(evaluate_storage_sense(&m, Some(1), &users).status, Status::Pass);
        assert_eq!(evaluate_storage_sense(&m, Some(0), &[]).evidence["policy"], "0");
        assert_eq!(evaluate_storage_sense(&m, None, &users[1..]).status, Status::Pass);
        assert_eq!(evaluate_storage_sense(&m, None, &[]).status, Status::NotApplicable);
    }

    #[test]
    fn journald_limits() {
        assert_eq!(parse_size("500M"), Some(500 << 20));
        assert_eq!(parse_size("4g"), Some(4 * GB));
        assert_eq!(parse_size("1024"), Some(1024));
        assert_eq!(parse_size("lots"), None);
        let conf = "[Journal]\n#SystemMaxUse=\nSystemMaxUse=8G\n";
        assert_eq!(journald_max_use([conf, "[Journal]\nSystemMaxUse=2G"]), Some(2 * GB));
        assert_eq!(journald_max_use([conf, "SystemMaxUse="]), None);
        assert_eq!(journald_default(20 * GB), 2 * GB);
        assert_eq!(journald_default(100 * GB), 4 * GB);
        let m = meta(AUTO_CLEANUP_ID);
        // 8 GB on a 500 GB disk is over journald's own 4 GB cap; the timer is off too.
        let fs = evaluate_linux_cleanup(&m, Some(false), Some(8 * GB), 500 * GB);
        assert_eq!(fs.len(), 2);
        assert!(fs.iter().all(|f| f.status == Status::Warn));
        let fs = evaluate_linux_cleanup(&m, None, None, 500 * GB);
        assert_eq!(fs[0].status, Status::Pass);
        assert_eq!(fs[0].evidence["journal_max_use"], "default (4.0 GB)");
    }

    #[test]
    fn df_output() {
        let text =
            "Filesystem     1024-blocks     Used Available Capacity Mounted on\n/dev/nvme0n1p2   102400000 61440000  40960000      60% /\n";
        assert_eq!(parse_df(text), Some((40_960_000 * 1024, 102_400_000 * 1024)));
        assert_eq!(parse_df("Filesystem\n"), None);
        assert_eq!(parse_df(""), None);
    }

    #[test]
    fn dir_size_counts_files_and_skips_missing() {
        let dir = std::env::temp_dir().join(format!("khandaq-storage-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a"), [0u8; 10]).unwrap();
        std::fs::write(dir.join("sub").join("b"), [0u8; 5]).unwrap();
        assert_eq!(dir_size(&dir), Some((15, true)));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(dir_size(&dir), None);
    }
}
