//! `os.storage.dumps`: memory dumps left on disk, a security finding rather
//! than a space one. Crash dumps and the hibernation file hold whatever was
//! in memory: passwords, session tokens and keys (MITRE ATT&CK T1003 reads
//! credentials from exactly such files). Only names, sizes and ages are
//! read, never contents. Severity follows the system drive's encryption
//! (BitLocker, FileVault, LUKS): on an unencrypted drive anyone holding the
//! disk can read them.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use khandaq_core::safe::userfile;
use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding, Severity};

use super::places::{self, CURRENT_OS, DumpKind, DumpPlace, Roots, applies, expand, is_user_path};
use super::walk::{self, Limits, Walker, days_since, name_matches};
use super::{gb, sys};
use crate::util::with_severity;

const SHOW_MAX: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dump {
    pub path: PathBuf,
    pub kind: DumpKind,
    pub size: u64,
    pub modified: Option<SystemTime>,
}

/// Kernel memory holds the most (every process's secrets); one process's
/// dump less. The hibernation file is Medium: Fast Startup keeps one on most
/// Windows PCs, and the drive-encryption check already reports the drive at
/// High. An encrypted drive keeps them from anyone who takes the disk, so
/// they are Low there; unknown counts as Medium.
pub fn severity(kind: DumpKind, encrypted: Option<bool>) -> Severity {
    match (encrypted, kind) {
        (Some(true), _) => Severity::Low,
        (Some(false), DumpKind::Kernel) => Severity::High,
        _ => Severity::Medium,
    }
}

fn enc_label(encrypted: Option<bool>) -> &'static str {
    match encrypted {
        Some(true) => "encrypted",
        Some(false) => "not encrypted",
        None => "unknown",
    }
}

pub fn evaluate_dumps(meta: &CheckMeta, dumps: &[Dump], encrypted: Option<bool>, advice: &Advice, now: SystemTime) -> Vec<Finding> {
    let enc = enc_label(encrypted);
    let mut out = Vec::new();
    let memory: Vec<&Dump> = dumps.iter().filter(|d| d.kind != DumpKind::Hibernation).collect();
    if let Some(top) = memory.iter().map(|d| d.kind).max() {
        let size = gb(memory.iter().map(|d| d.size).sum());
        let age = memory.iter().map(|d| days_since(d.modified, now)).max().unwrap_or(0).to_string();
        let text = format!("Memory dumps on disk ({size}, oldest {age} days) can hold passwords and keys from memory");
        let f = if encrypted == Some(true) {
            meta.warn(text).key("sum.os.storage.dumps.found", &[("size", &size), ("age", &age)])
        } else {
            meta.fail(text).key("sum.os.storage.dumps.found", &[("size", &size), ("age", &age)])
        };
        let mut shown = memory.clone();
        shown.sort_by_key(|d| std::cmp::Reverse(d.size));
        let f = shown.iter().take(SHOW_MAX).fold(f, |f, d| {
            f.evidence(d.path.display().to_string(), format!("{}, {} days old, {:?}", gb(d.size), days_since(d.modified, now), d.kind))
        });
        let f = if memory.len() > SHOW_MAX { f.evidence("more", memory.len() - SHOW_MAX) } else { f };
        out.push(with_severity(f, severity(top, encrypted)).remediation(advice.dumps));
    }
    // On an encrypted drive the hibernation file is encrypted with it.
    if let Some(h) = dumps.iter().find(|d| d.kind == DumpKind::Hibernation && encrypted != Some(true)) {
        let size = gb(h.size);
        out.push(with_severity(
            meta.fail(format!("The hibernation file ({size}) holds a copy of memory on a drive that is not known to be encrypted"))
                .key("sum.os.storage.dumps.hibernation", &[("size", &size)])
                .evidence("hibernation_file", h.path.display())
                .evidence("drive_encryption_check", "os.bitlocker.os_volume, os.encryption.root_volume")
                .remediation(advice.hibernation),
            severity(DumpKind::Hibernation, encrypted),
        ));
    }
    if out.is_empty() {
        out.push(meta.pass("No memory dumps found").key("sum.os.storage.dumps.none", &[]));
    }
    out.into_iter().map(|f| f.evidence("system_drive", enc).evidence("contents_read", "never")).collect()
}

/// The OS's own way to remove dumps and turn hibernation off.
pub struct Advice {
    pub dumps: &'static str,
    pub hibernation: &'static str,
}

/// Dump files under one place, at most `depth` folders down; a place that
/// is itself a file (a custom dump path from the registry) is taken as is.
pub fn find(w: &mut Walker, dir: &Path, place: &DumpPlace, out: &mut Vec<Dump>) {
    let mut stack = vec![(dir.to_path_buf(), 0usize)];
    while let Some((d, depth)) = stack.pop() {
        for (path, m) in w.list(&d) {
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            if m.is_dir() {
                if depth < place.depth {
                    stack.push((path, depth + 1));
                }
            } else if place.names.iter().any(|p| name_matches(p, &name)) {
                out.push(Dump { path, kind: place.kind, size: m.len(), modified: m.modified().ok() });
            }
        }
    }
}

/// A Windows registry path such as `%SystemRoot%\MEMORY.DMP` with the
/// machine folders filled in; `None` for other variables or a non-local path
/// (a dump folder on a share is not walked).
pub fn expand_registry_path(s: &str, roots: &Roots) -> Option<PathBuf> {
    let mut out = s.to_string();
    for (var, val) in [("%systemroot%", &roots.system_root), ("%systemdrive%", &roots.system_drive), ("%programdata%", &roots.program_data)]
    {
        if let Some(at) = out.to_lowercase().find(var) {
            let val = val.as_ref()?.to_string_lossy();
            out.replace_range(at..at + var.len(), val.trim_end_matches(['\\', '/']));
        }
    }
    let p = PathBuf::from(out);
    (!p.to_string_lossy().contains('%') && userfile::local_path(&p)).then_some(p)
}

pub fn dumps(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
    // Names and sizes only, in a few folders: cheap enough to read fresh every scan.
    let roots = Roots::detect();
    let homes = userfile::homes();
    let mut places: Vec<(PathBuf, DumpPlace)> = Vec::new();
    for p in places::places().dumps.iter().filter(|p| applies(&p.os, CURRENT_OS)) {
        if is_user_path(&p.path) {
            // A user's folder only when that user (or the system, as WER's own) owns it.
            let mine = |h: &userfile::Home, d: &PathBuf| walk::owned_by(d, &[h.owner.clone(), userfile::Owner::Machine]);
            places.extend(
                homes.iter().filter_map(|h| Some((expand(&p.path, CURRENT_OS, Some(&h.path), &roots).filter(|d| mine(h, d))?, p.clone()))),
            );
        } else if let Some(dir) = expand(&p.path, CURRENT_OS, None, &roots) {
            places.push((dir, p.clone()));
        }
    }
    places.extend(sys::extra_dump_places());
    let mut w = Walker::new(Limits::for_check());
    let mut found = Vec::new();
    for (dir, p) in &places {
        find(&mut w, dir, p, &mut found);
    }
    found.sort_by(|a, b| a.path.cmp(&b.path));
    found.dedup_by(|a, b| a.path == b.path);
    // The encryption probe can take seconds (WMI, lsblk): only when there is something to judge.
    let encrypted = if found.is_empty() { None } else { sys::system_drive_encrypted(meta) };
    Ok(evaluate_dumps(meta, &found, encrypted, &sys::DUMP_ADVICE, SystemTime::now()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    fn meta() -> CheckMeta {
        crate::storage::checks().into_iter().find(|c| c.meta().id == crate::storage::DUMPS_ID).unwrap().meta().clone()
    }

    use std::time::Duration;

    const DAY: Duration = Duration::from_secs(86_400);
    const ADVICE: Advice = Advice { dumps: "remove dumps", hibernation: "encrypt or hibernate off" };

    fn dump(path: &str, kind: DumpKind, size: u64, age: u32, now: SystemTime) -> Dump {
        Dump { path: PathBuf::from(path), kind, size, modified: Some(now - DAY * age) }
    }

    #[test]
    fn severity_follows_kind_and_encryption() {
        assert_eq!(severity(DumpKind::Kernel, Some(false)), Severity::High);
        assert_eq!(severity(DumpKind::Hibernation, Some(false)), Severity::Medium);
        assert_eq!(severity(DumpKind::User, Some(false)), Severity::Medium);
        assert_eq!(severity(DumpKind::Kernel, None), Severity::Medium);
        assert_eq!(severity(DumpKind::Kernel, Some(true)), Severity::Low);
    }

    #[test]
    fn dumps_are_reported_by_location_size_and_age() {
        let now = SystemTime::UNIX_EPOCH + DAY * 20_000;
        let m = meta();
        let found = [
            dump("/var/crash/app.crash", DumpKind::User, 1 << 30, 3, now),
            dump("/var/crash/202612/vmcore", DumpKind::Kernel, 2 << 30, 40, now),
        ];
        let fs = evaluate_dumps(&m, &found, Some(false), &ADVICE, now);
        assert_eq!(fs.len(), 1);
        assert_eq!((fs[0].status, fs[0].severity), (Status::Fail, Severity::High));
        assert_eq!(fs[0].evidence["/var/crash/202612/vmcore"], "2.0 GB, 40 days old, Kernel");
        assert_eq!(fs[0].evidence["system_drive"], "not encrypted");
        assert_eq!(fs[0].summary_key.as_ref().unwrap().args["age"], "40");
        // Encrypted drive: still reported, as a Low warning.
        let fs = evaluate_dumps(&m, &found[..1], Some(true), &ADVICE, now);
        assert_eq!((fs[0].status, fs[0].severity), (Status::Warn, Severity::Low));
    }

    #[test]
    fn hibernation_file_only_matters_unencrypted() {
        let now = SystemTime::UNIX_EPOCH + DAY * 20_000;
        let m = meta();
        let hib = [dump(r"C:\hiberfil.sys", DumpKind::Hibernation, 6 << 30, 0, now)];
        let fs = evaluate_dumps(&m, &hib, Some(true), &ADVICE, now);
        assert_eq!((fs.len(), fs[0].status), (1, Status::Pass));
        let fs = evaluate_dumps(&m, &hib, None, &ADVICE, now);
        assert_eq!((fs[0].status, fs[0].severity), (Status::Fail, Severity::Medium));
        assert_eq!(fs[0].remediation.as_deref(), Some("encrypt or hibernate off"));
        assert_eq!(evaluate_dumps(&m, &[], Some(false), &ADVICE, now)[0].status, Status::Pass);
    }

    #[test]
    fn registry_paths() {
        let roots =
            Roots { system_root: Some(PathBuf::from(r"C:\Windows")), system_drive: Some(PathBuf::from("C:\\")), program_data: None };
        if cfg!(windows) {
            assert_eq!(expand_registry_path(r"%SystemRoot%\MEMORY.DMP", &roots), Some(PathBuf::from(r"C:\Windows\MEMORY.DMP")));
            assert_eq!(expand_registry_path(r"%SYSTEMDRIVE%\Dumps", &roots), Some(PathBuf::from(r"C:\Dumps")));
            assert_eq!(expand_registry_path(r"D:\dumps", &roots), Some(PathBuf::from(r"D:\dumps")));
        }
        assert_eq!(expand_registry_path(r"%LOCALAPPDATA%\CrashDumps", &roots), None);
        assert_eq!(expand_registry_path(r"%ProgramData%\Dumps", &roots), None);
        assert_eq!(expand_registry_path(r"\\server\share\dumps", &roots), None);
    }

    #[test]
    fn finds_dumps_by_name_and_depth() {
        let dir = std::env::temp_dir().join(format!("khandaq-dumps-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("a").join("b")).unwrap();
        std::fs::write(dir.join("one.dmp"), [0u8; 4]).unwrap();
        std::fs::write(dir.join("notes.txt"), [0u8; 4]).unwrap();
        std::fs::write(dir.join("a").join("two.DMP"), [0u8; 4]).unwrap();
        std::fs::write(dir.join("a").join("b").join("deep.dmp"), [0u8; 4]).unwrap();
        let place = DumpPlace { path: String::new(), names: vec!["*.dmp".into()], kind: DumpKind::User, depth: 1, os: vec![] };
        let mut found = Vec::new();
        find(&mut Walker::new(Limits::for_check()), &dir, &place, &mut found);
        let mut names: Vec<String> = found.iter().map(|d| d.path.file_name().unwrap().to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(names, ["one.dmp", "two.DMP"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
