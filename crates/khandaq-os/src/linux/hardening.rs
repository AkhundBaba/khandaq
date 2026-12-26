//! Ubuntu file-system and kernel hardening beyond the sysctl table: core
//! dumps of privileged programs, set-user-ID files, world-writable folders
//! without the sticky bit, `/tmp` mount options, Yama ptrace scope, and APT
//! keys in the deprecated global keyring. DISA STIG / Ubuntu Security
//! Guide values; nothing is changed.

use khandaq_core::finding::{Watched, watch_all};
use khandaq_core::{Check, CheckMeta, Finding, Severity};

use super::{Spec, join_capped, probe};
use crate::util::with_severity;

pub fn checks() -> Vec<Box<dyn Check>> {
    let s = |id, title, severity, description, wsl_skip| Spec {
        id,
        title,
        severity,
        description,
        requires_admin: false,
        interval_mins: 12 * 60,
        wsl_skip,
    };
    vec![
        s("os.hardening.core_dumps", "Core dumps of privileged programs", Severity::Low,
            "A core dump of a set-user-ID program can contain password hashes and keys.", None)
            .build(probe!(live::core_dumps)),
        s("os.hardening.suid_files", "Set-user-ID and set-group-ID programs", Severity::Medium,
            "Programs that run as their owner (often root); a new one outside the packages is a classic backdoor.", None)
            .build(probe!(live::suid_files)),
        s("os.hardening.world_writable", "World-writable folders without the sticky bit", Severity::Medium,
            "In a folder everyone can write without the sticky bit, any user can delete or replace anyone's files.", None)
            .build(probe!(live::world_writable)),
        s("os.hardening.tmp_mount", "/tmp mount options", Severity::Low,
            "Mounting /tmp with nodev, nosuid and noexec stops it being used to run dropped programs.", Some("WSL manages /tmp"))
            .build(probe!(live::tmp_mount)),
        s("os.hardening.yama", "Yama ptrace restriction", Severity::Medium,
            "Without Yama ptrace_scope, any program can read the memory of your other programs (browsers, SSH agents).", None)
            .build(probe!(live::yama)),
        s("os.update.apt_keys", "APT signing keys", Severity::Low,
            "Keys in the global /etc/apt/trusted.gpg keyring are trusted for every repository, and 'trusted=yes' skips signatures altogether.", None)
            .build(probe!(live::apt_keys)),
    ]
}

/// `fs.suid_dumpable`: 0 none, 1 all (unsafe), 2 root-only to a pipe or absolute path.
pub fn evaluate_core_dumps(meta: &CheckMeta, suid_dumpable: Option<u32>, core_pattern: &str) -> Finding {
    let f = match suid_dumpable {
        Some(0) => meta.pass("Privileged programs never write core dumps").key("sum.os.hardening.core_dumps.off", &[]),
        Some(1) => meta
            .fail("Privileged programs write core dumps readable as the user (fs.suid_dumpable = 1)")
            .key("sum.os.hardening.core_dumps.all", &[]),
        Some(2) if core_pattern.starts_with('|') || core_pattern.starts_with('/') => {
            meta.pass("Privileged programs' core dumps go to a root-only handler").key("sum.os.hardening.core_dumps.handler", &[])
        }
        Some(2) => with_severity(
            meta.warn("Privileged programs can write core dumps (fs.suid_dumpable = 2) to a relative path")
                .key("sum.os.hardening.core_dumps.relative", &[]),
            Severity::Low,
        ),
        _ => return meta.error("fs.suid_dumpable could not be read").key("sum.os.hardening.core_dumps.unknown", &[]),
    };
    f.evidence("suid_dumpable", suid_dumpable.unwrap_or_default()).evidence("core_pattern", core_pattern)
}

/// Set-ID programs Ubuntu and Debian ship; anything else is listed for review.
const KNOWN_SUID: &[&str] = &[
    "su",
    "sudo",
    "passwd",
    "chsh",
    "chfn",
    "gpasswd",
    "newgrp",
    "mount",
    "umount",
    "fusermount",
    "fusermount3",
    "pkexec",
    "ping",
    "ssh-keysign",
    "dbus-daemon-launch-helper",
    "polkit-agent-helper-1",
    "snap-confine",
    "Xorg.wrap",
    "chage",
    "expiry",
    "crontab",
    "ssh-agent",
    "unix_chkpwd",
    "pam_extrausers_chkpwd",
    "pam_timestamp_check",
    "write",
    "wall",
    "at",
    "bsd-write",
    "dotlockfile",
    "mail-lock",
    "mail-unlock",
    "mail-touchlock",
    "plocate",
    "mlocate",
    "locate",
    "utempter",
    "sg",
    "newuidmap",
    "newgidmap",
    "ntfs-3g",
    "vmware-user-suid-wrapper",
    "chrome-sandbox",
    "VBoxHeadless",
    "VBoxNetAdpCtl",
    "VBoxNetDHCP",
    "VBoxNetNAT",
    "VBoxSDL",
    "VBoxVolInfo",
    "VirtualBoxVM",
    "lxc-user-nic",
    "exim4",
    "procmail",
    "staprun",
    "Xorg",
    "kismet_cap_linux_wifi",
    "traceroute6.iputils",
    "arping",
    "mount.cifs",
    "mount.nfs",
    "pppd",
    "uuidd",
    "ksu",
    "doas",
    "firejail",
    "bwrap",
    "gnome-keyring-daemon",
    "nvidia-modprobe",
    "screen",
];

/// One set-ID file: path, mode, whether a package owns it (`None` unknown).
#[derive(Debug, Clone)]
pub struct SetId {
    pub path: String,
    pub mode: u32,
    pub packaged: Option<bool>,
}

pub fn evaluate_suid(meta: &CheckMeta, files: &[SetId]) -> Vec<Finding> {
    let mut out = Vec::new();
    for f in files {
        let name = f.path.rsplit('/').next().unwrap_or(&f.path);
        let risky_place = ["/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/run/user/"].iter().any(|d| f.path.starts_with(d));
        let finding = if risky_place {
            with_severity(
                meta.fail(format!("{} runs as its owner and lives in a user or temporary folder", f.path))
                    .key("sum.os.hardening.suid_files.risky", &[("path", &f.path)]),
                Severity::High,
            )
        } else if f.packaged == Some(false) {
            meta.warn(format!("{} runs as its owner and no installed package provides it", f.path))
                .key("sum.os.hardening.suid_files.unpackaged", &[("path", &f.path)])
        } else if !KNOWN_SUID.contains(&name) && f.packaged.is_none() {
            with_severity(
                meta.warn(format!("{} runs as its owner; check you know what installed it", f.path))
                    .key("sum.os.hardening.suid_files.unknown", &[("path", &f.path)]),
                Severity::Low,
            )
        } else {
            continue;
        };
        out.push(finding.evidence("path", &f.path).evidence("mode", format!("{:o}", f.mode)).evidence("subject", &f.path));
    }
    if out.is_empty() {
        let mut list: Vec<String> = files.iter().map(|f| f.path.clone()).collect();
        list.sort();
        out.push(
            meta.pass(format!("{} set-ID programs, all from installed packages", files.len()))
                .key("sum.os.hardening.suid_files.ok", &[("n", &files.len().to_string())])
                .evidence("files", list.join("; ")),
        );
    }
    watch_all(&mut out, files.iter().map(|f| Watched::new(&f.path, &f.path)));
    out
}

pub fn evaluate_world_writable(meta: &CheckMeta, dirs: &[String]) -> Vec<Finding> {
    if dirs.is_empty() {
        return vec![meta.pass("Every world-writable folder has the sticky bit").key("sum.os.hardening.world_writable.ok", &[])];
    }
    let list = join_capped(dirs, 20);
    vec![
        meta.warn(format!("{} world-writable folders lack the sticky bit: {list}", dirs.len()))
            .key("sum.os.hardening.world_writable.found", &[("n", &dirs.len().to_string()), ("list", &list)])
            .evidence("folders", list),
    ]
}

/// The `/tmp` line of `/proc/self/mounts`, if `/tmp` is its own mount.
pub fn tmp_options(mounts: &str) -> Option<Vec<String>> {
    mounts
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.get(1) == Some(&"/tmp")).then(|| f.get(3).map(|o| o.split(',').map(str::to_string).collect()).unwrap_or_default())
        })
        .next_back()
}

pub fn evaluate_tmp(meta: &CheckMeta, options: Option<&[String]>) -> Finding {
    let Some(opts) = options else {
        return meta
            .warn("/tmp is part of the root file system, so it cannot have its own nodev, nosuid and noexec options")
            .key("sum.os.hardening.tmp_mount.not_separate", &[])
            .evidence("variant", "not_separate");
    };
    let missing: Vec<&str> = ["nodev", "nosuid", "noexec"].into_iter().filter(|o| !opts.iter().any(|x| x == o)).collect();
    let f = if missing.is_empty() {
        meta.pass("/tmp is mounted nodev, nosuid and noexec").key("sum.os.hardening.tmp_mount.ok", &[])
    } else {
        let list = missing.join(", ");
        meta.warn(format!("/tmp is mounted without {list}"))
            .key("sum.os.hardening.tmp_mount.missing", &[("list", &list)])
            .evidence("variant", "options")
    };
    f.evidence("options", opts.join(","))
}

pub fn evaluate_yama(meta: &CheckMeta, scope: Option<u32>) -> Finding {
    match scope {
        None => meta
            .warn("The Yama security module is not active, so any program can trace your others")
            .key("sum.os.hardening.yama.absent", &[]),
        Some(0) => meta
            .warn("Any program can read the memory of your other programs (kernel.yama.ptrace_scope = 0)")
            .key("sum.os.hardening.yama.off", &[]),
        Some(n) => {
            let s = n.to_string();
            meta.pass(format!("Programs can only trace their own children (ptrace_scope = {n})"))
                .key("sum.os.hardening.yama.on", &[("n", &s)])
        }
    }
    .evidence("ptrace_scope", scope.map_or("absent".into(), |v| v.to_string()))
}

/// Source lines that turn signature checks off.
pub fn trusted_yes(sources: &str) -> Vec<String> {
    sources
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .filter(|l| {
            let lower = l.to_ascii_lowercase().replace(' ', "");
            lower.contains("trusted=yes") || lower.starts_with("trusted:yes") || lower.contains("allow-insecure=yes")
        })
        .map(str::to_string)
        .collect()
}

pub fn evaluate_apt_keys(meta: &CheckMeta, legacy_keyring_bytes: u64, insecure: &[(String, String)]) -> Vec<Finding> {
    let mut out: Vec<Finding> = insecure
        .iter()
        .map(|(file, line)| {
            meta.fail(format!("{file} turns off package signature checks: {line}"))
                .key("sum.os.update.apt_keys.trusted_yes", &[("file", file)])
                .evidence("file", file)
                .evidence("line", line)
                .evidence("subject", file)
        })
        .collect();
    if legacy_keyring_bytes > 0 {
        out.push(
            meta.warn("Keys in /etc/apt/trusted.gpg are trusted for every repository (deprecated)")
                .key("sum.os.update.apt_keys.legacy", &[])
                .evidence("keyring", "/etc/apt/trusted.gpg")
                .evidence("bytes", legacy_keyring_bytes),
        );
    }
    if out.is_empty() {
        out.push(meta.pass("APT checks signatures with per-repository keys").key("sum.os.update.apt_keys.ok", &[]));
    }
    out
}

#[cfg(target_os = "linux")]
mod live {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::time::Duration;

    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::super::sys;
    use super::*;

    fn proc_u32(path: &str) -> Option<u32> {
        sys::read(path)?.trim().parse().ok()
    }

    pub fn core_dumps(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let pattern = sys::read("/proc/sys/kernel/core_pattern").unwrap_or_default();
        Ok(vec![evaluate_core_dumps(meta, proc_u32("/proc/sys/fs/suid_dumpable"), pattern.trim())])
    }

    /// Folders searched for set-ID files; one device each (no network mounts).
    const SUID_ROOTS: &[&str] = &["/usr", "/bin", "/sbin", "/opt", "/etc", "/var", "/tmp", "/home", "/srv", "/root", "/dev/shm"];
    const MAX_ENTRIES: usize = 400_000;

    fn walk(dir: &std::path::Path, dev: u64, seen: &mut usize, visit: &mut dyn FnMut(&std::path::Path, &std::fs::Metadata)) {
        let Ok(read) = std::fs::read_dir(dir) else { return };
        for e in read.filter_map(Result::ok) {
            *seen += 1;
            if *seen > MAX_ENTRIES {
                return;
            }
            let path = e.path();
            let Ok(md) = std::fs::symlink_metadata(&path) else { continue };
            if md.file_type().is_symlink() || md.dev() != dev {
                continue;
            }
            visit(&path, &md);
            if md.is_dir() {
                walk(&path, dev, seen, visit);
            }
        }
    }

    fn walk_roots(roots: &[&str], visit: &mut dyn FnMut(&std::path::Path, &std::fs::Metadata)) {
        let mut seen = 0;
        for r in roots {
            let Ok(md) = std::fs::symlink_metadata(r) else { continue };
            if md.file_type().is_symlink() {
                continue;
            }
            walk(std::path::Path::new(r), md.dev(), &mut seen, visit);
        }
    }

    pub fn suid_files(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let mut found = Vec::new();
        walk_roots(SUID_ROOTS, &mut |p, md| {
            let mode = md.permissions().mode();
            if md.is_file() && mode & 0o6000 != 0 {
                found.push((p.display().to_string(), mode & 0o7777));
            }
        });
        let dpkg = sys::which("dpkg-query").is_some();
        let files: Vec<SetId> = found
            .into_iter()
            .map(|(path, mode)| {
                let packaged = dpkg.then(|| sys::run("dpkg-query", &["-S", &path], Duration::from_secs(10)).is_ok_and(|o| o.ok()));
                // snap files are packaged by snapd, not dpkg.
                let packaged = if path.starts_with("/snap/") || path.starts_with("/var/lib/snapd/") { Some(true) } else { packaged };
                SetId { path, mode, packaged }
            })
            .collect();
        Ok(evaluate_suid(meta, &files))
    }

    pub fn world_writable(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let mut dirs = Vec::new();
        walk_roots(&["/tmp", "/var", "/usr", "/etc", "/opt", "/srv", "/home", "/dev/shm"], &mut |p, md| {
            let mode = md.permissions().mode();
            if md.is_dir() && mode & 0o002 != 0 && mode & 0o1000 == 0 {
                dirs.push(p.display().to_string());
            }
        });
        for root in ["/tmp", "/var/tmp", "/dev/shm"] {
            if let Ok(md) = std::fs::metadata(root)
                && md.permissions().mode() & 0o1002 == 0o002
            {
                dirs.push(root.to_string());
            }
        }
        dirs.sort();
        dirs.dedup();
        Ok(evaluate_world_writable(meta, &dirs))
    }

    pub fn tmp_mount(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let mounts = sys::read("/proc/self/mounts").ok_or_else(|| CheckError::Other("/proc/self/mounts is not readable".into()))?;
        Ok(vec![evaluate_tmp(meta, tmp_options(&mounts).as_deref())])
    }

    pub fn yama(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(vec![evaluate_yama(meta, proc_u32("/proc/sys/kernel/yama/ptrace_scope"))])
    }

    pub fn apt_keys(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if !std::path::Path::new("/etc/apt").is_dir() {
            return Ok(vec![meta.not_applicable("APT is not used on this system").key("sum.os.update.apt_keys.no_apt", &[])]);
        }
        let legacy = std::fs::metadata("/etc/apt/trusted.gpg").map(|m| m.len()).unwrap_or(0);
        let mut files = vec!["/etc/apt/sources.list".to_string()];
        files.extend(
            sys::list_dir("/etc/apt/sources.list.d")
                .into_iter()
                .filter(|f| f.ends_with(".list") || f.ends_with(".sources"))
                .map(|f| format!("/etc/apt/sources.list.d/{f}")),
        );
        let mut insecure = Vec::new();
        for f in files {
            for line in trusted_yes(&sys::read(&f).unwrap_or_default()) {
                insecure.push((f.clone(), line));
            }
        }
        Ok(evaluate_apt_keys(meta, legacy, &insecure))
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::super::tests::meta;
    use super::*;

    #[test]
    fn core_dumps() {
        let m = meta(Severity::Low);
        assert_eq!(evaluate_core_dumps(&m, Some(0), "core").status, Status::Pass);
        assert_eq!(evaluate_core_dumps(&m, Some(2), "|/usr/share/apport/apport -p%p").status, Status::Pass, "Ubuntu default");
        assert_eq!(evaluate_core_dumps(&m, Some(2), "core").status, Status::Warn);
        assert_eq!(evaluate_core_dumps(&m, Some(1), "core").status, Status::Fail);
        assert_eq!(evaluate_core_dumps(&m, None, "").status, Status::Error);
    }

    #[test]
    fn suid() {
        let m = meta(Severity::Medium);
        let s = |p: &str, packaged| SetId { path: p.into(), mode: 0o4755, packaged };
        let f = evaluate_suid(&m, &[s("/usr/bin/sudo", Some(true)), s("/usr/bin/passwd", Some(true))]);
        assert_eq!((f.len(), f[0].status), (1, Status::Pass));
        assert!(f[0].evidence["files"].contains("/usr/bin/passwd"));
        let f = evaluate_suid(&m, &[s("/usr/bin/sudo", Some(true)), s("/tmp/.x/bash", None), s("/usr/local/bin/helper", Some(false))]);
        assert_eq!(f.len(), 2);
        assert_eq!((f[0].status, f[0].severity), (Status::Fail, Severity::High));
        assert_eq!(f[1].status, Status::Warn);
        assert_eq!(evaluate_suid(&m, &[s("/usr/bin/odd", None)])[0].severity, Severity::Low);
    }

    #[test]
    fn tmp_and_yama() {
        let mounts = "sysfs /sys sysfs rw 0 0\ntmpfs /tmp tmpfs rw,nosuid,nodev,size=4G 0 0\n";
        let m = meta(Severity::Low);
        let o = tmp_options(mounts);
        let f = evaluate_tmp(&m, o.as_deref());
        assert_eq!((f.status, f.evidence["variant"].as_str()), (Status::Warn, "options"));
        assert!(f.summary.contains("noexec"));
        assert_eq!(evaluate_tmp(&m, tmp_options("/dev/sda1 / ext4 rw 0 0").as_deref()).evidence["variant"], "not_separate");
        let full = "tmpfs /tmp tmpfs rw,nosuid,nodev,noexec 0 0";
        assert_eq!(evaluate_tmp(&m, tmp_options(full).as_deref()).status, Status::Pass);
        let m = meta(Severity::Medium);
        assert_eq!(evaluate_yama(&m, Some(1)).status, Status::Pass);
        assert_eq!(evaluate_yama(&m, Some(0)).status, Status::Warn);
        assert_eq!(evaluate_yama(&m, None).status, Status::Warn);
    }

    #[test]
    fn apt() {
        let src = "deb http://archive.ubuntu.com/ubuntu noble main\n# deb [trusted=yes] http://x\ndeb [arch=amd64 trusted=yes] http://repo.example/ stable main\n";
        assert_eq!(trusted_yes(src).len(), 1);
        assert_eq!(trusted_yes("Types: deb\nURIs: http://x\nTrusted: yes\n").len(), 1);
        let m = meta(Severity::Low);
        assert_eq!(evaluate_apt_keys(&m, 0, &[])[0].status, Status::Pass);
        let f = evaluate_apt_keys(&m, 1200, &[("/etc/apt/sources.list".into(), "deb [trusted=yes] x".into())]);
        assert_eq!((f.len(), f[0].status, f[1].status), (2, Status::Fail, Status::Warn));
        assert_eq!(evaluate_world_writable(&m, &[]).len(), 1);
    }
}
