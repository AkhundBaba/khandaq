//! Autostart locations: cron, admin-installed systemd units, rc.local and
//! desktop autostart entries.
//!
//! As on Windows, most entries are legitimate, so they are listed as Info
//! (`Pass`) findings for review. Only entries with a concrete red flag (a
//! program in a temporary directory) become a Low-severity `Warn`.

use khandaq_core::finding::Watched;
use khandaq_core::{Check, CheckMeta, Finding, Severity};

use super::{Spec, join_capped, probe, strip_comment};
use crate::util::with_severity;

/// Programs started from here are a classic dropper pattern.
const SUSPICIOUS_DIRS: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/"];

/// Unit suffixes that can start something.
const UNIT_SUFFIXES: &[&str] = &[".service", ".timer", ".socket", ".path"];

/// Symlink targets that mean "packaged unit", "alias" or "masked".
const VENDOR_PREFIXES: &[&str] = &["/lib/systemd/", "/usr/lib/systemd/", "/usr/share/", "/run/systemd/", "/dev/null"];

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.persistence.scheduled_tasks",
            title: "Cron jobs",
            severity: Severity::Info,
            description: "Jobs in /etc/crontab, /etc/cron.d, the periodic cron directories and user crontabs.",
            requires_admin: false,
            interval_mins: 60,
            wsl_skip: None,
        }
        .build(probe!(live::cron)),
        Spec {
            id: "os.persistence.systemd_units",
            title: "Admin-installed systemd units",
            severity: Severity::Info,
            description: "Enabled units defined in /etc/systemd/system rather than shipped by a package.",
            requires_admin: false,
            interval_mins: 60,
            wsl_skip: None,
        }
        .build(probe!(live::systemd_units)),
        Spec {
            id: "os.persistence.rc_local",
            title: "rc.local",
            severity: Severity::Low,
            description: "/etc/rc.local runs as root at boot when it is executable; it is rarely needed on modern Ubuntu.",
            requires_admin: false,
            interval_mins: 60,
            wsl_skip: None,
        }
        .build(probe!(live::rc_local)),
        Spec {
            id: "os.persistence.startup_folders",
            title: "Desktop autostart entries",
            severity: Severity::Info,
            description: "Per-user ~/.config/autostart entries run at graphical sign-in.",
            requires_admin: false,
            interval_mins: 60,
            wsl_skip: None,
        }
        .build(probe!(live::autostart)),
    ]
}

fn suspicious(command: &str) -> bool {
    SUSPICIOUS_DIRS.iter().any(|d| command.contains(d))
}

/// Lists entries as an Info pass, or a Low warn when any looks suspicious.
/// `key_listed` (`{n}`) and `key_flagged` (`{flagged}`, `{n}`) translate the two summaries.
fn listing(meta: &CheckMeta, what: &str, key_listed: &str, key_flagged: &str, entries: &[String], unreadable: &[String]) -> Finding {
    let flagged: Vec<String> = entries.iter().filter(|e| suspicious(e)).cloned().collect();
    let n = entries.len().to_string();
    let mut f = if flagged.is_empty() {
        meta.pass(format!("{} {what}", entries.len())).key(key_listed, &[("n", &n)])
    } else {
        with_severity(
            meta.warn(format!("{} of {} {what} run a program from a temporary directory", flagged.len(), entries.len()))
                .key(key_flagged, &[("flagged", &flagged.len().to_string()), ("n", &n)])
                .evidence("suspicious", join_capped(&flagged, 20))
                .remediation("Check where these entries came from and remove any you do not recognise."),
            Severity::Low,
        )
    };
    f = f.evidence("entries", join_capped(entries, 40));
    f.watched = entries.iter().map(|e| Watched::new(e, e)).collect();
    if !unreadable.is_empty() {
        f = f.evidence("unreadable", join_capped(unreadable, 20));
    }
    f
}

/// Job lines of a crontab, skipping comments, blanks and `VAR=value` lines.
pub fn parse_crontab(text: &str) -> Vec<String> {
    text.lines()
        .map(strip_comment)
        .filter(|l| !l.is_empty())
        .filter(|l| {
            let first = l.split_whitespace().next().unwrap_or_default();
            !(first.contains('=') && first.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_'))
        })
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}

pub fn evaluate_cron(meta: &CheckMeta, entries: &[String], unreadable: &[String]) -> Finding {
    listing(
        meta,
        "cron job(s)",
        "sum.os.persistence.scheduled_tasks.listed",
        "sum.os.persistence.scheduled_tasks.flagged",
        entries,
        unreadable,
    )
}

/// A file or symlink directly in /etc/systemd/system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitEntry {
    pub name: String,
    /// Symlink target, `None` for a regular file.
    pub target: Option<String>,
}

fn is_unit(name: &str) -> bool {
    UNIT_SUFFIXES.iter().any(|s| name.ends_with(s))
}

fn is_vendor(target: Option<&str>) -> bool {
    target.is_some_and(|t| VENDOR_PREFIXES.iter().any(|p| t.starts_with(p)))
}

/// snapd generates its mount and service units in /etc/systemd/system.
fn is_snapd(name: &str) -> bool {
    name.starts_with("snap-") || name.starts_with("snap.")
}

/// Whether `wanted` (an instance such as `foo@bar.service`) enables `unit` (possibly the template `foo@.service`).
fn enables(unit: &str, wanted: &str) -> bool {
    match unit.split_once("@.") {
        Some((prefix, suffix)) => wanted.starts_with(&format!("{prefix}@")) && wanted.ends_with(&format!(".{suffix}")),
        None => unit == wanted,
    }
}

/// Enabled units in /etc/systemd/system that are neither packaged nor snapd's.
/// `wants` are the entries of the `*.wants` / `*.requires` directories.
pub fn admin_units(top: &[UnitEntry], wants: &[UnitEntry]) -> Vec<String> {
    let mut out: Vec<String> = top
        .iter()
        .filter(|u| is_unit(&u.name) && !is_vendor(u.target.as_deref()) && !is_snapd(&u.name))
        .filter(|u| wants.iter().any(|w| enables(&u.name, &w.name)))
        .map(|u| u.name.clone())
        .collect();
    // Wants links straight to a unit file outside the systemd directories.
    for w in wants {
        if let Some(t) = &w.target
            && !is_vendor(Some(t))
            && !t.starts_with("/etc/systemd/system/")
            && !out.contains(&w.name)
        {
            out.push(w.name.clone());
        }
    }
    out
}

/// `ExecStart=` commands of a unit file.
pub fn exec_starts(unit_text: &str) -> Vec<String> {
    unit_text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("ExecStart="))
        .map(|c| c.trim().trim_start_matches(['-', '@', '+', '!', ':']).to_string())
        .filter(|c| !c.is_empty())
        .collect()
}

pub fn evaluate_units(meta: &CheckMeta, units: &[String]) -> Finding {
    listing(
        meta,
        "enabled admin-installed systemd unit(s)",
        "sum.os.persistence.systemd_units.listed",
        "sum.os.persistence.systemd_units.flagged",
        units,
        &[],
    )
}

/// Commands in rc.local other than the shebang and `exit 0`.
pub fn rc_local_commands(text: &str) -> Vec<String> {
    text.lines().map(strip_comment).filter(|l| !l.is_empty() && *l != "exit 0").map(String::from).collect()
}

pub fn evaluate_rc_local(meta: &CheckMeta, text: Option<&str>, executable: bool) -> Finding {
    let Some(text) = text else {
        return meta.pass("/etc/rc.local does not exist").key("sum.os.persistence.rc_local.none", &[]);
    };
    let commands = rc_local_commands(text);
    if commands.is_empty() || !executable {
        let (summary, key) = if executable {
            ("/etc/rc.local has no commands", "sum.os.persistence.rc_local.empty")
        } else {
            ("/etc/rc.local exists but is not executable, so it does not run", "sum.os.persistence.rc_local.not_executable")
        };
        return meta.pass(summary).key(key, &[]).evidence("commands", commands.len());
    }
    let f = meta
        .warn(format!("/etc/rc.local runs {} as root at boot", khandaq_core::count(commands.len(), "command", "commands")))
        .key("sum.os.persistence.rc_local.commands", &[("n", &commands.len().to_string())])
        .evidence("commands", join_capped(&commands, 20))
        .remediation("Move anything still needed into a systemd unit and delete /etc/rc.local, or confirm every line is expected.");
    if commands.iter().any(|c| suspicious(c)) { f.evidence("suspicious", "runs a program from a temporary directory") } else { f }
}

/// Exec line of an autostart `.desktop` entry, or `None` when it is disabled.
pub fn desktop_exec(text: &str) -> Option<String> {
    let mut exec = None;
    for line in text.lines().map(str::trim) {
        let Some((k, v)) = line.split_once('=') else { continue };
        match (k.trim(), v.trim()) {
            ("Hidden", "true") | ("X-GNOME-Autostart-enabled", "false") => return None,
            ("Exec", cmd) if exec.is_none() => exec = Some(cmd.to_string()),
            _ => {}
        }
    }
    exec
}

pub fn evaluate_autostart(meta: &CheckMeta, entries: &[String], unreadable: &[String], system_wide: usize) -> Finding {
    listing(
        meta,
        "per-user autostart entr(ies)",
        "sum.os.persistence.startup_folders.listed",
        "sum.os.persistence.startup_folders.flagged",
        entries,
        unreadable,
    )
    .evidence("system_wide_entries", system_wide)
}

#[cfg(target_os = "linux")]
mod live {
    use std::path::Path;

    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::{UnitEntry, admin_units, desktop_exec, exec_starts, parse_crontab};
    use crate::linux::sys;

    const PERIODIC: &[&str] = &["/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"];

    pub fn cron(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        fn add_file(path: &Path, entries: &mut Vec<String>, unreadable: &mut Vec<String>) {
            match sys::read(path) {
                Some(text) => entries.extend(parse_crontab(&text).into_iter().map(|e| format!("{}: {e}", path.display()))),
                None => unreadable.push(path.display().to_string()),
            }
        }
        let mut entries = Vec::new();
        let mut unreadable = Vec::new();
        add_file(Path::new("/etc/crontab"), &mut entries, &mut unreadable);
        // cron skips cron.d files whose names contain a dot (dpkg leftovers).
        for name in sys::list_dir("/etc/cron.d").into_iter().filter(|n| !n.contains('.')) {
            add_file(&Path::new("/etc/cron.d").join(name), &mut entries, &mut unreadable);
        }
        let spool = Path::new("/var/spool/cron/crontabs");
        if std::fs::read_dir(spool).is_err() && spool.exists() {
            unreadable.push(format!("{} (user crontabs; needs root)", spool.display()));
        }
        for user in sys::list_dir(spool) {
            add_file(&spool.join(user), &mut entries, &mut unreadable);
        }
        for dir in PERIODIC {
            entries.extend(sys::list_dir(dir).into_iter().filter(|n| !n.starts_with('.')).map(|n| format!("{dir}/{n}")));
        }
        Ok(vec![super::evaluate_cron(meta, &entries, &unreadable)])
    }

    fn entries(dir: &Path) -> Vec<UnitEntry> {
        sys::list_dir(dir)
            .into_iter()
            .filter_map(|name| {
                let path = dir.join(&name);
                let meta = std::fs::symlink_metadata(&path).ok()?;
                let target = if meta.file_type().is_symlink() {
                    Some(std::fs::read_link(&path).ok()?.display().to_string())
                } else if meta.is_file() {
                    None
                } else {
                    return None;
                };
                Some(UnitEntry { name, target })
            })
            .collect()
    }

    pub fn systemd_units(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let root = Path::new("/etc/systemd/system");
        let top = entries(root);
        let wants: Vec<UnitEntry> = sys::list_dir(root)
            .into_iter()
            .filter(|d| d.ends_with(".wants") || d.ends_with(".requires"))
            .flat_map(|d| entries(&root.join(d)))
            .collect();
        let units: Vec<String> = admin_units(&top, &wants)
            .into_iter()
            .map(|name| {
                let exec = sys::read(root.join(&name)).map(|t| exec_starts(&t).join(" | ")).unwrap_or_default();
                if exec.is_empty() { name } else { format!("{name} -> {exec}") }
            })
            .collect();
        Ok(vec![super::evaluate_units(meta, &units)])
    }

    pub fn rc_local(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let path = Path::new("/etc/rc.local");
        Ok(vec![super::evaluate_rc_local(meta, sys::read(path).as_deref(), sys::is_executable(path))])
    }

    pub fn autostart(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let homes = sys::list_dir("/home")
            .into_iter()
            .map(|u| (u.clone(), Path::new("/home").join(u)))
            .chain([("root".to_string(), Path::new("/root").to_path_buf())]);
        let mut entries = Vec::new();
        let mut unreadable = Vec::new();
        for (user, home) in homes {
            let dir = home.join(".config/autostart");
            match std::fs::read_dir(&dir) {
                Ok(_) => {}
                // A home we cannot enter (0750 since Ubuntu 21.04) is unknown, not empty.
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    unreadable.push(user);
                    continue;
                }
                Err(_) => continue,
            }
            for name in sys::list_dir(&dir).into_iter().filter(|n| n.ends_with(".desktop")) {
                if let Some(exec) = sys::read(dir.join(&name)).and_then(|t| desktop_exec(&t)) {
                    entries.push(format!("{user}: {name} -> {exec}"));
                }
            }
        }
        let system_wide = sys::list_dir("/etc/xdg/autostart").iter().filter(|n| n.ends_with(".desktop")).count();
        Ok(vec![super::evaluate_autostart(meta, &entries, &unreadable, system_wide)])
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;
    use crate::linux::tests::meta;

    #[test]
    fn crontab_parsing() {
        let text = "# /etc/crontab\nSHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/bin\n\n\
            17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n\
            @reboot root /tmp/.x/payload # added\n";
        let jobs = parse_crontab(text);
        assert_eq!(jobs, vec!["17 * * * * root cd / && run-parts --report /etc/cron.hourly", "@reboot root /tmp/.x/payload"]);
        let m = meta(Severity::Info);
        let f = evaluate_cron(&m, &jobs, &["/var/spool/cron/crontabs (user crontabs; needs root)".into()]);
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Low));
        assert!(f.evidence.contains_key("unreadable"));
        assert_eq!(evaluate_cron(&m, &jobs[..1], &[]).status, Status::Pass);
    }

    #[test]
    fn systemd_selection() {
        let e = |name: &str, target: Option<&str>| UnitEntry { name: name.into(), target: target.map(String::from) };
        let top = vec![
            e("myapp.service", None),
            e("disabled-app.service", None),
            e("display-manager.service", Some("/lib/systemd/system/gdm3.service")),
            e("snap-core22-1663.mount", None),
            e("snap.lxd.daemon.service", None),
            e("worker@.service", None),
            e("sshd.service", Some("/usr/lib/systemd/system/ssh.service")),
            e("ctrl-alt-del.target", Some("/dev/null")),
        ];
        let wants = vec![
            e("myapp.service", Some("/etc/systemd/system/myapp.service")),
            e("snap.lxd.daemon.service", Some("/etc/systemd/system/snap.lxd.daemon.service")),
            e("worker@1.service", Some("/etc/systemd/system/worker@.service")),
            e("ssh.service", Some("/usr/lib/systemd/system/ssh.service")),
            e("agent.service", Some("/opt/agent/agent.service")),
        ];
        assert_eq!(admin_units(&top, &wants), vec!["myapp.service", "worker@.service", "agent.service"]);
        let unit = "[Service]\nExecStartPre=/bin/true\nExecStart=-/usr/local/bin/myapp --serve\n";
        assert_eq!(exec_starts(unit), vec!["/usr/local/bin/myapp --serve"]);
        let m = meta(Severity::Info);
        assert_eq!(evaluate_units(&m, &["a.service -> /usr/bin/a".into()]).status, Status::Pass);
        assert_eq!(evaluate_units(&m, &["b.service -> /dev/shm/b".into()]).status, Status::Warn);
    }

    #[test]
    fn rc_local_decisions() {
        let m = meta(Severity::Low);
        assert_eq!(evaluate_rc_local(&m, None, false).status, Status::Pass);
        let stock = "#!/bin/sh -e\n# rc.local\nexit 0\n";
        assert_eq!(evaluate_rc_local(&m, Some(stock), true).status, Status::Pass);
        let custom = "#!/bin/sh\n/usr/local/bin/firewall.sh\nexit 0\n";
        assert_eq!(evaluate_rc_local(&m, Some(custom), false).status, Status::Pass);
        let f = evaluate_rc_local(&m, Some(custom), true);
        assert_eq!(f.status, Status::Warn);
        assert_eq!(f.evidence["commands"], "/usr/local/bin/firewall.sh");
    }

    #[test]
    fn autostart_entries() {
        let entry = "[Desktop Entry]\nType=Application\nName=Sync\nExec=/home/alice/bin/sync --daemon\n";
        assert_eq!(desktop_exec(entry).as_deref(), Some("/home/alice/bin/sync --daemon"));
        assert_eq!(desktop_exec(&format!("{entry}Hidden=true\n")), None);
        assert_eq!(desktop_exec(&format!("{entry}X-GNOME-Autostart-enabled=false\n")), None);
        let m = meta(Severity::Info);
        let f = evaluate_autostart(&m, &["alice: sync.desktop -> /home/alice/bin/sync".into()], &[], 25);
        assert_eq!(f.status, Status::Pass);
        assert_eq!(f.evidence["system_wide_entries"], "25");
    }
}
