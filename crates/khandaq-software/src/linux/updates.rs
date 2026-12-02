//! `sw.updates` (informational): apt packages with an upgrade available,
//! from a dry run against the package lists already on disk. Never runs
//! `apt update`; the os crate owns the pending-security-updates verdict.

use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};

/// Lists older than this make the count unreliable.
const STALE_LISTS_HOURS: u64 = 7 * 24;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Pending {
    /// Installed packages that would be upgraded.
    pub upgrades: Vec<String>,
    /// Of those, ones whose new version comes from a `-security` pocket.
    pub security: usize,
    /// New packages the upgrade would pull in (e.g. a new kernel).
    pub new_packages: usize,
}

/// Parses `apt-get -s dist-upgrade` output (`LC_ALL=C`): `Inst name [old] (new …)`
/// lines are upgrades, `Inst` lines without `[old]` are new packages.
pub fn parse_simulation(output: &str) -> Pending {
    let mut out = Pending::default();
    for line in output.lines() {
        let Some(rest) = line.strip_prefix("Inst ") else {
            continue;
        };
        let mut words = rest.split_whitespace();
        let Some(name) = words.next() else { continue };
        if words.next().is_some_and(|w| w.starts_with('[')) {
            out.upgrades.push(name.to_string());
            if rest.contains("-security") {
                out.security += 1;
            }
        } else {
            out.new_packages += 1;
        }
    }
    out
}

pub struct AptUpdates {
    meta: CheckMeta,
}

impl AptUpdates {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "sw.updates",
                title: "Available package updates (apt)",
                domain: Domain::Software,
                targets: Targets::LINUX,
                severity: Severity::Info,
                description: "Counts apt packages with an upgrade available in the current package lists (no apt update is run).",
                requires_admin: false,
                interval: Duration::from_secs(6 * 60 * 60),
            },
        }
    }

    fn finding(&self, pending: &Pending, lists_age_hours: Option<u64>) -> Finding {
        let mut f = if pending.upgrades.is_empty() {
            self.meta.pass("apt reports no package upgrades available").key("sum.sw.updates.none", &[])
        } else {
            let mut f = self
                .meta
                .warn(format!("{} package(s) can be upgraded ({} from the security pocket)", pending.upgrades.len(), pending.security))
                .key("sum.sw.updates.available", &[("n", &pending.upgrades.len().to_string()), ("security", &pending.security.to_string())])
                .remediation("Run: sudo apt update && sudo apt upgrade");
            f.severity = Severity::Info;
            f
        };
        f = f
            .evidence("count", pending.upgrades.len())
            .evidence("security", pending.security)
            .evidence("new_packages", pending.new_packages);
        if !pending.upgrades.is_empty() {
            let shown: Vec<&str> = pending.upgrades.iter().take(20).map(String::as_str).collect();
            f = f.evidence("packages", shown.join(" "));
        }
        if let Some(age) = lists_age_hours {
            f = f.evidence("lists_age_hours", age);
            if age > STALE_LISTS_HOURS {
                f = f.evidence("note", "package lists are over a week old, so the count is likely too low");
            }
        }
        f
    }
}

/// Hours since the newest `*Release` file in the apt lists was written.
#[cfg(target_os = "linux")]
fn lists_age_hours() -> Option<u64> {
    let newest = std::fs::read_dir("/var/lib/apt/lists")
        .ok()?
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with("Release"))
        .filter_map(|e| e.metadata().and_then(|m| m.modified()).ok())
        .max()?;
    Some(newest.elapsed().ok()?.as_secs() / 3600)
}

#[cfg(not(target_os = "linux"))]
fn lists_age_hours() -> Option<u64> {
    None
}

/// `apt-get -s dist-upgrade` by absolute path: a root-owned `apt-get` from
/// the system folders, never one found through `$PATH`. `None` when there is
/// no such binary.
fn simulate_command() -> Option<std::process::Command> {
    let mut command = std::process::Command::new(apt_get()?);
    command.args(["-s", "-q", "dist-upgrade"]).env("LC_ALL", "C").env("DEBIAN_FRONTEND", "noninteractive");
    Some(command)
}

fn apt_get() -> Option<std::path::PathBuf> {
    #[cfg(unix)]
    return khandaq_core::safe::unix::system_binary("apt-get");
    #[cfg(not(unix))]
    None
}

impl Check for AptUpdates {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if !cfg!(target_os = "linux") {
            return Ok(vec![self.meta.not_applicable("Linux-only check").key("sum.common.linux_only", &[])]);
        }
        let Some(mut command) = simulate_command() else {
            return Ok(vec![
                self.meta.not_applicable("apt-get is not installed in the system folders").key("sum.sw.updates.no_apt_system", &[]),
            ]);
        };
        // Under the runner's 30 s per-check limit.
        match crate::process::output(&mut command, Duration::from_secs(25)) {
            Ok(Some(text)) => Ok(vec![self.finding(&parse_simulation(&text), lists_age_hours())]),
            Ok(None) => Ok(vec![self.meta.not_applicable("apt-get is not installed").key("sum.sw.updates.no_apt", &[])]),
            Err(e) => Ok(vec![
                self.meta.error("Could not simulate an apt upgrade").key("sum.sw.updates.simulate_failed", &[]).evidence("error", e),
            ]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    /// Re-review: `apt-get` ran by bare name, so `$PATH` chose the binary.
    #[test]
    fn apt_get_runs_by_absolute_root_owned_path() {
        if let Some(command) = simulate_command() {
            let program = std::path::Path::new(command.get_program());
            assert!(program.is_absolute(), "{}", program.display());
            assert!(program.starts_with("/usr") || program.starts_with("/bin") || program.starts_with("/sbin"));
        } else {
            assert!(!cfg!(target_os = "linux") || !std::path::Path::new("/usr/bin/apt-get").exists());
        }
    }

    const SIM: &str = "\
NOTE: This is only a simulation!
      apt-get needs root privileges for real execution.
Reading package lists...
Building dependency tree...
Calculating upgrade...
The following NEW packages will be installed:
  linux-image-6.8.0-88-generic
The following packages will be upgraded:
  libc6 openssh-client vim
3 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.
Inst libc6 [2.39-0ubuntu8.3] (2.39-0ubuntu8.4 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst openssh-client [1:9.6p1-3ubuntu13.4] (1:9.6p1-3ubuntu13.5 Ubuntu:24.04/noble-updates [amd64])
Inst linux-image-6.8.0-88-generic (6.8.0-88.89 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst vim [2:9.1.0016-1ubuntu7.8] (2:9.1.0016-1ubuntu7.9 Ubuntu:24.04/noble-security [amd64])
Conf libc6 (2.39-0ubuntu8.4 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
";

    #[test]
    fn parses_dry_run() {
        let p = parse_simulation(SIM);
        assert_eq!(p.upgrades, ["libc6", "openssh-client", "vim"]);
        assert_eq!((p.security, p.new_packages), (2, 1));
        assert_eq!(parse_simulation("0 upgraded, 0 newly installed\n"), Pending::default());
    }

    #[test]
    fn finding_is_informational() {
        let check = AptUpdates::new();
        let f = check.finding(&parse_simulation(SIM), Some(500));
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Info));
        assert_eq!(f.evidence["count"], "3");
        assert!(f.evidence.contains_key("note"));
        let f = check.finding(&Pending::default(), Some(2));
        assert_eq!(f.status, Status::Pass);
    }
}
