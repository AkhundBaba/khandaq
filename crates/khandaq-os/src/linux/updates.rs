//! Pending apt updates, unattended-upgrades and the reboot-required marker.
//!
//! Everything reads the existing apt cache; nothing runs `apt update`, so the
//! pending count is only as fresh as the last package-list refresh, which is
//! reported alongside it.

use std::collections::HashMap;

use khandaq_core::{Check, CheckMeta, Finding, Severity, Status};

use super::{Spec, join_capped, probe};
use crate::util::with_severity;

/// Package lists older than this make the pending count unreliable.
pub const STALE_LISTS_DAYS: i64 = 7;

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.update.reboot_pending",
            title: "Pending reboot",
            severity: Severity::Medium,
            description: "Updates that need a restart (kernel, libc, ...) are not protecting the machine until it reboots.",
            requires_admin: false,
            interval_mins: 60,
            wsl_skip: None,
        }
        .build(probe!(live::reboot_pending)),
        Spec {
            id: "os.update.pending_security",
            title: "Pending security updates",
            severity: Severity::High,
            description: "Security updates already known to apt but not installed.",
            requires_admin: false,
            interval_mins: 60,
            wsl_skip: None,
        }
        .build(probe!(live::pending_security)),
        Spec {
            id: "os.update.auto_updates",
            title: "Automatic security updates",
            severity: Severity::Medium,
            description: "unattended-upgrades installs security updates daily without user action.",
            requires_admin: false,
            interval_mins: 6 * 60,
            wsl_skip: None,
        }
        .build(probe!(live::auto_updates)),
    ]
}

pub fn evaluate_reboot(meta: &CheckMeta, required: bool, packages: &[String]) -> Finding {
    if !required {
        return meta.pass("No reboot is pending").key("sum.os.update.reboot_pending.no", &[]);
    }
    meta.warn("A reboot is pending, so some installed updates are not active yet")
        .key("sum.os.update.reboot_pending.yes", &[])
        .evidence("marker", "/var/run/reboot-required")
        .evidence("packages", join_capped(packages, 20))
        .remediation("Save your work and restart the machine (`sudo reboot`).")
}

/// Packages from `apt list --upgradable`, split into (all, security).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Upgradable {
    pub all: Vec<String>,
    pub security: Vec<String>,
}

/// Parses `apt list --upgradable`, e.g.
/// `openssl/noble-updates,noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: ...]`.
/// A package counts as a security update when any of its suites is a
/// `-security` pocket (including ESM's `-infra-security` / `-apps-security`).
pub fn parse_apt_upgradable(text: &str) -> Upgradable {
    let mut out = Upgradable::default();
    for line in text.lines() {
        let Some((name, rest)) = line.split_once('/') else { continue };
        if name.contains(' ') || !rest.contains("upgradable from") {
            continue;
        }
        let suites = rest.split_whitespace().next().unwrap_or_default();
        out.all.push(name.to_string());
        if suites.split(',').any(|s| s.ends_with("-security")) {
            out.security.push(name.to_string());
        }
    }
    out
}

/// Parses `/usr/lib/update-notifier/apt-check` output ("updates;security").
pub fn parse_apt_check(text: &str) -> Option<(u32, u32)> {
    let (all, security) = text.trim().split_once(';')?;
    Some((all.trim().parse().ok()?, security.trim().parse().ok()?))
}

pub fn evaluate_pending(
    meta: &CheckMeta,
    total: usize,
    security: &[String],
    security_count: usize,
    lists_age_days: Option<i64>,
) -> Finding {
    let with_age = |f: Finding| match lists_age_days {
        Some(age) => f.evidence("package_lists_age_days", age),
        None => f,
    };
    if security_count > 0 {
        let mut f = meta
            .fail(format!(
                "{} {} waiting to be installed",
                khandaq_core::count(security_count, "security update", "security updates"),
                khandaq_core::plural(security_count, "is", "are")
            ))
            .key("sum.os.update.pending_security.waiting", &[("n", &security_count.to_string())])
            .evidence("pending_total", total)
            .remediation("Install them with `sudo apt update && sudo apt upgrade`, then reboot if asked.");
        if !security.is_empty() {
            f = f.evidence("security_packages", join_capped(security, 25));
        }
        return with_age(f);
    }
    if let Some(age) = lists_age_days.filter(|a| *a > STALE_LISTS_DAYS) {
        return with_age(with_severity(
            meta.warn(format!("No security updates pending, but package lists are {age} days old"))
                .key("sum.os.update.pending_security.stale_lists", &[("days", &age.to_string())])
                .evidence("pending_total", total)
                .remediation("Refresh package lists (`sudo apt update`) or enable the apt-daily timers so the count is current."),
            Severity::Low,
        ));
    }
    with_age(meta.pass("No security updates are pending").key("sum.os.update.pending_security.none", &[]).evidence("pending_total", total))
}

/// Parses `apt-config dump` lines such as `APT::Periodic::Unattended-Upgrade "1";`.
pub fn parse_apt_config(text: &str) -> HashMap<String, String> {
    text.lines()
        .filter_map(|line| {
            let (key, value) = line.trim().split_once(' ')?;
            let value = value.trim().trim_end_matches(';').trim_matches('"');
            Some((key.to_string(), value.to_string()))
        })
        .collect()
}

/// `APT::Periodic::*` values are day intervals; "0" (or absent) means off.
fn periodic_on(config: &HashMap<String, String>, key: &str) -> bool {
    config.get(key).is_some_and(|v| !matches!(v.to_ascii_lowercase().as_str(), "" | "0" | "false" | "no" | "never"))
}

pub fn evaluate_auto_updates(meta: &CheckMeta, installed: Option<bool>, config: &HashMap<String, String>) -> Finding {
    let upgrade = periodic_on(config, "APT::Periodic::Unattended-Upgrade");
    let lists = periodic_on(config, "APT::Periodic::Update-Package-Lists");
    let base = |status: Status, summary: &str, key: &str| {
        meta.finding(status, summary)
            .key(key, &[])
            .evidence("unattended_upgrade", config.get("APT::Periodic::Unattended-Upgrade").map_or("(unset)", String::as_str))
            .evidence("update_package_lists", config.get("APT::Periodic::Update-Package-Lists").map_or("(unset)", String::as_str))
    };
    match installed {
        Some(false) => {
            return meta.fail("unattended-upgrades is not installed").key("sum.os.update.auto_updates.missing", &[]).remediation(
                "Install and enable it: `sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades`.",
            );
        }
        None => return meta.error("Could not query dpkg for unattended-upgrades").key("sum.os.update.auto_updates.unknown", &[]),
        Some(true) => {}
    }
    match (upgrade, lists) {
        (true, true) => base(Status::Pass, "unattended-upgrades is installed and enabled", "sum.os.update.auto_updates.on"),
        (true, false) => with_severity(
            base(
                Status::Warn,
                "unattended-upgrades is enabled but package lists are never refreshed automatically",
                "sum.os.update.auto_updates.no_lists",
            )
            .remediation("Set APT::Periodic::Update-Package-Lists \"1\"; in /etc/apt/apt.conf.d/20auto-upgrades."),
            Severity::Low,
        ),
        _ => base(Status::Fail, "unattended-upgrades is installed but disabled", "sum.os.update.auto_updates.off")
            .remediation("Run `sudo dpkg-reconfigure -plow unattended-upgrades` and answer Yes."),
    }
}

#[cfg(target_os = "linux")]
mod live {
    use std::path::Path;
    use std::time::Duration;

    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::{parse_apt_check, parse_apt_config, parse_apt_upgradable};
    use crate::linux::sys;

    pub fn reboot_pending(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let required = Path::new("/var/run/reboot-required").exists();
        let packages: Vec<String> = sys::read("/var/run/reboot-required.pkgs")
            .map(|t| t.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect())
            .unwrap_or_default();
        Ok(vec![super::evaluate_reboot(meta, required, &packages)])
    }

    /// Age of the last successful package-list refresh.
    fn lists_age_days() -> Option<i64> {
        ["/var/lib/apt/periodic/update-success-stamp", "/var/cache/apt/pkgcache.bin", "/var/lib/apt/lists"]
            .into_iter()
            .find_map(sys::age_days)
    }

    pub fn pending_security(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let age = lists_age_days();
        // `apt list` reads the cache only and names the packages; apt-check is the fallback.
        if let Ok(out) = sys::run("apt", &["list", "--upgradable"], Duration::from_secs(60))
            && out.ok()
        {
            let up = parse_apt_upgradable(&out.stdout);
            return Ok(vec![super::evaluate_pending(meta, up.all.len(), &up.security, up.security.len(), age)]);
        }
        let out = sys::run("/usr/lib/update-notifier/apt-check", &[], Duration::from_secs(120));
        match out.ok().and_then(|o| parse_apt_check(&o.stderr)) {
            Some((all, security)) => Ok(vec![super::evaluate_pending(meta, all as usize, &[], security as usize, age)]),
            None => Ok(vec![
                meta.error("Neither `apt list --upgradable` nor apt-check produced a result")
                    .key("sum.os.update.pending_security.unknown", &[]),
            ]),
        }
    }

    pub fn auto_updates(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let installed = sys::package_installed("unattended-upgrades");
        let dump = sys::run("apt-config", &["dump"], Duration::from_secs(15)).map(|o| o.stdout).unwrap_or_default();
        Ok(vec![super::evaluate_auto_updates(meta, installed, &parse_apt_config(&dump))])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::tests::meta;

    const APT_LIST: &str = "Listing...\n\
        openssl/noble-updates,noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]\n\
        libssl3t64/noble-updates,noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]\n\
        snapd/noble-updates 2.66.1+24.04 amd64 [upgradable from: 2.63+24.04]\n\
        python3-jinja2/noble-apps-security 3.1.2-1ubuntu1.1+esm1 all [upgradable from: 3.1.2-1ubuntu1]\n";

    #[test]
    fn apt_parsing() {
        let up = parse_apt_upgradable(APT_LIST);
        assert_eq!(up.all.len(), 4);
        assert_eq!(up.security, vec!["openssl", "libssl3t64", "python3-jinja2"]);
        assert_eq!(parse_apt_upgradable("Listing... Done\n"), Upgradable::default());
        assert_eq!(parse_apt_check("12;5"), Some((12, 5)));
        assert_eq!(parse_apt_check("garbage"), None);
    }

    #[test]
    fn pending_decisions() {
        let m = meta(Severity::High);
        let up = parse_apt_upgradable(APT_LIST);
        let f = evaluate_pending(&m, up.all.len(), &up.security, up.security.len(), Some(1));
        assert_eq!((f.status, f.severity), (Status::Fail, Severity::High));
        assert_eq!(f.evidence["package_lists_age_days"], "1");
        assert_eq!(evaluate_pending(&m, 1, &[], 0, Some(2)).status, Status::Pass);
        let f = evaluate_pending(&m, 0, &[], 0, Some(30));
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Low));
        assert_eq!(evaluate_pending(&m, 12, &[], 5, None).status, Status::Fail);
    }

    #[test]
    fn auto_update_decisions() {
        let m = meta(Severity::Medium);
        let dump = "APT::Periodic \"\";\nAPT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n";
        let on = parse_apt_config(dump);
        assert_eq!(on["APT::Periodic::Unattended-Upgrade"], "1");
        assert_eq!(evaluate_auto_updates(&m, Some(true), &on).status, Status::Pass);
        assert_eq!(evaluate_auto_updates(&m, Some(false), &on).status, Status::Fail);
        let off = parse_apt_config("APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"0\";\n");
        assert_eq!(evaluate_auto_updates(&m, Some(true), &off).status, Status::Fail);
        let no_lists = parse_apt_config("APT::Periodic::Unattended-Upgrade \"always\";\n");
        assert_eq!(evaluate_auto_updates(&m, Some(true), &no_lists).status, Status::Warn);
        assert_eq!(evaluate_auto_updates(&m, None, &on).status, Status::Error);
    }

    #[test]
    fn reboot_decisions() {
        let m = meta(Severity::Medium);
        assert_eq!(evaluate_reboot(&m, false, &[]).status, Status::Pass);
        let f = evaluate_reboot(&m, true, &["linux-image-6.8.0-48-generic".into()]);
        assert_eq!(f.status, Status::Warn);
        assert!(f.evidence["packages"].contains("linux-image"));
    }
}
