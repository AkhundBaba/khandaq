//! Ubuntu / Linux OS checks.
//!
//! Same layout as the Windows modules: pure `parse_*` / `evaluate_*` functions
//! over fixture text (unit-tested on every platform) and a thin
//! `#[cfg(target_os = "linux")] mod live` per module that reads files and runs
//! read-only commands. Nothing here changes system state or refreshes package
//! lists. Check values follow DISA STIG and the Canonical Ubuntu Security
//! Guide, not the (CC BY-NC-SA) CIS benchmark text.

// The pure helpers are only called from the live probes and tests on Linux.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};

mod accounts;
mod apparmor;
mod audit;
pub(crate) mod autostart;
mod backup;
pub(crate) mod encryption;
mod hardening;
mod identity;
pub(crate) mod persistence;
mod pro;
mod ssh;
#[cfg(target_os = "linux")]
pub(crate) mod sys;
mod sysctl;
mod updates;

#[cfg(feature = "fuzzing")]
pub mod fuzzing {
    pub use super::accounts::{parse_group, parse_passwd, parse_sudoers};
    pub use super::autostart::{parse_authorized_keys, parse_pam};
    pub use super::identity::{parse_faillock, parse_login_defs};
    pub use super::ssh::{parse_sshd_config, parse_sshd_t};
}

/// All Linux checks, in report order.
pub fn checks() -> Vec<Box<dyn Check>> {
    let mut checks = Vec::new();
    checks.extend(pro::checks());
    checks.extend(updates::checks());
    checks.extend(apparmor::checks());
    checks.extend(ssh::checks());
    checks.extend(accounts::checks());
    checks.extend(identity::checks());
    checks.extend(encryption::checks());
    checks.extend(sysctl::checks());
    checks.extend(hardening::checks());
    checks.extend(audit::checks());
    checks.extend(persistence::checks());
    checks.extend(autostart::checks());
    checks.extend(backup::checks());
    checks
}

/// Gathers live state and turns it into findings. Only called on Linux.
pub(crate) type Probe = fn(&CheckMeta, &CheckContext) -> Result<Vec<Finding>, CheckError>;

/// Function-backed check for Linux, the counterpart of `util::OsCheck`.
struct LinuxCheck {
    meta: CheckMeta,
    probe: Probe,
    /// Reason the check is meaningless under WSL, if it is.
    wsl_skip: Option<&'static str>,
}

impl Check for LinuxCheck {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if ctx.platform.wsl
            && let Some(reason) = self.wsl_skip
        {
            // The reason is fixed per check, so each check has its own sentence.
            return Ok(vec![
                self.meta.not_applicable(format!("Not meaningful under WSL: {reason}")).key(format!("sum.wsl_skip.{}", self.meta.id), &[]),
            ]);
        }
        (self.probe)(&self.meta, ctx)
    }
}

/// Builder for a [`LinuxCheck`]; keeps the check tables compact.
pub(crate) struct Spec {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub description: &'static str,
    pub requires_admin: bool,
    pub interval_mins: u64,
    pub wsl_skip: Option<&'static str>,
}

impl Spec {
    pub fn build(self, probe: Probe) -> Box<dyn Check> {
        Box::new(LinuxCheck {
            meta: CheckMeta {
                id: self.id,
                title: self.title,
                domain: Domain::Os,
                targets: Targets::LINUX,
                severity: self.severity,
                description: self.description,
                requires_admin: self.requires_admin,
                interval: Duration::from_secs(self.interval_mins * 60),
            },
            probe,
            wsl_skip: self.wsl_skip,
        })
    }
}

/// Picks the live probe on Linux and a stub elsewhere, so probe functions can
/// live behind `#[cfg(target_os = "linux")]`.
macro_rules! probe {
    ($f:path) => {{
        #[cfg(target_os = "linux")]
        let p: $crate::linux::Probe = $f;
        #[cfg(not(target_os = "linux"))]
        let p: $crate::linux::Probe = $crate::linux::unsupported;
        p
    }};
}
pub(crate) use probe;

#[cfg(not(target_os = "linux"))]
pub(crate) fn unsupported(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
    Ok(vec![meta.not_applicable("Linux-only check").key("sum.common.linux_only", &[])])
}

/// Caps a list for evidence so one noisy host cannot bloat the report.
pub(crate) fn join_capped(items: &[String], max: usize) -> String {
    if items.is_empty() {
        return "(none)".to_string();
    }
    let mut text = items.iter().take(max).cloned().collect::<Vec<_>>().join("; ");
    if items.len() > max {
        text.push_str(&format!("; ... and {} more", items.len() - max));
    }
    text
}

/// Strips a trailing `# comment` and surrounding whitespace.
pub(crate) fn strip_comment(line: &str) -> &str {
    line.split_once('#').map_or(line, |(before, _)| before).trim()
}

/// Shell-style wildcard match supporting `*` and `?` (enough for
/// `sshd_config.d/*.conf`-style includes).
pub(crate) fn wildcard_match(pattern: &str, name: &str) -> bool {
    fn go(p: &[char], n: &[char]) -> bool {
        match (p.first(), n.first()) {
            (None, None) => true,
            (Some('*'), _) => go(&p[1..], n) || (!n.is_empty() && go(p, &n[1..])),
            (Some('?'), Some(_)) => go(&p[1..], &n[1..]),
            (Some(a), Some(b)) if a == b => go(&p[1..], &n[1..]),
            _ => false,
        }
    }
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    go(&p, &n)
}

#[cfg(test)]
mod tests {
    use khandaq_core::{Edition, OsFamily, PlatformInfo};

    use super::*;

    pub(crate) fn meta(severity: Severity) -> CheckMeta {
        CheckMeta {
            id: "os.test",
            title: "test",
            domain: Domain::Os,
            targets: Targets::LINUX,
            severity,
            description: "",
            requires_admin: false,
            interval: Duration::from_secs(60),
        }
    }

    #[test]
    fn wsl_skip_short_circuits() {
        fn boom(_: &CheckMeta, _: &CheckContext) -> Result<Vec<Finding>, CheckError> {
            Err(CheckError::Other("should not run".into()))
        }
        let check = Spec {
            id: "os.test",
            title: "t",
            severity: Severity::Low,
            description: "",
            requires_admin: false,
            interval_mins: 1,
            wsl_skip: Some("no real disk"),
        }
        .build(boom);
        let ctx = CheckContext {
            is_elevated: false,
            platform: PlatformInfo {
                family: OsFamily::Linux,
                edition: Edition::Workstation,
                name: String::new(),
                version: "24.04".into(),
                build: None,
                distro: Some("ubuntu".into()),
                wsl: true,
            },
        };
        let findings = check.run(&ctx).unwrap();
        assert_eq!(findings[0].status, khandaq_core::Status::NotApplicable);
    }

    #[test]
    fn helpers() {
        assert!(wildcard_match("*.conf", "50-cloud-init.conf"));
        assert!(!wildcard_match("*.conf", "50-cloud-init.conf.bak"));
        assert!(wildcard_match("a?c", "abc"));
        assert_eq!(strip_comment("  PermitRootLogin no # yes  "), "PermitRootLogin no");
        let items: Vec<String> = (0..5).map(|i| i.to_string()).collect();
        assert_eq!(join_capped(&items, 3), "0; 1; 2; ... and 2 more");
        assert_eq!(join_capped(&[], 3), "(none)");
    }
}
