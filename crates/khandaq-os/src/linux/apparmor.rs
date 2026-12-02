//! AppArmor: enabled in the kernel, and how many profiles enforce vs complain.

use khandaq_core::{Check, CheckMeta, Finding, Severity};

use super::{Spec, probe};

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.hardening.apparmor",
            title: "AppArmor",
            severity: Severity::Medium,
            description: "AppArmor confines services and applications to the files and capabilities their profiles allow.",
            requires_admin: false,
            interval_mins: 60,
            wsl_skip: Some("the WSL kernel does not enable AppArmor"),
        }
        .build(probe!(live::apparmor)),
    ]
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ProfileCounts {
    pub enforce: u32,
    pub complain: u32,
    /// `kill`, `unconfined` (23.10+ permissive profiles) and other modes.
    pub other: u32,
}

/// Parses `/sys/kernel/security/apparmor/profiles` (`name (mode)` per line).
pub fn parse_profiles(text: &str) -> ProfileCounts {
    let mut c = ProfileCounts::default();
    for line in text.lines() {
        let Some(mode) = line.trim().strip_suffix(')').and_then(|l| l.rsplit_once(" (")).map(|(_, m)| m) else {
            continue;
        };
        match mode {
            "enforce" => c.enforce += 1,
            "complain" => c.complain += 1,
            _ => c.other += 1,
        }
    }
    c
}

/// Parses the summary lines of `aa-status`, e.g. "51 profiles are in enforce mode.".
pub fn parse_aa_status(text: &str) -> Option<ProfileCounts> {
    let mut c = ProfileCounts::default();
    let mut seen = false;
    for line in text.lines() {
        let line = line.trim();
        let Some((n, rest)) = line.split_once(' ') else { continue };
        let Ok(n) = n.parse::<u32>() else { continue };
        if !rest.starts_with("profiles are in") {
            continue;
        }
        seen = true;
        if rest.contains("enforce mode") {
            c.enforce = n;
        } else if rest.contains("complain mode") {
            c.complain = n;
        } else {
            c.other += n;
        }
    }
    seen.then_some(c)
}

pub fn evaluate(meta: &CheckMeta, enabled: Option<bool>, counts: Option<ProfileCounts>) -> Finding {
    let with_counts = |f: Finding| match counts {
        Some(c) => f.evidence("enforce", c.enforce).evidence("complain", c.complain).evidence("other", c.other),
        None => f,
    };
    match enabled {
        None => {
            return meta
                .fail("AppArmor is not available in this kernel")
                .key("sum.os.hardening.apparmor.unavailable", &[])
                .remediation("Boot a kernel with AppArmor (Ubuntu's default) and install the apparmor package.");
        }
        Some(false) => {
            return meta
                .fail("AppArmor is disabled")
                .key("sum.os.hardening.apparmor.disabled", &[])
                .remediation("Remove `apparmor=0` from the kernel command line and run `sudo systemctl enable --now apparmor`.");
        }
        Some(true) => {}
    }
    match counts {
        // Enabled in the kernel says nothing about whether any profile is loaded.
        None => meta
            .error("AppArmor is enabled, but whether any profiles are loaded could not be read without root")
            .key("sum.os.hardening.apparmor.needs_root", &[])
            .remediation("Run the scan as root (sudo), or let the Al-Khandaq service run it, to count loaded AppArmor profiles."),
        Some(c) if c.enforce == 0 => with_counts(
            meta.fail("AppArmor is enabled but no profile is in enforce mode").key("sum.os.hardening.apparmor.none_enforcing", &[]),
        )
        .remediation("Load the default profiles: `sudo systemctl restart apparmor`; put profiles in enforce mode with `aa-enforce`."),
        Some(c) if c.complain > 0 => with_counts(
            meta.pass(format!("AppArmor is enabled: {} profiles enforcing, {} only complaining", c.enforce, c.complain))
                .key("sum.os.hardening.apparmor.complain", &[("enforce", &c.enforce.to_string()), ("complain", &c.complain.to_string())]),
        ),
        Some(c) => with_counts(
            meta.pass(format!("AppArmor is enabled with {} profiles enforcing", c.enforce))
                .key("sum.os.hardening.apparmor.enforcing", &[("n", &c.enforce.to_string())]),
        ),
    }
}

#[cfg(target_os = "linux")]
mod live {
    use std::time::Duration;

    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::{parse_aa_status, parse_profiles};
    use crate::linux::sys;

    pub fn apparmor(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let enabled = sys::read("/sys/module/apparmor/parameters/enabled").map(|v| v.trim() == "Y");
        // Both the securityfs list and aa-status need root on Ubuntu.
        let counts = sys::read("/sys/kernel/security/apparmor/profiles").map(|t| parse_profiles(&t)).or_else(|| {
            let out = sys::run("aa-status", &[], Duration::from_secs(15)).ok()?;
            if !out.ok() {
                return None;
            }
            parse_aa_status(&out.stdout)
        });
        Ok(vec![super::evaluate(meta, enabled, counts)])
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;
    use crate::linux::tests::meta;

    const PROFILES: &str = "/usr/sbin/cupsd (enforce)\n\
        /usr/bin/man (enforce)\n\
        man_filter (enforce)\n\
        /usr/sbin/sssd (complain)\n\
        firefox (unconfined)\n";

    const AA_STATUS: &str = "apparmor module is loaded.\n\
        57 profiles are loaded.\n\
        41 profiles are in enforce mode.\n   /usr/bin/man\n\
        4 profiles are in complain mode.\n   /usr/sbin/sssd\n\
        0 profiles are in kill mode.\n\
        12 profiles are in unconfined mode.\n\
        3 processes have profiles defined.\n";

    #[test]
    fn parsing() {
        assert_eq!(parse_profiles(PROFILES), ProfileCounts { enforce: 3, complain: 1, other: 1 });
        assert_eq!(parse_aa_status(AA_STATUS), Some(ProfileCounts { enforce: 41, complain: 4, other: 12 }));
        assert_eq!(parse_aa_status("apparmor module is not loaded.\n"), None);
    }

    #[test]
    fn decisions() {
        let m = meta(Severity::Medium);
        assert_eq!(evaluate(&m, None, None).status, Status::Fail);
        assert_eq!(evaluate(&m, Some(false), None).status, Status::Fail);
        assert_eq!(evaluate(&m, Some(true), Some(ProfileCounts { enforce: 2, complain: 0, other: 0 })).status, Status::Pass);
        let f = evaluate(&m, Some(true), Some(parse_profiles(PROFILES)));
        assert_eq!(f.status, Status::Pass);
        assert_eq!(f.evidence["complain"], "1");
        let none = ProfileCounts { enforce: 0, complain: 5, other: 0 };
        assert_eq!(evaluate(&m, Some(true), Some(none)).status, Status::Fail);
    }

    /// Review P0-7: without root it passed with "profile counts need root",
    /// even when no profile was loaded at all.
    #[test]
    fn unreadable_counts_are_unknown_not_pass() {
        let m = meta(Severity::Medium);
        let f = evaluate(&m, Some(true), None);
        assert_eq!(f.status, Status::Error);
        assert!(f.summary.contains("without root"));
        // aa-status run without root prints no summary lines.
        assert_eq!(
            parse_aa_status(
                "apparmor module is loaded.
You do not have enough privilege to read the profile set.
"
            ),
            None
        );
        // Loaded but empty is a failure, not a pass.
        assert_eq!(evaluate(&m, Some(true), Some(parse_profiles(""))).status, Status::Fail);
    }
}
