//! Ubuntu/Linux hardware and firmware checks, read from sysfs, efivarfs and
//! (when installed) `mokutil` and `fwupdmgr`.
//!
//! Checks whose meaning matches a Windows check reuse its id with
//! [`Targets::LINUX`], so reports compare across platforms. Each module pairs
//! pure parsing/decision functions (unit-tested with fixtures on any OS) with
//! a probe that reads live values through [`sys`], which only touches the
//! machine on Linux.
//!
//! Under WSL the "hardware" is a Hyper-V VM owned by Windows: firmware, TPM,
//! Secure Boot and DMA checks report `NotApplicable` and point at the Windows
//! host instead.

use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};

mod bios;
mod boot;
mod cpu;
mod dma;
mod fwupd;
mod lockdown;
pub(crate) mod sys;
mod tpm;

type Probe = fn(&CheckMeta) -> Result<Vec<Finding>, CheckError>;

/// What a check reports when run inside WSL.
#[derive(Clone, Copy)]
enum UnderWsl {
    /// The WSL kernel's view is still meaningful (e.g. CPU vulnerabilities).
    Run,
    /// Firmware/hardware state belongs to the Windows host: the summary and its translation key.
    NotApplicable(&'static str, &'static str),
}

const WSL_FIRMWARE: UnderWsl = UnderWsl::NotApplicable(
    "Running under WSL: firmware, TPM and Secure Boot belong to the Windows host; see the Windows hw.* checks there",
    "sum.hw.common.wsl_firmware",
);

/// A Linux check defined by its metadata and a probe function.
pub(crate) struct LinuxCheck {
    meta: CheckMeta,
    under_wsl: UnderWsl,
    probe: Probe,
}

impl LinuxCheck {
    #[allow(clippy::too_many_arguments)]
    fn new(
        id: &'static str,
        title: &'static str,
        severity: Severity,
        description: &'static str,
        requires_admin: bool,
        interval: Duration,
        under_wsl: UnderWsl,
        probe: Probe,
    ) -> Self {
        Self {
            meta: CheckMeta {
                id,
                title,
                domain: Domain::Hardware,
                targets: Targets::LINUX,
                severity,
                description,
                requires_admin,
                interval,
            },
            under_wsl,
            probe,
        }
    }
}

impl Check for LinuxCheck {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if !cfg!(target_os = "linux") {
            return Ok(vec![self.meta.not_applicable("Linux-only check").key("sum.common.linux_only", &[])]);
        }
        match self.under_wsl {
            UnderWsl::NotApplicable(why, key) if ctx.platform.wsl => Ok(vec![self.meta.not_applicable(why).key(key, &[])]),
            _ => (self.probe)(&self.meta),
        }
    }
}

/// All Linux checks in this crate.
pub(crate) fn checks() -> Vec<LinuxCheck> {
    vec![
        tpm::present(),
        tpm::version(),
        boot::uefi(),
        boot::secure_boot(),
        boot::shim(),
        cpu::check(),
        lockdown::check(),
        dma::check(),
        fwupd::check(),
        bios::check(),
    ]
}

#[cfg(test)]
mod tests {
    use khandaq_core::{Edition, OsFamily, PlatformInfo, Status};

    use super::*;

    fn ctx(wsl: bool) -> CheckContext {
        CheckContext {
            is_elevated: false,
            platform: PlatformInfo {
                family: OsFamily::Linux,
                edition: Edition::Server,
                name: "Ubuntu 24.04.3 LTS".into(),
                version: "24.04".into(),
                build: None,
                distro: Some("ubuntu".into()),
                wsl,
            },
        }
    }

    #[test]
    fn all_target_linux() {
        for c in checks() {
            assert_eq!(c.meta.targets, Targets::LINUX, "{}", c.meta.id);
        }
    }

    #[test]
    fn firmware_checks_are_not_applicable_under_wsl() {
        let wsl = ctx(true);
        for c in checks() {
            if let UnderWsl::NotApplicable(..) = c.under_wsl {
                let findings = c.run(&wsl).unwrap();
                assert_eq!(findings.len(), 1, "{}", c.meta.id);
                assert_eq!(findings[0].status, Status::NotApplicable, "{}", c.meta.id);
            }
        }
        // Only CPU vulnerabilities still run in WSL.
        let running: Vec<_> = checks().into_iter().filter(|c| matches!(c.under_wsl, UnderWsl::Run)).map(|c| c.meta.id).collect();
        assert_eq!(running, ["hw.cpu.speculation"]);
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn skipped_off_linux() {
        for c in checks() {
            assert_eq!(c.run(&ctx(false)).unwrap()[0].status, Status::NotApplicable);
        }
    }
}
