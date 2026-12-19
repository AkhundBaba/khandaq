//! Hardware and firmware checks: TPM, Secure Boot, VBS/HVCI, CPU mitigations, DMA protection.
//! Windows checks live in the top-level modules, Ubuntu/Linux ones in [`linux`],
//! macOS ones in `macos`.
//!
//! Each module pairs a pure `assess`/`decide` function (unit-tested with fixed
//! inputs) with a thin probe that reads live values through [`sys`].

use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity};

mod bios;
mod blocklist;
mod boot;
mod disk;
mod dma;
mod linux;
mod macos;
mod speculation;
mod sys;
mod tpm;
mod vbs;

type Probe = fn(&CheckMeta) -> Result<Vec<Finding>, CheckError>;

/// A check defined by its metadata and a probe function.
pub(crate) struct HwCheck {
    meta: CheckMeta,
    probe: Probe,
}

impl HwCheck {
    pub(crate) fn new(
        id: &'static str,
        title: &'static str,
        severity: Severity,
        description: &'static str,
        requires_admin: bool,
        interval: Duration,
        probe: Probe,
    ) -> Self {
        Self {
            meta: CheckMeta {
                id,
                title,
                domain: Domain::Hardware,
                targets: khandaq_core::Targets::WINDOWS,
                severity,
                description,
                requires_admin,
                interval,
            },
            probe,
        }
    }
}

impl Check for HwCheck {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if cfg!(windows) {
            (self.probe)(&self.meta)
        } else {
            Ok(vec![self.meta.not_applicable("Windows-only check").key("sum.common.windows_only", &[])])
        }
    }
}

/// Lets a finding override the check's default severity.
pub(crate) trait WithSeverity {
    fn with_severity(self, severity: Severity) -> Self;
}

impl WithSeverity for Finding {
    fn with_severity(mut self, severity: Severity) -> Self {
        self.severity = severity;
        self
    }
}

/// Firmware and hardware state rarely changes; most checks run a few times a day.
pub(crate) const SIX_HOURS: Duration = Duration::from_secs(6 * 60 * 60);
pub(crate) const DAILY: Duration = Duration::from_secs(24 * 60 * 60);

/// All checks provided by this crate.
pub fn checks() -> Vec<Box<dyn Check>> {
    [
        tpm::present(),
        tpm::version(),
        tpm::ready(),
        boot::uefi(),
        boot::secure_boot(),
        boot::ca2023(),
        vbs::enabled(),
        vbs::hvci(),
        vbs::credential_guard(),
        speculation::check(),
        dma::check(),
        blocklist::check(),
        bios::check(),
    ]
    .into_iter()
    .map(|c| Box::new(c) as Box<dyn Check>)
    .chain(linux::checks().into_iter().map(|c| Box::new(c) as Box<dyn Check>))
    .chain(macos::checks())
    .chain(disk::checks())
    .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use khandaq_core::{Edition, OsFamily, PlatformInfo};

    /// The same id may exist once per platform (e.g. `hw.tpm.present` on
    /// Windows and Linux), never twice on one.
    #[test]
    fn ids_are_unique_per_platform_and_prefixed() {
        let checks = super::checks();
        for c in &checks {
            assert!(c.meta().id.starts_with("hw."), "{}", c.meta().id);
        }
        for family in [OsFamily::Windows, OsFamily::Linux] {
            for edition in [Edition::Workstation, Edition::Server, Edition::DomainController] {
                let platform =
                    PlatformInfo { family, edition, name: String::new(), version: String::new(), build: None, distro: None, wsl: false };
                let mut seen = HashSet::new();
                for c in checks.iter().filter(|c| c.meta().targets.includes(&platform)) {
                    let id = c.meta().id;
                    assert!(seen.insert(id), "duplicate id {id} on {family:?}/{edition:?}");
                }
                assert!(!seen.is_empty(), "no checks for {family:?}/{edition:?}");
            }
        }
    }
}
