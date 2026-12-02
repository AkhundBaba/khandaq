//! Device and privacy checks: which apps use the camera, microphone and
//! location; which USB devices are connected (and whether a keyboard appeared
//! next to a USB drive, the BadUSB pattern); and Bluetooth adapter and pairing
//! state. Windows and Ubuntu.
//!
//! Layout follows the domain crates: [`privacy`], [`usb`] and [`bluetooth`]
//! hold the platform-neutral model plus pure parsing/decision functions,
//! unit-tested with fixtures on any OS. [`win`] and [`linux`] read live state
//! into that model and only touch the machine on their own platform.
//! [`monitor`] holds the real-time watchers and [`action`] the fixes.
//!
//! Under WSL the camera, USB ports and Bluetooth radio belong to the Windows
//! host, so every check reports `NotApplicable` there.

use std::time::Duration;

use khandaq_core::{Action, Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Monitor, Severity, Targets};

mod action;
pub mod bluetooth;
mod checks;
mod linux;
mod monitor;
pub mod privacy;
pub mod usb;
mod win;

type Probe = fn(&CheckMeta, &CheckContext) -> Result<Vec<Finding>, CheckError>;

/// What a WSL guest reports for every check in this crate.
pub(crate) const WSL_MESSAGE: &str = "Running under WSL: the camera, microphone, USB ports and Bluetooth radio belong \
     to the Windows host; see the hw.privacy/hw.usb/hw.bluetooth checks there";

/// A check defined by its metadata and one probe per platform.
pub(crate) struct DevCheck {
    meta: CheckMeta,
    windows: Option<Probe>,
    linux: Option<Probe>,
}

impl DevCheck {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        id: &'static str,
        title: &'static str,
        severity: Severity,
        description: &'static str,
        requires_admin: bool,
        interval: Duration,
        windows: Option<Probe>,
        linux: Option<Probe>,
    ) -> Self {
        let targets = match (windows.is_some(), linux.is_some()) {
            (true, true) => Targets::ALL,
            (true, false) => Targets::WINDOWS,
            (false, true) => Targets::LINUX,
            (false, false) => panic!("check {id} has no probe"),
        };
        Self {
            meta: CheckMeta { id, title, domain: Domain::Hardware, targets, severity, description, requires_admin, interval },
            windows,
            linux,
        }
    }
}

impl Check for DevCheck {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if ctx.platform.wsl {
            return Ok(vec![self.meta.not_applicable(WSL_MESSAGE).key("sum.common.devices_wsl", &[])]);
        }
        let probe = if cfg!(windows) {
            self.windows
        } else if cfg!(target_os = "linux") {
            self.linux
        } else {
            None
        };
        match probe {
            Some(p) => p(&self.meta, ctx),
            None => Ok(vec![self.meta.not_applicable("Not available on this platform").key("sum.common.not_available_platform", &[])]),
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

/// Evidence key the agent API matches acceptances against.
pub(crate) const SUBJECT: &str = khandaq_core::ipc::Acceptance::SUBJECT_KEY;

pub(crate) const FIFTEEN_MINUTES: Duration = Duration::from_secs(15 * 60);
pub(crate) const HOURLY: Duration = Duration::from_secs(60 * 60);
pub(crate) const SIX_HOURS: Duration = Duration::from_secs(6 * 60 * 60);

/// All checks provided by this crate.
pub fn checks() -> Vec<Box<dyn Check>> {
    checks::all().into_iter().map(|c| Box::new(c) as Box<dyn Check>).collect()
}

/// All actions provided by this crate.
pub fn actions() -> Vec<Box<dyn Action>> {
    action::all()
}

/// All monitors provided by this crate.
pub fn monitors() -> Vec<Box<dyn Monitor>> {
    monitor::all()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use khandaq_core::{Edition, OsFamily, PlatformInfo, Status};

    use super::*;

    fn platform(family: OsFamily, edition: Edition, wsl: bool) -> PlatformInfo {
        PlatformInfo { family, edition, name: String::new(), version: String::new(), build: None, distro: None, wsl }
    }

    #[test]
    fn ids_are_unique_and_prefixed() {
        let prefixes = ["hw.privacy.", "hw.usb.", "hw.bluetooth."];
        let ids = |list: Vec<&'static str>| {
            let mut seen = HashSet::new();
            for id in list {
                assert!(prefixes.iter().any(|p| id.starts_with(p)), "{id}");
                assert!(seen.insert(id), "duplicate id {id}");
            }
        };
        ids(checks().iter().map(|c| c.meta().id).collect());
        ids(actions().iter().map(|a| a.meta().id).collect());
        ids(monitors().iter().map(|m| m.meta().id).collect());
    }

    #[test]
    fn every_platform_has_checks() {
        let checks = checks();
        for family in [OsFamily::Windows, OsFamily::Linux] {
            for edition in [Edition::Workstation, Edition::Server] {
                let p = platform(family, edition, false);
                assert!(checks.iter().any(|c| c.meta().targets.includes(&p)), "{family:?}/{edition:?}");
            }
        }
    }

    #[test]
    fn wsl_is_not_applicable() {
        let ctx = CheckContext { is_elevated: false, platform: platform(OsFamily::Linux, Edition::Server, true) };
        for c in checks() {
            let f = c.run(&ctx).unwrap();
            assert_eq!(f.len(), 1);
            assert_eq!(f[0].status, Status::NotApplicable, "{}", c.meta().id);
            assert!(f[0].summary.contains("WSL"));
        }
    }

    #[test]
    fn required_ids_exist() {
        let monitors: Vec<_> = monitors().iter().map(|m| m.meta().id).collect();
        assert!(monitors.contains(&"hw.privacy.inuse") && monitors.contains(&"hw.usb.arrival"));
        let actions: Vec<_> = actions().iter().map(|a| a.meta().id).collect();
        for id in ["hw.privacy.block_app", "hw.privacy.allow_app", "hw.usb.block_storage", "hw.bluetooth.remove_device"] {
            assert!(actions.contains(&id), "{id}");
        }
    }
}
