//! `os.update.reboot_pending`: a pending reboot usually means installed
//! updates are not active yet. Reference example for how checks are written.

use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity};

const MARKERS: &[&str] = &[
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
];

pub struct RebootPending {
    meta: CheckMeta,
}

impl RebootPending {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "os.update.reboot_pending",
                title: "Pending reboot",
                domain: Domain::Os,
                targets: khandaq_core::Targets::WINDOWS,
                severity: Severity::Medium,
                description: "Updates that need a restart are not protecting the machine until it reboots.",
                requires_admin: false,
                interval: Duration::from_secs(60 * 60),
            },
        }
    }
}

impl Check for RebootPending {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    #[cfg(windows)]
    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        use winreg::RegKey;
        use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};

        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let present: Vec<&str> = MARKERS.iter().copied().filter(|path| hklm.open_subkey_with_flags(path, KEY_READ).is_ok()).collect();

        let finding = if present.is_empty() {
            self.meta.pass("No reboot is pending").key("sum.os.update.reboot_pending.no", &[])
        } else {
            self.meta
                .warn("A reboot is pending, so some installed updates are not active yet")
                .key("sum.os.update.reboot_pending.yes", &[])
                .evidence("markers", present.join("; "))
                .remediation("Save your work and restart the computer.")
        };
        Ok(vec![finding])
    }

    #[cfg(not(windows))]
    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(vec![self.meta.not_applicable("Windows-only check").key("sum.common.windows_only", &[])])
    }
}
