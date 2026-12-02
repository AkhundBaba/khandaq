//! `hw.kernel.lockdown`: kernel lockdown stops root from modifying the running
//! kernel (unsigned modules, `/dev/mem`, kexec of unsigned kernels, ...), which
//! is what keeps Secure Boot's chain of trust intact after boot.
//!
//! Ubuntu kernels turn on `integrity` mode automatically when booted with
//! Secure Boot. The active mode is the bracketed word in
//! `/sys/kernel/security/lockdown`, e.g. `none [integrity] confidentiality`.

use khandaq_core::{CheckMeta, Finding, Severity};

use super::{LinuxCheck, WSL_FIRMWARE, sys};
use crate::SIX_HOURS;

const LOCKDOWN: &str = "/sys/kernel/security/lockdown";
const LOCKDOWN_REF: &str = "https://man7.org/linux/man-pages/man7/kernel_lockdown.7.html";

pub fn check() -> LinuxCheck {
    LinuxCheck::new(
        "hw.kernel.lockdown",
        "Kernel lockdown",
        Severity::Medium,
        "Lockdown stops even root from loading unsigned kernel code or patching kernel memory, preserving the Secure Boot chain of trust.",
        false,
        SIX_HOURS,
        WSL_FIRMWARE,
        |m| {
            let raw = sys::read_trimmed(LOCKDOWN);
            Ok(vec![assess(m, sys::exists(LOCKDOWN), raw.as_deref())])
        },
    )
}

/// The bracketed (active) word of the lockdown file.
fn active_mode(raw: &str) -> Option<&str> {
    raw.split_whitespace().find_map(|w| w.strip_prefix('[')?.strip_suffix(']'))
}

fn assess(m: &CheckMeta, exists: bool, raw: Option<&str>) -> Finding {
    let enable = "Boot with Secure Boot enabled (Ubuntu then enforces integrity mode), or add lockdown=integrity \
                  to GRUB_CMDLINE_LINUX_DEFAULT in /etc/default/grub, run sudo update-grub and reboot.";
    let Some(raw) = raw else {
        return if exists {
            m.error(format!("{LOCKDOWN} could not be read")).key("sum.hw.kernel.lockdown.unreadable", &[("path", LOCKDOWN)])
        } else {
            m.warn("This kernel does not offer lockdown (the lockdown LSM or securityfs is missing)")
                .key("sum.hw.kernel.lockdown.absent", &[])
                .remediation("Use a current Ubuntu kernel, which ships the lockdown LSM.")
                .reference(LOCKDOWN_REF)
        };
    };
    let finding = match active_mode(raw) {
        Some(mode @ ("integrity" | "confidentiality")) => {
            m.pass(format!("Kernel lockdown is in {mode} mode")).key("sum.hw.kernel.lockdown.on", &[("mode", mode)])
        }
        Some("none") => m.warn("Kernel lockdown is off").key("sum.hw.kernel.lockdown.off", &[]).remediation(enable),
        _ => m.error("Kernel lockdown mode could not be parsed").key("sum.hw.kernel.lockdown.unparsed", &[]),
    };
    finding.evidence("lockdown", raw).reference(LOCKDOWN_REF)
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    #[test]
    fn parses_active_mode() {
        assert_eq!(active_mode("none [integrity] confidentiality"), Some("integrity"));
        assert_eq!(active_mode("[none] integrity confidentiality"), Some("none"));
        assert_eq!(active_mode("none integrity"), None);
    }

    #[test]
    fn states() {
        let m = check().meta;
        let status = |exists, raw| assess(&m, exists, raw).status;
        assert_eq!(status(true, Some("none [integrity] confidentiality")), Status::Pass);
        assert_eq!(status(true, Some("none integrity [confidentiality]")), Status::Pass);
        assert_eq!(status(true, Some("[none] integrity confidentiality")), Status::Warn);
        assert_eq!(status(true, Some("garbage")), Status::Error);
        assert_eq!(status(true, None), Status::Error);
        assert_eq!(status(false, None), Status::Warn);
    }
}
