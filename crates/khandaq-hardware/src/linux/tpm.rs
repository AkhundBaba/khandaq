//! `hw.tpm.present` / `hw.tpm.version` on Linux, from `/sys/class/tpm/tpm0`.
//!
//! `tpm_version_major` exists since kernel 5.6. Older kernels (Ubuntu 20.04
//! GA ships 5.4) are covered by two older signals: the `tpmrm0` resource
//! manager only exists for TPM 2.0, and only TPM 1.2 devices expose `caps`.

use khandaq_core::{CheckMeta, Finding, Severity};

use super::{LinuxCheck, WSL_FIRMWARE, sys};
use crate::SIX_HOURS;

const TPM0: &str = "/sys/class/tpm/tpm0";
const TPM_REF: &str = "https://ubuntu.com/blog/tpm-backed-full-disk-encryption-is-coming-to-ubuntu";

pub fn present() -> LinuxCheck {
    LinuxCheck::new(
        "hw.tpm.present",
        "TPM present",
        Severity::High,
        "A Trusted Platform Module seals disk encryption keys and backs measured boot.",
        false,
        SIX_HOURS,
        WSL_FIRMWARE,
        |m| Ok(vec![assess_present(m, &Tpm::read())]),
    )
}

pub fn version() -> LinuxCheck {
    LinuxCheck::new(
        "hw.tpm.version",
        "TPM version 2.0",
        Severity::Medium,
        "TPM 1.2 lacks the algorithms systemd-cryptenroll and Ubuntu TPM-backed FDE need.",
        false,
        SIX_HOURS,
        WSL_FIRMWARE,
        |m| Ok(vec![assess_version(m, &Tpm::read())]),
    )
}

/// What sysfs says about `tpm0`.
#[derive(Debug, Default, Clone, PartialEq)]
struct Tpm {
    present: bool,
    /// Raw `tpm_version_major`.
    version_major: Option<String>,
    /// `/sys/class/tpmrm/tpmrm0` or `/dev/tpmrm0` exists.
    has_resource_manager: bool,
    /// `device/caps` exists (TPM 1.2 only).
    has_caps: bool,
}

impl Tpm {
    fn read() -> Self {
        Self {
            present: sys::exists(TPM0),
            version_major: sys::read_trimmed(&format!("{TPM0}/tpm_version_major")),
            has_resource_manager: sys::exists("/sys/class/tpmrm/tpmrm0") || sys::exists("/dev/tpmrm0"),
            has_caps: sys::exists(&format!("{TPM0}/device/caps")),
        }
    }

    fn major(&self) -> Option<u32> {
        match self.version_major.as_deref().map(str::parse) {
            Some(Ok(v)) => Some(v),
            Some(Err(_)) => None,
            None if self.has_resource_manager => Some(2),
            None if self.has_caps => Some(1),
            None => None,
        }
    }

    fn source(&self) -> &'static str {
        match (&self.version_major, self.has_resource_manager, self.has_caps) {
            (Some(_), _, _) => "tpm_version_major",
            (None, true, _) => "tpmrm0 present",
            (None, false, true) => "device/caps present",
            _ => "none",
        }
    }
}

fn assess_present(m: &CheckMeta, tpm: &Tpm) -> Finding {
    if !tpm.present {
        return m
            .fail("No TPM was found")
            .key("sum.hw.tpm.present.missing", &[])
            .evidence("path", TPM0)
            .remediation(
                "Enable the TPM (often called PTT on Intel or fTPM on AMD) in the UEFI/BIOS setup. \
                 If the machine has none, plan to replace it.",
            )
            .reference(TPM_REF);
    }
    let version = tpm.major().map_or("unknown".to_string(), |v| v.to_string());
    m.pass("A TPM is present").key("sum.hw.tpm.present.ok", &[]).evidence("path", TPM0).evidence("version_major", version)
}

fn assess_version(m: &CheckMeta, tpm: &Tpm) -> Finding {
    if !tpm.present {
        return m.not_applicable("No TPM present (see hw.tpm.present)").key("sum.common.no_tpm", &[]);
    }
    let finding = match tpm.major() {
        Some(2) => m.pass("TPM implements spec version 2.0").key("sum.hw.tpm.version.v20", &[]),
        Some(1) => m
            .fail("TPM only implements spec version 1.2")
            .key("sum.hw.tpm.version.v12", &[])
            .remediation("Check for a firmware update that switches the TPM to 2.0 mode, or replace the machine.")
            .reference(TPM_REF),
        Some(v) => {
            m.error(format!("Unexpected TPM major version {v}")).key("sum.hw.tpm.version.unexpected", &[("version", &v.to_string())])
        }
        None => m.error("TPM version could not be determined").key("sum.hw.tpm.version.unknown", &[]),
    };
    finding.evidence("version_major", tpm.version_major.as_deref().unwrap_or("missing")).evidence("source", tpm.source())
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    fn tpm(major: Option<&str>) -> Tpm {
        Tpm { present: true, version_major: major.map(Into::into), ..Default::default() }
    }

    #[test]
    fn presence() {
        let m = present().meta;
        assert_eq!(assess_present(&m, &Tpm::default()).status, Status::Fail);
        let f = assess_present(&m, &tpm(Some("2")));
        assert_eq!((f.status, f.evidence["version_major"].as_str()), (Status::Pass, "2"));
    }

    #[test]
    fn version_from_sysfs() {
        let m = version().meta;
        assert_eq!(assess_version(&m, &tpm(Some("2"))).status, Status::Pass);
        assert_eq!(assess_version(&m, &tpm(Some("1"))).status, Status::Fail);
        assert_eq!(assess_version(&m, &tpm(Some("x"))).status, Status::Error);
        assert_eq!(assess_version(&m, &Tpm::default()).status, Status::NotApplicable);
    }

    #[test]
    fn version_on_old_kernels() {
        let m = version().meta;
        let rm = Tpm { has_resource_manager: true, ..tpm(None) };
        let f = assess_version(&m, &rm);
        assert_eq!((f.status, f.evidence["source"].as_str()), (Status::Pass, "tpmrm0 present"));
        let caps = Tpm { has_caps: true, ..tpm(None) };
        assert_eq!(assess_version(&m, &caps).status, Status::Fail);
        assert_eq!(assess_version(&m, &tpm(None)).status, Status::Error);
    }
}
