//! `hw.vbs.*`: Virtualization-based security and the services it hosts,
//! read from `Win32_DeviceGuard` (no elevation needed).

use khandaq_core::{CheckError, CheckMeta, Finding, Severity};
use serde::Deserialize;

use crate::{HwCheck, SIX_HOURS, sys};

const VBS_REF: &str = "https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-vbs";
const HVCI_REF: &str =
    "https://learn.microsoft.com/en-us/windows/security/hardware-security/enable-virtualization-based-protection-of-code-integrity";
const CG_REF: &str = "https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/";

/// `SecurityServicesRunning` values.
const SERVICE_CREDENTIAL_GUARD: u32 = 1;
const SERVICE_HVCI: u32 = 2;

pub fn enabled() -> HwCheck {
    HwCheck::new(
        "hw.vbs.enabled",
        "Virtualization-based security running",
        Severity::Medium,
        "VBS isolates security-critical parts of Windows in a hypervisor-protected enclave.",
        false,
        SIX_HOURS,
        |m| Ok(vec![assess_vbs(m, query()?.as_ref())]),
    )
}

pub fn hvci() -> HwCheck {
    HwCheck::new(
        "hw.vbs.hvci",
        "Memory integrity (HVCI) running",
        Severity::High,
        "Memory integrity blocks unsigned or vulnerable kernel drivers and kernel code injection.",
        false,
        SIX_HOURS,
        |m| Ok(vec![assess_hvci(m, query()?.as_ref())]),
    )
}

pub fn credential_guard() -> HwCheck {
    HwCheck::new(
        "hw.vbs.credential_guard",
        "Credential Guard running",
        Severity::Medium,
        "Credential Guard keeps NTLM hashes and Kerberos tickets out of reach of credential dumpers.",
        false,
        SIX_HOURS,
        |m| Ok(vec![assess_credential_guard(m, query()?.as_ref(), sys::edition_id()?.as_deref())]),
    )
}

/// Subset of `Win32_DeviceGuard`.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DeviceGuard {
    /// 0: off, 1: configured but not running, 2: running.
    virtualization_based_security_status: Option<u32>,
    security_services_configured: Option<Vec<u32>>,
    security_services_running: Option<Vec<u32>>,
}

impl DeviceGuard {
    fn running(&self, service: u32) -> bool {
        self.security_services_running.as_deref().unwrap_or_default().contains(&service)
    }

    fn configured(&self, service: u32) -> bool {
        self.security_services_configured.as_deref().unwrap_or_default().contains(&service)
    }

    fn evidence(&self, f: Finding) -> Finding {
        let list = |v: &Option<Vec<u32>>| v.as_deref().unwrap_or_default().iter().map(u32::to_string).collect::<Vec<_>>().join(",");
        f.evidence("vbs_status", self.virtualization_based_security_status.map_or("unknown".into(), |v| v.to_string()))
            .evidence("services_configured", list(&self.security_services_configured))
            .evidence("services_running", list(&self.security_services_running))
    }
}

fn query() -> Result<Option<DeviceGuard>, CheckError> {
    let rows: Vec<DeviceGuard> = sys::wmi_query(
        r"ROOT\Microsoft\Windows\DeviceGuard",
        "SELECT VirtualizationBasedSecurityStatus, SecurityServicesConfigured, SecurityServicesRunning \
         FROM Win32_DeviceGuard",
    )?;
    Ok(rows.into_iter().next())
}

fn assess_vbs(m: &CheckMeta, dg: Option<&DeviceGuard>) -> Finding {
    let Some(dg) = dg else {
        return m.error("Win32_DeviceGuard returned no data").key("sum.hw.vbs.enabled.no_data", &[]);
    };
    let f = match dg.virtualization_based_security_status {
        Some(2) => m.pass("Virtualization-based security is running").key("sum.hw.vbs.enabled.running", &[]),
        Some(1) => m
            .fail("Virtualization-based security is configured but not running")
            .key("sum.hw.vbs.enabled.configured", &[])
            .remediation("Enable virtualization (Intel VT-x/VT-d or AMD-V/IOMMU) and Secure Boot in the UEFI/BIOS setup, then reboot."),
        Some(0) => m.fail("Virtualization-based security is off").key("sum.hw.vbs.enabled.off", &[]).remediation(
            "Turn on Memory integrity under Windows Security > Device security > Core isolation, \
                 which also enables VBS; virtualization must be enabled in the UEFI/BIOS setup.",
        ),
        _ => m.error("Virtualization-based security status is unknown").key("sum.hw.vbs.enabled.unknown", &[]),
    };
    dg.evidence(f).reference(VBS_REF)
}

fn assess_hvci(m: &CheckMeta, dg: Option<&DeviceGuard>) -> Finding {
    let Some(dg) = dg else {
        return m.error("Win32_DeviceGuard returned no data").key("sum.hw.vbs.hvci.no_data", &[]);
    };
    let f = if dg.running(SERVICE_HVCI) {
        m.pass("Memory integrity (HVCI) is running").key("sum.hw.vbs.hvci.running", &[])
    } else if dg.configured(SERVICE_HVCI) {
        m.fail("Memory integrity (HVCI) is configured but not running").key("sum.hw.vbs.hvci.configured", &[]).remediation(
            "Reboot. If it stays off, Windows Security > Device security > Core isolation lists the \
                 incompatible drivers that block it; update or remove them.",
        )
    } else {
        m.fail("Memory integrity (HVCI) is off")
            .key("sum.hw.vbs.hvci.off", &[])
            .remediation("Turn on Memory integrity under Windows Security > Device security > Core isolation and reboot.")
    };
    dg.evidence(f).reference(HVCI_REF)
}

/// Home editions cannot run Credential Guard.
fn edition_supports_credential_guard(edition: Option<&str>) -> bool {
    !edition.is_some_and(|e| e.starts_with("Core"))
}

fn assess_credential_guard(m: &CheckMeta, dg: Option<&DeviceGuard>, edition: Option<&str>) -> Finding {
    let Some(dg) = dg else {
        return m.error("Win32_DeviceGuard returned no data").key("sum.hw.vbs.credential_guard.no_data", &[]);
    };
    let f = if dg.running(SERVICE_CREDENTIAL_GUARD) {
        m.pass("Credential Guard is running").key("sum.hw.vbs.credential_guard.running", &[])
    } else if !edition_supports_credential_guard(edition) {
        m.not_applicable("Credential Guard is not available on Windows Home editions").key("sum.hw.vbs.credential_guard.home", &[])
    } else {
        m.warn("Credential Guard is not running").key("sum.hw.vbs.credential_guard.off", &[]).remediation(
            "Enable Credential Guard through Group Policy (Device Guard > Turn On Virtualization Based \
             Security) or Intune. It requires an Enterprise or Education license.",
        )
    };
    dg.evidence(f).evidence("edition", edition.unwrap_or("unknown")).reference(CG_REF)
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    fn dg(status: u32, configured: &[u32], running: &[u32]) -> DeviceGuard {
        DeviceGuard {
            virtualization_based_security_status: Some(status),
            security_services_configured: Some(configured.to_vec()),
            security_services_running: Some(running.to_vec()),
        }
    }

    #[test]
    fn vbs_status() {
        let m = enabled().meta;
        assert_eq!(assess_vbs(&m, Some(&dg(2, &[], &[]))).status, Status::Pass);
        assert_eq!(assess_vbs(&m, Some(&dg(1, &[], &[]))).status, Status::Fail);
        assert_eq!(assess_vbs(&m, Some(&dg(0, &[], &[]))).status, Status::Fail);
        assert_eq!(assess_vbs(&m, Some(&DeviceGuard::default())).status, Status::Error);
        assert_eq!(assess_vbs(&m, None).status, Status::Error);
    }

    #[test]
    fn hvci_status() {
        let m = hvci().meta;
        assert_eq!(assess_hvci(&m, Some(&dg(2, &[2, 5], &[1, 2, 5]))).status, Status::Pass);
        let f = assess_hvci(&m, Some(&dg(2, &[2], &[1])));
        assert_eq!(f.status, Status::Fail);
        assert!(f.summary.contains("configured"));
        assert_eq!(assess_hvci(&m, Some(&DeviceGuard::default())).status, Status::Fail);
    }

    #[test]
    fn credential_guard_status() {
        let m = credential_guard().meta;
        assert_eq!(assess_credential_guard(&m, Some(&dg(2, &[], &[1])), Some("Enterprise")).status, Status::Pass);
        assert_eq!(assess_credential_guard(&m, Some(&dg(2, &[], &[2])), Some("Professional")).status, Status::Warn);
        assert_eq!(assess_credential_guard(&m, Some(&dg(2, &[], &[2])), Some("Core")).status, Status::NotApplicable);
        assert_eq!(assess_credential_guard(&m, Some(&dg(2, &[], &[])), Some("CoreSingleLanguage")).status, Status::NotApplicable);
    }
}
