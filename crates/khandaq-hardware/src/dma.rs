//! `hw.dma.kernel_protection`: Kernel DMA Protection uses the IOMMU to stop
//! Thunderbolt/USB4/PCIe devices from reading memory before the OS allows it.
//!
//! Microsoft documents no API for the runtime state; msinfo32 and Windows
//! Security read it through the undocumented `NtQuerySystemInformation`
//! class `SystemDmaGuardPolicyInformation` (202), whose payload is a single
//! `BOOLEAN`. The check reads the same class, treats any failure as unknown,
//! and never fails on it: off can also mean the hardware lacks support.

use khandaq_core::{CheckMeta, Finding, Severity, Targets};

use crate::sys::{self, NtQuery};
use crate::{HwCheck, SIX_HOURS};

const SYSTEM_DMA_GUARD_POLICY_INFORMATION: i32 = 202;
const KDMA_REF: &str = "https://learn.microsoft.com/en-us/windows/security/hardware-security/kernel-dma-protection-for-thunderbolt";

pub fn check() -> HwCheck {
    let mut check = HwCheck::new(
        "hw.dma.kernel_protection",
        "Kernel DMA Protection",
        Severity::Medium,
        "Blocks drive-by DMA attacks through Thunderbolt, USB4 and other external PCIe ports.",
        false,
        SIX_HOURS,
        |m| Ok(vec![assess(m, sys::nt_query_flags(SYSTEM_DMA_GUARD_POLICY_INFORMATION))]),
    );
    // Hot-plug Thunderbolt/USB4 ports are a laptop/desktop concern; servers
    // (mostly VMs or racked hosts) report it off and nobody plugs devices in.
    check.meta.targets = Targets::WINDOWS_WORKSTATION;
    check
}

fn assess(m: &CheckMeta, q: NtQuery) -> Finding {
    let finding = match q {
        NtQuery::Ok(v, _) if v & 0xff != 0 => m.pass("Kernel DMA Protection is on").key("sum.hw.dma.kernel_protection.on", &[]),
        NtQuery::Ok(..) => m
            .warn("Kernel DMA Protection is off or not supported by this hardware")
            .key("sum.hw.dma.kernel_protection.off", &[])
            .remediation(
                "If the machine has Thunderbolt or USB4 ports, enable VT-d (Intel) or AMD-Vi/IOMMU and any \
                 'Kernel DMA Protection' or 'Pre-boot DMA protection' option in the UEFI/BIOS setup, then check \
                 msinfo32. Older hardware cannot support it; avoid plugging untrusted devices into those ports.",
            ),
        NtQuery::Unsupported => m
            .error("Windows does not report Kernel DMA Protection state on this build")
            .key("sum.hw.dma.kernel_protection.not_reported", &[]),
        NtQuery::Failed(status) => m
            .error("Kernel DMA Protection state could not be read")
            .key("sum.hw.dma.kernel_protection.unreadable", &[])
            .evidence("ntstatus", format!("{status:#010x}")),
    };
    finding.evidence("source", "NtQuerySystemInformation class 202 (undocumented)").reference(KDMA_REF)
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    #[test]
    fn workstations_only() {
        let fixture = |edition| khandaq_core::PlatformInfo {
            family: khandaq_core::OsFamily::Windows,
            edition,
            name: String::new(),
            version: String::new(),
            build: Some(20348),
            distro: None,
            wsl: false,
        };
        let t = check().meta.targets;
        assert!(t.includes(&fixture(khandaq_core::Edition::Workstation)));
        assert!(!t.includes(&fixture(khandaq_core::Edition::Server)));
        assert!(!t.includes(&fixture(khandaq_core::Edition::DomainController)));
    }

    #[test]
    fn states() {
        let m = check().meta;
        assert_eq!(assess(&m, NtQuery::Ok(1, None)).status, Status::Pass);
        assert_eq!(assess(&m, NtQuery::Ok(0, None)).status, Status::Warn);
        // Only the BOOLEAN byte counts.
        assert_eq!(assess(&m, NtQuery::Ok(0x100, None)).status, Status::Warn);
        assert_eq!(assess(&m, NtQuery::Unsupported).status, Status::Error);
        assert_eq!(assess(&m, NtQuery::Failed(-1)).status, Status::Error);
    }
}
