//! `hw.dma.kernel_protection` on Linux: an active IOMMU stops Thunderbolt,
//! USB4 and other external PCIe devices from reading memory freely.
//!
//! Signals: registered IOMMUs in `/sys/class/iommu` (`dmar*` on Intel,
//! `ivhd*` on AMD), IOMMU switches on `/proc/cmdline`, and per Thunderbolt
//! domain the `iommu_dma_protection` flag (the Linux counterpart of Windows
//! Kernel DMA Protection, set when firmware hands external ports to the
//! IOMMU) and the `security` level (`none`, `user`, `secure`, `dponly`,
//! `usbonly`, `nopcie`).

use khandaq_core::{CheckMeta, Finding, Severity};

use super::{LinuxCheck, WSL_FIRMWARE, sys};
use crate::{SIX_HOURS, WithSeverity};

const IOMMU_CLASS: &str = "/sys/class/iommu";
const THUNDERBOLT: &str = "/sys/bus/thunderbolt/devices";
const DMA_REF: &str = "https://docs.kernel.org/admin-guide/thunderbolt.html#dma-protection-utilizing-iommu";

pub fn check() -> LinuxCheck {
    LinuxCheck::new(
        "hw.dma.kernel_protection",
        "Kernel DMA Protection",
        Severity::Medium,
        "Blocks drive-by DMA attacks through Thunderbolt, USB4 and other external PCIe ports.",
        false,
        SIX_HOURS,
        WSL_FIRMWARE,
        |m| Ok(vec![assess(m, &DmaState::read())]),
    )
}

#[derive(Debug, Default, Clone)]
struct TbDomain {
    name: String,
    security: Option<String>,
    iommu_dma_protection: Option<String>,
}

#[derive(Debug, Default, Clone)]
struct DmaState {
    iommus: Vec<String>,
    cmdline: String,
    domains: Vec<TbDomain>,
}

impl DmaState {
    fn read() -> Self {
        let domains = sys::dir_names(THUNDERBOLT)
            .into_iter()
            .filter(|n| n.starts_with("domain"))
            .map(|name| TbDomain {
                security: sys::read_trimmed(&format!("{THUNDERBOLT}/{name}/security")),
                iommu_dma_protection: sys::read_trimmed(&format!("{THUNDERBOLT}/{name}/iommu_dma_protection")),
                name,
            })
            .collect();
        Self { iommus: sys::dir_names(IOMMU_CLASS), cmdline: sys::read_trimmed("/proc/cmdline").unwrap_or_default(), domains }
    }
}

/// IOMMU-related kernel command line options, in order of appearance.
fn iommu_args(cmdline: &str) -> Vec<&str> {
    cmdline
        .split_whitespace()
        .filter(|a| ["intel_iommu=", "amd_iommu=", "iommu=", "iommu.passthrough=", "iommu.strict="].iter().any(|p| a.starts_with(p)))
        .collect()
}

/// True when the command line turns IOMMU translation off entirely.
fn cmdline_disables(args: &[&str]) -> bool {
    args.iter().any(|a| matches!(*a, "intel_iommu=off" | "amd_iommu=off" | "iommu=off"))
}

fn assess(m: &CheckMeta, s: &DmaState) -> Finding {
    let args = iommu_args(&s.cmdline);
    let tb_protected = s.domains.iter().any(|d| d.iommu_dma_protection.as_deref() == Some("1"));
    let tb_open = s.domains.iter().any(|d| d.security.as_deref() == Some("none"));
    let enable = "Enable VT-d (Intel) or AMD-Vi/IOMMU and any 'Kernel DMA Protection' or 'Pre-boot DMA protection' \
                  option in the UEFI/BIOS setup, and remove intel_iommu=off / amd_iommu=off / iommu=off from \
                  /etc/default/grub. Older hardware cannot support it; avoid plugging untrusted devices into \
                  Thunderbolt/USB4 ports.";

    let finding = if tb_protected {
        m.pass("Kernel DMA protection is on for Thunderbolt/USB4 ports").key("sum.hw.dma.kernel_protection.thunderbolt_on", &[])
    } else if cmdline_disables(&args) {
        m.warn("The IOMMU is turned off on the kernel command line")
            .key("sum.hw.dma.kernel_protection.cmdline_off", &[])
            .remediation(enable)
    } else if !s.iommus.is_empty() {
        m.pass("An IOMMU is active and isolates device DMA").key("sum.hw.dma.kernel_protection.iommu_on", &[])
    } else if tb_open {
        m.fail("No IOMMU is active and Thunderbolt accepts any device without approval (security level 'none')")
            .key("sum.hw.dma.kernel_protection.thunderbolt_open", &[])
            .remediation(format!(
                "{enable} Meanwhile set the Thunderbolt security level to 'user' or 'secure' in the firmware \
                 and approve devices with boltctl."
            ))
    } else if s.domains.is_empty() {
        m.warn("No IOMMU is active; external PCIe devices could read memory")
            .key("sum.hw.dma.kernel_protection.no_iommu", &[])
            .with_severity(Severity::Low)
            .remediation(enable)
    } else {
        m.warn("No IOMMU is active; Thunderbolt devices rely on user approval only")
            .key("sum.hw.dma.kernel_protection.no_iommu_thunderbolt", &[])
            .remediation(enable)
    };

    let tb = s
        .domains
        .iter()
        .map(|d| {
            format!(
                "{}: security={}, iommu_dma_protection={}",
                d.name,
                d.security.as_deref().unwrap_or("unknown"),
                d.iommu_dma_protection.as_deref().unwrap_or("unknown")
            )
        })
        .collect::<Vec<_>>();
    finding
        .evidence("iommus", if s.iommus.is_empty() { "none".into() } else { s.iommus.join(", ") })
        .evidence("cmdline_iommu", if args.is_empty() { "none".into() } else { args.join(" ") })
        .evidence("thunderbolt", if tb.is_empty() { "no domains".into() } else { tb.join("; ") })
        .reference(DMA_REF)
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    fn domain(security: &str, dma: &str) -> TbDomain {
        TbDomain { name: "domain0".into(), security: Some(security.into()), iommu_dma_protection: Some(dma.into()) }
    }

    const CMDLINE: &str = "BOOT_IMAGE=/vmlinuz-6.8.0-45-generic root=UUID=1234 ro quiet splash vt.handoff=7";

    #[test]
    fn parses_cmdline() {
        let line = "ro quiet intel_iommu=on iommu=pt splash";
        assert_eq!(iommu_args(line), ["intel_iommu=on", "iommu=pt"]);
        assert!(!cmdline_disables(&iommu_args(line)));
        assert!(cmdline_disables(&iommu_args("ro amd_iommu=off")));
        assert!(iommu_args(CMDLINE).is_empty());
    }

    #[test]
    fn states() {
        let m = check().meta;
        let status = |s: DmaState| assess(&m, &s).status;
        let iommu = DmaState { iommus: vec!["dmar0".into(), "dmar1".into()], cmdline: CMDLINE.into(), domains: vec![] };

        let f = assess(&m, &DmaState { domains: vec![domain("user", "1")], ..iommu.clone() });
        assert_eq!(f.status, Status::Pass);
        assert_eq!(f.evidence["thunderbolt"], "domain0: security=user, iommu_dma_protection=1");
        assert_eq!(f.evidence["iommus"], "dmar0, dmar1");

        assert_eq!(status(iommu.clone()), Status::Pass);
        assert_eq!(status(DmaState { cmdline: "ro intel_iommu=off".into(), ..iommu }), Status::Warn);

        let none = DmaState { cmdline: CMDLINE.into(), ..Default::default() };
        let f = assess(&m, &none);
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Low));
        assert_eq!(status(DmaState { domains: vec![domain("none", "0")], ..none.clone() }), Status::Fail);
        let f = assess(&m, &DmaState { domains: vec![domain("user", "0")], ..none });
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Medium));
    }
}
