//! `hw.bios.info` on Linux: firmware vendor, version and release date from
//! the SMBIOS values the kernel exposes in `/sys/class/dmi/id` (readable
//! without root), reported as information.

use khandaq_core::{CheckMeta, Finding, Severity};

use super::{LinuxCheck, WSL_FIRMWARE, sys};
use crate::DAILY;

const DMI: &str = "/sys/class/dmi/id";

pub fn check() -> LinuxCheck {
    LinuxCheck::new(
        "hw.bios.info",
        "BIOS/UEFI firmware version",
        Severity::Info,
        "Firmware updates fix Secure Boot, microcode and platform vulnerabilities; know which version is installed.",
        false,
        DAILY,
        WSL_FIRMWARE,
        |m| {
            let read = |name: &str| sys::read_trimmed(&format!("{DMI}/{name}")).filter(|v| !v.is_empty());
            Ok(vec![assess(
                m,
                &Dmi {
                    vendor: read("bios_vendor"),
                    version: read("bios_version"),
                    date: read("bios_date"),
                    sys_vendor: read("sys_vendor"),
                    product: read("product_name"),
                },
            )])
        },
    )
}

#[derive(Debug, Default)]
struct Dmi {
    vendor: Option<String>,
    version: Option<String>,
    /// SMBIOS format, `MM/DD/YYYY`.
    date: Option<String>,
    sys_vendor: Option<String>,
    product: Option<String>,
}

fn assess(m: &CheckMeta, dmi: &Dmi) -> Finding {
    if dmi.vendor.is_none() && dmi.version.is_none() {
        return m.error(format!("{DMI} reports no firmware information")).key("sum.hw.bios.info.no_data_linux", &[("path", DMI)]);
    }
    let vendor = dmi.vendor.as_deref().unwrap_or("unknown vendor");
    let version = dmi.version.as_deref().unwrap_or("unknown version");
    let date = dmi.date.as_deref().and_then(smbios_date);
    let finding = match &date {
        Some(d) => m
            .pass(format!("Firmware {version} from {vendor}, released {d}"))
            .key("sum.hw.bios.info.dated", &[("version", version), ("vendor", vendor), ("date", d.as_str())]),
        None => {
            m.pass(format!("Firmware {version} from {vendor}")).key("sum.hw.bios.info.undated", &[("version", version), ("vendor", vendor)])
        }
    };
    finding
        .evidence("vendor", vendor)
        .evidence("version", version)
        .evidence("release_date", date.as_deref().unwrap_or("unknown"))
        .evidence("system", format!("{} {}", dmi.sys_vendor.as_deref().unwrap_or(""), dmi.product.as_deref().unwrap_or("")).trim())
        .remediation(
            "Compare with the latest firmware on the device maker's support site, or run `fwupdmgr get-updates`, \
             and install updates.",
        )
}

/// `02/04/2025` -> `2025-02-04`.
fn smbios_date(raw: &str) -> Option<String> {
    let mut parts = raw.trim().split('/');
    let (mm, dd, yyyy) = (parts.next()?, parts.next()?, parts.next()?);
    let ok = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    (ok(mm, 2) && ok(dd, 2) && ok(yyyy, 4) && parts.next().is_none()).then(|| format!("{yyyy}-{mm}-{dd}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    #[test]
    fn parses_smbios_dates() {
        assert_eq!(smbios_date("02/04/2025\n").as_deref(), Some("2025-02-04"));
        assert_eq!(smbios_date("2025-02-04"), None);
        assert_eq!(smbios_date("2/4/2025"), None);
    }

    #[test]
    fn reports_info() {
        let m = check().meta;
        let dmi = Dmi {
            vendor: Some("LENOVO".into()),
            version: Some("N3HET88W (1.60 )".into()),
            date: Some("02/04/2025".into()),
            sys_vendor: Some("LENOVO".into()),
            product: Some("20XW0055US".into()),
        };
        let f = assess(&m, &dmi);
        assert_eq!((f.status, f.severity), (Status::Pass, Severity::Info));
        assert_eq!(f.evidence["release_date"], "2025-02-04");
        assert_eq!(f.evidence["system"], "LENOVO 20XW0055US");
        assert!(f.summary.contains("N3HET88W"));
        assert_eq!(assess(&m, &Dmi::default()).status, Status::Error);
    }
}
