//! `hw.bios.info`: firmware vendor, version and release date from `Win32_BIOS`,
//! reported as information so the user can compare it with the vendor's
//! latest release.

use khandaq_core::{CheckMeta, Finding, Severity};
use serde::Deserialize;

use crate::{DAILY, HwCheck, sys};

pub fn check() -> HwCheck {
    HwCheck::new(
        "hw.bios.info",
        "BIOS/UEFI firmware version",
        Severity::Info,
        "Firmware updates fix Secure Boot, microcode and platform vulnerabilities; know which version is installed.",
        false,
        DAILY,
        |m| {
            let rows: Vec<Win32Bios> =
                sys::wmi_query(r"ROOT\CIMV2", "SELECT Manufacturer, SMBIOSBIOSVersion, ReleaseDate FROM Win32_BIOS")?;
            Ok(vec![assess(m, rows.first())])
        },
    )
}

/// Subset of `Win32_BIOS`.
#[derive(Debug, Default, Deserialize)]
struct Win32Bios {
    #[serde(rename = "Manufacturer")]
    manufacturer: Option<String>,
    #[serde(rename = "SMBIOSBIOSVersion")]
    version: Option<String>,
    /// CIM_DATETIME, e.g. `20250204000000.000000+000`.
    #[serde(rename = "ReleaseDate")]
    release_date: Option<String>,
}

fn assess(m: &CheckMeta, bios: Option<&Win32Bios>) -> Finding {
    let Some(bios) = bios else {
        return m.error("Win32_BIOS returned no data").key("sum.hw.bios.info.no_data", &[]);
    };
    let vendor = bios.manufacturer.as_deref().map(str::trim).unwrap_or("unknown vendor");
    let version = bios.version.as_deref().map(str::trim).unwrap_or("unknown version");
    let date = bios.release_date.as_deref().and_then(cim_date);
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
        .remediation("Compare with the latest firmware on the device maker's support site and install updates.")
}

/// `20250204000000.000000+000` -> `2025-02-04`.
fn cim_date(raw: &str) -> Option<String> {
    let d = raw.get(..8)?;
    if !d.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(format!("{}-{}-{}", &d[..4], &d[4..6], &d[6..8]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    #[test]
    fn parses_cim_dates() {
        assert_eq!(cim_date("20250204000000.000000+000").as_deref(), Some("2025-02-04"));
        assert_eq!(cim_date("2025"), None);
        assert_eq!(cim_date("not-a-date-at-all"), None);
    }

    #[test]
    fn reports_info() {
        let m = check().meta;
        let bios = Win32Bios {
            manufacturer: Some("American Megatrends International, LLC.".into()),
            version: Some("FX507VI.329".into()),
            release_date: Some("20250204000000.000000+000".into()),
        };
        let f = assess(&m, Some(&bios));
        assert_eq!((f.status, f.severity), (Status::Pass, Severity::Info));
        assert_eq!(f.evidence["release_date"], "2025-02-04");
        assert!(f.summary.contains("FX507VI.329"));
        assert_eq!(assess(&m, None).status, Status::Error);
    }
}
