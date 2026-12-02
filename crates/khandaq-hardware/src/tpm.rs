//! `hw.tpm.*`: a TPM 2.0 that is enabled and activated backs BitLocker,
//! Windows Hello, Credential Guard key protection and measured boot.
//!
//! Presence and version come from TBS (`Tbsi_GetDeviceInfo`), which works
//! without elevation. Enabled/activated state needs `Win32_Tpm`, which only
//! answers administrators.

use khandaq_core::{CheckMeta, Finding, Severity};
use serde::Deserialize;

use crate::sys::{self, TbsTpm};
use crate::{HwCheck, SIX_HOURS, WithSeverity};

const TPM_REF: &str = "https://learn.microsoft.com/en-us/windows/security/hardware-security/tpm/tpm-recommendations";

pub fn present() -> HwCheck {
    HwCheck::new(
        "hw.tpm.present",
        "TPM present",
        Severity::High,
        "A Trusted Platform Module protects disk encryption keys and credentials.",
        false,
        SIX_HOURS,
        |m| Ok(vec![assess_present(m, sys::tbs_tpm()?)]),
    )
}

pub fn version() -> HwCheck {
    HwCheck::new(
        "hw.tpm.version",
        "TPM version 2.0",
        Severity::Medium,
        "TPM 1.2 lacks the algorithms and features Windows 11 security relies on.",
        false,
        SIX_HOURS,
        |m| Ok(vec![assess_version(m, sys::tbs_tpm()?)]),
    )
}

pub fn ready() -> HwCheck {
    HwCheck::new(
        "hw.tpm.ready",
        "TPM enabled and activated",
        Severity::High,
        "A TPM that is disabled or deactivated in firmware cannot protect keys.",
        true,
        SIX_HOURS,
        |m| {
            let tpms: Vec<Win32Tpm> = sys::wmi_query(
                r"ROOT\CIMV2\Security\MicrosoftTpm",
                "SELECT IsEnabled_InitialValue, IsActivated_InitialValue, IsOwned_InitialValue, \
                 SpecVersion, ManufacturerIdTxt, ManufacturerVersion FROM Win32_Tpm",
            )?;
            Ok(vec![assess_ready(m, tpms.first())])
        },
    )
}

fn assess_present(m: &CheckMeta, tpm: TbsTpm) -> Finding {
    match tpm {
        TbsTpm::NotFound => m
            .fail("No TPM was found")
            .key("sum.hw.tpm.present.missing", &[])
            .remediation(
                "Enable the TPM (often called PTT on Intel or fTPM on AMD) in the UEFI/BIOS setup. \
                 If the machine has none, plan to replace it.",
            )
            .reference(TPM_REF),
        tpm => m.pass("A TPM is present").key("sum.hw.tpm.present.ok", &[]).evidence("tbs_version", tbs_label(tpm)),
    }
}

fn assess_version(m: &CheckMeta, tpm: TbsTpm) -> Finding {
    match tpm {
        TbsTpm::V20 => m.pass("TPM implements spec version 2.0").key("sum.hw.tpm.version.v20", &[]).evidence("tbs_version", "2.0"),
        TbsTpm::V12 => m
            .fail("TPM only implements spec version 1.2")
            .key("sum.hw.tpm.version.v12", &[])
            .evidence("tbs_version", "1.2")
            .remediation("Check for a firmware update that switches the TPM to 2.0 mode, or replace the machine.")
            .reference(TPM_REF),
        TbsTpm::NotFound => m.not_applicable("No TPM present (see hw.tpm.present)").key("sum.common.no_tpm", &[]),
        TbsTpm::Unknown(v) => {
            m.error("TPM version could not be determined").key("sum.hw.tpm.version.unknown", &[]).evidence("tbs_version_raw", v)
        }
    }
}

fn tbs_label(tpm: TbsTpm) -> String {
    match tpm {
        TbsTpm::V20 => "2.0".into(),
        TbsTpm::V12 => "1.2".into(),
        TbsTpm::NotFound => "none".into(),
        TbsTpm::Unknown(v) => format!("unknown ({v})"),
    }
}

/// Subset of `Win32_Tpm`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Win32Tpm {
    #[serde(rename = "IsEnabled_InitialValue")]
    is_enabled: Option<bool>,
    #[serde(rename = "IsActivated_InitialValue")]
    is_activated: Option<bool>,
    #[serde(rename = "IsOwned_InitialValue")]
    is_owned: Option<bool>,
    spec_version: Option<String>,
    manufacturer_id_txt: Option<String>,
    manufacturer_version: Option<String>,
}

fn assess_ready(m: &CheckMeta, tpm: Option<&Win32Tpm>) -> Finding {
    let Some(tpm) = tpm else {
        return m
            .fail("No TPM is visible to Windows")
            .key("sum.hw.tpm.ready.not_visible", &[])
            .remediation("Enable the TPM (PTT/fTPM) in the UEFI/BIOS setup.")
            .reference(TPM_REF);
    };
    let fmt = |v: Option<bool>| v.map_or("unknown".to_string(), |b| b.to_string());
    let spec = tpm.spec_version.as_deref().unwrap_or("").to_string();
    let with_evidence = |f: Finding| {
        f.evidence("enabled", fmt(tpm.is_enabled))
            .evidence("activated", fmt(tpm.is_activated))
            .evidence("owned", fmt(tpm.is_owned))
            .evidence("spec_version", &spec)
            .evidence("manufacturer", tpm.manufacturer_id_txt.as_deref().unwrap_or("").trim())
            .evidence("manufacturer_version", tpm.manufacturer_version.as_deref().unwrap_or(""))
    };

    let finding = match (tpm.is_enabled, tpm.is_activated) {
        (Some(true), Some(true)) if spec_major(&spec) == Some(2) => {
            m.pass("TPM 2.0 is enabled and activated").key("sum.hw.tpm.ready.ok", &[])
        }
        (Some(true), Some(true)) => m
            .warn("TPM is enabled and activated but does not report spec version 2.0")
            .key("sum.hw.tpm.ready.not_v2", &[])
            .with_severity(Severity::Medium),
        (Some(false), _) | (_, Some(false)) => m
            .fail("TPM is present but disabled or deactivated")
            .key("sum.hw.tpm.ready.off", &[])
            .remediation("Enable and activate the TPM in the UEFI/BIOS setup, then run tpm.msc to confirm it is ready."),
        _ => m.error("TPM state could not be read").key("sum.hw.tpm.ready.unreadable", &[]),
    };
    with_evidence(finding).reference(TPM_REF)
}

/// `SpecVersion` looks like `"2.0, 0, 1.59"`; the first field is the TPM family.
fn spec_major(spec: &str) -> Option<u32> {
    spec.split(',').next()?.trim().split('.').next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    fn meta() -> CheckMeta {
        ready().meta
    }

    #[test]
    fn presence_and_version() {
        let m = present().meta;
        assert_eq!(assess_present(&m, TbsTpm::NotFound).status, Status::Fail);
        assert_eq!(assess_present(&m, TbsTpm::V12).status, Status::Pass);
        let v = version().meta;
        assert_eq!(assess_version(&v, TbsTpm::V20).status, Status::Pass);
        assert_eq!(assess_version(&v, TbsTpm::V12).status, Status::Fail);
        assert_eq!(assess_version(&v, TbsTpm::NotFound).status, Status::NotApplicable);
        assert_eq!(assess_version(&v, TbsTpm::Unknown(9)).status, Status::Error);
    }

    #[test]
    fn ready_states() {
        let ok =
            Win32Tpm { is_enabled: Some(true), is_activated: Some(true), spec_version: Some("2.0, 0, 1.59".into()), ..Default::default() };
        assert_eq!(assess_ready(&meta(), Some(&ok)).status, Status::Pass);

        let off = Win32Tpm { is_activated: Some(false), ..ok };
        assert_eq!(assess_ready(&meta(), Some(&off)).status, Status::Fail);

        let old = Win32Tpm { spec_version: Some("1.2, 2, 3".into()), is_activated: Some(true), ..off };
        let f = assess_ready(&meta(), Some(&old));
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Medium));

        assert_eq!(assess_ready(&meta(), Some(&Win32Tpm::default())).status, Status::Error);
        assert_eq!(assess_ready(&meta(), None).status, Status::Fail);
    }

    #[test]
    fn parses_spec_version() {
        assert_eq!(spec_major("2.0, 0, 1.59"), Some(2));
        assert_eq!(spec_major("1.2, 2, 3"), Some(1));
        assert_eq!(spec_major(""), None);
    }
}
