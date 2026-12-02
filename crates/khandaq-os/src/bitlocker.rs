//! BitLocker on the OS volume (DISK ENCRYPTION section of the audit script).

use khandaq_core::{Check, CheckMeta, Edition, Finding, Severity};

use crate::util::{Spec, probe, with_severity};

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.bitlocker.os_volume",
            title: "BitLocker on the system drive",
            severity: Severity::High,
            description: "A lost or stolen laptop without drive encryption exposes every file on it. High on portable workstations, Medium on desktops and servers.",
            requires_admin: true,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::os_volume)),
    ]
}

/// `Win32_SystemEnclosure.ChassisTypes` values for portable devices.
const PORTABLE_CHASSIS: &[u32] = &[8, 9, 10, 11, 12, 14, 18, 21, 30, 31, 32];

pub fn is_portable(chassis_types: &[u32]) -> bool {
    chassis_types.iter().any(|c| PORTABLE_CHASSIS.contains(c))
}

/// One `Win32_EncryptableVolume` row.
#[derive(Debug, Clone, Default)]
pub struct Volume {
    pub drive_letter: Option<String>,
    /// 0 = operating system volume (Windows 8+).
    pub volume_type: Option<u32>,
    /// 0 off, 1 on, 2 unknown (locked).
    pub protection_status: u32,
    /// 0 fully decrypted, 1 fully encrypted, 2 encrypting, 3 decrypting, 4/5 paused.
    pub conversion_status: u32,
    pub encryption_method: u32,
}

pub fn find_os_volume<'a>(volumes: &'a [Volume], system_drive: &str) -> Option<&'a Volume> {
    volumes
        .iter()
        .find(|v| v.volume_type == Some(0))
        .or_else(|| volumes.iter().find(|v| v.drive_letter.as_deref().is_some_and(|d| d.eq_ignore_ascii_case(system_drive))))
}

fn conversion_label(status: u32) -> &'static str {
    match status {
        0 => "fully decrypted",
        1 => "fully encrypted",
        2 => "encryption in progress",
        3 => "decryption in progress",
        4 => "encryption paused",
        5 => "decryption paused",
        _ => "unknown",
    }
}

/// High on a portable workstation; Medium on a desktop that stays put and on
/// servers, which sit in racks or VMs where disk theft is less likely.
pub fn severity(edition: Edition, portable: bool) -> Severity {
    if portable && !edition.is_server() { Severity::High } else { Severity::Medium }
}

pub fn evaluate(meta: &CheckMeta, edition: Edition, volume: Option<&Volume>, portable: bool) -> Finding {
    let severity = severity(edition, portable);
    let Some(v) = volume else {
        return meta.error("BitLocker did not report the system drive").key("sum.os.bitlocker.os_volume.missing", &[]);
    };
    let server = edition.is_server();
    let finding = match (v.protection_status, v.conversion_status) {
        (1, _) => meta.pass("The system drive is encrypted and BitLocker protection is on").key("sum.os.bitlocker.os_volume.on", &[]),
        (0, 1) => meta
            .fail("The system drive is encrypted but BitLocker protection is suspended").key("sum.os.bitlocker.os_volume.suspended", &[])
            .remediation("Resume protection: Control Panel > BitLocker Drive Encryption > Resume protection."),
        (_, 2) => meta.warn("BitLocker encryption of the system drive is still in progress").key("sum.os.bitlocker.os_volume.in_progress", &[]),
        (2, _) => meta.error("BitLocker reports the system drive's protection state as unknown").key("sum.os.bitlocker.os_volume.unknown", &[]),
        _ if server => meta
            .fail("The system drive is not encrypted").key("sum.os.bitlocker.os_volume.off", &[])
            .remediation("Turn on BitLocker for the OS volume (Enable-BitLocker -MountPoint C: -TpmProtector, or manage-bde -on C:) and escrow the recovery key in AD or your vault."),
        _ => meta
            .fail("The system drive is not encrypted").key("sum.os.bitlocker.os_volume.off", &[])
            .remediation("Turn on BitLocker (Control Panel > BitLocker Drive Encryption) or Device encryption (Settings > Privacy & security), and save the recovery key somewhere safe."),
    };
    with_severity(finding, severity)
        .evidence("drive", v.drive_letter.as_deref().unwrap_or("?"))
        .evidence("protection_status", v.protection_status)
        .evidence("conversion_status", conversion_label(v.conversion_status))
        .evidence("encryption_method", v.encryption_method)
        .evidence("portable", portable)
        .evidence("edition", format!("{edition:?}"))
}

/// Windows Server ships BitLocker as an optional feature; without it the
/// volume-encryption WMI namespace does not exist.
pub fn evaluate_feature_missing(meta: &CheckMeta) -> Finding {
    with_severity(
        meta.fail("The BitLocker feature is not installed, so the system drive is not encrypted")
            .key("sum.os.bitlocker.os_volume.no_feature", &[]),
        Severity::Medium,
    )
    .remediation(
        "Install-WindowsFeature BitLocker -IncludeAllSubFeature -IncludeManagementTools, restart, then enable BitLocker on the OS volume.",
    )
}

#[cfg(windows)]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use serde::Deserialize;

    use super::*;
    use crate::util::win;

    const NAMESPACE: &str = r"ROOT\CIMV2\Security\MicrosoftVolumeEncryption";

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Row {
        drive_letter: Option<String>,
        volume_type: Option<u32>,
        protection_status: Option<u32>,
        conversion_status: Option<u32>,
        encryption_method: Option<u32>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Enclosure {
        chassis_types: Option<Vec<u32>>,
    }

    pub fn os_volume(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let edition = ctx.platform.edition;
        // This namespace requires packet privacy on the connection.
        let con = match wmi::WMIConnection::with_namespace_path(NAMESPACE) {
            Ok(con) => con,
            Err(_) if edition.is_server() && !feature_installed() => return Ok(vec![evaluate_feature_missing(meta)]),
            Err(e) => return Err(CheckError::Wmi(format!("{NAMESPACE}: {e}"))),
        };
        con.set_proxy_blanket(wmi::AuthLevel::PktPrivacy).map_err(|e| CheckError::Wmi(e.to_string()))?;
        let rows: Vec<Row> = con
            .raw_query("SELECT DriveLetter, VolumeType, ProtectionStatus, ConversionStatus, EncryptionMethod FROM Win32_EncryptableVolume")
            .map_err(|e| CheckError::Wmi(e.to_string()))?;
        let volumes: Vec<Volume> = rows
            .into_iter()
            .map(|r| Volume {
                drive_letter: r.drive_letter,
                volume_type: r.volume_type,
                protection_status: r.protection_status.unwrap_or(2),
                conversion_status: r.conversion_status.unwrap_or(u32::MAX),
                encryption_method: r.encryption_method.unwrap_or(0),
            })
            .collect();

        let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let chassis: Vec<u32> = win::query::<Enclosure>(win::CIMV2, "SELECT ChassisTypes FROM Win32_SystemEnclosure")
            .unwrap_or_default()
            .into_iter()
            .flat_map(|e| e.chassis_types.unwrap_or_default())
            .collect();

        Ok(vec![evaluate(meta, edition, find_os_volume(&volumes, &system_drive), is_portable(&chassis))])
    }

    /// The BitLocker Drive Encryption service is registered only once the
    /// feature is installed on Server.
    fn feature_installed() -> bool {
        win::open(&win::hklm(), r"SYSTEM\CurrentControlSet\Services\BDESVC").is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    fn meta() -> CheckMeta {
        checks()[0].meta().clone()
    }

    fn vol(protection: u32, conversion: u32) -> Volume {
        Volume {
            drive_letter: Some("C:".into()),
            volume_type: Some(0),
            protection_status: protection,
            conversion_status: conversion,
            encryption_method: 7,
        }
    }

    #[test]
    fn portable_chassis() {
        assert!(is_portable(&[10]));
        assert!(is_portable(&[3, 31]));
        assert!(!is_portable(&[3]));
        assert!(!is_portable(&[]));
    }

    #[test]
    fn finds_os_volume_by_type_or_letter() {
        let data = Volume { drive_letter: Some("D:".into()), volume_type: Some(1), ..vol(0, 0) };
        let os_no_type = Volume { volume_type: None, ..vol(1, 1) };
        assert_eq!(find_os_volume(&[data.clone(), vol(1, 1)], "C:").unwrap().volume_type, Some(0));
        assert!(find_os_volume(&[data.clone(), os_no_type], "c:").is_some());
        assert!(find_os_volume(&[data], "C:").is_none());
    }

    #[test]
    fn protection_states() {
        let m = meta();
        let evaluate = |m: &CheckMeta, v: Option<&Volume>, portable| super::evaluate(m, Edition::Workstation, v, portable);
        let on = evaluate(&m, Some(&vol(1, 1)), true);
        assert_eq!(on.status, Status::Pass);

        let suspended = evaluate(&m, Some(&vol(0, 1)), true);
        assert_eq!((suspended.status, suspended.severity), (Status::Fail, Severity::High));
        assert!(suspended.summary.contains("suspended"));

        let off_desktop = evaluate(&m, Some(&vol(0, 0)), false);
        assert_eq!((off_desktop.status, off_desktop.severity), (Status::Fail, Severity::Medium));

        assert_eq!(evaluate(&m, Some(&vol(0, 2)), true).status, Status::Warn);
        assert_eq!(evaluate(&m, None, true).status, Status::Error);
    }

    #[test]
    fn severity_by_edition() {
        use crate::util::platform;
        let m = meta();
        let off = |edition, portable| super::evaluate(&m, edition, Some(&vol(0, 0)), portable);

        let laptop = off(platform(Edition::Workstation, 26100).edition, true);
        assert_eq!((laptop.status, laptop.severity), (Status::Fail, Severity::High));
        // Some server chassis/VMs report portable types; servers stay Medium.
        for edition in [Edition::Server, Edition::DomainController] {
            let f = off(platform(edition, 20348).edition, true);
            assert_eq!((f.status, f.severity), (Status::Fail, Severity::Medium));
            assert!(f.remediation.unwrap().contains("Enable-BitLocker"));
        }
        let missing = evaluate_feature_missing(&m);
        assert_eq!((missing.status, missing.severity), (Status::Fail, Severity::Medium));
    }
}
