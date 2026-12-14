//! BitLocker on the OS volume (DISK ENCRYPTION section of the audit script):
//! whether it is on, which cipher it uses, and how the key is protected at boot.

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
        Spec {
            id: "os.bitlocker.method",
            title: "BitLocker encryption method",
            severity: Severity::Low,
            description: "XTS-AES is the current BitLocker cipher; AES-CBC is older, and hardware (self-encrypting drive) encryption depends on drive firmware that has had serious flaws.",
            requires_admin: true,
            interval_mins: 24 * 60,
        }
        .build(probe!(live::method)),
        Spec {
            id: "os.bitlocker.protectors",
            title: "BitLocker start-up PIN",
            severity: Severity::Low,
            description: "With TPM-only protection a stolen laptop unlocks its drive at power-on; a start-up PIN (TPM+PIN) stops attacks on the boot path and memory.",
            requires_admin: true,
            interval_mins: 24 * 60,
        }
        .build(probe!(live::protectors)),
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

/// `Win32_EncryptableVolume.EncryptionMethod` as a name.
pub fn method_name(method: u32) -> String {
    match method {
        1 => "AES-CBC 128 with diffuser".into(),
        2 => "AES-CBC 256 with diffuser".into(),
        3 => "AES-CBC 128".into(),
        4 => "AES-CBC 256".into(),
        5 => "hardware encryption".into(),
        6 => "XTS-AES 128".into(),
        7 => "XTS-AES 256".into(),
        n => format!("method {n}"),
    }
}

/// Whether the volume is encrypted at all; the other BitLocker checks only judge encrypted drives.
fn encrypted(v: Option<&Volume>) -> Option<&Volume> {
    v.filter(|v| v.encryption_method != 0 && v.conversion_status != 0)
}

pub fn evaluate_method(meta: &CheckMeta, volume: Option<&Volume>) -> Finding {
    let Some(v) = encrypted(volume) else {
        return meta.not_applicable("The system drive is not encrypted").key("sum.os.bitlocker.method.not_encrypted", &[]);
    };
    let name = method_name(v.encryption_method);
    let f = match v.encryption_method {
        1..=4 => meta
            .warn(format!("The system drive uses the older {name} cipher"))
            .key("sum.os.bitlocker.method.cbc", &[("method", &name)])
            .remediation("New BitLocker drives use XTS-AES. Changing the cipher means turning BitLocker off and on again: decrypt (manage-bde -off C:), set 'Choose drive encryption method and cipher strength' to XTS-AES 256 in Group Policy, then encrypt again."),
        5 => with_severity(
            meta.warn("The system drive relies on the drive's own hardware encryption").key("sum.os.bitlocker.method.hardware", &[]),
            Severity::Medium,
        )
        .remediation("Self-encrypting drive firmware has had flaws that expose the data (CVE-2018-12037). Switch BitLocker to software XTS-AES: decrypt, block hardware encryption in Group Policy, then encrypt again."),
        _ => meta.pass(format!("The system drive uses {name}")).key("sum.os.bitlocker.method.ok", &[("method", &name)]),
    };
    f.evidence("drive", v.drive_letter.as_deref().unwrap_or("?")).evidence("encryption_method", name)
}

/// `GetKeyProtectorType` values.
pub fn protector_name(t: u32) -> &'static str {
    match t {
        1 => "TPM",
        2 => "startup key",
        3 => "recovery password",
        4 => "TPM and PIN",
        5 => "TPM and startup key",
        6 => "TPM, PIN and startup key",
        7 => "public key",
        8 => "passphrase",
        9 => "TPM certificate",
        10 => "Active Directory account",
        _ => "unknown",
    }
}

/// TPM-only is a Low warning on portable workstations only: desktops and
/// servers stay put, and a PIN would stop unattended restarts. Windows Home
/// (`home`) has device encryption without the Group Policy a PIN needs, so
/// there it is information, not a warning.
pub fn evaluate_protectors(
    meta: &CheckMeta,
    edition: Edition,
    home: bool,
    portable: bool,
    volume: Option<&Volume>,
    types: &[u32],
) -> Finding {
    if encrypted(volume).is_none() || types.is_empty() {
        return meta.not_applicable("The system drive is not encrypted").key("sum.os.bitlocker.protectors.none", &[]);
    }
    let preboot = types.iter().any(|t| matches!(t, 2 | 4..=6 | 8));
    let f = if preboot {
        meta.pass("BitLocker asks for a PIN, password or startup key before Windows starts").key("sum.os.bitlocker.protectors.preboot", &[])
    } else if portable && home {
        meta.pass("The drive unlocks with the TPM; Windows Home cannot add a start-up PIN").key("sum.os.bitlocker.protectors.tpm_home", &[])
    } else if portable && !edition.is_server() {
        meta.warn("This laptop's drive unlocks with the TPM alone, without a start-up PIN")
            .key("sum.os.bitlocker.protectors.tpm_only", &[])
            .remediation("Allow 'Require additional authentication at startup' in Group Policy, then add a PIN: manage-bde -protectors -add C: -TPMAndPIN.")
    } else {
        meta.pass("The drive unlocks with the TPM; a start-up PIN matters most on laptops")
            .key("sum.os.bitlocker.protectors.tpm_fixed", &[])
    };
    let mut names: Vec<&str> = types.iter().map(|t| protector_name(*t)).collect();
    names.dedup();
    f.evidence("protectors", names.join(", ")).evidence("recovery_password", types.contains(&3)).evidence("portable", portable)
}

/// The BitLocker WMI namespace is missing (Server without the feature): the
/// method and protector checks have nothing to judge.
pub fn evaluate_unavailable(meta: &CheckMeta) -> Finding {
    meta.not_applicable("BitLocker is not available on this computer").key("sum.os.bitlocker.unavailable", &[])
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
pub(crate) mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use serde::{Deserialize, Serialize};

    use super::*;
    use crate::util::win;

    const NAMESPACE: &str = r"ROOT\CIMV2\Security\MicrosoftVolumeEncryption";

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Row {
        #[serde(rename = "__Path")]
        path: Option<String>,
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

    /// Class marker for `exec_instance_method`.
    #[derive(Deserialize)]
    #[allow(non_camel_case_types)]
    struct Win32_EncryptableVolume {}

    #[derive(Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct ProtectorsIn {
        key_protector_type: u32,
    }

    #[derive(Deserialize)]
    struct ProtectorsOut {
        #[serde(rename = "VolumeKeyProtectorID")]
        ids: Option<Vec<String>>,
    }

    #[derive(Serialize)]
    struct TypeIn {
        #[serde(rename = "VolumeKeyProtectorID")]
        id: String,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct TypeOut {
        key_protector_type: Option<u32>,
    }

    /// The BitLocker namespace; the error keeps WMI's own text. Callers check
    /// [`feature_installed`] to tell a missing feature from a failure.
    fn connect() -> Result<wmi::WMIConnection, CheckError> {
        let con = wmi::WMIConnection::with_namespace_path(NAMESPACE).map_err(|e| CheckError::Wmi(format!("{NAMESPACE}: {e}")))?;
        // This namespace requires packet privacy on the connection.
        con.set_proxy_blanket(wmi::AuthLevel::PktPrivacy).map_err(|e| CheckError::Wmi(e.to_string()))?;
        Ok(con)
    }

    /// Windows Home (`EditionID` Core, CoreN, CoreSingleLanguage, ...).
    fn is_home() -> bool {
        win::string(&win::hklm(), r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "EditionID").is_some_and(|e| e.starts_with("Core"))
    }

    /// The OS volume and its WMI object path.
    fn os_volume_row(con: &wmi::WMIConnection) -> Result<Option<(Volume, Option<String>)>, CheckError> {
        let rows: Vec<Row> = con
            .raw_query(
                "SELECT __Path, DriveLetter, VolumeType, ProtectionStatus, ConversionStatus, EncryptionMethod FROM Win32_EncryptableVolume",
            )
            .map_err(|e| CheckError::Wmi(e.to_string()))?;
        let mut paths = Vec::new();
        let volumes: Vec<Volume> = rows
            .into_iter()
            .map(|r| {
                paths.push(r.path);
                Volume {
                    drive_letter: r.drive_letter,
                    volume_type: r.volume_type,
                    protection_status: r.protection_status.unwrap_or(2),
                    conversion_status: r.conversion_status.unwrap_or(u32::MAX),
                    encryption_method: r.encryption_method.unwrap_or(0),
                }
            })
            .collect();
        let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        Ok(find_os_volume(&volumes, &system_drive).map(|v| {
            let i = volumes.iter().position(|x| std::ptr::eq(x, v)).unwrap_or(0);
            (v.clone(), paths[i].clone())
        }))
    }

    fn portable() -> bool {
        let chassis: Vec<u32> = win::query::<Enclosure>(win::CIMV2, "SELECT ChassisTypes FROM Win32_SystemEnclosure")
            .unwrap_or_default()
            .into_iter()
            .flat_map(|e| e.chassis_types.unwrap_or_default())
            .collect();
        is_portable(&chassis)
    }

    pub fn os_volume(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let edition = ctx.platform.edition;
        let con = match connect() {
            Ok(con) => con,
            Err(_) if edition.is_server() && !feature_installed() => return Ok(vec![evaluate_feature_missing(meta)]),
            Err(e) => return Err(e),
        };
        let volume = os_volume_row(&con)?.map(|(v, _)| v);
        Ok(vec![evaluate(meta, edition, volume.as_ref(), portable())])
    }

    /// Whether the system drive is encrypted with protection on, for other
    /// checks (`os.storage.dumps`); `None` when BitLocker cannot be asked.
    /// Suspended protection leaves the key readable on the disk: `false`.
    pub fn system_drive_encrypted() -> Option<bool> {
        let (v, _) = os_volume_row(&connect().ok()?).ok()??;
        match (v.protection_status, v.conversion_status) {
            (1, _) => Some(true),
            (0, 0 | 1 | 3 | 5) => Some(false),
            _ => None,
        }
    }

    pub fn method(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let con = match connect() {
            Ok(con) => con,
            Err(_) if !feature_installed() => return Ok(vec![evaluate_unavailable(meta)]),
            Err(e) => return Err(e),
        };
        let volume = os_volume_row(&con)?.map(|(v, _)| v);
        Ok(vec![evaluate_method(meta, volume.as_ref())])
    }

    pub fn protectors(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let con = match connect() {
            Ok(con) => con,
            Err(_) if !feature_installed() => return Ok(vec![evaluate_unavailable(meta)]),
            Err(e) => return Err(e),
        };
        let row = os_volume_row(&con)?;
        let mut types = Vec::new();
        if let Some((_, Some(path))) = &row {
            let wmi_err = |e: wmi::WMIError| CheckError::Wmi(format!("GetKeyProtectors: {e}"));
            let out: ProtectorsOut = con
                .exec_instance_method::<Win32_EncryptableVolume, _>(path, "GetKeyProtectors", ProtectorsIn { key_protector_type: 0 })
                .map_err(wmi_err)?;
            for id in out.ids.unwrap_or_default() {
                let t: TypeOut =
                    con.exec_instance_method::<Win32_EncryptableVolume, _>(path, "GetKeyProtectorType", TypeIn { id }).map_err(wmi_err)?;
                types.extend(t.key_protector_type);
            }
        }
        types.sort_unstable();
        Ok(vec![evaluate_protectors(meta, ctx.platform.edition, is_home(), portable(), row.as_ref().map(|(v, _)| v), &types)])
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
    fn encryption_method() {
        let m = checks()[1].meta().clone();
        let with = |method| Volume { encryption_method: method, ..vol(1, 1) };
        assert_eq!(evaluate_method(&m, Some(&with(7))).status, Status::Pass);
        assert_eq!(evaluate_method(&m, Some(&with(6))).summary, "The system drive uses XTS-AES 128");
        let cbc = evaluate_method(&m, Some(&with(4)));
        assert_eq!((cbc.status, cbc.severity), (Status::Warn, Severity::Low));
        let hw = evaluate_method(&m, Some(&with(5)));
        assert_eq!((hw.status, hw.severity), (Status::Warn, Severity::Medium));
        assert_eq!(evaluate_method(&m, Some(&vol(0, 0))).status, Status::NotApplicable);
        assert_eq!(evaluate_method(&m, None).status, Status::NotApplicable);
    }

    #[test]
    fn key_protectors() {
        let m = checks()[2].meta().clone();
        let on = vol(1, 1);
        let p = |edition, portable, types: &[u32]| evaluate_protectors(&m, edition, false, portable, Some(&on), types);
        let laptop = p(Edition::Workstation, true, &[1, 3]);
        assert_eq!((laptop.status, laptop.severity), (Status::Warn, Severity::Low));
        assert_eq!(laptop.evidence["protectors"], "TPM, recovery password");
        assert_eq!(laptop.evidence["recovery_password"], "true");
        assert_eq!(p(Edition::Workstation, true, &[3, 4]).status, Status::Pass);
        assert_eq!(p(Edition::Workstation, false, &[1]).status, Status::Pass);
        assert_eq!(p(Edition::Server, true, &[1]).status, Status::Pass);
        assert_eq!(p(Edition::Workstation, true, &[]).status, Status::NotApplicable);
        assert_eq!(evaluate_protectors(&m, Edition::Workstation, false, true, Some(&vol(0, 0)), &[1]).status, Status::NotApplicable);
        // Windows Home: no Group Policy for a PIN, so device encryption with the TPM is information.
        let home = evaluate_protectors(&m, Edition::Workstation, true, true, Some(&on), &[1, 3]);
        assert_eq!((home.status, home.summary_key.unwrap().key.as_str()), (Status::Pass, "sum.os.bitlocker.protectors.tpm_home"));
        assert_eq!(evaluate_unavailable(&m).status, Status::NotApplicable);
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
