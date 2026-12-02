//! `hw.boot.*`: UEFI boot mode, Secure Boot state, and the 2023 Secure Boot
//! certificate rollout.
//!
//! The Microsoft 2011 Secure Boot CAs expired in June and October 2026
//! (CVE-2026-21265). A device that still trusts only the 2011 CAs cannot take
//! new boot manager or DBX revocations, so a missing 2023 rollout is High.

use khandaq_core::{CheckError, CheckMeta, Finding, Severity};

use crate::sys::{self, FirmwareKind};
use crate::{HwCheck, SIX_HOURS};

const SECURE_BOOT_KEY: &str = r"SYSTEM\CurrentControlSet\Control\SecureBoot";
const STATE_KEY: &str = r"SYSTEM\CurrentControlSet\Control\SecureBoot\State";
const SERVICING_KEY: &str = r"SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing";

const SECURE_BOOT_REF: &str = "https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-secure-boot";
const CA2023_REF: &str = "https://support.microsoft.com/en-us/topic/registry-key-updates-for-secure-boot-windows-devices-with-it-managed-updates-a7be69c9-4634-42e1-9ca1-df06f43f360d";
const CA2023_EXPIRY_REF: &str =
    "https://support.microsoft.com/en-US/servicing/os/secure-boot/2025/06/windows-secure-boot-certificate-expiration-and-ca-updates";

pub fn uefi() -> HwCheck {
    HwCheck::new(
        "hw.boot.uefi",
        "UEFI boot mode",
        Severity::High,
        "Legacy BIOS (CSM) boot cannot use Secure Boot, VBS or measured boot.",
        false,
        SIX_HOURS,
        |m| Ok(vec![assess_uefi(m, sys::firmware_type()?)]),
    )
}

pub fn secure_boot() -> HwCheck {
    HwCheck::new(
        "hw.boot.secure_boot",
        "Secure Boot enabled",
        Severity::High,
        "Secure Boot stops unsigned bootloaders and bootkits from loading before Windows.",
        false,
        SIX_HOURS,
        |m| {
            let firmware = sys::firmware_type()?;
            let enabled = sys::reg_u32(STATE_KEY, "UEFISecureBootEnabled")?;
            Ok(vec![assess_secure_boot(m, firmware, enabled)])
        },
    )
}

pub fn ca2023() -> HwCheck {
    HwCheck::new(
        "hw.boot.ca2023",
        "Secure Boot 2023 certificates",
        Severity::High,
        "The 2011 Microsoft Secure Boot certificates expired in 2026; the 2023 replacements must be installed.",
        false,
        SIX_HOURS,
        |m| Ok(vec![assess_ca2023(m, &Ca2023State::read()?)]),
    )
}

fn assess_uefi(m: &CheckMeta, firmware: FirmwareKind) -> Finding {
    match firmware {
        FirmwareKind::Uefi => m.pass("Windows booted in UEFI mode").key("sum.hw.boot.uefi.uefi", &[]).evidence("firmware_type", "uefi"),
        FirmwareKind::Bios => m
            .fail("Windows booted in legacy BIOS mode")
            .key("sum.hw.boot.uefi.bios", &[])
            .evidence("firmware_type", "bios")
            .remediation(
                "Convert the system disk to GPT (mbr2gpt /convert), then switch the firmware from \
                 Legacy/CSM to UEFI and enable Secure Boot.",
            )
            .reference(SECURE_BOOT_REF),
        FirmwareKind::Unknown => m.error("Firmware type could not be determined").key("sum.hw.boot.uefi.unknown", &[]),
    }
}

fn assess_secure_boot(m: &CheckMeta, firmware: FirmwareKind, enabled: Option<u32>) -> Finding {
    let finding = match (firmware, enabled) {
        (_, Some(1)) => m.pass("Secure Boot is enabled").key("sum.hw.boot.secure_boot.on", &[]),
        (FirmwareKind::Bios, _) => m
            .fail("Secure Boot is unavailable because the machine boots in legacy BIOS mode")
            .key("sum.hw.boot.secure_boot.legacy_bios", &[])
            .remediation("Switch the firmware to UEFI mode (see hw.boot.uefi), then enable Secure Boot."),
        (_, Some(_)) => m
            .fail("Secure Boot is turned off")
            .key("sum.hw.boot.secure_boot.off", &[])
            .remediation("Enable Secure Boot in the UEFI/BIOS setup (usually under Boot or Security)."),
        (_, None) => m.error("Secure Boot state is not reported by Windows").key("sum.hw.boot.secure_boot.not_reported", &[]),
    };
    finding.evidence("UEFISecureBootEnabled", enabled.map_or("missing".into(), |v| v.to_string())).reference(SECURE_BOOT_REF)
}

/// Registry values describing the 2023 CA rollout.
#[derive(Debug, Default, Clone)]
struct Ca2023State {
    secure_boot_enabled: Option<u32>,
    /// `NotStarted`, `InProgress` or `Updated`.
    status: Option<String>,
    error: Option<u32>,
    /// 0: 2023 CA not in DB; 1: in DB; 2: in DB and booting the 2023-signed boot manager.
    capable: Option<u32>,
    /// Bitmask of updates queued for the Secure-Boot-Update task.
    available_updates: Option<u32>,
}

impl Ca2023State {
    fn read() -> Result<Self, CheckError> {
        Ok(Self {
            secure_boot_enabled: sys::reg_u32(STATE_KEY, "UEFISecureBootEnabled")?,
            status: sys::reg_string(SERVICING_KEY, "UEFICA2023Status")?,
            error: sys::reg_u32(SERVICING_KEY, "UEFICA2023Error")?,
            capable: sys::reg_u32(SERVICING_KEY, "WindowsUEFICA2023Capable")?,
            available_updates: sys::reg_u32(SECURE_BOOT_KEY, "AvailableUpdates")?,
        })
    }
}

fn assess_ca2023(m: &CheckMeta, s: &Ca2023State) -> Finding {
    if s.secure_boot_enabled != Some(1) {
        return m
            .not_applicable("Secure Boot is off, so certificate servicing does not apply (see hw.boot.secure_boot)")
            .key("sum.hw.boot.ca2023.secure_boot_off", &[]);
    }
    let status = s.status.as_deref().map(str::trim).unwrap_or("");
    let updated = status.eq_ignore_ascii_case("Updated") || s.capable == Some(2);
    let remediation = "Install the latest Windows cumulative update and the newest UEFI/BIOS from the device maker, \
                       then reboot twice. IT-managed devices can queue the rollout by setting \
                       HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\AvailableUpdates to 0x5944.";

    let finding = match s.error {
        Some(code) if code != 0 && !updated => m
            .fail("The 2023 Secure Boot certificate update failed")
            .key("sum.hw.boot.ca2023.failed", &[])
            .evidence("UEFICA2023Error", format!("{code:#x}"))
            .remediation(format!(
                "{remediation} Check the System event log (source TPM-WMI / Secure Boot) for the failure reason; \
                 a firmware update is often required."
            )),
        _ if updated => m.pass("The 2023 Secure Boot certificates are installed and in use").key("sum.hw.boot.ca2023.ok", &[]),
        _ if s.capable == Some(1) => m
            .warn("The 2023 Secure Boot certificate is installed, but the boot manager is still signed by the expired 2011 CA")
            .key("sum.hw.boot.ca2023.old_boot_manager", &[])
            .remediation(remediation),
        _ if status.eq_ignore_ascii_case("InProgress") => m
            .warn("The 2023 Secure Boot certificate update is in progress")
            .key("sum.hw.boot.ca2023.in_progress", &[])
            .remediation(remediation),
        _ => m
            .fail("The 2023 Secure Boot certificates are not installed; the 2011 certificates have expired")
            .key("sum.hw.boot.ca2023.missing", &[])
            .remediation(remediation),
    };
    finding
        .evidence("UEFICA2023Status", if status.is_empty() { "missing" } else { status })
        .evidence("WindowsUEFICA2023Capable", s.capable.map_or("missing".into(), |v| v.to_string()))
        .evidence("AvailableUpdates", s.available_updates.map_or("missing".into(), |v| format!("{v:#x}")))
        .reference("CVE-2026-21265")
        .reference(CA2023_REF)
        .reference(CA2023_EXPIRY_REF)
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    #[test]
    fn uefi_mode() {
        let m = uefi().meta;
        assert_eq!(assess_uefi(&m, FirmwareKind::Uefi).status, Status::Pass);
        assert_eq!(assess_uefi(&m, FirmwareKind::Bios).status, Status::Fail);
        assert_eq!(assess_uefi(&m, FirmwareKind::Unknown).status, Status::Error);
    }

    #[test]
    fn secure_boot_state() {
        let m = secure_boot().meta;
        assert_eq!(assess_secure_boot(&m, FirmwareKind::Uefi, Some(1)).status, Status::Pass);
        assert_eq!(assess_secure_boot(&m, FirmwareKind::Uefi, Some(0)).status, Status::Fail);
        assert_eq!(assess_secure_boot(&m, FirmwareKind::Bios, None).status, Status::Fail);
        assert_eq!(assess_secure_boot(&m, FirmwareKind::Uefi, None).status, Status::Error);
    }

    fn on(status: &str) -> Ca2023State {
        Ca2023State { secure_boot_enabled: Some(1), status: Some(status.into()), ..Default::default() }
    }

    #[test]
    fn ca2023_rollout() {
        let m = ca2023().meta;
        let check = |s: Ca2023State| {
            let f = assess_ca2023(&m, &s);
            (f.status, f.severity)
        };

        assert_eq!(check(on("Updated")).0, Status::Pass);
        assert_eq!(check(Ca2023State { capable: Some(2), ..on("") }).0, Status::Pass);
        assert_eq!(check(Ca2023State { capable: Some(1), ..on("InProgress") }), (Status::Warn, Severity::High));
        assert_eq!(check(on("InProgress")), (Status::Warn, Severity::High));
        assert_eq!(check(on("NotStarted")), (Status::Fail, Severity::High));
        assert_eq!(check(Ca2023State { secure_boot_enabled: Some(1), ..Default::default() }).0, Status::Fail);
        assert_eq!(check(Ca2023State { error: Some(0x800f0922), ..on("InProgress") }).0, Status::Fail);
        // A stale error value does not override a completed rollout.
        assert_eq!(check(Ca2023State { error: Some(5), ..on("Updated") }).0, Status::Pass);
        assert_eq!(check(Ca2023State { secure_boot_enabled: Some(0), ..on("NotStarted") }).0, Status::NotApplicable);
    }
}
