//! `hw.boot.uefi`, `hw.boot.secure_boot` and `hw.boot.shim` on Linux.
//!
//! Boot mode: the kernel creates `/sys/firmware/efi` only when it was started
//! by UEFI firmware. Secure Boot: the `SecureBoot` EFI global variable in
//! efivarfs (world-readable), falling back to `mokutil --sb-state`. Shim:
//! Ubuntu boots signed kernels through shim, whose `MokSBStateRT` variable
//! says whether a user turned its signature validation off.

use khandaq_core::{CheckMeta, Finding, Severity};

use super::{LinuxCheck, WSL_FIRMWARE, sys};
use crate::{SIX_HOURS, WithSeverity};

const EFI_DIR: &str = "/sys/firmware/efi";
const EFIVARS: &str = "/sys/firmware/efi/efivars";
const GLOBAL_GUID: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
const SHIM_GUID: &str = "605dab50-e046-4300-abb6-3dd810dd8b23";
/// Kernel 5.12+ mirrors shim's runtime MOK tables here (they may be too large for efivars).
const MOK_VARIABLES: &str = "/sys/firmware/efi/mok-variables";

const SECURE_BOOT_REF: &str = "https://wiki.ubuntu.com/UEFI/SecureBoot";
const SHIM_REF: &str = "https://github.com/rhboot/shim/blob/main/MokVars.txt";

pub fn uefi() -> LinuxCheck {
    LinuxCheck::new(
        "hw.boot.uefi",
        "UEFI boot mode",
        Severity::High,
        "Legacy BIOS (CSM) boot cannot use Secure Boot, kernel lockdown or measured boot.",
        false,
        SIX_HOURS,
        WSL_FIRMWARE,
        |m| Ok(vec![assess_uefi(m, sys::exists(EFI_DIR))]),
    )
}

pub fn secure_boot() -> LinuxCheck {
    LinuxCheck::new(
        "hw.boot.secure_boot",
        "Secure Boot enabled",
        Severity::High,
        "Secure Boot stops unsigned bootloaders, kernels and bootkits from loading.",
        false,
        SIX_HOURS,
        WSL_FIRMWARE,
        |m| Ok(vec![assess_secure_boot(m, &SecureBootState::read())]),
    )
}

pub fn shim() -> LinuxCheck {
    LinuxCheck::new(
        "hw.boot.shim",
        "Shim and Machine Owner Keys",
        Severity::Info,
        "Shim verifies the kernel against Secure Boot and Machine Owner Key (MOK) certificates; disabling its validation bypasses Secure Boot.",
        false,
        SIX_HOURS,
        WSL_FIRMWARE,
        |m| Ok(vec![assess_shim(m, &ShimState::read())]),
    )
}

fn efivar(name: &str, guid: &str) -> Option<Vec<u8>> {
    sys::read_bytes(&format!("{EFIVARS}/{name}-{guid}"))
}

/// efivarfs files start with a 4-byte attribute mask; the value follows.
fn efivar_u8(raw: &[u8]) -> Option<u8> {
    raw.get(4).copied()
}

fn assess_uefi(m: &CheckMeta, efi: bool) -> Finding {
    if efi {
        m.pass("The system booted in UEFI mode").key("sum.hw.boot.uefi.uefi_linux", &[]).evidence("firmware_type", "uefi")
    } else {
        m.fail("The system booted in legacy BIOS mode")
            .key("sum.hw.boot.uefi.bios_linux", &[])
            .evidence("firmware_type", "bios")
            .evidence("path", format!("{EFI_DIR} missing"))
            .remediation(
                "Switch the firmware from Legacy/CSM to UEFI. Ubuntu needs an EFI system partition and a \
                 GPT disk to boot that way; reinstalling is usually simplest.",
            )
            .reference(SECURE_BOOT_REF)
    }
}

/// What `mokutil --sb-state` reported.
#[derive(Debug, Clone, Copy, PartialEq)]
enum MokutilSb {
    Enabled,
    Disabled,
    /// No EFI variables or no Secure Boot support.
    Unsupported,
    Unknown,
}

fn parse_mokutil_sb(text: &str) -> MokutilSb {
    let t = text.to_ascii_lowercase();
    if t.contains("secureboot enabled") {
        MokutilSb::Enabled
    } else if t.contains("secureboot disabled") {
        MokutilSb::Disabled
    } else if t.contains("not supported") || t.contains("doesn't support") {
        MokutilSb::Unsupported
    } else {
        MokutilSb::Unknown
    }
}

/// Shim reports this when `mokutil --disable-validation` took effect.
fn mokutil_says_validation_disabled(text: &str) -> bool {
    text.to_ascii_lowercase().contains("validation is disabled")
}

#[derive(Debug, Default, Clone)]
struct SecureBootState {
    efi: bool,
    /// Value byte of `SecureBoot-<global>`.
    secure_boot: Option<u8>,
    /// Value byte of `SetupMode-<global>`: 1 means no Platform Key is enrolled.
    setup_mode: Option<u8>,
    /// Combined stdout/stderr of `mokutil --sb-state`, only read when efivars are unreadable.
    mokutil: Option<String>,
}

impl SecureBootState {
    fn read() -> Self {
        let efi = sys::exists(EFI_DIR);
        let secure_boot = efivar("SecureBoot", GLOBAL_GUID).as_deref().and_then(efivar_u8);
        let mokutil = if efi && secure_boot.is_none() { mokutil_sb_state() } else { None };
        Self { efi, secure_boot, setup_mode: efivar("SetupMode", GLOBAL_GUID).as_deref().and_then(efivar_u8), mokutil }
    }
}

fn mokutil_sb_state() -> Option<String> {
    sys::run("mokutil", &["--sb-state"], sys::CMD_TIMEOUT).map(|o| format!("{}{}", o.stdout, o.stderr))
}

fn assess_secure_boot(m: &CheckMeta, s: &SecureBootState) -> Finding {
    if !s.efi {
        return m
            .fail("Secure Boot is unavailable because the machine boots in legacy BIOS mode")
            .key("sum.hw.boot.secure_boot.legacy_bios", &[])
            .remediation("Switch the firmware to UEFI mode (see hw.boot.uefi), then enable Secure Boot.")
            .reference(SECURE_BOOT_REF);
    }
    let turn_on = "Enable Secure Boot in the UEFI/BIOS setup (usually under Boot or Security). Ubuntu's \
                   signed shim, GRUB and kernel boot with it on; unsigned DKMS modules need a MOK enrolled.";
    let finding = match (s.secure_boot, s.mokutil.as_deref().map(parse_mokutil_sb)) {
        (Some(1), _) => m.pass("Secure Boot is enabled").key("sum.hw.boot.secure_boot.on", &[]).evidence("source", "efivars"),
        (Some(_), _) if s.setup_mode == Some(1) => m
            .fail("Secure Boot is off and the firmware is in Setup Mode (no Platform Key enrolled)")
            .key("sum.hw.boot.secure_boot.setup_mode", &[])
            .evidence("source", "efivars")
            .remediation("Restore the factory Secure Boot keys in the UEFI/BIOS setup, then enable Secure Boot."),
        (Some(_), _) => {
            m.fail("Secure Boot is turned off").key("sum.hw.boot.secure_boot.off", &[]).evidence("source", "efivars").remediation(turn_on)
        }
        (None, Some(MokutilSb::Enabled)) => {
            m.pass("Secure Boot is enabled").key("sum.hw.boot.secure_boot.on", &[]).evidence("source", "mokutil")
        }
        (None, Some(MokutilSb::Disabled)) => {
            m.fail("Secure Boot is turned off").key("sum.hw.boot.secure_boot.off", &[]).evidence("source", "mokutil").remediation(turn_on)
        }
        (None, Some(MokutilSb::Unsupported)) => m
            .fail("The firmware does not expose Secure Boot")
            .key("sum.hw.boot.secure_boot.not_exposed", &[])
            .evidence("source", "mokutil")
            .remediation(turn_on),
        (None, Some(MokutilSb::Unknown)) => {
            m.error("mokutil --sb-state gave an unrecognised answer").key("sum.hw.boot.secure_boot.mokutil_unknown", &[])
        }
        (None, None) => m
            .error("Secure Boot state could not be read: efivars unreadable and mokutil not installed")
            .key("sum.hw.boot.secure_boot.unreadable", &[]),
    };
    finding
        .evidence("SecureBoot", s.secure_boot.map_or("unreadable".into(), |v| v.to_string()))
        .evidence("SetupMode", s.setup_mode.map_or("unreadable".into(), |v| v.to_string()))
        .evidence("mokutil", s.mokutil.as_deref().map(str::trim).unwrap_or("not run"))
        .reference(SECURE_BOOT_REF)
}

#[derive(Debug, Default, Clone)]
struct ShimState {
    efi: bool,
    /// Value byte of `MokSBStateRT`: 1 when shim validation is disabled. Absent when enforcing.
    sb_state_rt: Option<u8>,
    /// Raw `MokListRT` (EFI signature lists), from mok-variables or efivars.
    mok_list: Option<Vec<u8>>,
    mokutil: Option<String>,
}

impl ShimState {
    fn read() -> Self {
        let efi = sys::exists(EFI_DIR);
        let mok_list = sys::read_bytes(&format!("{MOK_VARIABLES}/MokListRT"))
            .or_else(|| efivar("MokListRT", SHIM_GUID).map(|raw| raw.get(4..).unwrap_or_default().to_vec()));
        Self {
            efi,
            sb_state_rt: efivar("MokSBStateRT", SHIM_GUID).as_deref().and_then(efivar_u8),
            mok_list,
            mokutil: if efi { mokutil_sb_state() } else { None },
        }
    }
}

/// Counts signatures in a list of `EFI_SIGNATURE_LIST` structures.
fn count_signatures(mut data: &[u8]) -> Option<usize> {
    let u32_at = |d: &[u8], at: usize| d.get(at..at + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize);
    let mut count = 0;
    while !data.is_empty() {
        // SignatureType GUID (16), ListSize, HeaderSize, SignatureSize.
        let (list, header, sig) = (u32_at(data, 16)?, u32_at(data, 20)?, u32_at(data, 24)?);
        if list < 28 + header || list > data.len() || sig == 0 {
            return None;
        }
        count += (list - 28 - header) / sig;
        data = &data[list..];
    }
    Some(count)
}

fn assess_shim(m: &CheckMeta, s: &ShimState) -> Finding {
    if !s.efi {
        return m.not_applicable("Legacy BIOS boot does not use shim (see hw.boot.uefi)").key("sum.hw.boot.shim.legacy_bios", &[]);
    }
    let disabled = s.sb_state_rt == Some(1) || s.mokutil.as_deref().is_some_and(mokutil_says_validation_disabled);
    let moks = s.mok_list.as_deref().and_then(count_signatures);
    let finding = if disabled {
        m.warn("Shim signature validation is disabled, so Secure Boot does not verify the kernel")
            .key("sum.hw.boot.shim.disabled", &[])
            .with_severity(Severity::Medium)
            .remediation("Run `sudo mokutil --enable-validation`, reboot and confirm the change in the blue MokManager screen.")
    } else {
        match moks {
            Some(n) => m
                .pass(format!(
                    "Shim enforces signature validation; {n} Machine Owner Key {} trusted",
                    khandaq_core::plural(n, "certificate", "certificates")
                ))
                .key("sum.hw.boot.shim.ok_count", &[("n", &n.to_string())]),
            None => m.pass("Shim validation is not disabled").key("sum.hw.boot.shim.ok", &[]),
        }
    };
    finding
        .evidence("MokSBStateRT", s.sb_state_rt.map_or("absent".into(), |v| v.to_string()))
        .evidence("mok_list_entries", moks.map_or("unknown".into(), |n| n.to_string()))
        .reference(SHIM_REF)
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    #[test]
    fn uefi_mode() {
        let m = uefi().meta;
        assert_eq!(assess_uefi(&m, true).status, Status::Pass);
        assert_eq!(assess_uefi(&m, false).status, Status::Fail);
    }

    #[test]
    fn reads_efivar_value_after_attributes() {
        assert_eq!(efivar_u8(&[0x06, 0, 0, 0, 1]), Some(1));
        assert_eq!(efivar_u8(&[0x06, 0, 0, 0]), None);
    }

    #[test]
    fn mokutil_output() {
        assert_eq!(parse_mokutil_sb("SecureBoot enabled\n"), MokutilSb::Enabled);
        assert_eq!(parse_mokutil_sb("SecureBoot disabled\nPlatform is in Setup Mode\n"), MokutilSb::Disabled);
        assert_eq!(parse_mokutil_sb("EFI variables are not supported on this system\n"), MokutilSb::Unsupported);
        assert_eq!(parse_mokutil_sb("This system doesn't support Secure Boot\n"), MokutilSb::Unsupported);
        assert_eq!(parse_mokutil_sb(""), MokutilSb::Unknown);
        assert!(mokutil_says_validation_disabled("SecureBoot enabled\nSecureBoot validation is disabled in shim\n"));
    }

    fn uefi_with(secure_boot: Option<u8>) -> SecureBootState {
        SecureBootState { efi: true, secure_boot, setup_mode: Some(0), mokutil: None }
    }

    #[test]
    fn secure_boot_state() {
        let m = secure_boot().meta;
        let status = |s: SecureBootState| assess_secure_boot(&m, &s).status;
        assert_eq!(status(uefi_with(Some(1))), Status::Pass);
        assert_eq!(status(uefi_with(Some(0))), Status::Fail);
        assert_eq!(status(SecureBootState { setup_mode: Some(1), ..uefi_with(Some(0)) }), Status::Fail);
        assert_eq!(status(SecureBootState::default()), Status::Fail);
        assert_eq!(status(uefi_with(None)), Status::Error);

        let via_mokutil = |out: &str| SecureBootState { mokutil: Some(out.into()), ..uefi_with(None) };
        let f = assess_secure_boot(&m, &via_mokutil("SecureBoot enabled\n"));
        assert_eq!((f.status, f.evidence["source"].as_str()), (Status::Pass, "mokutil"));
        assert_eq!(status(via_mokutil("SecureBoot disabled\n")), Status::Fail);
        assert_eq!(status(via_mokutil("garbage")), Status::Error);
    }

    /// One X.509 signature list holding `n` 100-byte entries.
    fn sig_list(n: usize) -> Vec<u8> {
        let size = 28 + n * 100;
        let mut v = vec![0u8; 16];
        v.extend((size as u32).to_le_bytes());
        v.extend(0u32.to_le_bytes());
        v.extend(100u32.to_le_bytes());
        v.resize(size, 0xaa);
        v
    }

    #[test]
    fn counts_mok_signatures() {
        let mut data = sig_list(1);
        data.extend(sig_list(2));
        assert_eq!(count_signatures(&data), Some(3));
        assert_eq!(count_signatures(&[]), Some(0));
        assert_eq!(count_signatures(&data[..40]), None);
    }

    #[test]
    fn shim_state() {
        let m = shim().meta;
        let on = ShimState { efi: true, mok_list: Some(sig_list(2)), ..Default::default() };
        let f = assess_shim(&m, &on);
        assert_eq!((f.status, f.severity), (Status::Pass, Severity::Info));
        assert_eq!(f.evidence["mok_list_entries"], "2");

        let off = ShimState { sb_state_rt: Some(1), ..on.clone() };
        assert_eq!(assess_shim(&m, &off).status, Status::Warn);
        let off = ShimState { mokutil: Some("SecureBoot validation is disabled in shim".into()), ..on };
        assert_eq!(assess_shim(&m, &off).status, Status::Warn);

        assert_eq!(assess_shim(&m, &ShimState::default()).status, Status::NotApplicable);
    }
}
