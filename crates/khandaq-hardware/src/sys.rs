//! Thin wrappers over the Windows data sources the checks read. Everything
//! here only fetches raw values; decisions live in the check modules so they
//! can be unit-tested with fixed inputs. Non-Windows builds get stubs.

// Off Windows the stubs never build these values; only tests do.
#![cfg_attr(not(windows), allow(dead_code))]

use khandaq_core::CheckError;
use serde::de::DeserializeOwned;

/// How the firmware booted this OS (`GetFirmwareType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirmwareKind {
    Uefi,
    Bios,
    Unknown,
}

/// TPM version reported by TBS (`Tbsi_GetDeviceInfo`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TbsTpm {
    NotFound,
    V12,
    V20,
    Unknown(u32),
}

/// Outcome of an `NtQuerySystemInformation` call for a fixed-size `u32` class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NtQuery {
    Ok(u32, Option<u32>),
    /// The OS does not know this information class.
    Unsupported,
    Failed(i32),
}

#[cfg(windows)]
pub const STATUS_INVALID_INFO_CLASS: i32 = 0xC000_0003_u32 as i32;
#[cfg(windows)]
pub const STATUS_NOT_IMPLEMENTED: i32 = 0xC000_0002_u32 as i32;

#[cfg(windows)]
mod imp {
    use super::*;
    use std::io::ErrorKind;
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};

    fn open(path: &str) -> Result<Option<RegKey>, CheckError> {
        match RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(path, KEY_READ) {
            Ok(key) => Ok(Some(key)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(CheckError::Registry(format!(r"HKLM\{path}: {e}"))),
        }
    }

    fn value<T: winreg::types::FromRegValue>(path: &str, name: &str) -> Result<Option<T>, CheckError> {
        let Some(key) = open(path)? else {
            return Ok(None);
        };
        match key.get_value::<T, _>(name) {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(CheckError::Registry(format!(r"HKLM\{path}\{name}: {e}"))),
        }
    }

    pub fn reg_u32(path: &str, name: &str) -> Result<Option<u32>, CheckError> {
        value(path, name)
    }

    pub fn reg_string(path: &str, name: &str) -> Result<Option<String>, CheckError> {
        value(path, name)
    }

    pub fn wmi_query<T: DeserializeOwned>(namespace: &str, query: &str) -> Result<Vec<T>, CheckError> {
        let con = wmi::WMIConnection::with_namespace_path(namespace).map_err(|e| CheckError::Wmi(format!("{namespace}: {e}")))?;
        con.raw_query(query).map_err(|e| CheckError::Wmi(format!("{query}: {e}")))
    }

    pub fn firmware_type() -> Result<FirmwareKind, CheckError> {
        use windows::Win32::System::SystemInformation::{FIRMWARE_TYPE, FirmwareTypeBios, FirmwareTypeUefi, GetFirmwareType};
        let mut kind = FIRMWARE_TYPE::default();
        unsafe { GetFirmwareType(&mut kind) }.map_err(|e| CheckError::Win32(format!("GetFirmwareType: {e}")))?;
        Ok(if kind == FirmwareTypeUefi {
            FirmwareKind::Uefi
        } else if kind == FirmwareTypeBios {
            FirmwareKind::Bios
        } else {
            FirmwareKind::Unknown
        })
    }

    pub fn tbs_tpm() -> Result<TbsTpm, CheckError> {
        use windows::Win32::System::TpmBaseServices::{TPM_DEVICE_INFO, TPM_VERSION_12, TPM_VERSION_20, Tbsi_GetDeviceInfo};
        const TBS_SUCCESS: u32 = 0;
        const TBS_E_TPM_NOT_FOUND: u32 = 0x8028_400F;
        let mut info = TPM_DEVICE_INFO { structVersion: 1, ..Default::default() };
        let rc = unsafe { Tbsi_GetDeviceInfo(size_of::<TPM_DEVICE_INFO>() as u32, &mut info as *mut _ as *mut _) };
        match rc {
            TBS_SUCCESS => Ok(match info.tpmVersion {
                TPM_VERSION_20 => TbsTpm::V20,
                TPM_VERSION_12 => TbsTpm::V12,
                v => TbsTpm::Unknown(v),
            }),
            TBS_E_TPM_NOT_FOUND => Ok(TbsTpm::NotFound),
            rc => Err(CheckError::Win32(format!("Tbsi_GetDeviceInfo returned {rc:#010x}"))),
        }
    }

    /// Queries an information class whose payload is a small flags value:
    /// two `u32` words, one `u32`, or a single `BOOLEAN` byte. Newer builds
    /// return a second word for some classes, older ones only accept the
    /// original size, so sizes are tried from largest to smallest.
    pub fn nt_query_flags(class: i32) -> NtQuery {
        use windows::Wdk::System::SystemInformation::{NtQuerySystemInformation, SYSTEM_INFORMATION_CLASS};
        const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
        for size in [8u32, 4, 1] {
            let mut buf = [0u32; 2];
            let mut returned = 0u32;
            let status = unsafe { NtQuerySystemInformation(SYSTEM_INFORMATION_CLASS(class), buf.as_mut_ptr().cast(), size, &mut returned) };
            match status.0 {
                s if s >= 0 => {
                    return NtQuery::Ok(buf[0], (size == 8 && returned >= 8).then_some(buf[1]));
                }
                STATUS_INFO_LENGTH_MISMATCH => continue,
                STATUS_INVALID_INFO_CLASS | STATUS_NOT_IMPLEMENTED => return NtQuery::Unsupported,
                s => return NtQuery::Failed(s),
            }
        }
        NtQuery::Failed(STATUS_INFO_LENGTH_MISMATCH)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    fn unsupported<T>() -> Result<T, CheckError> {
        Err(CheckError::Other("Windows-only data source".into()))
    }

    pub fn reg_u32(_: &str, _: &str) -> Result<Option<u32>, CheckError> {
        unsupported()
    }

    pub fn reg_string(_: &str, _: &str) -> Result<Option<String>, CheckError> {
        unsupported()
    }

    pub fn wmi_query<T: DeserializeOwned>(_: &str, _: &str) -> Result<Vec<T>, CheckError> {
        unsupported()
    }

    pub fn firmware_type() -> Result<FirmwareKind, CheckError> {
        unsupported()
    }

    pub fn tbs_tpm() -> Result<TbsTpm, CheckError> {
        unsupported()
    }

    pub fn nt_query_flags(_: i32) -> NtQuery {
        NtQuery::Unsupported
    }
}

pub use imp::*;

/// Windows build number, e.g. 26100, from the registry.
pub fn os_build() -> Result<Option<u32>, CheckError> {
    let build = reg_string(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber")?;
    Ok(build.and_then(|b| b.trim().parse().ok()))
}

/// Windows edition id, e.g. `Core`, `Professional`, `Enterprise`.
pub fn edition_id() -> Result<Option<String>, CheckError> {
    reg_string(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "EditionID")
}
