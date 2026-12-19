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

    /// `\\.\PhysicalDriveN` opened for device queries with `access`.
    fn open_drive(n: u32, access: u32) -> Option<windows::Win32::Foundation::HANDLE> {
        use windows::Win32::Storage::FileSystem::{
            CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        };
        let path = windows::core::HSTRING::from(format!(r"\\.\PhysicalDrive{n}"));
        unsafe { CreateFileW(&path, access, FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, FILE_FLAGS_AND_ATTRIBUTES(0), None) }
            .ok()
    }

    /// GENERIC_READ | GENERIC_WRITE.
    const READ_WRITE: u32 = 0xC000_0000;

    fn ioctl(n: u32, access: u32, code: u32, input: &[u8], output: &mut [u8]) -> Option<usize> {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::IO::DeviceIoControl;
        let h = open_drive(n, access)?;
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                h,
                code,
                Some(input.as_ptr().cast()),
                input.len() as u32,
                Some(output.as_mut_ptr().cast()),
                output.len() as u32,
                Some(&mut returned),
                None,
            )
        };
        let _ = unsafe { CloseHandle(h) };
        ok.ok().map(|()| returned as usize)
    }

    /// The NVMe SMART / Health Information log page (02h) of drive `n`,
    /// through `IOCTL_STORAGE_QUERY_PROPERTY` with a
    /// `StorageDeviceProtocolSpecificProperty` query.
    pub fn nvme_health_log(n: u32) -> Option<Vec<u8>> {
        const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
        // STORAGE_PROPERTY_QUERY header (PropertyId 50, PropertyStandardQuery 0), then
        // STORAGE_PROTOCOL_SPECIFIC_DATA (40 bytes): NVMe, log page 02h, data right after it.
        let words: [u32; 12] = [50, 0, 3, 2, 0x02, 0, 40, 512, 0, 0, 0, 0];
        let mut buf = vec![0u8; 8 + 40 + 512];
        for (i, w) in words.iter().enumerate() {
            buf[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        let input = buf.clone();
        // A query handle (no access rights) is enough on recent Windows; older builds want read and write.
        let got = ioctl(n, 0, IOCTL_STORAGE_QUERY_PROPERTY, &input, &mut buf)
            .or_else(|| ioctl(n, READ_WRITE, IOCTL_STORAGE_QUERY_PROPERTY, &input, &mut buf))?;
        // Reply: STORAGE_PROTOCOL_DATA_DESCRIPTOR (Version, Size, then the same
        // 40-byte block); the data sits at its ProtocolDataOffset.
        let at = |o: usize| u32::from_le_bytes(buf[o..o + 4].try_into().unwrap_or_default()) as usize;
        let (offset, len) = (8 + at(8 + 16), at(8 + 20));
        (len >= 512 && offset + 512 <= got.min(buf.len())).then(|| buf[offset..offset + 512].to_vec())
    }

    /// The ATA SMART attribute table of drive `n` (`SMART_RCV_DRIVE_DATA`, SMART READ DATA).
    pub fn ata_smart_data(n: u32) -> Option<Vec<u8>> {
        const SMART_RCV_DRIVE_DATA: u32 = 0x0007_C088;
        // SENDCMDINPARAMS (packed): cBufferSize, IDEREGS, bDriveNumber, reserved, then one buffer byte.
        let mut input = vec![0u8; 33];
        input[0..4].copy_from_slice(&512u32.to_le_bytes());
        // Features D0h (READ DATA), count 1, LBA 1, cylinder 4Fh/C2h (the SMART signature), device, command B0h.
        input[4..12].copy_from_slice(&[0xD0, 1, 1, 0x4F, 0xC2, 0xA0 | (((n & 1) as u8) << 4), 0xB0, 0]);
        input[12] = n as u8;
        // SENDCMDOUTPARAMS: cBufferSize, DRIVERSTATUS (12 bytes), then the 512 data bytes.
        let mut out = vec![0u8; 16 + 512];
        // SMART pass-through wants a read-write handle (administrator); only this read command is sent.
        let got = ioctl(n, READ_WRITE, SMART_RCV_DRIVE_DATA, &input, &mut out)?;
        (got >= 16 + 362 && out[4] == 0).then(|| out[16..].to_vec())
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

    pub fn nvme_health_log(_: u32) -> Option<Vec<u8>> {
        None
    }

    pub fn ata_smart_data(_: u32) -> Option<Vec<u8>> {
        None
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
