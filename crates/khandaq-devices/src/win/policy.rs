//! Removable-storage Group Policy and AutoPlay settings.

use khandaq_core::CheckError;
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};

use super::consent::user_hives;
use crate::usb::{AutoPlay, StoragePolicy};

pub(crate) const REMOVABLE_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices";
/// Removable Disks device class.
const REMOVABLE_DISKS: &str = "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}";
const EXPLORER_POLICY: &str = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";

fn dword(key: Option<&RegKey>, name: &str) -> Option<u32> {
    key.and_then(|k| k.get_value::<u32, _>(name).ok())
}

pub(crate) fn storage_policy() -> Result<StoragePolicy, CheckError> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let root = hklm.open_subkey(REMOVABLE_POLICY).ok();
    let disks = root.as_ref().and_then(|k| k.open_subkey(REMOVABLE_DISKS).ok());
    let on = |k: Option<&RegKey>, n: &str| dword(k, n) == Some(1);
    Ok(StoragePolicy {
        deny_all: on(root.as_ref(), "Deny_All"),
        deny_read: on(disks.as_ref(), "Deny_Read"),
        deny_write: on(disks.as_ref(), "Deny_Write"),
        deny_execute: on(disks.as_ref(), "Deny_Execute"),
    })
}

pub(crate) fn autoplay() -> Result<AutoPlay, CheckError> {
    let hklm_policy = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(EXPLORER_POLICY).ok();
    let hive = user_hives().into_iter().next();
    let user = |path: &str| hive.as_ref().and_then(|h| h.root.open_subkey(path).ok());
    let user_policy = user(EXPLORER_POLICY);
    let handlers = user(r"Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers");
    Ok(AutoPlay {
        user_disabled: dword(handlers.as_ref(), "DisableAutoplay") == Some(1),
        // Machine policy wins over user policy.
        no_drive_type_autorun: dword(hklm_policy.as_ref(), "NoDriveTypeAutoRun")
            .or_else(|| dword(user_policy.as_ref(), "NoDriveTypeAutoRun")),
        no_autorun: dword(hklm_policy.as_ref(), "NoAutorun") == Some(1) || dword(user_policy.as_ref(), "NoAutorun") == Some(1),
    })
}

/// Current `Deny_All` value, if set.
pub(crate) fn deny_all() -> Option<u32> {
    let k = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(REMOVABLE_POLICY, KEY_READ).ok();
    dword(k.as_ref(), "Deny_All")
}

/// Beside `Deny_All`: what it was before Al-Khandaq blocked storage.
const SAVED_PRIOR: &str = "Khandaq_Prior_Deny_All";
/// [`SAVED_PRIOR`] when `Deny_All` was not set.
const WAS_NOT_SET: u32 = u32::MAX;

fn encode_prior(prior: Option<u32>) -> u32 {
    prior.unwrap_or(WAS_NOT_SET)
}

/// What allowing storage again puts back, given the saved prior (if any).
fn value_to_restore(saved: Option<u32>) -> Option<u32> {
    saved.filter(|v| *v != WAS_NOT_SET)
}

/// Whether a write of `Deny_All` should save the current value first. The
/// oldest saved prior wins, so blocking twice still goes back to the start.
fn should_save_prior(current: Option<u32>, saved: Option<u32>, new: u32) -> bool {
    saved.is_none() && current != Some(new)
}

/// Sets `Deny_All`, remembering the value it replaces; `None` puts back that
/// remembered value (deleting `Deny_All` if there is none). Needs
/// administrator rights.
pub(crate) fn set_deny_all(value: Option<u32>) -> Result<(), CheckError> {
    let err = |e: std::io::Error| CheckError::Registry(format!(r"HKLM\{REMOVABLE_POLICY}: {e}"));
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    match value {
        Some(v) => {
            let (key, _) = hklm.create_subkey_with_flags(REMOVABLE_POLICY, KEY_READ | KEY_WRITE).map_err(err)?;
            let current = dword(Some(&key), "Deny_All");
            if should_save_prior(current, dword(Some(&key), SAVED_PRIOR), v) {
                key.set_value(SAVED_PRIOR, &encode_prior(current)).map_err(err)?;
            }
            key.set_value("Deny_All", &v).map_err(err)
        }
        None => match hklm.open_subkey_with_flags(REMOVABLE_POLICY, KEY_READ | KEY_WRITE) {
            Ok(key) => {
                match value_to_restore(dword(Some(&key), SAVED_PRIOR)) {
                    Some(prior) => key.set_value("Deny_All", &prior).map_err(err)?,
                    None => match key.delete_value("Deny_All") {
                        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(err(e)),
                        _ => {}
                    },
                }
                match key.delete_value(SAVED_PRIOR) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(err(e)),
                    _ => Ok(()),
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(err(e)),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowing_storage_restores_the_prior_value() {
        assert_eq!(value_to_restore(Some(encode_prior(Some(0)))), Some(0), "an explicit 0 comes back");
        assert_eq!(value_to_restore(Some(encode_prior(None))), None, "not set stays not set");
        assert_eq!(value_to_restore(None), None, "blocked by something else: remove it, as before");
    }

    #[test]
    fn only_the_oldest_prior_is_saved() {
        assert!(should_save_prior(Some(0), None, 1));
        assert!(should_save_prior(None, None, 1));
        assert!(!should_save_prior(Some(0), Some(WAS_NOT_SET), 1), "already saved");
        assert!(!should_save_prior(Some(1), None, 1), "nothing changes");
    }
}
