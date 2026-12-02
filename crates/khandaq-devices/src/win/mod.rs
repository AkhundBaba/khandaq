//! Live Windows reads and writes. Off Windows every function returns an
//! error; [`crate::DevCheck`] never calls them there.

#[cfg(windows)]
mod bt;
#[cfg(windows)]
mod consent;
#[cfg(windows)]
mod devnode;
#[cfg(windows)]
mod policy;
#[cfg(windows)]
mod trust;

#[cfg(windows)]
pub(crate) use bt::{bluetooth, remove_device};
#[cfg(windows)]
pub(crate) use consent::{app_usages, app_value, can_set_app_value, set_app_value, switches};
#[cfg(windows)]
pub(crate) use devnode::{storage_history, usb_devices};
#[cfg(windows)]
pub(crate) use policy::{autoplay, deny_all, set_deny_all, storage_policy};
#[cfg(windows)]
pub(crate) use trust::signature;

#[cfg(not(windows))]
mod stub {
    use khandaq_core::CheckError;

    use crate::bluetooth::{Adapter, PairedDevice};
    use crate::privacy::{AppUsage, Capability, Switches};
    use crate::usb::{AutoPlay, StoragePolicy, StorageRecord, UsbDevice};

    fn windows_only<T>() -> Result<T, CheckError> {
        Err(CheckError::Other("Windows only".into()))
    }

    pub(crate) fn app_usages(_: &[Capability], _: bool) -> Result<Vec<AppUsage>, CheckError> {
        windows_only()
    }
    pub(crate) fn switches(_: Capability) -> Result<Switches, CheckError> {
        windows_only()
    }
    pub(crate) fn app_value(_: Capability, _: &str, _: Option<&str>) -> Result<Option<String>, CheckError> {
        windows_only()
    }
    pub(crate) fn set_app_value(_: Capability, _: &str, _: Option<&str>, _: &str) -> Result<(), CheckError> {
        windows_only()
    }
    pub(crate) fn can_set_app_value(_: Capability, _: &str, _: Option<&str>) -> bool {
        false
    }
    pub(crate) fn usb_devices() -> Result<Vec<UsbDevice>, CheckError> {
        windows_only()
    }
    pub(crate) fn storage_history() -> Result<Vec<StorageRecord>, CheckError> {
        windows_only()
    }
    pub(crate) fn storage_policy() -> Result<StoragePolicy, CheckError> {
        windows_only()
    }
    pub(crate) fn autoplay() -> Result<AutoPlay, CheckError> {
        windows_only()
    }
    pub(crate) fn deny_all() -> Option<u32> {
        None
    }
    pub(crate) fn set_deny_all(_: Option<u32>) -> Result<(), CheckError> {
        windows_only()
    }
    pub(crate) fn bluetooth() -> Result<(Vec<Adapter>, Vec<PairedDevice>), CheckError> {
        windows_only()
    }
    pub(crate) fn remove_device(_: &str) -> Result<(), String> {
        Err("Windows only".into())
    }
    pub(crate) fn signature(_: &str) -> crate::privacy::Signature {
        crate::privacy::Signature::NotChecked
    }
}

#[cfg(not(windows))]
pub(crate) use stub::*;
