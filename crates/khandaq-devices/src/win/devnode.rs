//! Device nodes through CfgMgr32: enumeration by enumerator (`USB`, `HID`,
//! `USBSTOR`, `BTHLE`...) and typed device properties (class, names,
//! container id, first-install/arrival/removal FILETIMEs). No COM/WMI, so it
//! is cheap enough for the 2-second USB monitor.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use khandaq_core::CheckError;
use khandaq_time::UtcTimestamp;
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    CM_GETIDLIST_FILTER_ENUMERATOR, CM_GETIDLIST_FILTER_PRESENT, CM_Get_DevNode_PropertyW, CM_Get_Device_ID_List_SizeW,
    CM_Get_Device_ID_ListW, CM_LOCATE_DEVNODE_PHANTOM, CM_Locate_DevNodeW, CR_BUFFER_SMALL, CR_SUCCESS,
};
use windows::Win32::Devices::Properties::{
    DEVPKEY_Device_BusReportedDeviceDesc, DEVPKEY_Device_Class, DEVPKEY_Device_ContainerId, DEVPKEY_Device_DeviceDesc,
    DEVPKEY_Device_FirstInstallDate, DEVPKEY_Device_FriendlyName, DEVPKEY_Device_LastArrivalDate, DEVPKEY_Device_LastRemovalDate,
    DEVPROP_TYPE_FILETIME, DEVPROP_TYPE_GUID, DEVPROP_TYPE_STRING, DEVPROPTYPE,
};
use windows::Win32::Foundation::DEVPROPKEY;
use windows::core::{GUID, HSTRING, PCWSTR};
use winreg::RegKey;
use winreg::enums::HKEY_LOCAL_MACHINE;

use crate::privacy::filetime_to_utc;
use crate::usb::{self, StorageRecord, UsbDevice, UsbKind};

/// Container of built-in devices (the computer itself).
const ROOT_CONTAINER: &str = "{00000000-0000-0000-ffff-ffffffffffff}";

/// Device instance ids for one enumerator.
pub(crate) fn device_ids(enumerator: &str, present_only: bool) -> Vec<String> {
    let filter = HSTRING::from(enumerator);
    let flags = CM_GETIDLIST_FILTER_ENUMERATOR | if present_only { CM_GETIDLIST_FILTER_PRESENT } else { 0 };
    for _ in 0..3 {
        let mut len = 0u32;
        // SAFETY: valid out pointer and NUL-terminated filter.
        if unsafe { CM_Get_Device_ID_List_SizeW(&mut len, &filter, flags) } != CR_SUCCESS || len == 0 {
            return Vec::new();
        }
        let mut buf = vec![0u16; len as usize];
        // SAFETY: buffer of the reported size.
        match unsafe { CM_Get_Device_ID_ListW(&filter, &mut buf, flags) } {
            CR_SUCCESS => {
                return buf.split(|&c| c == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).collect();
            }
            // Devices arrived between the two calls; retry.
            CR_BUFFER_SMALL => continue,
            _ => return Vec::new(),
        }
    }
    Vec::new()
}

/// Device node handle for an instance id, including non-present (phantom) devices.
pub(crate) fn locate(instance_id: &str) -> Option<u32> {
    let mut inst = 0u32;
    let id = HSTRING::from(instance_id);
    // SAFETY: valid out pointer and NUL-terminated id.
    (unsafe { CM_Locate_DevNodeW(&mut inst, PCWSTR(id.as_ptr()), CM_LOCATE_DEVNODE_PHANTOM) } == CR_SUCCESS).then_some(inst)
}

fn raw_property(inst: u32, key: &DEVPROPKEY, want: DEVPROPTYPE) -> Option<Vec<u8>> {
    let mut ty = DEVPROPTYPE(0);
    let mut size = 0u32;
    // SAFETY: size probe with no buffer.
    let cr = unsafe { CM_Get_DevNode_PropertyW(inst, key, &mut ty, None, &mut size, 0) };
    if cr != CR_BUFFER_SMALL || ty != want || size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    // SAFETY: buffer of the reported size.
    let cr = unsafe { CM_Get_DevNode_PropertyW(inst, key, &mut ty, Some(buf.as_mut_ptr()), &mut size, 0) };
    (cr == CR_SUCCESS).then_some(buf)
}

pub(crate) fn prop_string(inst: u32, key: &DEVPROPKEY) -> Option<String> {
    let buf = raw_property(inst, key, DEVPROP_TYPE_STRING)?;
    let wide: Vec<u16> = buf.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).take_while(|&c| c != 0).collect();
    Some(String::from_utf16_lossy(&wide)).filter(|s| !s.trim().is_empty())
}

pub(crate) fn prop_time(inst: u32, key: &DEVPROPKEY) -> Option<UtcTimestamp> {
    let buf = raw_property(inst, key, DEVPROP_TYPE_FILETIME)?;
    filetime_to_utc(u64::from_le_bytes(buf.get(..8)?.try_into().ok()?))
}

fn prop_guid(inst: u32, key: &DEVPROPKEY) -> Option<String> {
    let buf = raw_property(inst, key, DEVPROP_TYPE_GUID)?;
    let b: [u8; 16] = buf.get(..16)?.try_into().ok()?;
    let g = GUID::from_u128(u128::from_be_bytes([
        b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
    ]));
    Some(format!("{{{g:?}}}").to_ascii_lowercase())
}

/// Best display name for a device node.
pub(crate) fn names(inst: u32) -> Vec<String> {
    [&DEVPKEY_Device_BusReportedDeviceDesc, &DEVPKEY_Device_FriendlyName, &DEVPKEY_Device_DeviceDesc]
        .into_iter()
        .filter_map(|k| prop_string(inst, k))
        .collect()
}

/// Dates for a device node: (first install, last arrival, last removal).
pub(crate) type Dates = (Option<UtcTimestamp>, Option<UtcTimestamp>, Option<UtcTimestamp>);

pub(crate) fn dates(inst: u32) -> Dates {
    (
        prop_time(inst, &DEVPKEY_Device_FirstInstallDate),
        prop_time(inst, &DEVPKEY_Device_LastArrivalDate),
        prop_time(inst, &DEVPKEY_Device_LastRemovalDate),
    )
}

/// One device function before grouping.
struct Function {
    id: String,
    enumerator: String,
    class: String,
    names: Vec<String>,
    container: Option<String>,
    first: Option<UtcTimestamp>,
    arrived: Option<UtcTimestamp>,
}

/// HID functions belong to USB only when their id carries a USB vendor id;
/// Bluetooth and I2C HID devices use other forms.
fn is_usb_function(id: &str) -> bool {
    let upper = id.to_ascii_uppercase();
    upper.starts_with(r"USB\") && !upper.starts_with(r"USB\ROOT_HUB") || upper.starts_with(r"USBSTOR\") || upper.starts_with(r"HID\VID_")
}

/// Present external USB devices, one per physical device (container).
pub(crate) fn usb_devices() -> Result<Vec<UsbDevice>, CheckError> {
    let mut functions = Vec::new();
    for enumerator in ["USB", "USBSTOR", "HID"] {
        for id in device_ids(enumerator, true).into_iter().filter(|id| is_usb_function(id)) {
            let Some(inst) = locate(&id) else { continue };
            let (first, arrived, _) = dates(inst);
            functions.push(Function {
                enumerator: enumerator.to_string(),
                class: prop_string(inst, &DEVPKEY_Device_Class).unwrap_or_default(),
                names: names(inst),
                container: prop_guid(inst, &DEVPKEY_Device_ContainerId),
                first,
                arrived,
                id,
            });
        }
    }

    let mut groups: BTreeMap<String, Vec<Function>> = BTreeMap::new();
    for f in functions {
        if f.container.as_deref() == Some(ROOT_CONTAINER) {
            continue; // built into the computer
        }
        let key = f.container.clone().unwrap_or_else(|| f.id.clone());
        groups.entry(key).or_default().push(f);
    }

    Ok(groups.into_iter().map(|(key, fs)| group(key, fs)).collect())
}

fn group(key: String, fs: Vec<Function>) -> UsbDevice {
    let mut kinds: BTreeSet<UsbKind> = fs
        .iter()
        .map(|f| {
            let hub = f.class.eq_ignore_ascii_case("USB") && f.names.iter().any(|n| n.to_ascii_lowercase().contains("hub"));
            if hub { UsbKind::Hub } else { UsbKind::from_windows_class(&f.class, &f.enumerator) }
        })
        .collect();
    if kinds.len() > 1 {
        kinds.remove(&UsbKind::Other);
    }
    if kinds.len() > 1 {
        kinds.remove(&UsbKind::Hub);
    }
    // The USB parent (not an interface) carries the product name and serial.
    let parent = fs.iter().find(|f| f.enumerator == "USB" && !f.id.to_ascii_uppercase().contains("&MI_"));
    let name = usb::best_name(parent.into_iter().chain(fs.iter()).flat_map(|f| f.names.iter().map(String::as_str)))
        .unwrap_or_else(|| "USB device".into());
    let (vid, pid) = fs.iter().find_map(|f| usb::parse_vid_pid(&f.id)).unzip();
    let serial = parent.and_then(|p| p.id.rsplit('\\').next()).filter(|s| !s.contains('&')).map(str::to_string);
    UsbDevice {
        key,
        name,
        kinds,
        vid,
        pid,
        serial,
        first_seen: fs.iter().filter_map(|f| f.first).min(),
        arrived: fs.iter().filter_map(|f| f.arrived).max(),
        authorized: None,
        parts: fs.iter().map(|f| f.id.clone()).collect(),
    }
}

/// Every USB drive in `Enum\USBSTOR`, present or not.
pub(crate) fn storage_history() -> Result<Vec<StorageRecord>, CheckError> {
    let usbstor = match RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(r"SYSTEM\CurrentControlSet\Enum\USBSTOR") {
        Ok(k) => k,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(CheckError::Registry(format!(r"Enum\USBSTOR: {e}"))),
    };
    let present: HashSet<String> = device_ids("USBSTOR", true).into_iter().map(|i| i.to_ascii_uppercase()).collect();
    let mut out = Vec::new();
    for device_key in usbstor.enum_keys().filter_map(Result::ok) {
        let Ok(dk) = usbstor.open_subkey(&device_key) else { continue };
        for serial in dk.enum_keys().filter_map(Result::ok) {
            let instance_id = format!(r"USBSTOR\{device_key}\{serial}");
            let friendly = dk.open_subkey(&serial).and_then(|k| k.get_value::<String, _>("FriendlyName")).ok();
            let (first_seen, arrived, removed) = locate(&instance_id).map(dates).unwrap_or_default();
            out.push(StorageRecord {
                name: friendly.unwrap_or_else(|| usb::usbstor_display_name(&device_key)),
                present: present.contains(&instance_id.to_ascii_uppercase()),
                instance_id,
                first_seen,
                arrived,
                removed,
            });
        }
    }
    out.sort_by_key(|d| std::cmp::Reverse(d.arrived));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usb_function_filter() {
        assert!(is_usb_function(r"USB\VID_046D&PID_C077\5&1"));
        assert!(is_usb_function(r"HID\VID_046D&PID_C077&MI_00\7&1"));
        assert!(is_usb_function(r"USBSTOR\DISK&VEN_SANDISK\1234&0"));
        assert!(!is_usb_function(r"USB\ROOT_HUB30\4&1"));
        assert!(!is_usb_function(r"HID\{00001812-0000-1000-8000-00805f9b34fb}_Dev_VID&02046d"));
        assert!(!is_usb_function(r"HID\ELAN0001&Col01\5&1"));
    }

    #[test]
    fn live_enumeration_runs() {
        let devices = usb_devices().unwrap();
        for d in &devices {
            assert!(!d.parts.is_empty());
        }
        storage_history().unwrap();
    }
}
