//! Bluetooth on Windows: radio on/off from WinRT `Windows.Devices.Radios`,
//! adapter name/address/discoverability and classic paired devices from the
//! Win32 Bluetooth APIs, Low Energy pairings (and pairing dates) from the
//! `BTHLE\Dev_*` / `BTHENUM\Dev_*` device nodes.

use std::collections::BTreeMap;

use khandaq_core::CheckError;
use khandaq_time::UtcTimestamp;
use windows::Devices::Radios::{Radio, RadioKind, RadioState};
use windows::Win32::Devices::Bluetooth::{
    BLUETOOTH_ADDRESS, BLUETOOTH_ADDRESS_0, BLUETOOTH_DEVICE_INFO, BLUETOOTH_DEVICE_SEARCH_PARAMS, BLUETOOTH_FIND_RADIO_PARAMS,
    BLUETOOTH_RADIO_INFO, BluetoothFindDeviceClose, BluetoothFindFirstDevice, BluetoothFindFirstRadio, BluetoothFindNextDevice,
    BluetoothFindNextRadio, BluetoothFindRadioClose, BluetoothGetRadioInfo, BluetoothIsDiscoverable, BluetoothRemoveDevice,
};
use windows::Win32::Foundation::{CloseHandle, HANDLE, SYSTEMTIME};
use windows::core::BOOL;

use super::devnode;
use crate::bluetooth::{Adapter, PairedDevice, normalise_address};

fn utf16_name(buf: &[u16]) -> Option<String> {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..end])).filter(|s| !s.trim().is_empty())
}

fn address_string(a: &BLUETOOTH_ADDRESS) -> String {
    // SAFETY: both union members cover the same 8 bytes.
    normalise_address(&format!("{:012x}", unsafe { a.Anonymous.ullLong } & 0xFFFF_FFFF_FFFF)).unwrap_or_default()
}

/// The Bluetooth APIs report UTC SYSTEMTIMEs; year 0 means "never".
fn systemtime_utc(st: &SYSTEMTIME) -> Option<UtcTimestamp> {
    if st.wYear < 1601 {
        return None;
    }
    let date = khandaq_time::date(st.wYear.into(), st.wMonth.into(), st.wDay.into())?;
    let nanos = i32::from(st.wMilliseconds).checked_mul(1_000_000)?;
    let clock = khandaq_time::Time::new(st.wHour.try_into().ok()?, st.wMinute.try_into().ok()?, st.wSecond.try_into().ok()?, nanos).ok()?;
    UtcTimestamp::from_civil(date.to_datetime(clock)).ok()
}

/// WinRT radio states: (name, on) for each Bluetooth radio.
fn winrt_radios() -> Option<Vec<(String, bool)>> {
    let radios = Radio::GetRadiosAsync().ok()?.join().ok()?;
    let mut out = Vec::new();
    for i in 0..radios.Size().ok()? {
        let Ok(r) = radios.GetAt(i) else { continue };
        if r.Kind().ok() == Some(RadioKind::Bluetooth) {
            let name = r.Name().map(|n| n.to_string_lossy()).unwrap_or_default();
            out.push((name, r.State().ok() == Some(RadioState::On)));
        }
    }
    Some(out)
}

/// Win32 radios: (name, address, discoverable).
fn win32_radios() -> Vec<(Option<String>, String, bool)> {
    let params = BLUETOOTH_FIND_RADIO_PARAMS { dwSize: size_of::<BLUETOOTH_FIND_RADIO_PARAMS>() as u32 };
    let mut out = Vec::new();
    let mut radio = HANDLE::default();
    // SAFETY: valid params and out handle; every handle is closed below.
    unsafe {
        let Ok(find) = BluetoothFindFirstRadio(&params, &mut radio) else { return out };
        loop {
            let mut info = BLUETOOTH_RADIO_INFO { dwSize: size_of::<BLUETOOTH_RADIO_INFO>() as u32, ..Default::default() };
            if BluetoothGetRadioInfo(radio, &mut info) == 0 {
                let discoverable = BluetoothIsDiscoverable(Some(radio)).as_bool();
                out.push((utf16_name(&info.szName), address_string(&info.address), discoverable));
            }
            let _ = CloseHandle(radio);
            if BluetoothFindNextRadio(find, &mut radio).is_err() {
                break;
            }
        }
        let _ = BluetoothFindRadioClose(find);
    }
    out
}

fn classic_paired() -> Vec<PairedDevice> {
    let params = BLUETOOTH_DEVICE_SEARCH_PARAMS {
        dwSize: size_of::<BLUETOOTH_DEVICE_SEARCH_PARAMS>() as u32,
        fReturnAuthenticated: BOOL(1),
        fReturnRemembered: BOOL(1),
        ..Default::default()
    };
    let mut out = Vec::new();
    let mut info = BLUETOOTH_DEVICE_INFO { dwSize: size_of::<BLUETOOTH_DEVICE_INFO>() as u32, ..Default::default() };
    // SAFETY: valid params/out struct; the find handle is closed below.
    unsafe {
        let Ok(find) = BluetoothFindFirstDevice(&params, &mut info) else { return out };
        loop {
            if info.fAuthenticated.as_bool() || info.fRemembered.as_bool() {
                out.push(PairedDevice {
                    address: address_string(&info.Address),
                    name: utf16_name(&info.szName),
                    paired_at: None,
                    last_seen: systemtime_utc(&info.stLastUsed).max(systemtime_utc(&info.stLastSeen)),
                    connected: Some(info.fConnected.as_bool()),
                    low_energy: false,
                });
            }
            info = BLUETOOTH_DEVICE_INFO { dwSize: size_of::<BLUETOOTH_DEVICE_INFO>() as u32, ..Default::default() };
            if BluetoothFindNextDevice(find, &mut info).is_err() {
                break;
            }
        }
        let _ = BluetoothFindDeviceClose(find);
    }
    out
}

/// `BTHLE\Dev_c2a1b3d4e5f6\7&...` → `C2:A1:B3:D4:E5:F6`.
fn devnode_address(id: &str) -> Option<String> {
    let rest = id.split('\\').nth(1)?;
    let hex = rest.get(..4).filter(|p| p.eq_ignore_ascii_case("dev_")).map(|_| &rest[4..])?;
    normalise_address(hex.get(..12)?)
}

/// Adapters and paired devices.
pub(crate) fn bluetooth() -> Result<(Vec<Adapter>, Vec<PairedDevice>), CheckError> {
    let winrt = winrt_radios().unwrap_or_default();
    let win32 = win32_radios();
    let mut adapters = Vec::new();
    for (i, (name, on)) in winrt.iter().enumerate() {
        let w = win32.get(i);
        adapters.push(Adapter {
            name: w.and_then(|w| w.0.clone()).or_else(|| Some(name.clone()).filter(|n| !n.is_empty())),
            address: w.map(|w| w.1.clone()),
            powered: Some(*on),
            discoverable: Some(*on && w.is_some_and(|w| w.2)),
        });
    }
    if adapters.is_empty() {
        adapters = win32
            .into_iter()
            .map(|(name, address, discoverable)| Adapter { name, address: Some(address), powered: None, discoverable: Some(discoverable) })
            .collect();
    }

    let mut paired: BTreeMap<String, PairedDevice> = classic_paired().into_iter().map(|d| (d.address.clone(), d)).collect();
    for (enumerator, low_energy) in [("BTHENUM", false), ("BTHLE", true)] {
        for id in devnode::device_ids(enumerator, false) {
            let Some(address) = devnode_address(&id) else { continue };
            let Some(inst) = devnode::locate(&id) else { continue };
            let (first, arrived, _) = devnode::dates(inst);
            let name = devnode::names(inst).into_iter().next();
            let d = paired.entry(address.clone()).or_insert_with(|| PairedDevice { address, low_energy, ..Default::default() });
            d.paired_at = match (d.paired_at, first) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            d.last_seen = d.last_seen.max(arrived);
            if d.name.is_none() {
                d.name = name;
            }
        }
    }
    Ok((adapters, paired.into_values().collect()))
}

/// Removes a pairing through `BluetoothRemoveDevice`.
pub(crate) fn remove_device(address: &str) -> Result<(), String> {
    let hex: String = address.chars().filter(char::is_ascii_hexdigit).collect();
    let value = u64::from_str_radix(&hex, 16).map_err(|_| format!("not a Bluetooth address: {address}"))?;
    let addr = BLUETOOTH_ADDRESS { Anonymous: BLUETOOTH_ADDRESS_0 { ullLong: value } };
    // SAFETY: valid address struct.
    match unsafe { BluetoothRemoveDevice(&addr) } {
        0 => Ok(()),
        1168 => Err("Windows does not know this device through the classic Bluetooth API (Low Energy devices \
                     must be removed in Settings)"
            .into()),
        code => Err(format!("BluetoothRemoveDevice failed with error {code}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devnode_addresses() {
        assert_eq!(devnode_address(r"BTHLE\Dev_c2a1b3d4e5f6\7&1a2b&0&C2A1B3D4E5F6").as_deref(), Some("C2:A1:B3:D4:E5:F6"));
        assert_eq!(devnode_address(r"BTHENUM\DEV_001A7DDA7113\8&1"), Some("00:1A:7D:DA:71:13".into()));
        assert_eq!(devnode_address(r"BTHENUM\{0000110b-0000-1000-8000-00805f9b34fb}_LOCALMFG&0002\7&1"), None);
        assert_eq!(devnode_address(r"BTHLE\GenericDevice"), None);
    }

    #[test]
    fn systemtimes() {
        let st = SYSTEMTIME { wYear: 2026, wMonth: 10, wDay: 30, wHour: 21, wMinute: 47, ..Default::default() };
        assert_eq!(systemtime_utc(&st).unwrap().to_rfc3339(), "2026-10-30T21:47:00+00:00");
        assert_eq!(systemtime_utc(&SYSTEMTIME::default()), None);
    }

    #[test]
    fn live_read_runs() {
        bluetooth().unwrap();
    }
}
