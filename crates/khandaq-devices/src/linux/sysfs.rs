//! USB devices from `/sys/bus/usb/devices`: device directories (`1-2`,
//! `3-1.4`) carry ids and names, interface directories (`1-2:1.0`) carry the
//! class that tells a keyboard from a drive.

use std::collections::{BTreeMap, BTreeSet};

use khandaq_time::UtcTimestamp;

use crate::usb::{UsbDevice, UsbKind};

/// Attributes read from each sysfs entry.
pub const ATTRS: [&str; 13] = [
    "idVendor",
    "idProduct",
    "manufacturer",
    "product",
    "serial",
    "authorized",
    "busnum",
    "devnum",
    "bDeviceClass",
    "removable",
    "bInterfaceClass",
    "bInterfaceSubClass",
    "bInterfaceProtocol",
];

pub type SysfsTree = BTreeMap<String, BTreeMap<String, String>>;

/// udev database file for a USB device node: char major 189, minor
/// `(bus - 1) * 128 + (dev - 1)`. Its mtime is when udev processed the
/// device's arrival.
pub fn udev_data_name(busnum: u32, devnum: u32) -> Option<String> {
    let minor = busnum.checked_sub(1)? * 128 + devnum.checked_sub(1)?;
    Some(format!("c189:{minor}"))
}

/// Builds devices from a sysfs snapshot. `arrivals` maps device names to
/// arrival times. Root hubs and devices on ports the firmware marks `fixed`
/// (built in) are skipped.
pub fn devices(tree: &SysfsTree, arrivals: &BTreeMap<String, UtcTimestamp>) -> Vec<UsbDevice> {
    let mut out = Vec::new();
    for (name, attrs) in tree {
        if name.contains(':') || name.starts_with("usb") || !attrs.contains_key("idVendor") {
            continue;
        }
        if attrs.get("removable").map(String::as_str) == Some("fixed") {
            continue;
        }
        let prefix = format!("{name}:");
        let mut kinds: BTreeSet<UsbKind> = tree
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .filter_map(|(_, a)| {
                Some(UsbKind::from_interface(
                    a.get("bInterfaceClass")?,
                    a.get("bInterfaceSubClass").map_or("", String::as_str),
                    a.get("bInterfaceProtocol").map_or("", String::as_str),
                ))
            })
            .collect();
        if attrs.get("bDeviceClass").map(String::as_str) == Some("09") {
            kinds.insert(UsbKind::Hub);
        }
        if kinds.is_empty() {
            kinds.insert(UsbKind::Other);
        }
        if kinds.len() > 1 {
            kinds.remove(&UsbKind::Other);
        }
        if kinds.len() > 1 {
            kinds.remove(&UsbKind::Hub);
        }
        let vid = attrs.get("idVendor").cloned();
        let pid = attrs.get("idProduct").cloned();
        let name_str = match (attrs.get("manufacturer"), attrs.get("product")) {
            (Some(m), Some(p)) if !p.to_ascii_lowercase().contains(&m.to_ascii_lowercase()) => format!("{m} {p}"),
            (_, Some(p)) => p.clone(),
            (Some(m), None) => m.clone(),
            (None, None) => format!("USB device {}:{}", vid.as_deref().unwrap_or("?"), pid.as_deref().unwrap_or("?")),
        };
        out.push(UsbDevice {
            key: name.clone(),
            name: name_str,
            kinds,
            vid,
            pid,
            serial: attrs.get("serial").cloned(),
            first_seen: None,
            arrived: arrivals.get(name).copied(),
            authorized: attrs.get("authorized").map(|a| a != "0"),
            parts: tree.keys().filter(|k| *k == name || k.starts_with(&prefix)).cloned().collect(),
        });
    }
    out
}

/// Parses the `<entry>/<attr>=<value>` fixture format used in tests.
#[cfg(test)]
pub fn parse_fixture(text: &str) -> SysfsTree {
    let mut tree = SysfsTree::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let Some((path, value)) = line.split_once('=') else { continue };
        let Some((entry, attr)) = path.split_once('/') else { continue };
        tree.entry(entry.to_string()).or_default().insert(attr.to_string(), value.to_string());
    }
    tree
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::usb::badusb_matches;

    #[test]
    fn udev_minor() {
        assert_eq!(udev_data_name(1, 1).as_deref(), Some("c189:0"));
        assert_eq!(udev_data_name(3, 5).as_deref(), Some("c189:260"));
        assert_eq!(udev_data_name(0, 5), None);
    }

    #[test]
    fn sysfs_fixture() {
        let tree = parse_fixture(include_str!("fixtures/sysfs-usb.txt"));
        let t = |s| UtcTimestamp::from_ymd_and_hms(2026, 10, 31, 10, 5, s).unwrap();
        let arrivals = BTreeMap::from([("1-2".to_string(), t(0)), ("1-3".to_string(), t(40))]);
        let devs = devices(&tree, &arrivals);
        let got: Vec<_> = devs.iter().map(|d| (d.key.as_str(), d.name.as_str(), d.primary_kind())).collect();
        assert_eq!(
            got,
            [
                ("1-1", "Logitech USB Optical Mouse", UsbKind::Mouse),
                ("1-2", "SanDisk Ultra", UsbKind::Storage),
                ("1-3", "USB device 05ac:0250", UsbKind::Keyboard),
                ("1-4", "Generic USB Hub", UsbKind::Hub),
            ]
        );
        assert_eq!(devs[1].parts, ["1-2", "1-2:1.0"]);
        assert_eq!(devs[2].authorized, Some(true));
        assert_eq!(devs[0].authorized, Some(false));
        // Keyboard 40 s after the drive, no first-seen on Linux: BadUSB.
        let m = badusb_matches(&devs);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].seconds_apart, 40);
    }
}
