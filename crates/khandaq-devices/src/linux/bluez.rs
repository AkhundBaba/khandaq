//! BlueZ through `bluetoothctl`: `show` (default controller), `devices
//! Paired` (or the older `paired-devices`) and `info <address>`.

use crate::bluetooth::{Adapter, PairedDevice, normalise_address};

fn yes(v: &str) -> Option<bool> {
    match v.trim() {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    }
}

/// `bluetoothctl show`; `None` when there is no controller.
pub fn parse_show(text: &str) -> Option<Adapter> {
    let mut adapter: Option<Adapter> = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Controller ") {
            let addr = rest.split_whitespace().next().and_then(normalise_address);
            adapter = Some(Adapter { address: addr, ..Default::default() });
            continue;
        }
        let Some(a) = adapter.as_mut() else { continue };
        let Some((k, v)) = t.split_once(':') else { continue };
        match k {
            "Name" => a.name = Some(v.trim().to_string()),
            "Alias" if a.name.is_none() => a.name = Some(v.trim().to_string()),
            "Powered" => a.powered = yes(v),
            "Discoverable" => a.discoverable = yes(v),
            _ => {}
        }
    }
    adapter
}

/// `Device AA:BB:CC:DD:EE:FF Name` lines → (address, name as listed).
pub fn parse_devices(text: &str) -> Vec<(String, Option<String>)> {
    text.lines()
        .filter_map(|l| {
            let rest = l.trim().strip_prefix("Device ")?;
            let (addr, name) = rest.split_once(' ').map_or((rest, None), |(a, n)| (a, Some(n.trim().to_string())));
            Some((normalise_address(addr)?, name.filter(|n| !n.is_empty())))
        })
        .collect()
}

/// `bluetoothctl info <address>`. Only `Name:` counts as a name: BlueZ fills
/// `Alias:` with the address (`AA-BB-...`) for unnamed devices.
pub fn parse_info(address: &str, text: &str) -> PairedDevice {
    let mut d = PairedDevice { address: address.to_string(), ..Default::default() };
    for line in text.lines() {
        let Some((k, v)) = line.trim().split_once(':') else { continue };
        match k {
            "Name" => d.name = Some(v.trim().to_string()).filter(|n| !n.is_empty()),
            "Connected" => d.connected = yes(v),
            "AddressType" | "Type" => d.low_energy |= v.trim() == "random" || v.trim().eq_ignore_ascii_case("le"),
            _ => {}
        }
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn show_fixture() {
        let a = parse_show(include_str!("fixtures/bluetoothctl-show.txt")).unwrap();
        assert_eq!(
            a,
            Adapter {
                name: Some("ubuntu-laptop".into()),
                address: Some("00:1A:7D:DA:71:13".into()),
                powered: Some(true),
                discoverable: Some(false)
            }
        );
        assert_eq!(parse_show("No default controller available\n"), None);
    }

    #[test]
    fn devices_and_info_fixtures() {
        let devs = parse_devices(include_str!("fixtures/bluetoothctl-devices-paired.txt"));
        assert_eq!(
            devs,
            [
                ("38:18:4C:00:11:22".to_string(), Some("WH-1000XM5".to_string())),
                ("C2:A1:B3:D4:E5:F6".to_string(), Some("C2-A1-B3-D4-E5-F6".to_string())),
            ]
        );
        let info = parse_info("C2:A1:B3:D4:E5:F6", include_str!("fixtures/bluetoothctl-info-unnamed.txt"));
        assert_eq!(info.name, None);
        assert_eq!(info.connected, Some(false));
        assert!(info.low_energy);
        assert!(crate::bluetooth::is_unnamed(info.name.as_deref(), &info.address));

        let named =
            parse_info("38:18:4C:00:11:22", "Device 38:18:4C:00:11:22 (public)\n\tName: WH-1000XM5\n\tPaired: yes\n\tConnected: yes\n");
        assert_eq!((named.name.as_deref(), named.connected, named.low_energy), (Some("WH-1000XM5"), Some(true), false));
    }
}
