//! Bluetooth: adapter state and paired devices, shared by Windows (Win32
//! Bluetooth APIs, WinRT radios, BTHLE device nodes) and Ubuntu (BlueZ via
//! `bluetoothctl`), plus the pure decision logic.

use khandaq_core::{CheckMeta, Finding, FixRef, Severity};
use khandaq_time::{TimeDelta, UtcTimestamp};

use crate::{SUBJECT, WithSeverity};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Adapter {
    pub name: Option<String>,
    pub address: Option<String>,
    /// Radio switched on; `None` when unknown.
    pub powered: Option<bool>,
    pub discoverable: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PairedDevice {
    /// `AA:BB:CC:DD:EE:FF`.
    pub address: String,
    pub name: Option<String>,
    /// When it was paired (Windows: device node first install; Linux: BlueZ
    /// pairing record creation, root only).
    pub paired_at: Option<UtcTimestamp>,
    pub last_seen: Option<UtcTimestamp>,
    pub connected: Option<bool>,
    /// Bluetooth Low Energy (as opposed to classic BR/EDR).
    pub low_energy: bool,
}

/// Devices paired this recently get a warning.
pub const RECENT_PAIRING: TimeDelta = TimeDelta::days(7);

/// `001A7DDA7113` / `00-1a-7d-da-71-13` / `0x1a7dda7113` → `00:1A:7D:DA:71:13`.
pub fn normalise_address(raw: &str) -> Option<String> {
    let hex: String = raw.trim().trim_start_matches("0x").chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.is_empty() || hex.len() > 12 {
        return None;
    }
    let hex = format!("{hex:0>12}").to_ascii_uppercase();
    Some(hex.as_bytes().chunks(2).map(|c| std::str::from_utf8(c).unwrap_or("00")).collect::<Vec<_>>().join(":"))
}

/// A device without a meaningful name: empty, "Unknown", or just its address.
pub fn is_unnamed(name: Option<&str>, address: &str) -> bool {
    let Some(n) = name.map(str::trim).filter(|n| !n.is_empty()) else { return true };
    let lower = n.to_ascii_lowercase();
    if lower.starts_with("unknown") || lower == "n/a" {
        return true;
    }
    // "AA-BB-CC-DD-EE-FF", "AA:BB:...", the address itself.
    n.chars().filter(char::is_ascii_hexdigit).count() == 12
        && n.chars().all(|c| c.is_ascii_hexdigit() || ":-_ ".contains(c))
        && normalise_address(n).as_deref() == Some(address)
}

pub fn assess_adapters(meta: &CheckMeta, adapters: &[Adapter]) -> Vec<Finding> {
    if adapters.is_empty() {
        return vec![meta.not_applicable("No Bluetooth adapter").key("sum.hw.bluetooth.adapter.none", &[])];
    }
    adapters
        .iter()
        .map(|a| {
            let name = a.name.clone().unwrap_or_else(|| "Bluetooth adapter".into());
            let state = match a.powered {
                Some(true) => "on",
                Some(false) => "off",
                None => "state unknown",
            };
            let state_key = match a.powered {
                Some(true) => "on",
                Some(false) => "off",
                None => "unknown",
            };
            let f = match a.discoverable {
                Some(true) => meta
                    .warn(format!("{name} is {state} and discoverable: nearby devices can see it and ask to pair"))
                    .key(format!("sum.hw.bluetooth.adapter.{state_key}_discoverable"), &[("name", &name)])
                    .with_severity(Severity::Low)
                    .remediation("Close the Bluetooth pairing screen or turn discoverable mode off when not pairing."),
                Some(false) => meta
                    .pass(format!("{name} is {state}, not discoverable"))
                    .key(format!("sum.hw.bluetooth.adapter.{state_key}_hidden"), &[("name", &name)])
                    .with_severity(Severity::Info),
                None => meta
                    .pass(format!("{name} is {state}"))
                    .key(format!("sum.hw.bluetooth.adapter.{state_key}"), &[("name", &name)])
                    .with_severity(Severity::Info),
            };
            let mut f = f.evidence(SUBJECT, &name);
            if let Some(addr) = &a.address {
                f = f.evidence("address", addr);
            }
            if let Some(p) = a.powered {
                f = f.evidence("powered", p);
            }
            if let Some(d) = a.discoverable {
                f = f.evidence("discoverable", d);
            }
            f
        })
        .collect()
}

pub fn assess_paired(meta: &CheckMeta, devices: &[PairedDevice], now: UtcTimestamp) -> Vec<Finding> {
    if devices.is_empty() {
        return vec![meta.pass("No paired Bluetooth devices").key("sum.hw.bluetooth.paired.none", &[]).with_severity(Severity::Info)];
    }
    let mut sorted: Vec<&PairedDevice> = devices.iter().collect();
    sorted.sort_by(|a, b| b.paired_at.cmp(&a.paired_at).then(a.address.cmp(&b.address)));
    sorted
        .into_iter()
        .map(|d| {
            let unnamed = is_unnamed(d.name.as_deref(), &d.address);
            let recent = d.paired_at.is_some_and(|t| now - t <= RECENT_PAIRING);
            let label = if unnamed { format!("Unknown device {}", d.address) } else { d.name.clone().unwrap_or_default() };
            let connected = match d.connected {
                Some(true) => ", connected",
                _ => "",
            };
            let paired = d.paired_at.map(|t| format!(", paired {}", t.strftime("%-d %b"))).unwrap_or_default();
            let date = d.paired_at.map(|t| t.strftime("%-d %b").to_string()).unwrap_or_default();
            let (p, c) = (if d.paired_at.is_some() { "_dated" } else { "" }, if connected.is_empty() { "" } else { "_connected" });
            let args = [("name", label.as_str()), ("address", d.address.as_str()), ("date", date.as_str())];
            let f = match (unnamed, recent) {
                (true, _) => meta
                    .warn(format!("{label} is paired{paired}{connected}"))
                    .key(format!("sum.hw.bluetooth.paired.unknown{p}{c}"), &args)
                    .remediation("Remove the pairing if you do not recognise this device."),
                (false, true) => meta
                    .warn(format!("{label} was paired in the last 7 days{paired}{connected}"))
                    .key(format!("sum.hw.bluetooth.paired.recent{p}{c}"), &args)
                    .with_severity(Severity::Low)
                    .remediation("Check that you paired this device yourself."),
                (false, false) => meta
                    .pass(format!("{label} is paired{connected}"))
                    .key(format!("sum.hw.bluetooth.paired.known{c}"), &args)
                    .with_severity(Severity::Info),
            };
            let mut f = f
                .evidence(SUBJECT, d.name.as_deref().filter(|_| !unnamed).unwrap_or(&d.address))
                .evidence("address", &d.address)
                .evidence("low_energy", d.low_energy)
                .fix(FixRef::new("hw.bluetooth.remove_device").arg("address", &d.address));
            if let Some(t) = d.paired_at {
                f = f.evidence("paired_at", t.to_rfc3339());
            }
            if let Some(t) = d.last_seen {
                f = f.evidence("last_seen", t.to_rfc3339());
            }
            if let Some(c) = d.connected {
                f = f.evidence("connected", c);
            }
            f
        })
        .collect()
}

#[cfg(test)]
mod tests {

    use khandaq_core::{Domain, Status, Targets};

    use super::*;

    fn meta() -> CheckMeta {
        CheckMeta {
            id: "hw.bluetooth.paired",
            title: "t",
            domain: Domain::Hardware,
            targets: Targets::ALL,
            severity: Severity::Medium,
            description: "d",
            requires_admin: false,
            interval: std::time::Duration::from_secs(1),
        }
    }

    #[test]
    fn addresses() {
        assert_eq!(normalise_address("001a7dda7113").as_deref(), Some("00:1A:7D:DA:71:13"));
        assert_eq!(normalise_address("00-1a-7d-da-71-13").as_deref(), Some("00:1A:7D:DA:71:13"));
        assert_eq!(normalise_address("0x1a7dda7113").as_deref(), Some("00:1A:7D:DA:71:13"));
        assert_eq!(normalise_address("zz"), None);
        assert!(is_unnamed(None, "00:1A:7D:DA:71:13"));
        assert!(is_unnamed(Some("  "), "00:1A:7D:DA:71:13"));
        assert!(is_unnamed(Some("Unknown device"), "00:1A:7D:DA:71:13"));
        assert!(is_unnamed(Some("00-1A-7D-DA-71-13"), "00:1A:7D:DA:71:13"));
        assert!(!is_unnamed(Some("Pixel 9"), "00:1A:7D:DA:71:13"));
        assert!(!is_unnamed(Some("Face"), "00:00:00:00:FA:CE")); // a hex-looking real name stays a name
    }

    #[test]
    fn paired_rules() {
        let now = UtcTimestamp::from_ymd_and_hms(2026, 10, 31, 12, 0, 0).unwrap();
        let old = Some(now - TimeDelta::days(200));
        let devices = [
            PairedDevice {
                address: "AA:00:00:00:00:01".into(),
                name: Some("Sony WH-1000XM5".into()),
                paired_at: old,
                connected: Some(true),
                ..Default::default()
            },
            PairedDevice {
                address: "AA:00:00:00:00:02".into(),
                name: Some("Pixel 9".into()),
                paired_at: Some(now - TimeDelta::days(2)),
                ..Default::default()
            },
            PairedDevice {
                address: "AA:00:00:00:00:03".into(),
                name: None,
                paired_at: Some(now - TimeDelta::days(1)),
                ..Default::default()
            },
        ];
        let f = assess_paired(&meta(), &devices, now);
        let got: Vec<_> = f.iter().map(|f| (f.status, f.summary.as_str())).collect();
        assert_eq!(
            got,
            [
                (Status::Warn, "Unknown device AA:00:00:00:00:03 is paired, paired 30 Oct"),
                (Status::Warn, "Pixel 9 was paired in the last 7 days, paired 29 Oct"),
                (Status::Pass, "Sony WH-1000XM5 is paired, connected"),
            ]
        );
        assert_eq!(f[0].evidence["subject"], "AA:00:00:00:00:03");
        assert_eq!(f[0].fix.as_ref().unwrap().args["address"], "AA:00:00:00:00:03");
        assert_eq!(assess_paired(&meta(), &[], now)[0].status, Status::Pass);
    }

    #[test]
    fn adapter_rules() {
        assert_eq!(assess_adapters(&meta(), &[])[0].status, Status::NotApplicable);
        let a = Adapter { name: Some("hci0".into()), powered: Some(true), discoverable: Some(true), ..Default::default() };
        assert_eq!(assess_adapters(&meta(), std::slice::from_ref(&a))[0].status, Status::Warn);
        let b = Adapter { discoverable: Some(false), ..a };
        let f = assess_adapters(&meta(), &[b]);
        assert_eq!((f[0].status, f[0].summary.as_str()), (Status::Pass, "hci0 is on, not discoverable"));
    }
}
