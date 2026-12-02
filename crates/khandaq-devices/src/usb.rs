//! USB devices: the model shared by Windows (CfgMgr32 device nodes grouped by
//! container) and Ubuntu (`/sys/bus/usb/devices`), classification, the BadUSB
//! timing rule, and the arrival tracker used by the `hw.usb.arrival` monitor.

use std::collections::{BTreeMap, BTreeSet};

use khandaq_core::{CheckMeta, Finding, FixRef, Severity};
use khandaq_time::{TimeDelta, UtcTimestamp};

use crate::{SUBJECT, WithSeverity};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UsbKind {
    Storage,
    Keyboard,
    Mouse,
    Camera,
    Network,
    Hub,
    Other,
}

impl UsbKind {
    pub fn label(self) -> &'static str {
        match self {
            UsbKind::Storage => "storage",
            UsbKind::Keyboard => "keyboard",
            UsbKind::Mouse => "mouse",
            UsbKind::Camera => "camera",
            UsbKind::Network => "network",
            UsbKind::Hub => "hub",
            UsbKind::Other => "other",
        }
    }

    /// Windows device setup class (`DEVPKEY_Device_Class`) plus enumerator.
    pub fn from_windows_class(class: &str, enumerator: &str) -> Self {
        if enumerator.eq_ignore_ascii_case("USBSTOR") {
            return UsbKind::Storage;
        }
        match class.to_ascii_lowercase().as_str() {
            "diskdrive" | "volume" | "cdrom" | "scsiadapter" => UsbKind::Storage,
            "keyboard" => UsbKind::Keyboard,
            "mouse" => UsbKind::Mouse,
            "camera" | "image" => UsbKind::Camera,
            "net" => UsbKind::Network,
            _ => UsbKind::Other,
        }
    }

    /// USB interface class/subclass/protocol (hex strings from sysfs).
    pub fn from_interface(class: &str, subclass: &str, protocol: &str) -> Self {
        match (class, subclass, protocol) {
            ("03", _, "01") => UsbKind::Keyboard,
            ("03", _, "02") => UsbKind::Mouse,
            ("08", _, _) => UsbKind::Storage,
            ("0e", _, _) => UsbKind::Camera,
            ("02" | "0a", _, _) => UsbKind::Network,
            // RNDIS: wireless controller / RF / RNDIS.
            ("e0", "01", "03") => UsbKind::Network,
            ("09", _, _) => UsbKind::Hub,
            _ => UsbKind::Other,
        }
    }
}

/// Order in which a multi-function device is described: the most telling kind first.
const KIND_PRIORITY: [UsbKind; 7] =
    [UsbKind::Storage, UsbKind::Keyboard, UsbKind::Camera, UsbKind::Network, UsbKind::Mouse, UsbKind::Other, UsbKind::Hub];

/// One physical USB device (all its functions/interfaces together).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbDevice {
    /// Stable identity: container id (Windows) or sysfs port path (Linux).
    pub key: String,
    pub name: String,
    pub kinds: BTreeSet<UsbKind>,
    pub vid: Option<String>,
    pub pid: Option<String>,
    pub serial: Option<String>,
    /// When this device was first installed on the machine (Windows only).
    pub first_seen: Option<UtcTimestamp>,
    /// When it last arrived (was plugged in).
    pub arrived: Option<UtcTimestamp>,
    /// Linux `authorized` attribute: false when blocked (e.g. by USBGuard).
    pub authorized: Option<bool>,
    /// Device instance ids / sysfs names that make up this device.
    pub parts: Vec<String>,
}

impl UsbDevice {
    pub fn primary_kind(&self) -> UsbKind {
        KIND_PRIORITY.into_iter().find(|k| self.kinds.contains(k)).unwrap_or(UsbKind::Other)
    }

    pub fn is(&self, kind: UsbKind) -> bool {
        self.kinds.contains(&kind)
    }

    /// First time this device was ever seen here; unknown counts as new.
    pub fn is_new(&self) -> bool {
        match (self.first_seen, self.arrived) {
            (Some(first), Some(arrived)) => (arrived - first).abs() <= NEW_WINDOW,
            _ => true,
        }
    }

    /// Hubs only route other devices; they are not reported on their own.
    pub fn is_hub_only(&self) -> bool {
        self.kinds.iter().all(|k| *k == UsbKind::Hub)
    }
}

/// A first install within this long of the latest arrival means "new device".
pub const NEW_WINDOW: TimeDelta = TimeDelta::minutes(10);

/// The BadUSB window: a keyboard appearing this close to a storage device.
pub const BADUSB_WINDOW: TimeDelta = TimeDelta::seconds(60);

/// Generic names Windows gives device functions; a real product name wins.
pub fn is_generic_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.is_empty()
        || n.starts_with("usb composite")
        || n.starts_with("usb input device")
        || n.starts_with("hid-compliant")
        || n.starts_with("hid keyboard")
        || n.starts_with("usb mass storage")
        || n.starts_with("usb attached scsi")
        || n.starts_with("usb root hub")
        || n.starts_with("generic usb hub")
        || n.starts_with("usb video device")
        || n.starts_with("usb audio device")
        || n.starts_with("unknown usb device")
}

/// Picks the most specific name among a device's functions.
pub fn best_name<'a>(names: impl IntoIterator<Item = &'a str>) -> Option<String> {
    let mut generic = None;
    for n in names {
        let n = n.trim();
        if n.is_empty() {
            continue;
        }
        if !is_generic_name(n) {
            return Some(n.to_string());
        }
        generic.get_or_insert(n);
    }
    generic.map(str::to_string)
}

/// `USB\VID_046D&PID_C077\5&...` → ("046d", "c077").
pub fn parse_vid_pid(instance_id: &str) -> Option<(String, String)> {
    let upper = instance_id.to_ascii_uppercase();
    let vid = upper.split_once("VID_")?.1.get(..4)?.to_ascii_lowercase();
    let pid = upper.split_once("PID_")?.1.get(..4)?.to_ascii_lowercase();
    Some((vid, pid))
}

/// A keyboard that appeared next to a storage device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadUsbMatch {
    pub keyboard: String,
    pub storage: String,
    /// Seconds between the two arrivals; 0 for one device that is both.
    pub seconds_apart: i64,
    pub same_device: bool,
}

/// BadUSB rule: a *new* keyboard whose arrival is within
/// [`BADUSB_WINDOW`] of a storage device's arrival, or a single device that is
/// both a keyboard and storage.
pub fn badusb_matches(devices: &[UsbDevice]) -> Vec<BadUsbMatch> {
    let mut out = Vec::new();
    for kb in devices.iter().filter(|d| d.is(UsbKind::Keyboard) && d.is_new()) {
        if kb.is(UsbKind::Storage) {
            out.push(BadUsbMatch { keyboard: kb.name.clone(), storage: kb.name.clone(), seconds_apart: 0, same_device: true });
            continue;
        }
        let Some(kb_at) = kb.arrived else { continue };
        for st in devices.iter().filter(|d| d.key != kb.key && d.is(UsbKind::Storage)) {
            let Some(st_at) = st.arrived else { continue };
            let gap = (kb_at - st_at).abs();
            if gap <= BADUSB_WINDOW {
                out.push(BadUsbMatch {
                    keyboard: kb.name.clone(),
                    storage: st.name.clone(),
                    seconds_apart: gap.num_seconds(),
                    same_device: false,
                });
            }
        }
    }
    out
}

/// One finding per connected device.
pub fn assess_connected(meta: &CheckMeta, devices: &[UsbDevice], now: UtcTimestamp) -> Vec<Finding> {
    let mut shown: Vec<&UsbDevice> = devices.iter().filter(|d| !d.is_hub_only()).collect();
    shown.sort_by(|a, b| a.primary_kind().cmp(&b.primary_kind()).then(a.name.cmp(&b.name)));
    if shown.is_empty() {
        return vec![meta.pass("No external USB devices connected").key("sum.hw.usb.devices.none", &[]).with_severity(Severity::Info)];
    }
    shown
        .into_iter()
        .map(|d| {
            let fresh = d.first_seen.is_some_and(|t| now - t <= TimeDelta::hours(24));
            let mut summary = format!("{} · {}", d.name, d.primary_kind().label());
            if fresh {
                summary.push_str(" · new today");
            }
            if d.authorized == Some(false) {
                summary.push_str(" · blocked");
            }
            let kinds: Vec<&str> = d.kinds.iter().map(|k| k.label()).collect();
            let key = format!(
                "sum.hw.usb.devices.device{}{}",
                if fresh { "_new" } else { "" },
                if d.authorized == Some(false) { "_blocked" } else { "" }
            );
            let mut f = meta
                .pass(summary)
                .key(key, &[("name", &d.name), ("kind", d.primary_kind().label())])
                .with_severity(Severity::Info)
                .evidence(SUBJECT, &d.name)
                .evidence("kinds", kinds.join(","))
                .evidence("key", &d.key);
            if let (Some(v), Some(p)) = (&d.vid, &d.pid) {
                f = f.evidence("vid_pid", format!("{v}:{p}"));
            }
            if let Some(s) = &d.serial {
                f = f.evidence("serial", s);
            }
            if let Some(t) = d.first_seen {
                f = f.evidence("first_seen", t.to_rfc3339());
            }
            if let Some(t) = d.arrived {
                f = f.evidence("arrived", t.to_rfc3339());
            }
            if let Some(a) = d.authorized {
                f = f.evidence("authorized", a);
            }
            f
        })
        .collect()
}

/// BadUSB findings: one `Warn` per match, or a single `Pass`.
pub fn assess_badusb(meta: &CheckMeta, devices: &[UsbDevice], note: Option<&str>) -> Vec<Finding> {
    let matches = badusb_matches(devices);
    if matches.is_empty() {
        let mut f =
            meta.pass("No new keyboard appeared next to a USB drive").key("sum.hw.usb.badusb.none", &[]).with_severity(Severity::Info);
        if let Some(n) = note {
            f = f.evidence("note", n);
        }
        return vec![f];
    }
    matches
        .into_iter()
        .map(|m| {
            let summary = if m.same_device {
                format!("{} is both a keyboard and a USB drive — this is how BadUSB attacks type commands", m.keyboard)
            } else {
                format!(
                    "New keyboard {} appeared {}s from USB drive {} — this is how BadUSB attacks type commands",
                    m.keyboard, m.seconds_apart, m.storage
                )
            };
            let key = if m.same_device { "sum.hw.usb.badusb.same" } else { "sum.hw.usb.badusb.new" };
            meta.warn(summary)
                .key(key, &[("keyboard", &m.keyboard), ("seconds", &m.seconds_apart.to_string()), ("storage", &m.storage)])
                .with_severity(Severity::High)
                .evidence(SUBJECT, &m.keyboard)
                .evidence("storage", &m.storage)
                .evidence("seconds_apart", m.seconds_apart)
                .remediation(
                    "Unplug the device unless you just connected a keyboard on purpose. If it typed anything, \
                     check recent commands and run a full antivirus scan.",
                )
                .reference("https://attack.mitre.org/techniques/T1200/")
        })
        .collect()
}

/// A USB drive from Windows' `Enum\USBSTOR` history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageRecord {
    pub name: String,
    /// `USBSTOR\Disk&Ven_...\<serial>`.
    pub instance_id: String,
    pub first_seen: Option<UtcTimestamp>,
    pub arrived: Option<UtcTimestamp>,
    pub removed: Option<UtcTimestamp>,
    pub present: bool,
}

/// `Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00` → `SanDisk Ultra`, for drives
/// without a `FriendlyName`.
pub fn usbstor_display_name(device_key: &str) -> String {
    let mut ven = None;
    let mut prod = None;
    for part in device_key.split('&') {
        let clean = |s: &str| Some(s.replace('_', " ")).filter(|s| !s.trim().is_empty());
        if let Some(v) = part.strip_prefix("Ven_") {
            ven = clean(v);
        } else if let Some(p) = part.strip_prefix("Prod_") {
            prod = clean(p);
        }
    }
    match (ven, prod) {
        (Some(v), Some(p)) => format!("{} {}", v.trim(), p.trim()),
        (None, Some(p)) => p.trim().to_string(),
        (Some(v), None) => v.trim().to_string(),
        (None, None) => device_key.to_string(),
    }
}

/// Windows removable-storage policy (`RemovableStorageDevices`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoragePolicy {
    pub deny_all: bool,
    /// Removable Disks class `{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}`.
    pub deny_read: bool,
    pub deny_write: bool,
    pub deny_execute: bool,
}

pub fn assess_storage_policy(meta: &CheckMeta, p: &StoragePolicy) -> Finding {
    let f = if p.deny_all || p.deny_read {
        meta.pass("USB storage is blocked by policy").key("sum.hw.usb.storage_policy.blocked", &[])
    } else if p.deny_write || p.deny_execute {
        let mut parts = Vec::new();
        if p.deny_write {
            parts.push("writing");
        }
        if p.deny_execute {
            parts.push("running programs");
        }
        let key = match (p.deny_write, p.deny_execute) {
            (true, true) => "sum.hw.usb.storage_policy.partial_both",
            (true, false) => "sum.hw.usb.storage_policy.partial_write",
            _ => "sum.hw.usb.storage_policy.partial_run",
        };
        meta.pass(format!("USB storage is allowed, but policy blocks {}", parts.join(" and "))).key(key, &[])
    } else {
        meta.pass("USB storage is allowed (no removable-storage policy)")
            .key("sum.hw.usb.storage_policy.allowed", &[])
            .fix(FixRef::new("hw.usb.block_storage"))
            .remediation("On machines that never need USB drives, block removable storage.")
    };
    f.with_severity(Severity::Info)
        .evidence("deny_all", p.deny_all)
        .evidence("deny_read", p.deny_read)
        .evidence("deny_write", p.deny_write)
        .evidence("deny_execute", p.deny_execute)
}

/// AutoPlay state: per-user switch and the machine `NoDriveTypeAutoRun` mask.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutoPlay {
    /// HKCU `AutoplayHandlers\DisableAutoplay` = 1.
    pub user_disabled: bool,
    /// `NoDriveTypeAutoRun` (HKLM or HKCU policies); bit 0x04 covers removable drives.
    pub no_drive_type_autorun: Option<u32>,
    /// `NoAutorun` = 1.
    pub no_autorun: bool,
}

pub fn assess_autoplay(meta: &CheckMeta, a: &AutoPlay) -> Finding {
    let removable_blocked = a.no_drive_type_autorun.is_some_and(|m| m & 0x04 != 0) || a.no_autorun;
    let f = if a.user_disabled || removable_blocked {
        meta.pass("AutoPlay is off for USB drives").key("sum.hw.usb.autoplay.off", &[])
    } else {
        meta.warn("AutoPlay is on: inserting a USB drive prompts to open or run its contents")
            .key("sum.hw.usb.autoplay.on", &[])
            .with_severity(Severity::Low)
            .remediation("Turn off AutoPlay in Settings > Bluetooth & devices > AutoPlay.")
    };
    let mut f = f.evidence("user_disabled", a.user_disabled).evidence("no_autorun", a.no_autorun);
    if let Some(m) = a.no_drive_type_autorun {
        f = f.evidence("no_drive_type_autorun", format!("0x{m:02x}"));
    }
    f
}

/// Event from the arrival tracker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsbEvent {
    Arrived(UsbDevice),
    Removed(UsbDevice),
    BadUsb(BadUsbMatch),
}

/// Diffs successive device snapshots, timestamping arrivals with the time the
/// monitor saw them, and applies the BadUSB rule to those times.
#[derive(Debug, Default)]
pub struct UsbTracker {
    known: Option<BTreeMap<String, UsbDevice>>,
    /// Recent storage and keyboard arrivals seen by the tracker.
    recent: Vec<(UtcTimestamp, UsbDevice)>,
}

impl UsbTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds a snapshot taken at `now`. The first snapshot is the baseline and
    /// produces no events.
    pub fn update(&mut self, snapshot: Vec<UsbDevice>, now: UtcTimestamp) -> Vec<UsbEvent> {
        let current: BTreeMap<String, UsbDevice> = snapshot.into_iter().filter(|d| !d.is_hub_only()).map(|d| (d.key.clone(), d)).collect();
        let Some(known) = self.known.replace(current.clone()) else { return Vec::new() };

        self.recent.retain(|(t, _)| now - *t <= BADUSB_WINDOW);
        let mut events = Vec::new();
        for (key, dev) in &current {
            if known.contains_key(key) {
                continue;
            }
            events.push(UsbEvent::Arrived(dev.clone()));
            if dev.is(UsbKind::Keyboard) && dev.is(UsbKind::Storage) {
                events.push(UsbEvent::BadUsb(BadUsbMatch {
                    keyboard: dev.name.clone(),
                    storage: dev.name.clone(),
                    seconds_apart: 0,
                    same_device: true,
                }));
            } else if dev.is(UsbKind::Keyboard) || dev.is(UsbKind::Storage) {
                let want = if dev.is(UsbKind::Keyboard) { UsbKind::Storage } else { UsbKind::Keyboard };
                for (t, other) in self.recent.iter().filter(|(_, o)| o.is(want) && o.key != dev.key) {
                    let (kb, st) = if want == UsbKind::Storage { (dev, other) } else { (other, dev) };
                    // A known keyboard re-plugged next to a drive is normal.
                    if !kb.is_new() {
                        continue;
                    }
                    events.push(UsbEvent::BadUsb(BadUsbMatch {
                        keyboard: kb.name.clone(),
                        storage: st.name.clone(),
                        seconds_apart: (now - *t).num_seconds().abs(),
                        same_device: false,
                    }));
                }
            }
            if dev.is(UsbKind::Keyboard) || dev.is(UsbKind::Storage) {
                self.recent.push((now, dev.clone()));
            }
        }
        for (key, dev) in &known {
            if !current.contains_key(key) {
                events.push(UsbEvent::Removed(dev.clone()));
            }
        }
        events
    }
}

#[cfg(test)]
mod tests {

    use khandaq_core::{Domain, Status, Targets};

    use super::*;

    fn meta() -> CheckMeta {
        CheckMeta {
            id: "hw.usb.badusb",
            title: "t",
            domain: Domain::Hardware,
            targets: Targets::ALL,
            severity: Severity::High,
            description: "d",
            requires_admin: false,
            interval: std::time::Duration::from_secs(1),
        }
    }

    fn t(sec: i64) -> UtcTimestamp {
        UtcTimestamp::from_ymd_and_hms(2026, 10, 31, 10, 5, 0).unwrap() + TimeDelta::seconds(sec)
    }

    fn dev(key: &str, kinds: &[UsbKind], first: Option<i64>, arrived: Option<i64>) -> UsbDevice {
        UsbDevice {
            key: key.into(),
            name: key.into(),
            kinds: kinds.iter().copied().collect(),
            vid: None,
            pid: None,
            serial: None,
            first_seen: first.map(t),
            arrived: arrived.map(t),
            authorized: None,
            parts: Vec::new(),
        }
    }

    #[test]
    fn windows_and_interface_classification() {
        assert_eq!(UsbKind::from_windows_class("DiskDrive", "USB"), UsbKind::Storage);
        assert_eq!(UsbKind::from_windows_class("USB", "USBSTOR"), UsbKind::Storage);
        assert_eq!(UsbKind::from_windows_class("Keyboard", "HID"), UsbKind::Keyboard);
        assert_eq!(UsbKind::from_windows_class("Camera", "USB"), UsbKind::Camera);
        assert_eq!(UsbKind::from_windows_class("Net", "USB"), UsbKind::Network);
        assert_eq!(UsbKind::from_windows_class("HIDClass", "USB"), UsbKind::Other);
        assert_eq!(UsbKind::from_interface("03", "01", "01"), UsbKind::Keyboard);
        assert_eq!(UsbKind::from_interface("03", "01", "02"), UsbKind::Mouse);
        assert_eq!(UsbKind::from_interface("08", "06", "50"), UsbKind::Storage);
        assert_eq!(UsbKind::from_interface("0e", "01", "00"), UsbKind::Camera);
        assert_eq!(UsbKind::from_interface("e0", "01", "01"), UsbKind::Other); // Bluetooth
        assert_eq!(UsbKind::from_interface("e0", "01", "03"), UsbKind::Network); // RNDIS
    }

    #[test]
    fn names_and_ids() {
        assert_eq!(best_name(["USB Composite Device", "", "Logitech M90"]), Some("Logitech M90".into()));
        assert_eq!(best_name(["HID-compliant mouse", "USB Input Device"]), Some("HID-compliant mouse".into()));
        assert_eq!(best_name([]), None);
        assert_eq!(parse_vid_pid(r"USB\VID_046D&PID_C077\5&2A3F&0&1"), Some(("046d".into(), "c077".into())));
        assert_eq!(parse_vid_pid(r"HID\VID_046d&PID_c077&MI_00\7&1"), Some(("046d".into(), "c077".into())));
        assert_eq!(parse_vid_pid(r"USBSTOR\Disk&Ven_SanDisk"), None);
        assert_eq!(usbstor_display_name("Disk&Ven_SanDisk&Prod_Ultra_USB_3.0&Rev_1.00"), "SanDisk Ultra USB 3.0");
        assert_eq!(usbstor_display_name("Disk&Ven_&Prod_USB_DISK_2.0&Rev_PMAP"), "USB DISK 2.0");
    }

    #[test]
    fn badusb_timing_rule() {
        let drive = dev("drive", &[UsbKind::Storage], Some(0), Some(0));
        // New keyboard 45 s after the drive: match.
        let kb = dev("kb", &[UsbKind::Keyboard], Some(45), Some(45));
        let m = badusb_matches(&[drive.clone(), kb]);
        assert_eq!(m.len(), 1);
        assert_eq!((m[0].seconds_apart, m[0].same_device), (45, false));
        // Keyboard before the drive also counts.
        assert_eq!(badusb_matches(&[drive.clone(), dev("kb", &[UsbKind::Keyboard], Some(-60), Some(-60))]).len(), 1);
        // 61 s apart: no match.
        assert!(badusb_matches(&[drive.clone(), dev("kb", &[UsbKind::Keyboard], Some(61), Some(61))]).is_empty());
        // Known keyboard (first seen months ago) re-plugged next to a drive: no match.
        assert!(badusb_matches(&[drive.clone(), dev("kb", &[UsbKind::Keyboard], Some(-9_000_000), Some(10))]).is_empty());
        // Unknown first-seen (Linux) counts as new.
        assert_eq!(badusb_matches(&[drive.clone(), dev("kb", &[UsbKind::Keyboard], None, Some(5))]).len(), 1);
        // Missing arrival times: cannot tell.
        assert!(badusb_matches(&[drive, dev("kb", &[UsbKind::Keyboard], None, None)]).is_empty());
        // One device that is both.
        let both = badusb_matches(&[dev("rubber", &[UsbKind::Keyboard, UsbKind::Storage], None, None)]);
        assert!(both[0].same_device);
    }

    #[test]
    fn badusb_findings() {
        let devices = [dev("SanDisk", &[UsbKind::Storage], Some(0), Some(0)), dev("USB keyboard", &[UsbKind::Keyboard], Some(3), Some(3))];
        let f = assess_badusb(&meta(), &devices, None);
        assert_eq!(f[0].status, Status::Warn);
        assert_eq!(f[0].summary, "New keyboard USB keyboard appeared 3s from USB drive SanDisk — this is how BadUSB attacks type commands");
        assert_eq!(assess_badusb(&meta(), &devices[..1], Some("n"))[0].status, Status::Pass);
    }

    #[test]
    fn connected_findings_skip_hubs() {
        let devices = [
            dev("hub", &[UsbKind::Hub], None, None),
            dev("Logitech M90", &[UsbKind::Mouse], Some(-9_000_000), Some(0)),
            dev("SanDisk Ultra", &[UsbKind::Storage], Some(0), Some(0)),
        ];
        let f = assess_connected(&meta(), &devices, t(60));
        let s: Vec<_> = f.iter().map(|f| f.summary.as_str()).collect();
        assert_eq!(s, ["SanDisk Ultra · storage · new today", "Logitech M90 · mouse"]);
        assert_eq!(assess_connected(&meta(), &devices[..1], t(0))[0].summary, "No external USB devices connected");
    }

    #[test]
    fn policy_and_autoplay() {
        let open = assess_storage_policy(&meta(), &StoragePolicy::default());
        assert_eq!(open.fix.as_ref().unwrap().action_id, "hw.usb.block_storage");
        let blocked = assess_storage_policy(&meta(), &StoragePolicy { deny_all: true, ..Default::default() });
        assert!(blocked.fix.is_none() && blocked.summary.contains("blocked"));
        assert_eq!(assess_autoplay(&meta(), &AutoPlay::default()).status, Status::Warn);
        let masked = AutoPlay { no_drive_type_autorun: Some(0x91), ..Default::default() };
        assert_eq!(assess_autoplay(&meta(), &masked).status, Status::Warn); // 0x91 leaves removable drives on
        let all = AutoPlay { no_drive_type_autorun: Some(0xff), ..Default::default() };
        assert_eq!(assess_autoplay(&meta(), &all).status, Status::Pass);
    }

    #[test]
    fn tracker_diffs_and_flags_badusb_live() {
        let mut tr = UsbTracker::new();
        let mouse = dev("mouse", &[UsbKind::Mouse], Some(-9_000_000), Some(-9_000_000));
        assert!(tr.update(vec![mouse.clone()], t(0)).is_empty()); // baseline

        let drive = dev("drive", &[UsbKind::Storage], None, None);
        let ev = tr.update(vec![mouse.clone(), drive.clone()], t(2));
        assert_eq!(ev, [UsbEvent::Arrived(drive.clone())]);

        let kb = dev("kb", &[UsbKind::Keyboard], None, None);
        let ev = tr.update(vec![mouse.clone(), drive.clone(), kb.clone()], t(30));
        assert_eq!(ev.len(), 2);
        assert!(matches!(&ev[1], UsbEvent::BadUsb(m) if m.seconds_apart == 28 && m.storage == "drive"));

        let ev = tr.update(vec![mouse.clone(), kb.clone()], t(32));
        assert_eq!(ev, [UsbEvent::Removed(drive.clone())]);

        // A keyboard arriving long after the drive does not match.
        let mut tr = UsbTracker::new();
        tr.update(vec![], t(0));
        tr.update(vec![drive.clone()], t(2));
        let ev = tr.update(vec![drive, kb], t(100));
        assert!(ev.iter().all(|e| matches!(e, UsbEvent::Arrived(_))));
    }
}
