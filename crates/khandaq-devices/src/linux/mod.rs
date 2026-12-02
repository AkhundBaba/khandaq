//! Live Ubuntu/Linux reads: `/proc/*/fd` for camera holders, PipeWire or
//! PulseAudio for microphone capture, `/sys/bus/usb/devices` for USB, and
//! BlueZ (`bluetoothctl`) for Bluetooth. Parsers live in submodules and are
//! tested with fixtures on every OS; [`sys`] only touches the machine on Linux.

use std::collections::BTreeMap;

use khandaq_core::CheckError;

use crate::bluetooth::{Adapter, PairedDevice};
use crate::privacy::{self, AppUsage, Capability, Signature};
use crate::usb::UsbDevice;

pub mod audio;
pub mod bluez;
mod sys;
pub mod sysfs;

use sys::CMD_TIMEOUT;

/// `/dev/video0`, `/dev/video12`; not `/dev/videofoo` or `/dev/vhost-net`.
pub fn is_video_device(link: &str) -> bool {
    link.strip_prefix("/dev/video").is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
}

/// Account names by uid from `/etc/passwd` text.
pub fn passwd_users(text: &str) -> BTreeMap<u32, String> {
    text.lines()
        .filter_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?;
            let uid = f.nth(1)?.parse().ok()?;
            Some((uid, name.to_string()))
        })
        .collect()
}

fn not_root_note() -> Option<String> {
    (!sys::is_root()).then(|| "Not running as root: only this user's apps were checked".to_string())
}

/// Processes holding a `/dev/video*` node open.
fn camera_usages() -> Vec<AppUsage> {
    let mut by_app: BTreeMap<String, AppUsage> = BTreeMap::new();
    for pid in sys::dir_names("/proc").unwrap_or_default().into_iter().filter(|p| p.chars().all(|c| c.is_ascii_digit())) {
        let Some(fds) = sys::dir_names(&format!("/proc/{pid}/fd")) else { continue };
        let holds = fds.iter().any(|fd| sys::read_link(&format!("/proc/{pid}/fd/{fd}")).is_some_and(|l| is_video_device(&l)));
        if !holds {
            continue;
        }
        let exe = sys::read_link(&format!("/proc/{pid}/exe"));
        let comm = sys::read_trimmed(&format!("/proc/{pid}/comm"));
        let app = comm.clone().or_else(|| exe.as_deref().map(|e| privacy::file_name(e).to_string())).unwrap_or_else(|| pid.clone());
        by_app.entry(exe.clone().unwrap_or_else(|| app.clone())).or_insert(AppUsage {
            capability: Capability::Camera,
            app,
            key: None,
            path: exe,
            packaged: false,
            user: None,
            user_sid: None,
            last_start: None,
            last_stop: None,
            in_use: true,
            denied: false,
            pid: pid.parse().ok(),
            signature: Signature::NotChecked,
        });
    }
    by_app.into_values().collect()
}

/// Runtime directories whose PipeWire/PulseAudio we can reach: our own, or
/// every logged-in user's when root (the agent runs as a system service).
fn runtime_dirs() -> Vec<(String, Option<String>)> {
    let users = passwd_users(&std::fs::read_to_string("/etc/passwd").unwrap_or_default());
    if sys::is_root() {
        sys::dir_names("/run/user")
            .unwrap_or_default()
            .into_iter()
            .filter_map(|uid| Some((format!("/run/user/{uid}"), users.get(&uid.parse().ok()?).cloned())))
            .collect()
    } else {
        std::env::var("XDG_RUNTIME_DIR").ok().map(|d| (d, None)).into_iter().collect()
    }
}

fn microphone_usages() -> (Vec<AppUsage>, Option<String>) {
    let mut out = Vec::new();
    let mut reached = false;
    for (dir, user) in runtime_dirs() {
        let env = [("XDG_RUNTIME_DIR", dir.as_str())];
        let clients = match sys::run("pw-dump", &[], &env, CMD_TIMEOUT).filter(|o| o.success) {
            Some(o) => audio::parse_pw_dump(&o.stdout).ok(),
            None => sys::run("pactl", &["list", "source-outputs"], &env, CMD_TIMEOUT)
                .filter(|o| o.success)
                .map(|o| audio::parse_pactl(&o.stdout)),
        };
        let Some(clients) = clients else { continue };
        reached = true;
        for c in clients {
            let exe = c.pid.and_then(|p| sys::read_link(&format!("/proc/{p}/exe")));
            out.push(AppUsage {
                capability: Capability::Microphone,
                app: c.app,
                key: None,
                path: exe.or(c.binary),
                packaged: false,
                user: user.clone(),
                user_sid: None,
                last_start: None,
                last_stop: None,
                in_use: c.active,
                denied: false,
                pid: c.pid,
                signature: Signature::NotChecked,
            });
        }
    }
    let note = if reached {
        not_root_note()
    } else {
        Some("No PipeWire or PulseAudio session found (pw-dump/pactl missing or no user logged in)".to_string())
    };
    (out, note)
}

/// Current camera or microphone users, plus a note on coverage gaps.
pub(crate) fn app_usages(cap: Capability) -> (Vec<AppUsage>, Option<String>) {
    match cap {
        Capability::Camera => (camera_usages(), not_root_note()),
        Capability::Microphone => microphone_usages(),
        Capability::Location => (Vec::new(), Some("Location use is not tracked on Ubuntu".into())),
    }
}

pub(crate) fn usb_devices() -> Result<Vec<UsbDevice>, CheckError> {
    const ROOT: &str = "/sys/bus/usb/devices";
    let Some(entries) = sys::dir_names(ROOT) else {
        return Err(CheckError::Other(format!("{ROOT} is not readable")));
    };
    let mut tree = sysfs::SysfsTree::new();
    let mut arrivals = BTreeMap::new();
    for e in entries {
        let attrs: BTreeMap<String, String> =
            sysfs::ATTRS.iter().filter_map(|a| Some((a.to_string(), sys::read_trimmed(&format!("{ROOT}/{e}/{a}"))?))).collect();
        if let (Some(bus), Some(dev)) = (attrs.get("busnum").and_then(|b| b.parse().ok()), attrs.get("devnum").and_then(|d| d.parse().ok()))
            && let Some(t) = sysfs::udev_data_name(bus, dev).and_then(|n| sys::modified(&format!("/run/udev/data/{n}")))
        {
            arrivals.insert(e.clone(), t);
        }
        tree.insert(e, attrs);
    }
    Ok(sysfs::devices(&tree, &arrivals))
}

fn bluetoothctl(args: &[&str]) -> Option<String> {
    sys::run("bluetoothctl", args, &[], CMD_TIMEOUT).map(|o| o.stdout)
}

pub(crate) fn bluetooth() -> Result<(Vec<Adapter>, Vec<PairedDevice>), CheckError> {
    let Some(show) = bluetoothctl(&["show"]) else {
        // No BlueZ tools: treat like no adapter unless the kernel has one.
        return if sys::dir_names("/sys/class/bluetooth").is_some_and(|d| !d.is_empty()) {
            Err(CheckError::Other("Bluetooth adapter present but bluetoothctl is not installed (package bluez)".into()))
        } else {
            Ok((Vec::new(), Vec::new()))
        };
    };
    let Some(adapter) = bluez::parse_show(&show) else { return Ok((Vec::new(), Vec::new())) };
    let listed = bluetoothctl(&["devices", "Paired"]).map(|t| bluez::parse_devices(&t)).filter(|d| !d.is_empty());
    let listed = listed.or_else(|| bluetoothctl(&["paired-devices"]).map(|t| bluez::parse_devices(&t))).unwrap_or_default();
    let paired = listed
        .into_iter()
        .map(|(addr, _)| {
            let mut d = bluez::parse_info(&addr, &bluetoothctl(&["info", &addr]).unwrap_or_default());
            // BlueZ keeps one directory per pairing; root can read its birth time.
            if let Some(adapter_addr) = &adapter.address {
                d.paired_at = sys::created(&format!("/var/lib/bluetooth/{adapter_addr}/{addr}"));
            }
            d
        })
        .collect();
    Ok((vec![adapter], paired))
}

pub(crate) fn remove_device(address: &str) -> Result<(), String> {
    match sys::run("bluetoothctl", &["remove", address], &[], CMD_TIMEOUT) {
        Some(o) if o.success && !o.stdout.contains("not available") => Ok(()),
        Some(o) => Err(format!("bluetoothctl remove failed: {}", o.stdout.trim())),
        None => Err("bluetoothctl is not available".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn video_device_links() {
        assert!(is_video_device("/dev/video0"));
        assert!(is_video_device("/dev/video12"));
        assert!(!is_video_device("/dev/video"));
        assert!(!is_video_device("/dev/videofoo"));
        assert!(!is_video_device("/dev/vhost-net"));
        assert!(!is_video_device("socket:[1234]"));
    }

    /// `cargo test -p khandaq-devices live_linux -- --ignored --nocapture`
    #[test]
    #[ignore = "reads the live machine"]
    fn live_linux_probes() {
        println!("camera: {:?}", app_usages(Capability::Camera));
        println!("microphone: {:?}", app_usages(Capability::Microphone));
        println!("usb: {:?}", usb_devices());
        println!("bluetooth: {:?}", bluetooth());
    }

    #[test]
    fn passwd_parsing() {
        let users = passwd_users("root:x:0:0:root:/root:/bin/bash\namr:x:1000:1000:Amr,,,:/home/amr:/bin/bash\nbad line\n");
        assert_eq!(users.get(&1000).map(String::as_str), Some("amr"));
        assert_eq!(users.len(), 2);
    }
}
