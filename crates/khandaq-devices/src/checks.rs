//! Check definitions: metadata plus a probe per platform. Probes read live
//! state through [`crate::win`] / [`crate::linux`] and hand it to the pure
//! `assess*` functions.

use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding, Severity};
use khandaq_time::{CivilDateTime, UtcTimestamp};

use crate::privacy::{self, Capability};
use crate::{DevCheck, FIFTEEN_MINUTES, HOURLY, SIX_HOURS, WithSeverity, bluetooth, linux, usb, win};

pub(crate) fn to_local(t: UtcTimestamp) -> CivilDateTime {
    t.to_zoned(khandaq_time::TimeZone::system()).datetime()
}

pub(crate) fn all() -> Vec<DevCheck> {
    vec![
        DevCheck::new(
            "hw.privacy.camera",
            "Camera use by apps",
            Severity::Medium,
            "Which apps are using or recently used the camera. Warns when the app is unsigned or runs from a temp folder.",
            false,
            FIFTEEN_MINUTES,
            Some(|m, _| win_privacy(m, Capability::Camera)),
            Some(|m, _| linux_privacy(m, Capability::Camera)),
        ),
        DevCheck::new(
            "hw.privacy.microphone",
            "Microphone use by apps",
            Severity::Medium,
            "Which apps are using or recently used the microphone. Warns when the app is unsigned or runs from a temp folder.",
            false,
            FIFTEEN_MINUTES,
            Some(|m, _| win_privacy(m, Capability::Microphone)),
            Some(|m, _| linux_privacy(m, Capability::Microphone)),
        ),
        DevCheck::new(
            "hw.privacy.location",
            "Location use by apps",
            Severity::Low,
            "Which apps recently read the device location, from Windows' privacy history.",
            false,
            FIFTEEN_MINUTES,
            Some(|m, _| win_privacy(m, Capability::Location)),
            None,
        ),
        DevCheck::new(
            "hw.privacy.switches",
            "Camera, microphone and location switches",
            Severity::Info,
            "The device-wide and per-user privacy switches for camera, microphone and location.",
            false,
            SIX_HOURS,
            Some(win_switches),
            None,
        ),
        DevCheck::new(
            "hw.usb.devices",
            "Connected USB devices",
            Severity::Info,
            "External USB devices connected now, classified as storage, keyboard, mouse, camera, network or other.",
            false,
            FIFTEEN_MINUTES,
            Some(|m, _| Ok(usb::assess_connected(m, &win::usb_devices()?, UtcTimestamp::now()))),
            Some(|m, _| Ok(usb::assess_connected(m, &linux::usb_devices()?, UtcTimestamp::now()))),
        ),
        DevCheck::new(
            "hw.usb.badusb",
            "Keyboard appeared next to a USB drive (BadUSB)",
            Severity::High,
            "Warns when a new keyboard device arrived within 60 seconds of a USB storage device, \
             the pattern of BadUSB / Rubber Ducky attacks that type commands.",
            false,
            FIFTEEN_MINUTES,
            Some(|m, _| Ok(usb::assess_badusb(m, &win::usb_devices()?, None))),
            Some(|m, _| {
                Ok(usb::assess_badusb(
                    m,
                    &linux::usb_devices()?,
                    Some("Ubuntu keeps no first-install time, so every keyboard counts as new; arrival times come from udev"),
                ))
            }),
        ),
        DevCheck::new(
            "hw.usb.storage_history",
            "USB storage history",
            Severity::Info,
            "USB drives this machine has seen, with first and last connection times.",
            false,
            SIX_HOURS,
            Some(win_storage_history),
            None,
        ),
        DevCheck::new(
            "hw.usb.storage_policy",
            "Removable storage policy",
            Severity::Info,
            "Whether Group Policy blocks USB storage (RemovableStorageDevices).",
            false,
            SIX_HOURS,
            Some(|m, _| Ok(vec![usb::assess_storage_policy(m, &win::storage_policy()?)])),
            None,
        ),
        DevCheck::new(
            "hw.usb.autoplay",
            "AutoPlay for USB drives",
            Severity::Low,
            "Whether inserting a USB drive prompts to open or run its contents.",
            false,
            SIX_HOURS,
            Some(|m, _| Ok(vec![usb::assess_autoplay(m, &win::autoplay()?)])),
            None,
        ),
        DevCheck::new(
            "hw.bluetooth.adapter",
            "Bluetooth adapter",
            Severity::Low,
            "Whether a Bluetooth adapter is present, on, and discoverable.",
            false,
            HOURLY,
            Some(|m, _| Ok(bluetooth::assess_adapters(m, &win::bluetooth()?.0))),
            Some(|m, _| Ok(bluetooth::assess_adapters(m, &linux::bluetooth()?.0))),
        ),
        DevCheck::new(
            "hw.bluetooth.paired",
            "Paired Bluetooth devices",
            Severity::Medium,
            "Paired devices with names and last-seen times. Warns on unnamed devices and on devices paired in the last 7 days.",
            false,
            HOURLY,
            Some(|m, _| Ok(bluetooth::assess_paired(m, &win::bluetooth()?.1, UtcTimestamp::now()))),
            Some(|m, _| Ok(bluetooth::assess_paired(m, &linux::bluetooth()?.1, UtcTimestamp::now()))),
        ),
    ]
}

fn win_privacy(meta: &CheckMeta, cap: Capability) -> Result<Vec<Finding>, CheckError> {
    let usages = win::app_usages(&[cap], true)?;
    Ok(privacy::assess(meta, cap, &usages, UtcTimestamp::now(), to_local))
}

fn linux_privacy(meta: &CheckMeta, cap: Capability) -> Result<Vec<Finding>, CheckError> {
    let (usages, note) = linux::app_usages(cap);
    let mut findings = privacy::assess(meta, cap, &usages, UtcTimestamp::now(), to_local);
    if let Some(note) = note {
        findings = findings.into_iter().map(|f| f.evidence("note", &note)).collect();
    }
    Ok(findings)
}

fn win_switches(meta: &CheckMeta, _: &CheckContext) -> Result<Vec<Finding>, CheckError> {
    Capability::ALL.iter().map(|&c| Ok(privacy::assess_switches(meta, c, &win::switches(c)?))).collect()
}

fn win_storage_history(meta: &CheckMeta, _: &CheckContext) -> Result<Vec<Finding>, CheckError> {
    let drives = win::storage_history()?;
    if drives.is_empty() {
        return Ok(vec![
            meta.pass("No USB drive has been connected to this machine")
                .key("sum.hw.usb.storage_history.none", &[])
                .with_severity(Severity::Info),
        ]);
    }
    let now = UtcTimestamp::now();
    Ok(drives
        .iter()
        .map(|d| {
            let when = |t: Option<UtcTimestamp>| t.map(|t| privacy::when(t, now, to_local)).unwrap_or_else(|| "unknown".into());
            let mut summary = format!("{}: first connected {}, last {}", d.name, when(d.first_seen), when(d.arrived));
            if d.present {
                summary.push_str(" (connected now)");
            }
            let key = if d.present { "sum.hw.usb.storage_history.drive_now" } else { "sum.hw.usb.storage_history.drive" };
            let mut f = meta
                .pass(summary)
                .key(key, &[("name", &d.name), ("first", &when(d.first_seen)), ("last", &when(d.arrived))])
                .with_severity(Severity::Info)
                .evidence(crate::SUBJECT, &d.name)
                .evidence("instance_id", &d.instance_id)
                .evidence("present", d.present);
            for (k, v) in [("first_seen", d.first_seen), ("last_arrival", d.arrived), ("last_removal", d.removed)] {
                if let Some(t) = v {
                    f = f.evidence(k, t.to_rfc3339());
                }
            }
            f
        })
        .collect())
}
