//! Real-time watchers. Both poll and diff snapshots, which works the same on
//! Windows and Ubuntu without device-notification plumbing.
//!
//! - `hw.privacy.inuse`: every 2 s, which apps are using the camera or
//!   microphone; emits when one starts or stops.
//! - `hw.usb.arrival`: every 2 s, which USB devices are connected; emits on
//!   arrival and removal and applies the BadUSB rule to arrival times it saw.

use std::collections::BTreeMap;
use std::time::Duration;

use khandaq_core::{CheckContext, CheckError, Domain, EventSink, Finding, Monitor, MonitorMeta, Severity, Status, StopToken, Targets};
use khandaq_time::UtcTimestamp;

use crate::privacy::{AppUsage, Capability, Signature};
use crate::usb::{UsbEvent, UsbTracker};
use crate::{SUBJECT, WithSeverity, linux, win};

const POLL: Duration = Duration::from_secs(2);

pub(crate) fn all() -> Vec<Box<dyn Monitor>> {
    vec![
        Box::new(InUseMonitor {
            meta: MonitorMeta {
                id: "hw.privacy.inuse",
                title: "Camera and microphone in use",
                domain: Domain::Hardware,
                targets: Targets::ALL,
                description: "Tells you when an app starts or stops using the camera or microphone.",
                requires_admin: false,
            },
        }),
        Box::new(UsbMonitor {
            meta: MonitorMeta {
                id: "hw.usb.arrival",
                title: "USB device arrival",
                domain: Domain::Hardware,
                targets: Targets::ALL,
                description: "Tells you when a USB device is connected or removed, and warns when a new keyboard \
                              appears next to a USB drive (BadUSB).",
                requires_admin: false,
            },
        }),
    ]
}

type Key = (Capability, String);

/// Apps that started and stopped using a capability between two snapshots.
pub(crate) fn diff_in_use(prev: &BTreeMap<Key, AppUsage>, now: &BTreeMap<Key, AppUsage>) -> (Vec<AppUsage>, Vec<AppUsage>) {
    let started = now.iter().filter(|(k, _)| !prev.contains_key(k)).map(|(_, u)| u.clone()).collect();
    let stopped = prev.iter().filter(|(k, _)| !now.contains_key(k)).map(|(_, u)| u.clone()).collect();
    (started, stopped)
}

struct InUseMonitor {
    meta: MonitorMeta,
}

impl InUseMonitor {
    fn snapshot(&self) -> Option<BTreeMap<Key, AppUsage>> {
        let usages = if cfg!(windows) {
            win::app_usages(&[Capability::Camera, Capability::Microphone], false).ok()?
        } else {
            let mut v = linux::app_usages(Capability::Camera).0;
            v.extend(linux::app_usages(Capability::Microphone).0);
            v
        };
        Some(usages.into_iter().filter(|u| u.in_use).map(|u| (u.identity(), u)).collect())
    }

    fn event(&self, mut u: AppUsage, started: bool) -> Finding {
        let cap = u.capability.label();
        if started {
            // Only for apps that just started: signature checks are not free.
            if let (Some(path), false) = (&u.path, u.packaged) {
                u.signature = win::signature(path);
            }
            let concerns = u.concerns();
            let (status, severity, name) = if concerns.is_empty() {
                (Status::Pass, Severity::Info, u.app.clone())
            } else {
                (Status::Warn, Severity::Medium, format!("{} ({})", u.app, concerns.join(", ")))
            };
            event_evidence(
                self.meta
                    .event(severity, status, format!("{name} started using the {cap}"))
                    .key("sum.hw.privacy.inuse.started", &[("name", &name), ("cap", cap)]),
                &u,
                "started",
            )
        } else {
            event_evidence(
                self.meta
                    .event(Severity::Info, Status::Pass, format!("{} stopped using the {cap}", u.app))
                    .key("sum.hw.privacy.inuse.stopped", &[("app", &u.app), ("cap", cap)]),
                &u,
                "stopped",
            )
        }
    }
}

fn event_evidence(mut f: Finding, u: &AppUsage, event: &str) -> Finding {
    f = f.evidence(SUBJECT, &u.app).evidence("capability", u.capability.label()).evidence("event", event);
    if let Some(p) = &u.path {
        f = f.evidence("path", p);
    }
    if let Some(pid) = u.pid {
        f = f.evidence("pid", pid);
    }
    if let Some(user) = &u.user {
        f = f.evidence("user", user);
    }
    if u.signature != Signature::NotChecked {
        f = f.evidence("signature", format!("{:?}", u.signature).to_ascii_lowercase());
    }
    f
}

impl Monitor for InUseMonitor {
    fn meta(&self) -> &MonitorMeta {
        &self.meta
    }

    fn run(&self, ctx: &CheckContext, sink: &dyn EventSink, stop: &StopToken) -> Result<(), CheckError> {
        // No USB or camera/microphone devices to watch under WSL. Idle until
        // stopped: a monitor that returns is restarted with a warning.
        if ctx.platform.wsl {
            stop.wait_until_stopped();
            return Ok(());
        }
        let mut prev: BTreeMap<Key, AppUsage> = BTreeMap::new();
        loop {
            if let Some(now) = self.snapshot() {
                let (started, stopped) = diff_in_use(&prev, &now);
                for u in started {
                    sink.emit(self.event(u, true));
                }
                for u in stopped {
                    sink.emit(self.event(u, false));
                }
                prev = now;
            }
            if stop.wait(POLL) {
                return Ok(());
            }
        }
    }
}

struct UsbMonitor {
    meta: MonitorMeta,
}

impl UsbMonitor {
    fn event(&self, e: UsbEvent) -> Finding {
        match e {
            UsbEvent::Arrived(d) => {
                let new = if d.is_new() && d.first_seen.is_some() { " (first time on this PC)" } else { "" };
                self.meta
                    .event(Severity::Info, Status::Pass, format!("{} connected · {}{new}", d.name, d.primary_kind().label()))
                    .key("sum.dev.usb.connected", &[("name", &d.name)])
                    .evidence(SUBJECT, &d.name)
                    .evidence("event", "arrived")
                    .evidence("key", &d.key)
            }
            UsbEvent::Removed(d) => self
                .meta
                .event(Severity::Info, Status::Pass, format!("{} removed", d.name))
                .key("sum.dev.usb.removed", &[("name", &d.name)])
                .evidence(SUBJECT, &d.name)
                .evidence("event", "removed")
                .evidence("key", &d.key),
            UsbEvent::BadUsb(m) => {
                let summary = if m.same_device {
                    format!("{} is both a keyboard and a USB drive — this is how BadUSB attacks type commands", m.keyboard)
                } else {
                    format!(
                        "A new keyboard ({}) appeared {}s after USB drive {} — this is how BadUSB attacks type commands",
                        m.keyboard, m.seconds_apart, m.storage
                    )
                };
                let key = if m.same_device { "sum.hw.usb.arrival.badusb_same" } else { "sum.hw.usb.arrival.badusb_new" };
                self.meta
                    .event(Severity::High, Status::Warn, summary)
                    .key(key, &[("keyboard", &m.keyboard), ("seconds", &m.seconds_apart.to_string()), ("storage", &m.storage)])
                    .with_severity(Severity::High)
                    .evidence(SUBJECT, &m.keyboard)
                    .evidence("event", "badusb")
                    .evidence("storage", &m.storage)
                    .evidence("seconds_apart", m.seconds_apart)
                    .remediation("Unplug the device unless you just connected a keyboard on purpose.")
                    .reference("https://attack.mitre.org/techniques/T1200/")
            }
        }
    }
}

impl Monitor for UsbMonitor {
    fn meta(&self) -> &MonitorMeta {
        &self.meta
    }

    fn run(&self, ctx: &CheckContext, sink: &dyn EventSink, stop: &StopToken) -> Result<(), CheckError> {
        // No USB or camera/microphone devices to watch under WSL. Idle until
        // stopped: a monitor that returns is restarted with a warning.
        if ctx.platform.wsl {
            stop.wait_until_stopped();
            return Ok(());
        }
        let mut tracker = UsbTracker::new();
        loop {
            let snapshot = if cfg!(windows) { win::usb_devices() } else { linux::usb_devices() };
            if let Ok(devices) = snapshot {
                for e in tracker.update(devices, UtcTimestamp::now()) {
                    sink.emit(self.event(e));
                }
            }
            if stop.wait(POLL) {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use khandaq_core::{Edition, OsFamily, PlatformInfo};

    use super::*;

    fn usage(app: &str, cap: Capability) -> AppUsage {
        AppUsage {
            capability: cap,
            app: app.into(),
            key: Some(app.into()),
            path: None,
            packaged: true,
            user: None,
            user_sid: None,
            last_start: None,
            last_stop: None,
            in_use: true,
            denied: false,
            pid: None,
            signature: Signature::NotChecked,
        }
    }

    fn map(us: &[AppUsage]) -> BTreeMap<Key, AppUsage> {
        us.iter().map(|u| (u.identity(), u.clone())).collect()
    }

    #[test]
    fn in_use_diff() {
        let teams_mic = usage("Teams", Capability::Microphone);
        let teams_cam = usage("Teams", Capability::Camera);
        let zoom_mic = usage("Zoom", Capability::Microphone);
        let (s, t) = diff_in_use(&map(std::slice::from_ref(&teams_mic)), &map(&[teams_mic.clone(), teams_cam.clone()]));
        assert_eq!((s, t), (vec![teams_cam.clone()], vec![]));
        let (s, t) = diff_in_use(&map(&[teams_mic.clone(), teams_cam.clone()]), &map(std::slice::from_ref(&zoom_mic)));
        assert_eq!(s, vec![zoom_mic]);
        assert_eq!(t.len(), 2);
    }

    #[test]
    fn event_texts() {
        let m = InUseMonitor { meta: all()[0].meta().clone() };
        let f = m.event(usage("Teams", Capability::Microphone), true);
        assert_eq!((f.status, f.summary.as_str()), (Status::Pass, "Teams started using the microphone"));
        assert_eq!(f.evidence["event"], "started");
        let f = m.event(usage("Teams", Capability::Camera), false);
        assert_eq!(f.summary, "Teams stopped using the camera");
    }

    struct Collect(Mutex<Vec<Finding>>);
    impl EventSink for Collect {
        fn emit(&self, event: Finding) {
            self.0.lock().unwrap().push(event);
        }
    }

    #[test]
    fn monitors_idle_under_wsl_and_exit_on_stop() {
        let wsl = CheckContext {
            is_elevated: false,
            platform: PlatformInfo {
                family: OsFamily::Linux,
                edition: Edition::Server,
                name: String::new(),
                version: String::new(),
                build: None,
                distro: None,
                wsl: true,
            },
        };
        // Under WSL they idle until stopped instead of returning, which the
        // agent's supervisor would count as a failure and restart forever.
        let sink = std::sync::Arc::new(Collect(Mutex::new(Vec::new())));
        for m in all() {
            let stop = StopToken::new();
            let (wsl, sink, s) = (wsl.clone(), sink.clone(), stop.clone());
            let id = m.meta().id;
            let running = std::thread::spawn(move || m.run(&wsl, &*sink, &s));
            std::thread::sleep(std::time::Duration::from_millis(300));
            assert!(!running.is_finished(), "{id} returned under WSL before it was stopped");
            stop.stop();
            running.join().unwrap().unwrap();
        }
        assert!(sink.0.lock().unwrap().is_empty());
        let sink = Collect(Mutex::new(Vec::new()));

        // Live: a stopped token ends the loop after one snapshot.
        let stop = StopToken::new();
        stop.stop();
        for m in all() {
            m.run(&CheckContext::detect(), &sink, &stop).unwrap();
        }
    }
}
