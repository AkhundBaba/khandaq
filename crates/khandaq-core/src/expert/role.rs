//! What kind of machine this is, and how that changes the advice.
//!
//! The role refines [`Edition`] (workstation, server, domain controller) with
//! whether the machine is portable: a laptop roams onto untrusted networks and
//! gets lost or stolen, a server is expected to accept remote administration.
//! [`advice`] turns that into a priority adjustment and a note. It never hides
//! a finding and never changes the score or the verdict.

use serde::{Deserialize, Serialize};

use crate::platform::{Edition, PlatformInfo};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Laptop,
    Desktop,
    Server,
    DomainController,
}

/// What detection saw. Every field is optional: unknown is not "no".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signals {
    /// A system battery is present (not a mouse or UPS reporting one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery: Option<bool>,
    /// SMBIOS chassis type, when the OS exposes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chassis_type: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleInfo {
    pub role: Role,
    pub edition: Edition,
    pub signals: Signals,
    /// False when nothing said portable or fixed and "desktop" is a default.
    pub certain: bool,
}

/// SMBIOS 3.x chassis types of portable machines: portable, laptop, notebook,
/// hand held, sub notebook, tablet, convertible, detachable.
const PORTABLE: [u8; 8] = [8, 9, 10, 11, 14, 30, 31, 32];
/// Chassis types that never move: desktop, low profile, pizza box, mini tower,
/// tower, all in one, space-saving, lunch box, main server, rack mount, mini
/// PC, stick PC.
const FIXED: [u8; 12] = [3, 4, 5, 6, 7, 13, 15, 16, 17, 23, 35, 36];

/// Pure: the role these signals point to. The chassis outranks the battery,
/// since a desktop on a USB UPS can report one.
pub fn classify(edition: Edition, signals: Signals) -> RoleInfo {
    let (role, certain) = match edition {
        Edition::DomainController => (Role::DomainController, true),
        Edition::Server => (Role::Server, true),
        Edition::Workstation => match (signals.chassis_type, signals.battery) {
            (Some(c), _) if PORTABLE.contains(&c) => (Role::Laptop, true),
            (Some(c), _) if FIXED.contains(&c) => (Role::Desktop, true),
            (_, Some(true)) => (Role::Laptop, true),
            (_, Some(false)) => (Role::Desktop, true),
            _ => (Role::Desktop, false),
        },
    };
    RoleInfo { role, edition, signals, certain }
}

/// Detects the role of the running machine.
pub fn detect(platform: &PlatformInfo) -> RoleInfo {
    classify(platform.edition, imp::signals(platform))
}

/// A role-specific adjustment for one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Advice {
    /// Added to the fix-first score.
    pub delta: i32,
    /// Names the explanation; the UI shows `role.note.<note>`.
    pub note: &'static str,
}

const fn a(delta: i32, note: &'static str) -> Option<Advice> {
    Some(Advice { delta, note })
}

/// The adjustment for `check_id` on a machine with `role`, if any.
pub fn advice(check_id: &str, role: Role) -> Option<Advice> {
    use Role::*;
    let personal = matches!(role, Laptop | Desktop);
    let server = matches!(role, Server | DomainController);
    match check_id {
        "net.remote.rdp" | "net.firewall.remote_rules" if personal => a(15, "rdp_personal"),
        "net.remote.assistance" if personal => a(15, "remote_assistance_personal"),
        "net.remote.rdp" | "net.firewall.remote_rules" if server => a(-10, "rdp_server"),
        "net.remote.ssh" | "os.ssh.password_auth" | "os.ssh.root_login" if personal => a(10, "ssh_personal"),
        "net.remote.ssh" | "os.ssh.password_auth" | "os.ssh.root_login" if server => a(5, "ssh_server"),
        "sw.remote.installed" | "sw.remote.sessions" if server => a(0, "remote_tools_server"),
        "sw.remote.installed" | "sw.remote.sessions" => a(5, "remote_tools_personal"),
        id if id.starts_with("net.wifi.") && role == Laptop => a(10, "wifi_laptop"),
        id if id.starts_with("net.wifi.") => a(-20, "wifi_wired"),
        "net.firewall.profiles" if role == Laptop => a(10, "firewall_laptop"),
        "os.bitlocker.os_volume" | "os.encryption.root_volume" if role == Laptop => a(20, "encrypt_laptop"),
        "os.bitlocker.os_volume" | "os.encryption.root_volume" if server => a(-5, "encrypt_server"),
        id if id.starts_with("hw.usb.") || id.starts_with("hw.bluetooth.") => {
            if role == Laptop {
                a(5, "devices_laptop")
            } else if server {
                a(-10, "devices_server")
            } else {
                None
            }
        }
        id if id.starts_with("os.dc.") && role == DomainController => a(20, "dc_critical"),
        "os.accounts.admins" | "os.accounts.builtin_admin" if role == DomainController => a(10, "dc_admins"),
        "hw.privacy.camera" | "hw.privacy.microphone" | "hw.privacy.location" if server => a(-10, "privacy_server"),
        _ => None,
    }
}

/// [`advice`] for one finding. `net.firewall.remote_rules` reports one
/// finding per firewall rule group, so the note follows the group: the
/// Remote Desktop note on a File and Printer Sharing finding was wrong
/// (launch audit S5).
pub fn advice_for(f: &crate::finding::Finding, role: Role) -> Option<Advice> {
    if f.check_id != "net.firewall.remote_rules" {
        return advice(&f.check_id, role);
    }
    let group = f.evidence.get("group").map(|g| g.to_ascii_lowercase()).unwrap_or_default();
    let personal = matches!(role, Role::Laptop | Role::Desktop);
    if group.contains("remote desktop") || group.is_empty() {
        advice(&f.check_id, role)
    } else if group.contains("file and printer sharing") && personal {
        a(10, "file_sharing_personal")
    } else if group.contains("remote assistance") {
        advice("net.remote.assistance", role)
    } else {
        None
    }
}

#[cfg(windows)]
mod imp {
    use super::Signals;
    use crate::platform::PlatformInfo;

    pub fn signals(_platform: &PlatformInfo) -> Signals {
        use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
        let mut status = SYSTEM_POWER_STATUS::default();
        // SAFETY: plain out-parameter call.
        let battery = match unsafe { GetSystemPowerStatus(&mut status) } {
            Ok(()) => battery_from_flag(status.BatteryFlag),
            Err(_) => None,
        };
        Signals { battery, chassis_type: None }
    }

    /// `BatteryFlag`: 128 means no system battery, 255 unknown.
    pub fn battery_from_flag(flag: u8) -> Option<bool> {
        match flag {
            128 => Some(false),
            255 => None,
            _ => Some(true),
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::fs;

    use super::Signals;
    use crate::platform::PlatformInfo;

    pub fn signals(platform: &PlatformInfo) -> Signals {
        if platform.wsl {
            // The Windows host's hardware, not this one's; say nothing.
            return Signals::default();
        }
        let chassis_type = fs::read_to_string("/sys/class/dmi/id/chassis_type").ok().and_then(|s| s.trim().parse().ok());
        let battery = fs::read_dir("/sys/class/power_supply").ok().map(|dir| {
            dir.flatten().any(|e| {
                let read = |name: &str| fs::read_to_string(e.path().join(name)).unwrap_or_default();
                // A wireless mouse's battery has scope "Device".
                read("type").trim() == "Battery" && read("scope").trim() != "Device"
            })
        });
        Signals { battery, chassis_type }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(battery: Option<bool>, chassis_type: Option<u8>) -> Signals {
        Signals { battery, chassis_type }
    }

    #[test]
    fn edition_decides_servers() {
        assert_eq!(classify(Edition::DomainController, s(Some(true), Some(9))).role, Role::DomainController);
        assert_eq!(classify(Edition::Server, s(None, None)).role, Role::Server);
    }

    #[test]
    fn chassis_outranks_battery() {
        let laptop = classify(Edition::Workstation, s(Some(false), Some(10)));
        assert_eq!((laptop.role, laptop.certain), (Role::Laptop, true));
        // A tower on a UPS that reports a battery is still a desktop.
        assert_eq!(classify(Edition::Workstation, s(Some(true), Some(7))).role, Role::Desktop);
        assert_eq!(classify(Edition::Workstation, s(Some(true), None)).role, Role::Laptop);
        assert_eq!(classify(Edition::Workstation, s(Some(false), Some(2))).role, Role::Desktop);
    }

    #[test]
    fn nothing_known_is_an_uncertain_desktop() {
        let r = classify(Edition::Workstation, Signals::default());
        assert_eq!((r.role, r.certain), (Role::Desktop, false));
    }

    #[test]
    fn rdp_matters_more_on_a_laptop_than_a_server() {
        let laptop = advice("net.remote.rdp", Role::Laptop).unwrap();
        let server = advice("net.remote.rdp", Role::Server).unwrap();
        assert!(laptop.delta > 0 && server.delta < 0);
        assert_ne!(laptop.note, server.note);
    }

    /// Launch audit S5: "10 inbound rules allow 'File and Printer Sharing'" carried the Remote Desktop note.
    #[test]
    fn firewall_rule_notes_follow_the_group() {
        let rules = |group: &str| {
            crate::finding::Finding::new(
                "net.firewall.remote_rules",
                crate::finding::Domain::Network,
                crate::finding::Severity::Low,
                crate::finding::Status::Warn,
                "x",
            )
            .evidence("group", group)
        };
        let note = |group: &str, role| advice_for(&rules(group), role).map(|a| a.note);
        assert_eq!(note("File and Printer Sharing", Role::Desktop), Some("file_sharing_personal"));
        assert_eq!(note("Remote Desktop", Role::Laptop), Some("rdp_personal"));
        assert_eq!(note("Remote Desktop", Role::Server), Some("rdp_server"));
        assert_eq!(note("Remote Assistance", Role::Laptop), Some("remote_assistance_personal"));
        assert_eq!(note("Windows Remote Management", Role::Laptop), None);
        assert_eq!(advice("net.remote.assistance", Role::Desktop).unwrap().note, "remote_assistance_personal");
    }

    #[test]
    fn wifi_is_lowered_not_hidden_on_wired_roles() {
        assert!(advice("net.wifi.open_profiles", Role::Laptop).unwrap().delta > 0);
        let desktop = advice("net.wifi.open_profiles", Role::Desktop).unwrap();
        assert_eq!(desktop.note, "wifi_wired");
        assert!(desktop.delta < 0);
        assert!(advice("os.update.pending", Role::Laptop).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn battery_flags() {
        assert_eq!(imp::battery_from_flag(128), Some(false));
        assert_eq!(imp::battery_from_flag(255), None);
        assert_eq!(imp::battery_from_flag(8), Some(true));
    }
}
