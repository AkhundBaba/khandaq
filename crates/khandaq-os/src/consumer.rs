//! Home basics: a password manager (advice only), System Restore points,
//! and Find My Device. Workstations only; nothing is changed.

use khandaq_core::{Check, CheckMeta, Finding, Severity, Targets};
use khandaq_time::UtcTimestamp;

use crate::util::{Spec, probe, with_severity};

/// A restore point older than this does not help with today's problem.
pub const MAX_RESTORE_AGE_DAYS: i64 = 30;

pub fn checks() -> Vec<Box<dyn Check>> {
    let s = |id, title, severity, description, requires_admin| Spec {
        id,
        title,
        severity,
        description,
        requires_admin,
        interval_mins: 24 * 60,
    };
    vec![
        s(
            "os.identity.password_manager",
            "Password manager",
            Severity::Info,
            "A password manager makes a different strong password for every site, so one leak does not open your other accounts.",
            false,
        )
        .build_for(Targets::WINDOWS_WORKSTATION, probe!(live::password_manager)),
        s(
            "os.backup.restore_points",
            "System Restore points",
            Severity::Low,
            "A restore point undoes a bad driver, update or program install; shadow copies also bring back earlier versions of files.",
            true,
        )
        .build_for(Targets::WINDOWS_WORKSTATION, probe!(live::restore_points)),
        s(
            "os.device.find_my_device",
            "Find My Device",
            Severity::Low,
            "Find My Device shows where a lost or stolen laptop is and lets you lock it remotely.",
            false,
        )
        .build_for(Targets::WINDOWS_WORKSTATION, probe!(live::find_my_device)),
    ]
}

/// Password managers by the words their installers put in DisplayName.
pub const MANAGERS: &[&str] = &[
    "Bitwarden",
    "1Password",
    "KeePass",
    "KeePassXC",
    "Dashlane",
    "LastPass",
    "NordPass",
    "Keeper",
    "Proton Pass",
    "Enpass",
    "RoboForm",
    "Sticky Password",
    "Zoho Vault",
    "pCloud Pass",
];

/// Installed programs that are password managers.
pub fn find_managers<'a>(installed: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut found: Vec<String> = installed
        .into_iter()
        .filter_map(|name| MANAGERS.iter().find(|m| name.to_ascii_lowercase().contains(&m.to_ascii_lowercase())).map(|m| m.to_string()))
        .collect();
    found.sort();
    found.dedup();
    found
}

pub fn evaluate_password_manager(meta: &CheckMeta, found: &[String]) -> Finding {
    if found.is_empty() {
        // Browsers' own managers count too, but their use cannot be seen from here.
        return meta
            .warn("No password manager app was found; use one (or your browser's) so every site gets its own password")
            .key("sum.os.identity.password_manager.none", &[])
            .evidence("browser_managers", "not detectable");
    }
    let list = found.join(", ");
    meta.pass(format!("Password manager installed: {list}"))
        .key("sum.os.identity.password_manager.found", &[("list", &list)])
        .evidence("found", list)
}

/// `protection_on`: System Restore is on for the system drive; `newest`:
/// the newest shadow copy of it.
pub fn evaluate_restore_points(
    meta: &CheckMeta,
    protection_on: Option<bool>,
    newest: Option<UtcTimestamp>,
    count: usize,
    now: UtcTimestamp,
) -> Finding {
    let f = match (protection_on, newest) {
        (Some(false), _) => meta
            .warn("System Restore is turned off for the system drive")
            .key("sum.os.backup.restore_points.off", &[])
            .evidence("variant", "off"),
        (_, None) => meta
            .warn("There are no restore points for the system drive")
            .key("sum.os.backup.restore_points.none", &[])
            .evidence("variant", "none"),
        (_, Some(t)) => {
            let days = (now - t).num_days().max(0);
            let d = days.to_string();
            if days <= MAX_RESTORE_AGE_DAYS {
                meta.pass(format!("The newest restore point is {days} days old")).key("sum.os.backup.restore_points.ok", &[("days", &d)])
            } else {
                with_severity(
                    meta.warn(format!("The newest restore point is {days} days old"))
                        .key("sum.os.backup.restore_points.old", &[("days", &d)]),
                    Severity::Info,
                )
                .evidence("variant", "old")
            }
        }
    };
    f.evidence("system_restore", protection_on.map_or("unknown".into(), |v| if v { "on" } else { "off" }.to_string()))
        .evidence("shadow_copies", count)
        .evidence("newest", newest.map_or("none".into(), |t| t.to_rfc3339()))
}

/// `portable`: the PC has a battery; `enabled`: Find My Device's own
/// setting; `policy`: `AllowFindMyDevice` from Group Policy or MDM.
pub fn evaluate_find_my_device(meta: &CheckMeta, portable: bool, enabled: Option<bool>, policy: Option<u32>) -> Finding {
    if !portable {
        return meta
            .not_applicable("This computer has no battery; Find My Device matters for laptops and tablets")
            .key("sum.os.device.find_my_device.desktop", &[]);
    }
    let on = policy.map(|p| p == 1).or(enabled).unwrap_or(false);
    let f = if on {
        meta.pass("Find My Device is on").key("sum.os.device.find_my_device.on", &[])
    } else if policy == Some(0) {
        meta.warn("Find My Device is turned off by your organisation's policy").key("sum.os.device.find_my_device.policy_off", &[])
    } else {
        meta.warn("Find My Device is off, so a lost laptop cannot be located or locked").key("sum.os.device.find_my_device.off", &[])
    };
    f.evidence("enabled", enabled.map_or("not set".into(), |v| v.to_string()))
        .evidence("policy", policy.map_or("not set".into(), |v| v.to_string()))
}

#[cfg(windows)]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use serde::Deserialize;

    use super::*;
    use crate::users;
    use crate::util::win;

    const UNINSTALL: &[&str] =
        &[r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"];

    fn display_names(root: &winreg::RegKey, out: &mut Vec<String>) {
        for path in UNINSTALL {
            let Some(k) = win::open(root, path) else { continue };
            for sub in k.enum_keys().filter_map(Result::ok) {
                if let Some(n) = win::string(&k, &sub, "DisplayName") {
                    out.push(n);
                }
            }
        }
    }

    pub fn password_manager(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let mut names = Vec::new();
        display_names(&win::hklm(), &mut names);
        let (people, coverage) = users::users(ctx.is_elevated);
        for u in &people {
            if let Some(h) = &u.hive {
                display_names(h, &mut names);
            }
        }
        // Store apps (1Password, Bitwarden from the Microsoft Store) register a package folder.
        if let Some(local) = std::env::var_os("ProgramFiles").map(std::path::PathBuf::from) {
            let apps = local.join("WindowsApps");
            // path-ok: Program Files\WindowsApps, machine-wide.
            if let Ok(read) = std::fs::read_dir(apps) {
                names.extend(read.filter_map(Result::ok).map(|e| e.file_name().to_string_lossy().into_owned()));
            }
        }
        Ok(vec![coverage.annotate(evaluate_password_manager(meta, &find_managers(names.iter().map(String::as_str))))])
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Shadow {
        install_date: Option<String>,
        volume_name: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Volume {
        device_id: Option<String>,
        drive_letter: Option<String>,
    }

    /// `20261101093000.000000+000` (WMI DMTF datetime) as UTC.
    fn dmtf(s: &str) -> Option<UtcTimestamp> {
        let base = khandaq_time::CivilDateTime::strptime("%Y%m%d%H%M%S", s.get(..14)?).ok()?;
        let offset_min: i64 = s.get(21..)?.parse().ok()?;
        Some(UtcTimestamp::from_civil(base).ok()? - khandaq_time::Duration::minutes(offset_min))
    }

    pub fn restore_points(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let volumes: Vec<Volume> = win::query(win::CIMV2, "SELECT DeviceID, DriveLetter FROM Win32_Volume")?;
        let system = volumes
            .iter()
            .find(|v| v.drive_letter.as_deref().is_some_and(|d| d.eq_ignore_ascii_case(&drive)))
            .and_then(|v| v.device_id.clone());
        let shadows: Vec<Shadow> = win::query(win::CIMV2, "SELECT InstallDate, VolumeName FROM Win32_ShadowCopy")?;
        let on_system: Vec<UtcTimestamp> = shadows
            .iter()
            .filter(|s| system.as_deref().is_none_or(|v| s.volume_name.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(v))))
            .filter_map(|s| dmtf(s.install_date.as_deref()?))
            .collect();
        // RPSessionInterval 0 and DisableSR 1 are the two ways it is off.
        let h = win::hklm();
        let sr = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore";
        let policy_off = win::dword(&h, r"SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore", "DisableSR") == Some(1);
        let interval = win::dword(&h, sr, "RPSessionInterval");
        let protection = if policy_off { Some(false) } else { interval.map(|i| i != 0) };
        Ok(vec![evaluate_restore_points(meta, protection, on_system.iter().max().copied(), on_system.len(), UtcTimestamp::now())])
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Battery {
        #[allow(dead_code)]
        name: Option<String>,
    }

    pub fn find_my_device(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let portable = !win::query::<Battery>(win::CIMV2, "SELECT Name FROM Win32_Battery")?.is_empty();
        let h = win::hklm();
        let enabled = win::dword(&h, r"SOFTWARE\Microsoft\Settings\FindMyDevice", "LocationSyncEnabled").map(|v| v == 1);
        let policy = win::dword(&h, r"SOFTWARE\Policies\Microsoft\FindMyDevice", "AllowFindMyDevice")
            .or_else(|| win::dword(&h, r"SOFTWARE\Microsoft\PolicyManager\current\device\Experience", "AllowFindMyDevice"));
        Ok(vec![evaluate_find_my_device(meta, portable, enabled, policy)])
    }
}

#[cfg(test)]
mod tests {

    use khandaq_core::Status;

    use super::*;

    fn meta(id: &str) -> CheckMeta {
        checks().into_iter().find(|c| c.meta().id == id).unwrap().meta().clone()
    }

    #[test]
    fn managers() {
        let m = meta("os.identity.password_manager");
        let found = find_managers(["Google Chrome", "Bitwarden 2026.10.1", "AgileBits.1Password_8.10.0.0_x64__amwd9z03whsfe", "KeePassXC"]);
        assert_eq!(found, vec!["1Password", "Bitwarden", "KeePass"]);
        assert_eq!(evaluate_password_manager(&m, &found).status, Status::Pass);
        let f = evaluate_password_manager(&m, &[]);
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Info));
    }

    #[test]
    fn restore_points() {
        let m = meta("os.backup.restore_points");
        let now = UtcTimestamp::from_ymd_and_hms(2026, 11, 4, 12, 0, 0).unwrap();
        assert_eq!(evaluate_restore_points(&m, Some(true), Some(now - khandaq_time::Duration::days(3)), 2, now).status, Status::Pass);
        assert_eq!(evaluate_restore_points(&m, Some(false), None, 0, now).evidence["variant"], "off");
        assert_eq!(evaluate_restore_points(&m, None, None, 0, now).evidence["variant"], "none");
        assert_eq!(evaluate_restore_points(&m, Some(true), Some(now - khandaq_time::Duration::days(90)), 1, now).severity, Severity::Info);
    }

    #[test]
    fn find_my_device() {
        let m = meta("os.device.find_my_device");
        assert_eq!(evaluate_find_my_device(&m, false, None, None).status, Status::NotApplicable);
        assert_eq!(evaluate_find_my_device(&m, true, Some(true), None).status, Status::Pass);
        assert_eq!(evaluate_find_my_device(&m, true, Some(true), Some(0)).status, Status::Warn);
        assert_eq!(evaluate_find_my_device(&m, true, None, None).status, Status::Warn);
    }
}
