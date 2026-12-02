//! Software Update: automatic-update settings and updates macOS has already
//! found but not installed. Both read `/Library/Preferences/com.apple.SoftwareUpdate.plist`
//! (and the MDM-managed copy, which wins); nothing contacts Apple's servers.

use khandaq_core::{Check, CheckMeta, Finding, Severity};
use khandaq_time::UtcTimestamp;
use serde::Deserialize;

use super::{Spec, probe};

pub const PREFS: &str = "/Library/Preferences/com.apple.SoftwareUpdate.plist";
pub const MANAGED_PREFS: &str = "/Library/Managed Preferences/com.apple.SoftwareUpdate.plist";

/// The background scan normally runs daily; older than this, the cached list may miss updates.
const STALE_SCAN_DAYS: i64 = 14;

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.update.pending_security",
            title: "Pending macOS updates",
            severity: Severity::High,
            description: "macOS updates within the installed version mostly fix security holes; until they are installed the Mac stays exposed.",
            requires_admin: false,
            interval_mins: 60,
        }
        .build(probe!(live::pending)),
        Spec {
            id: "os.update.auto_updates",
            title: "Automatic macOS updates",
            severity: Severity::Medium,
            description: "macOS should check for, download and install security updates on its own.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::auto_updates)),
    ]
}

/// One entry of the cached `RecommendedUpdates` list.
#[derive(Debug, Clone, Deserialize)]
pub struct Recommended {
    #[serde(rename = "Display Name", default)]
    pub name: String,
    #[serde(rename = "Display Version", default)]
    pub version: String,
}

pub fn parse_recommended(json: &str) -> Option<Vec<Recommended>> {
    serde_json::from_str(json).ok()
}

/// Major version number: "26.7.2" -> 26, "26.3.1 (a)" -> 26.
pub fn major(version: &str) -> Option<u32> {
    version.trim().split(['.', ' ']).next()?.parse().ok()
}

pub fn evaluate_pending(
    meta: &CheckMeta,
    installed: &str,
    updates: &[Recommended],
    last_scan: Option<UtcTimestamp>,
    now: UtcTimestamp,
) -> Finding {
    let Some(current) = major(installed) else {
        return meta
            .error("Could not read the installed macOS version")
            .key("sum.os.update.pending_security.mac_unknown_version", &[])
            .evidence("version", installed);
    };
    // Updates within the installed major version carry the security fixes;
    // a new major version is an optional upgrade, reported but not failed.
    let (same, upgrades): (Vec<&Recommended>, Vec<&Recommended>) =
        updates.iter().partition(|u| major(&u.version).is_none_or(|m| m <= current));
    let label = |list: &[&Recommended]| {
        list.iter().map(|u| if u.name.is_empty() { u.version.clone() } else { u.name.clone() }).collect::<Vec<_>>().join("; ")
    };
    let scan_age = last_scan.map(|t| (now - t).num_days());

    let mut finding = if !same.is_empty() {
        meta.fail(format!(
            "{} for this version {} waiting to be installed",
            khandaq_core::count(same.len(), "macOS update", "macOS updates"),
            khandaq_core::plural(same.len(), "is", "are")
        ))
        .key("sum.os.update.pending_security.mac_waiting", &[("n", &same.len().to_string())])
        .evidence("pending", label(&same))
        .remediation("Open System Settings > General > Software Update, install the update and restart.")
    } else if scan_age.is_none_or(|d| d > STALE_SCAN_DAYS) {
        meta.warn("No pending updates are listed, but macOS has not checked for updates recently")
            .key("sum.os.update.pending_security.mac_stale_scan", &[])
            .remediation("Open System Settings > General > Software Update to check now.")
    } else {
        meta.pass("No macOS updates for this version are pending").key("sum.os.update.pending_security.mac_none", &[])
    };
    finding = finding.evidence("installed", installed);
    if !upgrades.is_empty() {
        finding = finding.evidence("optional_upgrades", label(&upgrades));
    }
    match (last_scan, scan_age) {
        (Some(t), Some(age)) => finding.evidence("last_check", format!("{} ({age} days ago)", t.strftime("%Y-%m-%d"))),
        _ => finding.evidence("last_check", "unknown"),
    }
}

/// Automatic-update keys; a missing key means the macOS default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutoSettings {
    /// "Check for updates". Default on.
    pub check: Option<bool>,
    /// "Download new updates when available". Default on.
    pub download: Option<bool>,
    /// "Install Security Responses and system files". Default on.
    pub critical: Option<bool>,
    /// "Install macOS updates". Off unless the user or MDM turned it on.
    pub install_macos: Option<bool>,
    /// The values came from an MDM profile.
    pub managed: bool,
}

pub fn evaluate_auto_updates(meta: &CheckMeta, s: &AutoSettings) -> Finding {
    let show = |v: Option<bool>, default: &str| match v {
        Some(true) => "on".to_string(),
        Some(false) => "off".to_string(),
        None => format!("not set (default {default})"),
    };
    let check = s.check.unwrap_or(true);
    let critical = s.critical.unwrap_or(true);
    let download = s.download.unwrap_or(true);
    let install = s.install_macos.unwrap_or(false);
    let settings = "Open System Settings > General > Software Update > Automatic updates (the (i) button) and turn every switch on.";

    let finding = if !check {
        meta.fail("macOS does not check for updates automatically")
            .key("sum.os.update.auto_updates.mac_no_check", &[])
            .remediation(settings)
    } else if !critical {
        meta.fail("Security Responses and system files are not installed automatically")
            .key("sum.os.update.auto_updates.mac_no_responses", &[])
            .remediation(settings)
    } else if !download || !install {
        meta.warn("macOS updates are not installed automatically")
            .key("sum.os.update.auto_updates.mac_not_installed", &[])
            .remediation(settings)
    } else {
        meta.pass("macOS checks for, downloads and installs updates automatically").key("sum.os.update.auto_updates.mac_on", &[])
    };
    finding
        .evidence("check", show(s.check, "on"))
        .evidence("download", show(s.download, "on"))
        .evidence("security_responses", show(s.critical, "on"))
        .evidence("install_macos_updates", show(s.install_macos, "off"))
        .evidence("source", if s.managed { "MDM profile" } else { "local settings" })
}

#[cfg(target_os = "macos")]
mod live {
    use std::path::Path;

    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use khandaq_time::UtcTimestamp;

    use super::{AutoSettings, MANAGED_PREFS, PREFS, evaluate_auto_updates, evaluate_pending, parse_recommended};
    use crate::macos::{parse_bool, plist_value};

    pub fn pending(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if !Path::new(PREFS).exists() {
            return Ok(vec![
                meta.error("Software Update has never run on this Mac")
                    .key("sum.os.update.pending_security.mac_never_run", &[])
                    .evidence("file", PREFS),
            ]);
        }
        let updates = match plist_value(PREFS, "RecommendedUpdates", "json") {
            Ok(Some(json)) => match parse_recommended(&json) {
                Some(u) => u,
                None => {
                    return Ok(vec![
                        meta.error("Could not parse the cached update list")
                            .key("sum.os.update.pending_security.mac_parse_error", &[])
                            .evidence("value", json),
                    ]);
                }
            },
            Ok(None) => Vec::new(),
            Err(e) => {
                return Ok(vec![
                    meta.error("Could not read the cached update list")
                        .key("sum.os.update.pending_security.mac_read_error", &[])
                        .evidence("plutil", e),
                ]);
            }
        };
        let last_scan =
            plist_value(PREFS, "LastSuccessfulDate", "raw").ok().flatten().and_then(|t| UtcTimestamp::parse_from_rfc3339(&t).ok());
        Ok(vec![evaluate_pending(meta, &ctx.platform.version, &updates, last_scan, UtcTimestamp::now())])
    }

    pub fn auto_updates(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let managed = Path::new(MANAGED_PREFS).exists();
        let read = |key: &str| -> Result<Option<bool>, String> {
            // A key set by MDM wins over the local one.
            if managed && let Some(v) = plist_value(MANAGED_PREFS, key, "raw")? {
                return Ok(parse_bool(&v));
            }
            Ok(plist_value(PREFS, key, "raw")?.and_then(|v| parse_bool(&v)))
        };
        let settings = (|| -> Result<AutoSettings, String> {
            Ok(AutoSettings {
                check: read("AutomaticCheckEnabled")?,
                download: read("AutomaticDownload")?,
                critical: read("CriticalUpdateInstall")?,
                install_macos: read("AutomaticallyInstallMacOSUpdates")?,
                managed,
            })
        })();
        Ok(vec![match settings {
            Ok(s) => evaluate_auto_updates(meta, &s),
            Err(e) => meta
                .error("Could not read the Software Update settings")
                .key("sum.os.update.auto_updates.mac_read_error", &[])
                .evidence("plutil", e),
        }])
    }
}

#[cfg(test)]
mod tests {

    use khandaq_core::Status;

    use super::*;
    use crate::macos::tests::meta;

    // From a Mac on 26.6.2 with 26.7.2 and the 27.2 upgrade on offer.
    const RECOMMENDED: &str = r#"[{"Identifier":"MSU_UPDATE_26B123_patch_27.2_major","Display Name":"macOS 27.2","MobileSoftwareUpdate":true,"Product Key":"MSU_UPDATE_26B123_patch_27.2_major","Display Version":"27.2"},{"Identifier":"MSU_UPDATE_25G332_patch_26.7.2_minor","Display Name":"macOS Tahoe 26.7.2","MobileSoftwareUpdate":true,"Product Key":"MSU_UPDATE_25G332_patch_26.7.2_minor","Display Version":"26.7.2"}]"#;

    fn status(f: &Finding) -> Status {
        f.status
    }

    #[test]
    fn pending_updates() {
        let m = meta(Severity::High);
        let now = UtcTimestamp::from_ymd_and_hms(2026, 11, 3, 12, 0, 0).unwrap();
        let fresh = Some(now - khandaq_time::Duration::days(1));
        let updates = parse_recommended(RECOMMENDED).unwrap();

        let f = evaluate_pending(&m, "26.6.2", &updates, fresh, now);
        assert_eq!(status(&f), Status::Fail);
        assert_eq!(f.summary, "1 macOS update for this version is waiting to be installed");

        // Only the major upgrade left: optional, not a failure.
        let f = evaluate_pending(&m, "26.7.2", &updates[..1], fresh, now);
        assert_eq!(status(&f), Status::Pass);

        assert_eq!(status(&evaluate_pending(&m, "26.7.2", &[], None, now)), Status::Warn);
        assert_eq!(status(&evaluate_pending(&m, "", &[], fresh, now)), Status::Error);
        assert_eq!(major("26.3.1 (a)"), Some(26));
    }

    #[test]
    fn auto_update_settings() {
        let m = meta(Severity::Medium);
        let all_on = AutoSettings { check: None, download: Some(true), critical: Some(true), install_macos: Some(true), managed: false };
        assert_eq!(status(&evaluate_auto_updates(&m, &all_on)), Status::Pass);
        assert_eq!(status(&evaluate_auto_updates(&m, &AutoSettings::default())), Status::Warn);
        let no_check = AutoSettings { check: Some(false), ..all_on.clone() };
        assert_eq!(status(&evaluate_auto_updates(&m, &no_check)), Status::Fail);
        let no_critical = AutoSettings { critical: Some(false), ..all_on };
        assert_eq!(status(&evaluate_auto_updates(&m, &no_critical)), Status::Fail);
    }
}
