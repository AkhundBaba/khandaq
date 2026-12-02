//! Windows version and update recency (SYSTEM section of the audit script).

use khandaq_core::{Check, CheckMeta, Finding, Severity};
use khandaq_time::Date;

use crate::util::{Spec, probe};

/// The audit script flags the newest installed update when it is older than this.
pub const MAX_UPDATE_AGE_DAYS: i64 = 45;

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.update.build",
            title: "Windows version",
            severity: Severity::Info,
            description: "Reports the Windows edition, feature release, build and revision (UBR).",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::build)),
        Spec {
            id: "os.update.latest_age",
            title: "Recent Windows updates",
            severity: Severity::High,
            description: "The newest installed update should be less than 45 days old; Windows ships security fixes monthly.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::latest_age)),
    ]
}

/// `ProductName` still says "Windows 10" on Windows 11; build 22000 is the first Windows 11 build.
pub fn os_label(product_name: &str, build: u32) -> String {
    if build >= 22000 && product_name.contains("Windows 10") {
        product_name.replacen("Windows 10", "Windows 11", 1)
    } else {
        product_name.to_string()
    }
}

/// Parses `Win32_QuickFixEngineering.InstalledOn`. Usually `M/D/YYYY`;
/// some older entries hold a hex FILETIME instead.
pub fn parse_installed_on(raw: &str) -> Option<Date> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(date) = Date::strptime("%m/%d/%Y", raw) {
        return Some(date);
    }
    if let Ok(date) = Date::strptime("%Y%m%d", raw) {
        return Some(date);
    }
    let filetime = u64::from_str_radix(raw.trim_start_matches("0x"), 16).ok()?;
    // FILETIME counts 100 ns ticks since 1601-01-01.
    const TICKS_TO_UNIX_EPOCH: u64 = 116_444_736_000_000_000;
    let secs = filetime.checked_sub(TICKS_TO_UNIX_EPOCH)? / 10_000_000;
    khandaq_time::UtcTimestamp::from_timestamp(secs as i64, 0).and_then(|dt| dt.checked_date())
}

/// One installed update, as read from `Win32_QuickFixEngineering`.
#[derive(Debug, Clone)]
pub struct HotFix {
    pub id: String,
    pub installed_on: Option<Date>,
}

pub fn evaluate_latest_age(meta: &CheckMeta, hotfixes: &[HotFix], today: Date) -> Finding {
    let newest = hotfixes.iter().filter_map(|h| h.installed_on.map(|d| (d, h))).max_by_key(|(d, _)| *d);
    let Some((date, hotfix)) = newest else {
        return meta
            .error("No installed update has a readable install date")
            .key("sum.os.update.latest_age.no_date", &[])
            .evidence("hotfixes", hotfixes.len());
    };
    let age = i64::from((today - date).get_days());
    let (age_s, date_s) = (age.to_string(), date.to_string());
    let finding = if age > MAX_UPDATE_AGE_DAYS {
        meta.fail(format!("Newest installed update is {age} days old (from {date})"))
            .key("sum.os.update.latest_age.old", &[("days", &age_s), ("date", &date_s)])
            .remediation("Open Settings > Windows Update, install all updates and restart.")
    } else {
        meta.pass(format!("Newest installed update is {age} days old")).key("sum.os.update.latest_age.ok", &[("days", &age_s)])
    };
    finding
        .evidence("newest_update", &hotfix.id)
        .evidence("installed_on", date)
        .evidence("age_days", age)
        .evidence("threshold_days", MAX_UPDATE_AGE_DAYS)
}

#[cfg(windows)]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use serde::Deserialize;

    use super::*;
    use crate::util::win;

    const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

    pub fn build(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let hklm = win::hklm();
        let product = win::string(&hklm, CURRENT_VERSION, "ProductName").unwrap_or_else(|| "Windows".into());
        let build_str =
            win::string(&hklm, CURRENT_VERSION, "CurrentBuild").ok_or_else(|| CheckError::Registry("CurrentBuild missing".into()))?;
        let build: u32 = build_str.parse().unwrap_or(0);
        let ubr = win::dword(&hklm, CURRENT_VERSION, "UBR").unwrap_or(0);
        let display = win::string(&hklm, CURRENT_VERSION, "DisplayVersion").unwrap_or_default();
        let label = os_label(&product, build);
        let full_build = format!("{build}.{ubr}");
        let (key, args) = if display.is_empty() {
            ("sum.os.update.build.plain", [("product", label.as_str()), ("build", &full_build), ("version", "")])
        } else {
            ("sum.os.update.build.version", [("product", label.as_str()), ("build", &full_build), ("version", display.as_str())])
        };

        Ok(vec![
            meta.pass(format!("{label} {display} (build {build}.{ubr})").replace("  ", " "))
                .key(key, &args)
                .evidence("product", label)
                .evidence("display_version", display)
                .evidence("build", build)
                .evidence("ubr", ubr),
        ])
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Qfe {
        #[serde(rename = "HotFixID")]
        hot_fix_id: Option<String>,
        installed_on: Option<String>,
    }

    pub fn latest_age(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let rows: Vec<Qfe> = win::query(win::CIMV2, "SELECT HotFixID, InstalledOn FROM Win32_QuickFixEngineering")?;
        let hotfixes: Vec<HotFix> = rows
            .into_iter()
            .map(|q| HotFix { id: q.hot_fix_id.unwrap_or_default(), installed_on: q.installed_on.as_deref().and_then(parse_installed_on) })
            .collect();
        let today = khandaq_time::Zoned::now().date();
        Ok(vec![evaluate_latest_age(meta, &hotfixes, today)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    fn meta() -> CheckMeta {
        checks().into_iter().nth(1).unwrap().meta().clone()
    }

    fn d(y: i32, m: u32, day: u32) -> Date {
        khandaq_time::date(y, m, day).unwrap()
    }

    #[test]
    fn labels_windows_11() {
        assert_eq!(os_label("Windows 10 Pro", 26100), "Windows 11 Pro");
        assert_eq!(os_label("Windows 10 Pro", 19045), "Windows 10 Pro");
    }

    #[test]
    fn parses_install_dates() {
        assert_eq!(parse_installed_on("10/14/2026"), Some(d(2026, 10, 14)));
        assert_eq!(parse_installed_on("1/2/2025"), Some(d(2025, 1, 2)));
        assert_eq!(parse_installed_on("20240105"), Some(d(2024, 1, 5)));
        // 2015-01-01T00:00:00Z as a FILETIME.
        let filetime = 1_420_070_400u64 * 10_000_000 + 116_444_736_000_000_000;
        assert_eq!(parse_installed_on(&format!("{filetime:x}")), Some(d(2015, 1, 1)));
        assert_eq!(parse_installed_on(""), None);
        assert_eq!(parse_installed_on("garbage"), None);
    }

    #[test]
    fn update_age_threshold_is_45_days() {
        let today = d(2026, 10, 31);
        let fixes = |date| vec![HotFix { id: "KB1".into(), installed_on: Some(date) }, HotFix { id: "KB0".into(), installed_on: None }];
        assert_eq!(evaluate_latest_age(&meta(), &fixes(d(2026, 9, 16)), today).status, Status::Pass); // 45 days
        assert_eq!(evaluate_latest_age(&meta(), &fixes(d(2026, 9, 15)), today).status, Status::Fail); // 46 days
        assert_eq!(evaluate_latest_age(&meta(), &[], today).status, Status::Error);
    }

    #[test]
    fn picks_newest_update() {
        let fixes = vec![
            HotFix { id: "KB_old".into(), installed_on: Some(d(2025, 1, 1)) },
            HotFix { id: "KB_new".into(), installed_on: Some(d(2026, 10, 20)) },
        ];
        let f = evaluate_latest_age(&meta(), &fixes, d(2026, 10, 31));
        assert_eq!(f.status, Status::Pass);
        assert_eq!(f.evidence["newest_update"], "KB_new");
    }
}
