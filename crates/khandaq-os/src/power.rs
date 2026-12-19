//! `os.power.plan` and `os.power.throttling`: whether the power plan slows
//! the computer down for no gain, and whether the processor is held below its
//! normal speed by heat or power limits.
//!
//! Only measured state is reported, never a promised speed-up. The plan rule
//! is narrow: a power-saving plan or mode is questioned only while the
//! computer runs on mains power (a desktop, or a laptop that is plugged in);
//! on battery it is doing its job. A maker's own plan (a "Turbo" plan, say)
//! is named and never judged. The one fix, on Windows, is the catalogue
//! setting `win.power_balanced`: Windows' own Balanced plan, undoable back to
//! the plan that was active. Ubuntu and macOS get advice.
//!
//! Sources: Windows: the active scheme (`PowerGetActiveScheme`), battery and
//! battery saver (`GetSystemPowerStatus`), the processor's performance limit
//! (`Win32_PerfFormattedData_Counters_ProcessorInformation`) and the
//! firmware-limit event in the System log. Ubuntu: `powerprofilesctl get` or
//! ACPI `platform_profile`, `/sys/class/power_supply`, and the per-CPU
//! `thermal_throttle` counters. macOS: `pmset -g`, `pmset -g batt`, `pmset -g therm`.

// Each platform's probe uses only its own parsers; all are tested everywhere.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};
use serde::Deserialize;

pub const PLAN_ID: &str = "os.power.plan";
pub const THROTTLING_ID: &str = "os.power.throttling";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Saver,
    Balanced,
    Performance,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Scheme {
    pub guid: String,
    pub role: Role,
    pub name: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ThrottleEvent {
    pub channel: String,
    pub provider: String,
    pub id: u32,
    pub recent_days: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PowerData {
    #[serde(rename = "_about")]
    pub about: Vec<String>,
    pub schema: u32,
    pub windows_schemes: Vec<Scheme>,
    pub linux_profiles: BTreeMap<String, Role>,
    pub throttle_event: ThrottleEvent,
}

pub fn data() -> &'static PowerData {
    static D: OnceLock<PowerData> = OnceLock::new();
    D.get_or_init(|| serde_json::from_str(include_str!("../data/power.json")).expect("data/power.json parses (tested)"))
}

/// Windows' own Balanced plan, the one the fix switches to.
pub fn balanced_guid() -> &'static str {
    data().windows_schemes.iter().find(|s| s.role == Role::Balanced).map(|s| s.guid.as_str()).expect("data has Balanced (tested)")
}

/// What the probe saw.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PowerState {
    /// The plan or profile, as the system names it.
    pub plan: String,
    /// `None` for a plan nobody classified (a maker's own).
    pub role: Option<Role>,
    /// Windows plan GUID, for the evidence and the fix.
    pub guid: Option<String>,
    /// The machine has a battery (`Some(false)`: a desktop).
    pub battery: Option<bool>,
    /// Running on mains power now.
    pub on_ac: Option<bool>,
    /// Windows battery saver or macOS Low Power Mode is on.
    pub saver_mode: Option<bool>,
}

pub fn assess_plan(meta: &CheckMeta, s: &PowerState) -> Finding {
    let plan = s.plan.as_str();
    let mains = s.battery == Some(false) || s.on_ac == Some(true);
    let finding = if mains && s.role == Some(Role::Saver) {
        let (key, text) = if s.battery == Some(false) {
            (
                "sum.os.power.plan.desktop_saver",
                format!("This desktop uses the power-saving plan {plan}, which slows it down with no battery to save"),
            )
        } else {
            ("sum.os.power.plan.plugged_saver", format!("The power-saving plan {plan} is active while plugged in"))
        };
        meta.warn(text).key(key, &[("plan", plan)])
    } else if mains && s.saver_mode == Some(true) {
        let mac = s.guid.is_none() && s.role.is_none();
        let key = if mac { "sum.os.power.plan.low_power_mode" } else { "sum.os.power.plan.battery_saver" };
        meta.warn("A power-saving mode is on while the computer runs on mains power").key(key, &[("plan", plan)])
    } else {
        meta.pass(format!("Power plan: {plan}")).key("sum.os.power.plan.ok", &[("plan", plan)])
    };
    let yes_no = |v: Option<bool>| v.map_or("unknown", |b| if b { "yes" } else { "no" });
    let mut f = finding
        .evidence("plan", plan)
        .evidence("role", s.role.map_or("unclassified".into(), |r| format!("{r:?}").to_lowercase()))
        .evidence("battery", yes_no(s.battery))
        .evidence("on_mains", yes_no(s.on_ac))
        .evidence("power_saving_mode", yes_no(s.saver_mode));
    if let Some(g) = &s.guid {
        f = f.evidence("scheme_guid", g);
    }
    f
}

/// What the probe saw about slow-downs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ThrottleState {
    /// The share of full speed the processor is allowed now (Windows
    /// `% Performance Limit`, macOS `CPU_Speed_Limit`); 100 is no limit.
    pub limit_now: Option<u32>,
    /// Windows: days since the last firmware-limit event.
    pub event_days: Option<i64>,
    /// Ubuntu: thermal throttling events since boot.
    pub events_since_boot: Option<u64>,
    /// macOS: a thermal warning level has been recorded.
    pub thermal_warning: Option<bool>,
}

pub fn assess_throttling(meta: &CheckMeta, s: &ThrottleState, recent_days: i64) -> Finding {
    let finding = if let Some(limit) = s.limit_now.filter(|l| *l < 100) {
        meta.warn(format!("The processor is held to {limit}% of its full speed right now"))
            .key("sum.os.power.throttling.limited", &[("limit", &limit.to_string())])
    } else if let Some(days) = s.event_days.filter(|d| *d <= recent_days) {
        meta.warn(format!("Firmware held the processor below its normal speed in the last {recent_days} days ({days} days ago)"))
            .key("sum.os.power.throttling.recent_event", &[("window", &recent_days.to_string())])
    } else if let Some(n) = s.events_since_boot.filter(|n| *n > 0) {
        meta.warn(format!("Thermal slow-downs of the processor since start-up: {n}"))
            .key("sum.os.power.throttling.since_boot", &[("n", &n.to_string())])
    } else if s.thermal_warning == Some(true) {
        meta.warn("macOS recorded a thermal warning").key("sum.os.power.throttling.mac_warning", &[])
    } else if s == &ThrottleState::default() {
        return meta.not_applicable("This system does not report processor slow-downs").key("sum.os.power.throttling.unknown", &[]);
    } else {
        meta.pass("No sign of the processor being slowed by heat or power limits").key("sum.os.power.throttling.none", &[])
    };
    let mut f = finding;
    if let Some(v) = s.limit_now {
        f = f.evidence("performance_limit_percent", v);
    }
    if let Some(v) = s.event_days {
        f = f.evidence("days_since_limit_event", v);
    }
    if let Some(v) = s.events_since_boot {
        f = f.evidence("throttle_events_since_boot", v);
    }
    if let Some(v) = s.thermal_warning {
        f = f.evidence("thermal_warning", v);
    }
    f
}

/// Linux: the role of a `powerprofilesctl get` or `platform_profile` value.
pub fn linux_role(profile: &str) -> Option<Role> {
    data().linux_profiles.get(profile.trim()).copied()
}

/// Linux: (has a battery, on mains) from `(type, online)` of each `/sys/class/power_supply` entry.
pub fn linux_supply(supplies: &[(String, Option<String>)]) -> (Option<bool>, Option<bool>) {
    if supplies.is_empty() {
        return (None, None);
    }
    let battery = supplies.iter().any(|(t, _)| t == "Battery");
    let mains: Vec<bool> = supplies.iter().filter(|(t, _)| t == "Mains").filter_map(|(_, o)| o.as_deref().map(|o| o == "1")).collect();
    let on_ac = if !battery {
        Some(true)
    } else if mains.is_empty() {
        None
    } else {
        Some(mains.iter().any(|m| *m))
    };
    (Some(battery), on_ac)
}

/// Linux: thermal events since boot from each CPU's `(core_throttle_count, package_throttle_count)`.
/// Package counts repeat on every CPU of the package, so the largest is taken once.
pub fn linux_throttle_events(counts: &[(Option<u64>, Option<u64>)]) -> Option<u64> {
    if counts.iter().all(|(c, p)| c.is_none() && p.is_none()) {
        return None;
    }
    let cores: u64 = counts.iter().filter_map(|c| c.0).sum();
    let package = counts.iter().filter_map(|c| c.1).max().unwrap_or(0);
    Some(cores + package)
}

/// macOS `pmset -g`: Low Power Mode (`lowpowermode 1`).
pub fn mac_low_power(pmset: &str) -> Option<bool> {
    pmset.lines().find_map(|l| {
        let mut w = l.split_whitespace();
        (w.next()? == "lowpowermode").then(|| w.next() == Some("1"))
    })
}

/// macOS `pmset -g batt`: (has a battery, on mains).
pub fn mac_battery(batt: &str) -> (Option<bool>, Option<bool>) {
    let on_ac = if batt.contains("'AC Power'") {
        Some(true)
    } else if batt.contains("'Battery Power'") {
        Some(false)
    } else {
        None
    };
    (Some(batt.contains("InternalBattery")), on_ac)
}

/// macOS `pmset -g therm`: (CPU speed limit, thermal warning recorded).
pub fn mac_therm(therm: &str) -> (Option<u32>, Option<bool>) {
    let limit = therm.lines().find_map(|l| l.trim().strip_prefix("CPU_Speed_Limit")?.trim().strip_prefix('=')?.trim().parse().ok());
    let lower = therm.to_ascii_lowercase();
    let warning = if lower.contains("no thermal warning level") {
        Some(false)
    } else if lower.contains("thermal warning level") {
        Some(true)
    } else {
        None
    };
    (limit, warning)
}

type Probe = fn(&CheckMeta, &CheckContext) -> Result<Vec<Finding>, CheckError>;

struct PowerCheck {
    meta: CheckMeta,
    probe: Probe,
}

impl Check for PowerCheck {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        (self.probe)(&self.meta, ctx)
    }
}

pub fn checks() -> Vec<Box<dyn Check>> {
    let make = |id, title, severity, description, probe| {
        Box::new(PowerCheck {
            meta: CheckMeta {
                id,
                title,
                domain: Domain::Os,
                targets: Targets::EVERYWHERE,
                severity,
                description,
                requires_admin: false,
                interval: Duration::from_secs(6 * 60 * 60),
            },
            probe,
        }) as Box<dyn Check>
    };
    vec![
        make(
            PLAN_ID,
            "Power plan",
            Severity::Low,
            "The active power plan or mode. A power-saving plan on mains power slows the computer with nothing gained; on battery it is expected.",
            live::plan as Probe,
        ),
        make(
            THROTTLING_ID,
            "Processor slow-downs",
            Severity::Low,
            "Whether heat or power limits hold the processor below its normal speed, as the system itself reports it.",
            live::throttling as Probe,
        ),
    ]
}

#[cfg(windows)]
pub use live::{active_scheme, set_active_scheme};

#[cfg(windows)]
mod live {
    use super::*;
    use crate::util::win;
    use windows::Win32::System::Power::{
        GetSystemPowerStatus, PowerGetActiveScheme, PowerReadFriendlyName, PowerSetActiveScheme, SYSTEM_POWER_STATUS,
    };
    use windows::core::GUID;

    fn guid_text(g: &GUID) -> String {
        format!("{g:?}").to_lowercase()
    }

    /// The active plan's GUID, lower case without braces.
    pub fn active_scheme() -> Result<String, String> {
        let mut p: *mut GUID = std::ptr::null_mut();
        let rc = unsafe { PowerGetActiveScheme(None, &mut p) };
        if rc.0 != 0 || p.is_null() {
            return Err(format!("PowerGetActiveScheme failed ({})", rc.0));
        }
        let g = unsafe { *p };
        unsafe {
            let _ = windows::Win32::Foundation::LocalFree(Some(windows::Win32::Foundation::HLOCAL(p.cast())));
        }
        Ok(guid_text(&g))
    }

    /// Makes `guid` the active plan. Fails when no such plan exists.
    pub fn set_active_scheme(guid: &str) -> Result<(), String> {
        let g = GUID::try_from(guid).map_err(|_| format!("{guid} is not a plan id"))?;
        let rc = unsafe { PowerSetActiveScheme(None, Some(&g)) };
        if rc.0 == 0 { Ok(()) } else { Err(format!("PowerSetActiveScheme {guid} failed ({})", rc.0)) }
    }

    fn friendly_name(guid: &str) -> Option<String> {
        let g = GUID::try_from(guid).ok()?;
        let mut size = 0u32;
        let _ = unsafe { PowerReadFriendlyName(None, Some(&g), None, None, None, &mut size) };
        let mut buf = vec![0u8; size as usize];
        let rc = unsafe { PowerReadFriendlyName(None, Some(&g), None, None, Some(buf.as_mut_ptr()), &mut size) };
        if rc.0 != 0 || size < 2 {
            return None;
        }
        let wide: Vec<u16> = buf.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).take_while(|c| *c != 0).collect();
        Some(String::from_utf16_lossy(&wide)).filter(|n| !n.is_empty())
    }

    pub fn plan(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let guid = active_scheme().map_err(CheckError::Win32)?;
        let known = data().windows_schemes.iter().find(|s| s.guid == guid);
        let mut status = SYSTEM_POWER_STATUS::default();
        let have = unsafe { GetSystemPowerStatus(&mut status) }.is_ok();
        let state = PowerState {
            plan: friendly_name(&guid).or_else(|| known.map(|k| k.name.clone())).unwrap_or_else(|| guid.clone()),
            role: known.map(|k| k.role),
            battery: have.then_some(status.BatteryFlag != 128 && status.BatteryFlag != 255),
            on_ac: (have && status.ACLineStatus != 255).then_some(status.ACLineStatus == 1),
            saver_mode: have.then_some(status.SystemStatusFlag == 1),
            guid: Some(guid),
        };
        Ok(vec![assess_plan(meta, &state)])
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct ProcessorInfo {
        percent_performance_limit: Option<u32>,
    }

    pub fn throttling(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let rows: Vec<ProcessorInfo> = win::query(
            win::CIMV2,
            "SELECT PercentPerformanceLimit FROM Win32_PerfFormattedData_Counters_ProcessorInformation WHERE Name='_Total'",
        )
        .unwrap_or_default();
        let e = &data().throttle_event;
        let xpath = format!("*[System[Provider[@Name='{}'] and EventID={}]]", e.provider, e.id);
        let last = win::latest_event_matching(&e.channel, &xpath).ok().flatten();
        let state = ThrottleState {
            limit_now: rows.first().and_then(|r| r.percent_performance_limit),
            event_days: last.map(|t| khandaq_time::UtcTimestamp::now().signed_duration_since(t).num_days()),
            ..ThrottleState::default()
        };
        Ok(vec![assess_throttling(meta, &state, e.recent_days)])
    }
}

#[cfg(target_os = "linux")]
mod live {
    use super::*;
    use crate::linux::sys;

    pub fn plan(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let profile = sys::run("powerprofilesctl", &["get"], Duration::from_secs(10))
            .ok()
            .filter(|o| o.ok())
            .map(|o| o.stdout.trim().to_string())
            .or_else(|| sys::read("/sys/firmware/acpi/platform_profile").map(|s| s.trim().to_string()))
            .filter(|p| !p.is_empty());
        let Some(profile) = profile else {
            return Ok(vec![
                meta.not_applicable("No power profile is exposed (power-profiles-daemon or ACPI platform_profile)")
                    .key("sum.os.power.plan.no_profile", &[]),
            ]);
        };
        let supplies: Vec<(String, Option<String>)> = sys::list_dir("/sys/class/power_supply")
            .into_iter()
            .filter_map(|n| {
                let base = format!("/sys/class/power_supply/{n}");
                Some((
                    sys::read(format!("{base}/type"))?.trim().to_string(),
                    sys::read(format!("{base}/online")).map(|s| s.trim().to_string()),
                ))
            })
            .collect();
        let (battery, on_ac) = linux_supply(&supplies);
        let state = PowerState { role: linux_role(&profile), plan: profile, guid: None, battery, on_ac, saver_mode: None };
        Ok(vec![assess_plan(meta, &state)])
    }

    pub fn throttling(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let n = |p: String| sys::read(p).and_then(|s| s.trim().parse().ok());
        let counts: Vec<(Option<u64>, Option<u64>)> = sys::list_dir("/sys/devices/system/cpu")
            .into_iter()
            .filter(|c| c.strip_prefix("cpu").is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit())))
            .map(|c| {
                let base = format!("/sys/devices/system/cpu/{c}/thermal_throttle");
                (n(format!("{base}/core_throttle_count")), n(format!("{base}/package_throttle_count")))
            })
            .collect();
        let state = ThrottleState { events_since_boot: linux_throttle_events(&counts), ..ThrottleState::default() };
        Ok(vec![assess_throttling(meta, &state, data().throttle_event.recent_days)])
    }
}

#[cfg(target_os = "macos")]
mod live {
    use super::*;
    use crate::macos::sys;

    fn pmset(args: &[&str]) -> String {
        sys::run("pmset", args, Duration::from_secs(10)).map(|o| o.stdout).unwrap_or_default()
    }

    pub fn plan(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let low = mac_low_power(&pmset(&["-g"]));
        let (battery, on_ac) = mac_battery(&pmset(&["-g", "batt"]));
        let plan = if low == Some(true) { "Low Power Mode" } else { "Automatic" };
        let state = PowerState { plan: plan.into(), role: None, guid: None, battery, on_ac, saver_mode: low };
        Ok(vec![assess_plan(meta, &state)])
    }

    pub fn throttling(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let (limit_now, thermal_warning) = mac_therm(&pmset(&["-g", "therm"]));
        let state = ThrottleState { limit_now, thermal_warning, ..ThrottleState::default() };
        Ok(vec![assess_throttling(meta, &state, data().throttle_event.recent_days)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    fn meta(id: &str) -> CheckMeta {
        checks().into_iter().find(|c| c.meta().id == id).unwrap().meta().clone()
    }

    fn key(f: &Finding) -> &str {
        f.summary_key.as_ref().unwrap().key.as_str()
    }

    #[test]
    fn data_parses_and_matches_the_catalogue_fix() {
        let d = data();
        assert_eq!(d.schema, 1);
        assert!(d.windows_schemes.iter().any(|s| s.role == Role::Saver));
        let s = khandaq_core::expert::profiles::setting("win.power_balanced").expect("catalogue has the fix");
        assert!(matches!(s.target, khandaq_core::expert::profiles::Target::PowerScheme { guid } if guid == balanced_guid()));
    }

    #[test]
    fn plan_rule() {
        let m = meta(PLAN_ID);
        let base =
            PowerState { plan: "Power saver".into(), role: Some(Role::Saver), guid: Some("a1841308".into()), ..PowerState::default() };
        let desktop = PowerState { battery: Some(false), ..base.clone() };
        assert_eq!(key(&assess_plan(&m, &desktop)), "sum.os.power.plan.desktop_saver");
        assert_eq!(assess_plan(&m, &desktop).status, Status::Warn);
        let plugged = PowerState { battery: Some(true), on_ac: Some(true), ..base.clone() };
        assert_eq!(key(&assess_plan(&m, &plugged)), "sum.os.power.plan.plugged_saver");
        // On battery a saving plan is doing its job.
        let on_battery = PowerState { battery: Some(true), on_ac: Some(false), ..base.clone() };
        assert_eq!(assess_plan(&m, &on_battery).status, Status::Pass);
        // Unknown power source: not judged.
        assert_eq!(assess_plan(&m, &base).status, Status::Pass);
        // A maker's own plan is named, never judged.
        let oem = PowerState { plan: "Turbo".into(), role: None, battery: Some(false), ..base.clone() };
        assert_eq!(assess_plan(&m, &oem).status, Status::Pass);
        assert_eq!(assess_plan(&m, &oem).evidence["role"], "unclassified");
        let saver_mode = PowerState {
            plan: "Balanced".into(),
            role: Some(Role::Balanced),
            battery: Some(true),
            on_ac: Some(true),
            saver_mode: Some(true),
            ..base.clone()
        };
        assert_eq!(key(&assess_plan(&m, &saver_mode)), "sum.os.power.plan.battery_saver");
        let mac = PowerState {
            plan: "Low Power Mode".into(),
            role: None,
            guid: None,
            battery: Some(false),
            on_ac: Some(true),
            saver_mode: Some(true),
        };
        assert_eq!(key(&assess_plan(&m, &mac)), "sum.os.power.plan.low_power_mode");
    }

    #[test]
    fn linux_inputs() {
        assert_eq!(linux_role("power-saver\n"), Some(Role::Saver));
        assert_eq!(linux_role("balanced"), Some(Role::Balanced));
        assert_eq!(linux_role("custom"), None);
        let s = |t: &str, o: Option<&str>| (t.to_string(), o.map(str::to_string));
        assert_eq!(linux_supply(&[]), (None, None));
        assert_eq!(linux_supply(&[s("Mains", Some("1")), s("Battery", None)]), (Some(true), Some(true)));
        assert_eq!(linux_supply(&[s("Mains", Some("0")), s("Battery", None)]), (Some(true), Some(false)));
        assert_eq!(linux_supply(&[s("USB", None)]), (Some(false), Some(true)));
        assert_eq!(linux_throttle_events(&[(Some(2), Some(5)), (Some(1), Some(5))]), Some(8));
        assert_eq!(linux_throttle_events(&[(None, None)]), None);
    }

    #[test]
    fn mac_inputs() {
        assert_eq!(mac_low_power(" lowpowermode         1\n sleep 1\n"), Some(true));
        assert_eq!(mac_low_power(" lowpowermode         0\n"), Some(false));
        assert_eq!(mac_low_power(" sleep 1\n"), None);
        assert_eq!(mac_battery("Now drawing from 'AC Power'\n -InternalBattery-0 (id=1)\t100%;"), (Some(true), Some(true)));
        assert_eq!(mac_battery("Now drawing from 'AC Power'\n"), (Some(false), Some(true)));
        assert_eq!(mac_therm("Note: No thermal warning level has been recorded\n"), (None, Some(false)));
        assert_eq!(mac_therm("CPU_Scheduler_Limit \t= 100\nCPU_Speed_Limit \t= 70\n"), (Some(70), None));
    }

    #[test]
    fn throttling_rule() {
        let m = meta(THROTTLING_ID);
        let t = |s: ThrottleState| assess_throttling(&m, &s, 7);
        assert_eq!(t(ThrottleState { limit_now: Some(100), ..Default::default() }).status, Status::Pass);
        assert_eq!(key(&t(ThrottleState { limit_now: Some(64), ..Default::default() })), "sum.os.power.throttling.limited");
        assert_eq!(
            key(&t(ThrottleState { limit_now: Some(100), event_days: Some(2), ..Default::default() })),
            "sum.os.power.throttling.recent_event"
        );
        assert_eq!(t(ThrottleState { limit_now: Some(100), event_days: Some(30), ..Default::default() }).status, Status::Pass);
        assert_eq!(key(&t(ThrottleState { events_since_boot: Some(3), ..Default::default() })), "sum.os.power.throttling.since_boot");
        assert_eq!(t(ThrottleState { events_since_boot: Some(0), ..Default::default() }).status, Status::Pass);
        assert_eq!(key(&t(ThrottleState { thermal_warning: Some(true), ..Default::default() })), "sum.os.power.throttling.mac_warning");
        assert_eq!(t(ThrottleState::default()).status, Status::NotApplicable);
    }
}
