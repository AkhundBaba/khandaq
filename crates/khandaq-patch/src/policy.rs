//! When updates may install without asking.
//!
//! The agent keeps the [`UpdateSettings`] (`updates.json`), plans the update
//! actions, and passes each plan through [`due_automatic`]. Whatever survives
//! is applied with [`APPROVER`] as the approver; the rest waits for a person.
//!
//! - Security items need `security = automatic`, the rest `other = automatic`.
//! - Nothing starts outside the maintenance window, on a metered connection
//!   or on battery, unless the settings allow it.
//! - Non-security items wait `defer_days` after they were first listed.
//! - Items that will likely need a restart wait until quiet hours are over,
//!   so the restart prompt lands outside them.
//! - Ignored versions and pinned apps never install automatically.
//! - A plan older than [`MAX_PLAN_AGE`], or one without its item list, is
//!   never applied automatically.

use khandaq_core::ActionPlan;
use khandaq_time::{TimeDelta, UtcTimestamp};

pub use khandaq_core::updates::{Mode, RestartPolicy, UpdateSettings, Window};

use crate::state;
use crate::update::{self, Update};

/// The settings type under its older name.
pub type UpdatePolicy = UpdateSettings;

/// Approver recorded in the outcome of a policy-driven run.
pub const APPROVER: &str = "policy:updates";

/// Plans older than this are re-planned instead of applied automatically.
pub const MAX_PLAN_AGE: TimeDelta = TimeDelta::hours(24);

/// What the machine is doing that may hold automatic installs back.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Conditions {
    pub metered: bool,
    pub on_battery: bool,
}

/// Why nothing is due now, for the agent's log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotDue {
    OutsideWindow,
    Metered,
    OnBattery,
    StalePlan,
    /// Every item is held back (mode ask, deferred, held, or quiet hours).
    NothingAllowed,
}

fn allows(settings: &UpdateSettings, u: &Update) -> bool {
    let mode = if u.security { settings.security } else { settings.other };
    mode == Mode::Automatic && !settings.holds(u.source, &u.key, u.to.as_deref())
}

fn in_quiet_hours(settings: &UpdateSettings, now: &khandaq_time::Zoned) -> bool {
    settings.restart.never_between.as_ref().is_some_and(|w| w.contains(now.time()))
}

/// Whether the agent may restart the machine itself at `now` (local time).
/// Install actions never restart; this is for the agent's restart scheduling.
pub fn restart_allowed(settings: &UpdateSettings, now: &khandaq_time::Zoned) -> bool {
    settings.restart.mode == Mode::Automatic && !in_quiet_hours(settings, now)
}

/// Whether a restart someone was asked for `since` is past its deadline.
pub fn restart_overdue(settings: &UpdateSettings, since: &khandaq_time::Zoned, now: &khandaq_time::Zoned) -> bool {
    settings
        .restart
        .deadline_days
        .is_some_and(|d| UtcTimestamp::from(now.timestamp()) - UtcTimestamp::from(since.timestamp()) >= TimeDelta::days(d as i64))
        && !in_quiet_hours(settings, now)
}

/// Filters `plan` down to what `settings` lets the agent install without
/// asking at `now` (local time, with its offset).
pub fn due_automatic(
    plan: &ActionPlan,
    settings: &UpdateSettings,
    now: &khandaq_time::Zoned,
    conditions: Conditions,
) -> Result<ActionPlan, NotDue> {
    if UtcTimestamp::from(now.timestamp()) - plan.planned_at > MAX_PLAN_AGE {
        return Err(NotDue::StalePlan);
    }
    if settings.window.as_ref().is_some_and(|w| !w.contains(now.time())) {
        return Err(NotDue::OutsideWindow);
    }
    if conditions.metered && !settings.on_metered {
        return Err(NotDue::Metered);
    }
    if conditions.on_battery && !settings.on_battery {
        return Err(NotDue::OnBattery);
    }
    let quiet = in_quiet_hours(settings, now);
    let defer = TimeDelta::days(settings.defer_days as i64);
    let keep: Vec<Update> = update::planned_updates(plan)
        .map_err(|_| NotDue::StalePlan)?
        .into_iter()
        .filter(|u| allows(settings, u) && !(u.reboot && quiet))
        .filter(|u| {
            u.security
                || settings.defer_days == 0
                || state::first_seen(u).is_some_and(|at| UtcTimestamp::from(now.timestamp()) - at >= defer)
        })
        .collect();
    if keep.is_empty() {
        return Err(NotDue::NothingAllowed);
    }
    let security = keep.iter().filter(|u| u.security).count();
    let summary = format!("Install {} automatically ({} security)", update::count(keep.len(), "update"), security);
    Ok(update::restrict_plan(plan, &keep, summary))
}

/// Running on battery right now (false when unknown or on a desktop).
pub fn on_battery() -> bool {
    #[cfg(windows)]
    {
        use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
        let mut s = SYSTEM_POWER_STATUS::default();
        // SAFETY: plain out-parameter call. ACLineStatus 0 = offline (battery).
        unsafe { GetSystemPowerStatus(&mut s).is_ok() && s.ACLineStatus == 0 }
    }
    #[cfg(target_os = "macos")]
    {
        khandaq_core::platform::macos_on_battery()
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let Ok(dir) = std::fs::read_dir("/sys/class/power_supply") else { return false };
        let supplies: Vec<_> = dir.flatten().map(|e| e.path()).collect();
        let read = |p: &std::path::Path, f: &str| std::fs::read_to_string(p.join(f)).unwrap_or_default().trim().to_string();
        let mains: Vec<_> = supplies.iter().filter(|p| read(p, "type") == "Mains").collect();
        let has_battery = supplies.iter().any(|p| read(p, "type") == "Battery");
        has_battery && !mains.is_empty() && mains.iter().all(|p| read(p, "online") == "0")
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use khandaq_time::UtcTimestamp;

    use super::*;
    use crate::update::tests::upd;
    use crate::update::{Source, make_plan, planned_updates};

    fn plan() -> ActionPlan {
        let ups = vec![
            upd(Source::Wua, "Cumulative Update", true, true),
            upd(Source::Wua, "Defender intelligence", true, false),
            upd(Source::Wua, ".NET update", false, false),
        ];
        let mut p = make_plan("os.update.install", BTreeMap::new(), &ups, "Install 3 Windows updates".into(), vec![]);
        p.planned_at = UtcTimestamp::now();
        p
    }

    /// Today at hh:mm, UTC+3.
    fn at(hh: u32, mm: u32) -> khandaq_time::Zoned {
        let tz = khandaq_time::TimeZone::fixed(khandaq_time::Offset::from_seconds(3 * 3600).unwrap());
        let day = UtcTimestamp::now().to_zoned(tz.clone()).date();
        day.at(hh.try_into().unwrap(), mm.try_into().unwrap(), 0, 0).to_zoned_datetime(tz).unwrap()
    }

    /// A plan made just before `now`, so it is never stale.
    fn plan_at(now: &khandaq_time::Zoned) -> ActionPlan {
        let mut p = plan();
        p.planned_at = UtcTimestamp::from(now.timestamp()) - TimeDelta::minutes(1);
        p
    }

    fn names(p: &ActionPlan) -> Vec<String> {
        p.items.iter().map(|i| i.name.clone()).collect()
    }

    fn settings(security: Mode, other: Mode) -> UpdateSettings {
        UpdateSettings {
            security,
            other,
            restart: RestartPolicy {
                mode: Mode::Ask,
                never_between: Some(Window { start: "09:00".into(), end: "18:00".into() }),
                deadline_days: None,
            },
            ..Default::default()
        }
    }

    const CALM: Conditions = Conditions { metered: false, on_battery: false };

    #[test]
    fn ask_everything_means_nothing_due() {
        let now = at(20, 0);
        assert_eq!(due_automatic(&plan_at(&now), &UpdateSettings::default(), &now, CALM), Err(NotDue::NothingAllowed));
    }

    #[test]
    fn security_only_outside_quiet_hours() {
        let _s = state::tests::serial();
        let now = at(20, 0);
        let p = plan_at(&now);
        let due = due_automatic(&p, &settings(Mode::Automatic, Mode::Ask), &now, CALM).unwrap();
        assert_eq!(names(&due), ["Cumulative Update", "Defender intelligence"]);
        assert!(due.reboot_may_be_required);
        assert_eq!(due.summary, "Install 2 updates automatically (2 security)");
        assert_eq!(planned_updates(&due).unwrap().len(), 2, "item list follows the filter");
        assert_eq!(due.planned_at, p.planned_at);
    }

    #[test]
    fn restart_likely_items_wait_for_quiet_hours_to_end() {
        let _s = state::tests::serial();
        let s = settings(Mode::Automatic, Mode::Automatic);
        let due = due_automatic(&plan_at(&at(10, 30)), &s, &at(10, 30), CALM).unwrap();
        assert_eq!(names(&due), ["Defender intelligence", ".NET update"]);
        assert!(!due.reboot_may_be_required);
        // 18:00 is the end of the window and no longer quiet.
        assert_eq!(due_automatic(&plan_at(&at(18, 0)), &s, &at(18, 0), CALM).unwrap().items.len(), 3);
    }

    #[test]
    fn maintenance_window_metered_and_battery() {
        let _s = state::tests::serial();
        let mut s = settings(Mode::Automatic, Mode::Automatic);
        s.window = Some(Window { start: "02:00".into(), end: "05:00".into() });
        assert_eq!(due_automatic(&plan_at(&at(20, 0)), &s, &at(20, 0), CALM), Err(NotDue::OutsideWindow));
        assert!(due_automatic(&plan_at(&at(3, 0)), &s, &at(3, 0), CALM).is_ok());
        let metered = Conditions { metered: true, on_battery: false };
        assert_eq!(due_automatic(&plan_at(&at(3, 0)), &s, &at(3, 0), metered), Err(NotDue::Metered));
        s.on_metered = true;
        assert!(due_automatic(&plan_at(&at(3, 0)), &s, &at(3, 0), metered).is_ok());
        let battery = Conditions { metered: false, on_battery: true };
        assert_eq!(due_automatic(&plan_at(&at(3, 0)), &s, &at(3, 0), battery), Err(NotDue::OnBattery));
    }

    #[test]
    fn deferral_holds_non_security_items_until_they_are_old_enough() {
        let _s = state::tests::serial();
        let mut s = settings(Mode::Automatic, Mode::Automatic);
        s.defer_days = 7;
        let now = at(20, 0);
        let p = plan_at(&now);
        let net = planned_updates(&p).unwrap().into_iter().find(|u| u.name == ".NET update").unwrap();
        // First seen 3 days ago: not yet.
        state::record(
            state::source_state(Source::Wua, UtcTimestamp::from(now.timestamp())),
            vec![net.clone()],
            UtcTimestamp::from(now.timestamp()) - TimeDelta::days(3),
        );
        assert_eq!(names(&due_automatic(&p, &s, &now, CALM).unwrap()), ["Cumulative Update", "Defender intelligence"]);
        // First seen 8 days ago (restored after an agent restart): due.
        state::reset();
        state::import_first_seen([(format!("wua:{}@2", net.key), UtcTimestamp::from(now.timestamp()) - TimeDelta::days(8))].into());
        assert_eq!(due_automatic(&p, &s, &now, CALM).unwrap().items.len(), 3);
    }

    #[test]
    fn held_and_stale_plans_are_not_due() {
        let _s = state::tests::serial();
        let mut s = settings(Mode::Automatic, Mode::Automatic);
        let now = at(20, 0);
        let mut old = plan();
        old.planned_at = UtcTimestamp::from(now.timestamp()) - TimeDelta::hours(30);
        assert_eq!(due_automatic(&old, &s, &now, CALM), Err(NotDue::StalePlan));
        let mut broken = plan_at(&now);
        broken.args.clear();
        assert_eq!(due_automatic(&broken, &s, &now, CALM), Err(NotDue::StalePlan));
        s.pinned.insert("wua:.net update".into());
        assert_eq!(names(&due_automatic(&plan_at(&now), &s, &now, CALM).unwrap()), ["Cumulative Update", "Defender intelligence"]);
    }

    #[test]
    fn user_removed_items_stay_removed() {
        let _s = state::tests::serial();
        let now = at(20, 0);
        let mut p = plan_at(&now);
        p.items.retain(|i| i.name != "Defender intelligence");
        let due = due_automatic(&p, &settings(Mode::Automatic, Mode::Ask), &now, CALM).unwrap();
        assert_eq!(names(&due), ["Cumulative Update"]);
    }

    #[test]
    fn restart_rules() {
        let mut s = settings(Mode::Ask, Mode::Ask);
        assert!(!restart_allowed(&s, &at(20, 0)), "mode is ask");
        s.restart.mode = Mode::Automatic;
        assert!(restart_allowed(&s, &at(20, 0)));
        assert!(!restart_allowed(&s, &at(9, 0)));
        s.restart.deadline_days = Some(3);
        assert!(!restart_overdue(&s, &(at(20, 0) - TimeDelta::days(2)), &at(20, 0)));
        assert!(restart_overdue(&s, &(at(20, 0) - TimeDelta::days(3)), &at(20, 0)));
        assert!(!restart_overdue(&s, &(at(10, 0) - TimeDelta::days(5)), &at(10, 0)), "never inside quiet hours");
    }
}
