//! The scheduled scan: a quick scan every few days (weekly by default),
//! started by the agent's `av-schedule` policy when the computer is idle and
//! on mains power, run at background priority.
//!
//! [`due`] is pure and decides from the settings, the last run, the local
//! time, and whether the machine is idle and on battery. Idle is measured as
//! low CPU use (the agent runs as SYSTEM, which cannot see keyboard input in
//! people's sessions). Background priority is per thread: Windows'
//! background mode (lower CPU, I/O and memory priority) plus EcoQoS power
//! throttling; on Linux `nice 19` and the idle I/O class.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use khandaq_time::{TimeDelta, UtcTimestamp, Zoned};
use serde::{Deserialize, Serialize};

use crate::config::{self, Schedule};

/// What the schedule remembers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleState {
    pub last_started: Option<UtcTimestamp>,
    pub last_finished: Option<UtcTimestamp>,
}

fn state_path() -> PathBuf {
    config::scans_dir().join("schedule.json")
}

pub fn load_state() -> ScheduleState {
    std::fs::read(state_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn save_state(s: &ScheduleState) {
    let _ = std::fs::create_dir_all(config::scans_dir());
    if let Ok(b) = serde_json::to_vec_pretty(s) {
        let _ = std::fs::write(state_path(), b);
    }
}

/// The machine right now, as far as the schedule cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Conditions {
    pub idle: bool,
    pub on_battery: bool,
    /// A signed-in person is running a full-screen app or game.
    pub fullscreen: bool,
}

/// How long a fresh report from a person's session stays believed. The tray
/// reports every 30 s, but the agent counts one report per account per 5
/// minutes (`khandaq-agent` `ipc::limits::FULLSCREEN_EVERY`), so this covers
/// that and one more poll.
const FULLSCREEN_FRESH: Duration = Duration::from_secs(6 * 60);

static FULLSCREEN: Mutex<Option<Instant>> = Mutex::new(None);

/// Records what a session reported. The agent runs as SYSTEM in session 0 and
/// cannot see people's desktops, so the tray tells it. A false report can
/// only delay a scheduled scan, and [`FULLSCREEN_MAX_DEFER`] limits that.
pub fn note_fullscreen() {
    *FULLSCREEN.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
}

/// Whether a session reported a full-screen app recently.
pub fn fullscreen_active() -> bool {
    FULLSCREEN.lock().unwrap_or_else(|e| e.into_inner()).is_some_and(|t| t.elapsed() < FULLSCREEN_FRESH)
}

/// Why the scheduled scan does (or does not) start now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Start,
    Off,
    NotYet,
    WaitingForWindow,
    WaitingForIdle,
    WaitingForPower,
    WaitingForQuietHours,
    WaitingForFullscreen,
}

/// Grace after the interval: past it, the preferred day and hour no longer matter.
const OVERDUE: TimeDelta = TimeDelta::days(2);
/// Past the interval by this much, a full-screen app no longer holds the scan
/// back. A report needs no administrator, so this bounds how long anyone
/// signed in can put a scan off; each postponement is also recorded
/// (`khandaq-agent` `selfprotect`, `scan.postponed`).
pub const FULLSCREEN_MAX_DEFER: TimeDelta = TimeDelta::days(1);

/// Whether the scheduled scan should start at `now` (local time `local`).
pub fn due(s: &Schedule, last: Option<UtcTimestamp>, now: UtcTimestamp, local: (u32, u32), c: Conditions) -> Decision {
    if !s.enabled || s.every_days == 0 {
        return Decision::Off;
    }
    let interval = TimeDelta::days(i64::from(s.every_days));
    // A few hours of slack, so a weekly scan does not drift later each week.
    let since = last.map(|l| now - l);
    if since.is_some_and(|d| d < interval - TimeDelta::hours(6)) {
        return Decision::NotYet;
    }
    let overdue = since.is_none_or(|d| d >= interval + OVERDUE);
    let (weekday, hour) = local;
    let in_window = s.weekday.is_none_or(|w| u32::from(w) == weekday) && hour >= u32::from(s.hour.min(23));
    if !overdue && !in_window {
        return Decision::WaitingForWindow;
    }
    if s.quiet_hours.is_some_and(|q| q.contains(hour)) {
        return Decision::WaitingForQuietHours;
    }
    if s.defer_fullscreen && c.fullscreen && since.is_some_and(|d| d < interval + FULLSCREEN_MAX_DEFER) {
        return Decision::WaitingForFullscreen;
    }
    if s.skip_on_battery && c.on_battery {
        return Decision::WaitingForPower;
    }
    if s.only_when_idle && !c.idle {
        return Decision::WaitingForIdle;
    }
    Decision::Start
}

/// [`due`] with the clock and machine state of now.
pub fn due_now(s: &Schedule) -> Decision {
    let local = Zoned::now();
    let c = Conditions { idle: is_idle(), on_battery: on_battery(), fullscreen: fullscreen_active() };
    due(s, load_state().last_started, UtcTimestamp::now(), (local.weekday().to_sunday_zero_offset() as u32, local.hour() as u32), c)
}

/// When the next scheduled scan is expected (for the app), ignoring idle and power.
pub fn next_expected(s: &Schedule, last: Option<UtcTimestamp>, now: UtcTimestamp) -> Option<UtcTimestamp> {
    if !s.enabled || s.every_days == 0 {
        return None;
    }
    let earliest = last.map_or(now, |l| l + TimeDelta::days(i64::from(s.every_days)) - TimeDelta::hours(6)).max(now);
    let mut t = earliest.checked_to_zoned(khandaq_time::TimeZone::system())?;
    for _ in 0..(24 * 14) {
        let in_window = s.weekday.is_none_or(|w| w as i8 == t.weekday().to_sunday_zero_offset()) && t.hour() >= s.hour.min(23) as i8;
        if in_window {
            return Some(UtcTimestamp::from(t.timestamp()));
        }
        t += TimeDelta::hours(1);
        t = t.with().minute(0).build().unwrap_or(t);
    }
    Some(earliest)
}

/// Total CPU use below 20% over two samples a second apart.
pub fn is_idle() -> bool {
    use sysinfo::{CpuRefreshKind, RefreshKind, System};
    let Ok(mut sys) = System::new_with_specifics(RefreshKind::nothing().with_cpu(CpuRefreshKind::nothing().with_usage())) else {
        return false;
    };
    sys.refresh_cpu_usage();
    std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL.max(std::time::Duration::from_secs(1)));
    sys.refresh_cpu_usage();
    sys.global_cpu_usage() < 20.0
}

#[cfg(windows)]
pub fn on_battery() -> bool {
    use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
    let mut s = SYSTEM_POWER_STATUS::default();
    // ACLineStatus: 0 offline (battery), 1 online, 255 unknown.
    unsafe { GetSystemPowerStatus(&mut s) }.is_ok() && s.ACLineStatus == 0
}

#[cfg(not(windows))]
pub fn on_battery() -> bool {
    if cfg!(target_os = "macos") {
        return khandaq_core::platform::macos_on_battery();
    }
    // A mains supply that reports online means not on battery; no supply at all is a desktop.
    let Ok(rd) = std::fs::read_dir("/sys/class/power_supply") else { return false };
    let mut has_battery = false;
    let mut mains_online = false;
    for e in rd.flatten() {
        let p = e.path();
        let kind = std::fs::read_to_string(p.join("type")).unwrap_or_default();
        match kind.trim() {
            "Battery" => has_battery = true,
            "Mains" | "USB" => mains_online |= std::fs::read_to_string(p.join("online")).is_ok_and(|v| v.trim() == "1"),
            _ => {}
        }
    }
    has_battery && !mains_online
}

/// Lowers the calling thread to background priority (CPU and I/O).
#[cfg(windows)]
pub fn background_thread() {
    use windows::Win32::System::Threading::{
        GetCurrentThread, SetThreadInformation, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN, THREAD_POWER_THROTTLING_CURRENT_VERSION,
        THREAD_POWER_THROTTLING_EXECUTION_SPEED, THREAD_POWER_THROTTLING_STATE, ThreadPowerThrottling,
    };
    unsafe {
        let t = GetCurrentThread();
        if let Err(e) = SetThreadPriority(t, THREAD_MODE_BACKGROUND_BEGIN) {
            tracing::debug!("background priority: {e}");
        }
        let state = THREAD_POWER_THROTTLING_STATE {
            Version: THREAD_POWER_THROTTLING_CURRENT_VERSION,
            ControlMask: THREAD_POWER_THROTTLING_EXECUTION_SPEED,
            StateMask: THREAD_POWER_THROTTLING_EXECUTION_SPEED,
        };
        let _ = SetThreadInformation(
            t,
            ThreadPowerThrottling,
            (&state as *const THREAD_POWER_THROTTLING_STATE).cast(),
            size_of::<THREAD_POWER_THROTTLING_STATE>() as u32,
        );
    }
}

/// Lowers the calling thread to background priority (CPU and I/O).
#[cfg(target_os = "linux")]
pub fn background_thread() {
    unsafe {
        let tid = libc::syscall(libc::SYS_gettid) as libc::id_t;
        // Per-thread on Linux: nice applies to the thread id.
        let _ = libc::setpriority(libc::PRIO_PROCESS, tid, 19);
        // ioprio_set(IOPRIO_WHO_PROCESS, tid, IOPRIO_CLASS_IDLE << 13).
        const IOPRIO_WHO_PROCESS: libc::c_long = 1;
        const IOPRIO_CLASS_IDLE: libc::c_long = 3;
        let _ = libc::syscall(libc::SYS_ioprio_set, IOPRIO_WHO_PROCESS, tid as libc::c_long, IOPRIO_CLASS_IDLE << 13);
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn background_thread() {}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: &str) -> UtcTimestamp {
        UtcTimestamp::parse_from_rfc3339(s).unwrap()
    }

    const OK: Conditions = Conditions { idle: true, on_battery: false, fullscreen: false };

    #[test]
    fn weekly_at_the_preferred_time_when_idle_on_power() {
        let s = Schedule { weekday: Some(3), hour: 12, ..Schedule::default() };
        let now = t("2026-11-04T13:00:00Z");
        assert_eq!(due(&s, None, now, (3, 13), OK), Decision::Start, "never ran");
        assert_eq!(due(&s, Some(t("2026-11-01T13:00:00Z")), now, (3, 13), OK), Decision::NotYet);
        let week_ago = Some(t("2026-10-28T13:30:00Z"));
        assert_eq!(due(&s, week_ago, now, (3, 13), OK), Decision::Start, "within the slack");
        assert_eq!(due(&s, week_ago, now, (3, 9), OK), Decision::WaitingForWindow, "before the hour");
        assert_eq!(due(&s, week_ago, now, (2, 13), OK), Decision::WaitingForWindow, "wrong day");
        assert_eq!(
            due(&s, week_ago, now, (3, 13), Conditions { idle: false, on_battery: false, fullscreen: false }),
            Decision::WaitingForIdle
        );
        assert_eq!(
            due(&s, week_ago, now, (3, 13), Conditions { idle: true, on_battery: true, fullscreen: false }),
            Decision::WaitingForPower
        );
    }

    #[test]
    fn overdue_ignores_the_window_but_not_battery() {
        let s = Schedule { weekday: Some(0), hour: 20, ..Schedule::default() };
        let now = t("2026-11-04T09:00:00Z");
        let long_ago = Some(t("2026-10-20T09:00:00Z"));
        assert_eq!(due(&s, long_ago, now, (3, 9), OK), Decision::Start);
        assert_eq!(
            due(&s, long_ago, now, (3, 9), Conditions { idle: true, on_battery: true, fullscreen: false }),
            Decision::WaitingForPower
        );
        let relaxed = Schedule { skip_on_battery: false, only_when_idle: false, ..s.clone() };
        assert_eq!(due(&relaxed, long_ago, now, (3, 9), Conditions { idle: false, on_battery: true, fullscreen: false }), Decision::Start);
        assert_eq!(due(&Schedule { enabled: false, ..s }, long_ago, now, (3, 9), OK), Decision::Off);
    }

    #[test]
    fn quiet_hours_cross_midnight_and_hold_even_an_overdue_scan() {
        use crate::config::QuietHours;
        let q = QuietHours { start: 23, end: 6 };
        assert!(q.contains(23) && q.contains(0) && q.contains(5));
        assert!(!q.contains(6) && !q.contains(22));
        let day = QuietHours { start: 9, end: 17 };
        assert!(day.contains(9) && !day.contains(17) && !day.contains(8));
        assert!(!QuietHours { start: 4, end: 4 }.contains(4), "equal means none");

        let s = Schedule { hour: 0, ..Schedule::default() };
        let now = t("2026-11-04T02:00:00Z");
        let long_ago = Some(t("2026-10-01T09:00:00Z"));
        assert_eq!(due(&s, long_ago, now, (3, 2), OK), Decision::WaitingForQuietHours);
        assert_eq!(due(&s, long_ago, now, (3, 6), OK), Decision::Start);
        assert_eq!(due(&Schedule { quiet_hours: None, ..s }, long_ago, now, (3, 2), OK), Decision::Start);
    }

    #[test]
    fn a_full_screen_app_delays_the_scan_for_a_limited_time() {
        let s = Schedule { hour: 0, ..Schedule::default() };
        let game = Conditions { fullscreen: true, ..OK };
        let now = t("2026-11-04T13:00:00Z");
        let due_today = Some(t("2026-10-28T13:00:00Z"));
        assert_eq!(due(&s, due_today, now, (3, 13), game), Decision::WaitingForFullscreen);
        assert_eq!(due(&Schedule { defer_fullscreen: false, ..s.clone() }, due_today, now, (3, 13), game), Decision::Start);
        let a_day_late = Some(t("2026-10-27T12:00:00Z"));
        assert_eq!(due(&s, a_day_late, now, (3, 13), game), Decision::Start, "at most a day past due");
        let far_too_long = Some(t("2026-10-20T12:00:00Z"));
        assert_eq!(due(&s, far_too_long, now, (3, 13), game), Decision::Start, "a false report cannot stop scans for good");
        assert_eq!(due(&s, None, now, (3, 13), game), Decision::Start, "first scan is not held back");
    }

    #[test]
    fn settings_saved_before_these_options_get_the_defaults() {
        let s: Schedule = serde_json::from_str(r#"{"enabled":true,"every_days":3}"#).unwrap();
        assert_eq!(s.quiet_hours, Schedule::default().quiet_hours);
        assert!(s.defer_fullscreen);
        let none: Schedule = serde_json::from_str(r#"{"quiet_hours":null}"#).unwrap();
        assert_eq!(none.quiet_hours, None);
    }

    #[test]
    fn a_report_from_a_session_is_believed_for_a_while() {
        note_fullscreen();
        assert!(fullscreen_active());
    }

    #[test]
    fn next_expected_is_in_the_window() {
        let s = Schedule { weekday: None, hour: 0, ..Schedule::default() };
        let last = t("2026-11-01T10:00:00Z");
        let next = next_expected(&s, Some(last), t("2026-11-02T00:00:00Z")).unwrap();
        assert!(next >= last + TimeDelta::days(7) - TimeDelta::hours(6));
        assert!(next_expected(&Schedule { enabled: false, ..s }, None, UtcTimestamp::now()).is_none());
    }

    #[test]
    fn background_priority_does_not_fail() {
        std::thread::spawn(background_thread).join().unwrap();
        let _ = on_battery();
    }
}
