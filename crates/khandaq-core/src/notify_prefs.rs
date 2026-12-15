//! The person's notification preferences, shared by the desktop app (which
//! edits them in Settings) and the tray (which shows the toasts).
//!
//! Stored per user as `notify.json` next to the `language` file
//! (`%LOCALAPPDATA%\Al-Khandaq` on Windows, `$XDG_STATE_HOME/khandaq` on Linux).
//! A missing or unreadable file means the defaults.

use khandaq_time::{Time, UtcTimestamp};
use serde::{Deserialize, Serialize};

pub const FILE_NAME: &str = "notify.json";

/// Which problems are worth a toast.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// New critical problems and a verdict that turns Critical.
    Critical,
    /// Also new high problems, any worse verdict, reminders and the daily all-clear.
    #[default]
    Important,
    /// Also medium and low problems and every monitor event.
    All,
}

/// Hours in local time when only critical toasts show, e.g. 22:00 to 07:00.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuietHours {
    #[serde(with = "hhmm")]
    pub from: Time,
    #[serde(with = "hhmm")]
    pub to: Time,
}

impl QuietHours {
    /// Whether `now` falls inside; a range past midnight wraps.
    pub fn contains(&self, now: Time) -> bool {
        if self.from <= self.to { self.from <= now && now < self.to } else { now >= self.from || now < self.to }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NotifyPrefs {
    #[serde(default)]
    pub level: Level,
    #[serde(default)]
    pub quiet: Option<QuietHours>,
    /// Presentation mode: hold everything but critical toasts until then.
    #[serde(default)]
    pub snooze_until: Option<UtcTimestamp>,
}

impl NotifyPrefs {
    /// Parses the file's contents; anything unreadable is the defaults.
    pub fn parse(json: &str) -> NotifyPrefs {
        serde_json::from_str(json).unwrap_or_default()
    }

    /// Whether non-critical toasts wait: snoozed, or inside quiet hours.
    /// Held toasts are not dropped; the tray shows them once this is false.
    pub fn holding(&self, now: UtcTimestamp, local_time: Time) -> bool {
        self.snooze_until.is_some_and(|until| now < until) || self.quiet.is_some_and(|q| q.contains(local_time))
    }
}

impl NotifyPrefs {
    /// Whether these settings keep high problems from showing for a long
    /// time: critical-only, a snooze of more than a day, or quiet hours of
    /// more than 16 hours a day. The tray tells the agent, which records it
    /// (`khandaq-agent` `selfprotect`); the toasts themselves stay the person's choice.
    pub fn mutes_important(&self, now: UtcTimestamp) -> bool {
        let long_snooze = self.snooze_until.is_some_and(|until| until > now + khandaq_time::Duration::hours(24));
        let long_quiet = self.quiet.is_some_and(|q| {
            let minutes = |t: Time| i32::from(t.hour()) * 60 + i32::from(t.minute());
            (minutes(q.to) - minutes(q.from)).rem_euclid(24 * 60) > 16 * 60
        });
        self.level == Level::Critical || long_snooze || long_quiet
    }
}

mod hhmm {
    use khandaq_time::Time;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(t: &Time, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&t.strftime("%H:%M").to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Time, D::Error> {
        let s = String::deserialize(d)?;
        Time::strptime("%H:%M", &s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(h: u32, m: u32) -> Time {
        khandaq_time::time(h, m, 0).unwrap()
    }

    #[test]
    fn quiet_hours_wrap_past_midnight() {
        let q = QuietHours { from: at(22, 0), to: at(7, 0) };
        assert!(q.contains(at(23, 30)) && q.contains(at(0, 0)) && q.contains(at(6, 59)));
        assert!(!q.contains(at(7, 0)) && !q.contains(at(12, 0)) && !q.contains(at(21, 59)));
        let day = QuietHours { from: at(9, 0), to: at(17, 0) };
        assert!(day.contains(at(9, 0)) && !day.contains(at(17, 0)) && !day.contains(at(8, 0)));
    }

    #[test]
    fn file_round_trips_and_bad_files_are_defaults() {
        let prefs = NotifyPrefs { level: Level::All, quiet: Some(QuietHours { from: at(22, 0), to: at(7, 30) }), snooze_until: None };
        let json = serde_json::to_string(&prefs).unwrap();
        assert!(json.contains(r#""from":"22:00""#), "{json}");
        assert_eq!(NotifyPrefs::parse(&json), prefs);
        assert_eq!(NotifyPrefs::parse("{nonsense"), NotifyPrefs::default());
        assert_eq!(NotifyPrefs::parse("{}").level, Level::Important);
    }

    #[test]
    fn snooze_and_quiet_hold() {
        let now = UtcTimestamp::now();
        let mut prefs = NotifyPrefs::default();
        assert!(!prefs.holding(now, at(12, 0)));
        prefs.snooze_until = Some(now + khandaq_time::Duration::hours(1));
        assert!(prefs.holding(now, at(12, 0)));
        prefs.snooze_until = Some(now - khandaq_time::Duration::minutes(1));
        assert!(!prefs.holding(now, at(12, 0)));
        prefs.quiet = Some(QuietHours { from: at(22, 0), to: at(7, 0) });
        assert!(prefs.holding(now, at(23, 0)));
    }

    #[test]
    fn muting_is_critical_only_a_long_snooze_or_long_quiet_hours() {
        let now = UtcTimestamp::now();
        let normal = NotifyPrefs { quiet: Some(QuietHours { from: at(22, 0), to: at(7, 0) }), ..NotifyPrefs::default() };
        assert!(!normal.mutes_important(now));
        assert!(!NotifyPrefs { snooze_until: Some(now + khandaq_time::Duration::hours(3)), ..normal.clone() }.mutes_important(now));
        assert!(NotifyPrefs { level: Level::Critical, ..normal.clone() }.mutes_important(now));
        assert!(NotifyPrefs { snooze_until: Some(now + khandaq_time::Duration::hours(25)), ..normal.clone() }.mutes_important(now));
        assert!(NotifyPrefs { quiet: Some(QuietHours { from: at(7, 1), to: at(7, 0) }), ..normal.clone() }.mutes_important(now));
        assert!(
            !NotifyPrefs { quiet: Some(QuietHours { from: at(8, 0), to: at(0, 0) }), ..normal }.mutes_important(now),
            "16 hours is allowed"
        );
    }
}
