//! The update service's shared types: what is pending, how a run is going,
//! and when updates may install. The agent (server), the patching crate and
//! the app all use these, so the app never has to read a finding's evidence
//! to know which updates are waiting.
//!
//! [`UpdateSettings`] is stored by the agent as `updates.json` next to its
//! other settings; the patching crate reads the current copy for planning.

use std::collections::{BTreeMap, BTreeSet};

use khandaq_time::{Time, UtcTimestamp};
use serde::{Deserialize, Serialize};

/// Where an update comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// Windows Update Agent.
    Wua,
    Winget,
    Apt,
    Snap,
    /// macOS `softwareupdate`: macOS, Safari, command line tools, security data.
    SoftwareUpdate,
    /// Homebrew formulae and casks, run as the person signed in at the Mac.
    Brew,
    /// Mac App Store apps through `mas`, when it is installed.
    Mas,
    /// Flatpak apps and runtimes in the system-wide installation (Linux).
    Flatpak,
}

impl Source {
    pub fn label(self) -> &'static str {
        match self {
            Source::Wua => "Windows Update",
            Source::Winget => "winget",
            Source::Apt => "apt",
            Source::Snap => "snap",
            Source::SoftwareUpdate => "Software Update",
            Source::Brew => "Homebrew",
            Source::Mas => "App Store",
            Source::Flatpak => "Flatpak",
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Source::Wua => "wua",
            Source::Winget => "winget",
            Source::Apt => "apt",
            Source::Snap => "snap",
            Source::SoftwareUpdate => "softwareupdate",
            Source::Brew => "brew",
            Source::Mas => "mas",
            Source::Flatpak => "flatpak",
        }
    }
}

/// Who an app is installed for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// The whole machine: the service installs it.
    #[default]
    Machine,
    /// One person's profile: only a helper in their session can update it.
    User,
}

/// One update waiting to install, as the Updates screen lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingUpdate {
    pub source: Source,
    /// What the package manager needs: winget id, WUA UpdateID, package or snap name.
    pub id: String,
    /// What a person reads.
    pub name: String,
    /// Installed version; `None` when the package manager does not know it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(default)]
    pub scope: Scope,
    #[serde(default)]
    pub security: bool,
    /// Installing it will probably need a restart.
    #[serde(default)]
    pub reboot: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kb: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    /// The major version changes.
    #[serde(default)]
    pub major: bool,
    /// This version was ignored (it shows again when a newer one arrives).
    #[serde(default)]
    pub ignored: bool,
    /// The app is pinned: it is never updated from here.
    #[serde(default)]
    pub pinned: bool,
    /// When the agent first saw this version waiting (for deferral).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<UtcTimestamp>,
    /// For per-user apps: whose profile it is in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

impl PendingUpdate {
    /// The key ignore and pin settings use: "winget:Git.Git".
    pub fn key(&self) -> String {
        settings_key(self.source, &self.id)
    }
}

pub fn settings_key(source: Source, id: &str) -> String {
    format!("{}:{}", source.id(), id)
}

/// How one source's list was read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceState {
    pub source: Source,
    #[serde(default)]
    pub scope: Scope,
    /// When this list was read; `None` when it has not been yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listed_at: Option<UtcTimestamp>,
    /// For Windows Update: when the list on disk was last refreshed online.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refreshed_at: Option<UtcTimestamp>,
    /// The list may be missing newer updates.
    #[serde(default)]
    pub stale: bool,
    /// Why the list could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Updates are managed elsewhere (WSUS, Windows Update for Business,
    /// Intune): Al-Khandaq does not install them, and says why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_by: Option<String>,
    /// Apps the package manager listed with a shortened name or version.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreadable: Vec<String>,
    /// For per-user lists: whose.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

/// Data of `pending_updates`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingList {
    pub items: Vec<PendingUpdate>,
    pub sources: Vec<SourceState>,
    /// The machine is waiting for a restart to finish earlier updates.
    #[serde(default)]
    pub reboot_pending: bool,
    /// A restart the agent scheduled, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_at: Option<UtcTimestamp>,
}

/// State of one item in a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemState {
    Pending,
    Downloading,
    Installing,
    Succeeded,
    Failed,
    /// Not started: the run was stopped, or the item needs something first.
    Skipped,
}

impl ItemState {
    pub fn finished(self) -> bool {
        matches!(self, ItemState::Succeeded | ItemState::Failed | ItemState::Skipped)
    }
}

/// One item of a running update job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemProgress {
    pub name: String,
    pub state: ItemState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percent: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Automatic,
    #[default]
    Ask,
}

/// A daily wall-clock window, `start` inclusive and `end` exclusive. A window
/// whose end is before its start runs over midnight ("22:00"–"06:00").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Window {
    /// "HH:MM", local time.
    pub start: String,
    pub end: String,
}

impl Window {
    fn time(s: &str) -> Option<Time> {
        Time::strptime("%H:%M", s.trim()).ok()
    }

    pub fn is_valid(&self) -> bool {
        Self::time(&self.start).is_some() && Self::time(&self.end).is_some()
    }

    /// Whether `t` falls inside the window. An unreadable window covers the
    /// whole day, so a typo in quiet hours never allows a restart.
    pub fn contains(&self, t: Time) -> bool {
        match (Self::time(&self.start), Self::time(&self.end)) {
            (Some(s), Some(e)) if s <= e => s <= t && t < e,
            (Some(s), Some(e)) => t >= s || t < e,
            _ => true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RestartPolicy {
    /// `automatic`: the agent schedules the restart itself (with a warning
    /// first); `ask`: it tells people and waits, until the deadline.
    #[serde(default)]
    pub mode: Mode,
    /// Quiet hours: never restart (and never start a restart-likely install) inside them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub never_between: Option<Window>,
    /// Restart anyway this many days after an update asked for it (outside
    /// quiet hours, with a warning first). `None`: never forced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_days: Option<u32>,
}

/// When updates may install without asking, and what never to install.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateSettings {
    /// Security fixes: WUA security and definition updates, apt `-security` pocket.
    #[serde(default)]
    pub security: Mode,
    /// Everything else, including winget and snap app updates.
    #[serde(default)]
    pub other: Mode,
    /// Automatic installs only start inside this daily window. `None`: any time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<Window>,
    /// Non-security updates install automatically only after they have
    /// waited this many days (others report problems first).
    #[serde(default)]
    pub defer_days: u32,
    /// Automatic installs may download on a metered connection.
    #[serde(default)]
    pub on_metered: bool,
    /// Automatic installs may run on battery power.
    #[serde(default)]
    pub on_battery: bool,
    #[serde(default)]
    pub restart: RestartPolicy,
    /// "winget:Git.Git" → the version that was ignored.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ignored: BTreeMap<String, String>,
    /// Keys of apps that are never updated from here.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub pinned: BTreeSet<String>,
}

impl Default for UpdateSettings {
    fn default() -> Self {
        Self {
            security: Mode::Ask,
            other: Mode::Ask,
            window: None,
            defer_days: 0,
            on_metered: false,
            on_battery: false,
            restart: RestartPolicy::default(),
            ignored: BTreeMap::new(),
            pinned: BTreeSet::new(),
        }
    }
}

/// Upper bounds that keep a settings file small and sane.
pub const MAX_DEFER_DAYS: u32 = 60;
pub const MAX_DEADLINE_DAYS: u32 = 30;
const MAX_ENTRIES: usize = 2000;

impl UpdateSettings {
    /// Refuses values the agent would not act on sensibly.
    pub fn validate(&self) -> Result<(), String> {
        for (what, w) in [("maintenance window", &self.window), ("quiet hours", &self.restart.never_between)] {
            if let Some(w) = w
                && !w.is_valid()
            {
                return Err(format!("{what}: times must be HH:MM"));
            }
        }
        if self.defer_days > MAX_DEFER_DAYS {
            return Err(format!("deferral is at most {MAX_DEFER_DAYS} days"));
        }
        if self.restart.deadline_days.is_some_and(|d| d == 0 || d > MAX_DEADLINE_DAYS) {
            return Err(format!("the restart deadline is 1 to {MAX_DEADLINE_DAYS} days"));
        }
        if self.ignored.len() + self.pinned.len() > MAX_ENTRIES {
            return Err("too many ignored or pinned apps".into());
        }
        let bad_key = |k: &String| k.len() > 200 || !k.contains(':') || k.chars().any(char::is_control);
        if self.ignored.keys().any(bad_key) || self.pinned.iter().any(bad_key) || self.ignored.values().any(|v| v.len() > 100) {
            return Err("an ignored or pinned app is not in the form source:id".into());
        }
        Ok(())
    }

    pub fn is_pinned(&self, source: Source, id: &str) -> bool {
        self.pinned.contains(&settings_key(source, id))
    }

    /// Whether this exact version was ignored.
    pub fn is_ignored(&self, source: Source, id: &str, to: Option<&str>) -> bool {
        self.ignored.get(&settings_key(source, id)).is_some_and(|v| Some(v.as_str()) == to || v == "*")
    }

    /// Whether to leave this update alone (pinned app, or ignored version).
    pub fn holds(&self, source: Source, id: &str, to: Option<&str>) -> bool {
        self.is_pinned(source, id) || self.is_ignored(source, id, to)
    }

    /// Ignored versions that are no longer pending can be forgotten.
    pub fn prune_ignored(&mut self, pending: &[PendingUpdate]) {
        self.ignored.retain(|k, v| v == "*" || pending.iter().any(|p| &p.key() == k && p.to.as_deref() == Some(v)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(id: &str, to: &str) -> PendingUpdate {
        PendingUpdate {
            source: Source::Winget,
            id: id.into(),
            name: id.into(),
            from: Some("1".into()),
            to: Some(to.into()),
            scope: Scope::Machine,
            security: false,
            reboot: false,
            kb: None,
            size_bytes: None,
            major: false,
            ignored: false,
            pinned: false,
            first_seen: None,
            user: None,
        }
    }

    #[test]
    fn ignore_is_per_version_and_pin_is_per_app() {
        let mut s = UpdateSettings::default();
        s.ignored.insert("winget:Git.Git".into(), "2.56.0".into());
        s.pinned.insert("winget:Docker.DockerDesktop".into());
        assert!(s.holds(Source::Winget, "Git.Git", Some("2.56.0")));
        assert!(!s.holds(Source::Winget, "Git.Git", Some("2.57.0")), "a newer version shows again");
        assert!(s.holds(Source::Winget, "Docker.DockerDesktop", Some("9")));
        assert!(!s.holds(Source::Snap, "Git.Git", Some("2.56.0")), "keys are per source");
        s.prune_ignored(&[pending("Git.Git", "2.57.0")]);
        assert!(s.ignored.is_empty(), "ignored version no longer pending is forgotten");
    }

    #[test]
    fn validation() {
        let mut s = UpdateSettings::default();
        assert!(s.validate().is_ok());
        s.window = Some(Window { start: "2am".into(), end: "05:00".into() });
        assert!(s.validate().unwrap_err().contains("maintenance window"));
        s.window = Some(Window { start: "02:00".into(), end: "05:00".into() });
        s.restart.deadline_days = Some(0);
        assert!(s.validate().is_err());
        s.restart.deadline_days = Some(7);
        s.defer_days = 61;
        assert!(s.validate().is_err());
        s.defer_days = 7;
        s.pinned.insert("no colon".into());
        assert!(s.validate().is_err());
    }

    #[test]
    fn windows_wrap_midnight_and_typos_cover_the_day() {
        let w = Window { start: "22:00".into(), end: "06:00".into() };
        let t = |h, m| khandaq_time::time(h, m, 0).unwrap();
        assert!(w.contains(t(23, 0)) && w.contains(t(5, 59)) && !w.contains(t(6, 0)) && !w.contains(t(12, 0)));
        assert!(Window { start: "9am".into(), end: "18:00".into() }.contains(t(3, 0)));
    }

    #[test]
    fn settings_round_trip_and_old_files_load() {
        let s: UpdateSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(s, UpdateSettings::default());
        let mut s = UpdateSettings { security: Mode::Automatic, defer_days: 3, ..Default::default() };
        s.pinned.insert("snap:firefox".into());
        let back: UpdateSettings = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(back, s);
    }
}
