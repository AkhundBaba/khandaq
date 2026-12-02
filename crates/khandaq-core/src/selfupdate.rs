//! Al-Khandaq's own updates: the agent's self-update and the daily content
//! bundle, as the app, tray and CLI see them (`self_update_status`).
//! The design is in `packaging/UPDATES.md`.

use khandaq_time::UtcTimestamp;
use serde::{Deserialize, Serialize};

/// Where the self-update stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdatePhase {
    /// Not checked yet, or turned off (see `disabled`).
    #[default]
    Idle,
    UpToDate,
    /// A newer version is out; see `hold` for why it is not installing.
    Available,
    Downloading,
    /// Downloaded and verified, waiting for its install time.
    Scheduled,
    /// The installer is running; the agent restarts during it.
    Installing,
    Failed,
}

/// When an administrator wants the update installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallWhen {
    Now,
    /// In the next maintenance window (02:00-05:00 when none is set).
    Tonight,
}

/// A newer version the signed release manifest offers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvailableRelease {
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes_url: Option<String>,
    pub size_bytes: u64,
    pub published_at: UtcTimestamp,
    /// The package of the running version is available to go back to.
    #[serde(default)]
    pub rollback_available: bool,
}

/// How the last upgrade went (written by the upgrade helper).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeResult {
    pub from: String,
    pub to: String,
    pub ok: bool,
    /// The new version failed its health check and the previous one was reinstalled.
    #[serde(default)]
    pub rolled_back: bool,
    pub detail: String,
    pub finished_at: UtcTimestamp,
}

/// One file of the live content bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentFile {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// The content channel: rules, IOC lists and feed snapshots.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentStatus {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
    /// When the live bundle was published, and applied here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_at: Option<UtcTimestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_at: Option<UtcTimestamp>,
    /// Whole days since `issued_at`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub age_days: Option<i64>,
    /// `online <url>` or `import <file>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(default)]
    pub rules: usize,
    #[serde(default)]
    pub files: Vec<ContentFile>,
    /// Version of the bundle a rollback would return to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_check: Option<UtcTimestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Why a newer bundle is not applied (staged rollout, halted, needs a newer agent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold: Option<String>,
}

/// Data of `self_update_status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfUpdateStatus {
    pub running_version: String,
    pub channel: String,
    /// The install policy in effect: `auto` (every release installs in the
    /// maintenance window), `security` (security releases do, others ask)
    /// or `notify` (asks).
    pub mode: String,
    /// Why self-update is off (agent.toml, no pinned key, not a package install); `None` when on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled: Option<String>,
    pub phase: UpdatePhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available: Option<AvailableRelease>,
    /// Why the available version is not installing now (cohort, halted,
    /// metered, battery, outside the window, needs a manual upgrade).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduled_for: Option<UtcTimestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_check: Option<UtcTimestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_result: Option<UpgradeResult>,
    /// Set when the update source answers but no release manifest has
    /// verified for 14 days: when the last one did (or when watching
    /// began). The app shows a notice; the finding is `agent.update.stale`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_since: Option<UtcTimestamp>,
    pub content: ContentStatus,
}
