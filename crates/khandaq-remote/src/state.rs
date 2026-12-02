//! What `sw.remote.disable` changed, so `sw.remote.enable` can put it back.
//!
//! Stored as JSON next to the agent's other state:
//! `%ProgramData%\Al-Khandaq\state\remote-disabled.json` or
//! `/var/lib/khandaq/state/remote-disabled.json`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use khandaq_time::UtcTimestamp;
use serde::{Deserialize, Serialize};

use crate::snapshot::ServiceKind;

/// A service as it was before we disabled it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Previous {
    pub service: String,
    pub kind: ServiceKind,
    /// Windows raw start value (0-4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<u32>,
    #[serde(default)]
    pub delayed: bool,
    /// systemd `is-enabled` output ("enabled", "disabled", "static").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<String>,
    pub was_running: bool,
    pub disabled_at: UtcTimestamp,
}

/// App name -> services we disabled.
pub type Records = BTreeMap<String, Vec<Previous>>;

pub fn path() -> PathBuf {
    #[cfg(windows)]
    let root = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData")).join("Al-Khandaq");
    #[cfg(not(windows))]
    let root = PathBuf::from("/var/lib/khandaq");
    root.join("state").join("remote-disabled.json")
}

pub fn load() -> Records {
    std::fs::read_to_string(path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

pub fn save(records: &Records) -> Result<(), String> {
    let path = path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let text = serde_json::to_string_pretty(records).map_err(|e| e.to_string())?;
    std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))
}

/// Remembers `previous` unless we already hold an older record for that service
/// (disabling twice must not overwrite the original start type with "disabled").
#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
pub fn remember(records: &mut Records, app: &str, previous: Previous) {
    let list = records.entry(app.to_string()).or_default();
    if !list.iter().any(|p| p.service.eq_ignore_ascii_case(&previous.service)) {
        list.push(previous);
    }
}

pub fn forget(records: &mut Records, app: &str, service: &str) {
    if let Some(list) = records.get_mut(app) {
        list.retain(|p| !p.service.eq_ignore_ascii_case(service));
        if list.is_empty() {
            records.remove(app);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prev(start: u32) -> Previous {
        Previous {
            service: "TeamViewer".into(),
            kind: ServiceKind::Windows,
            start: Some(start),
            delayed: false,
            enabled: None,
            was_running: true,
            disabled_at: UtcTimestamp::now(),
        }
    }

    #[test]
    fn first_record_wins_and_forget_cleans_up() {
        let mut r = Records::new();
        remember(&mut r, "TeamViewer", prev(2));
        remember(&mut r, "TeamViewer", prev(4));
        assert_eq!(r["TeamViewer"].len(), 1);
        assert_eq!(r["TeamViewer"][0].start, Some(2));
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<Records>(&json).unwrap(), r);
        forget(&mut r, "TeamViewer", "teamviewer");
        assert!(r.is_empty());
    }
}
