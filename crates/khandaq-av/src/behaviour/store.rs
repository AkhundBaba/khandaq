//! Behaviour detections on disk (`behaviour.json` in the AV data folder):
//! the newest [`KEEP`], for the Protection screen and the automatic response.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

use khandaq_time::UtcTimestamp;
use serde::{Deserialize, Serialize};

use super::canary::Canary;

pub const KEEP: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A Sigma rule matched.
    Rule,
    /// File activity looked like encryption.
    Ransomware,
    /// A canary file was changed.
    Canary,
    /// Recovery tampering (shadow copies, backups, boot recovery).
    Recovery,
    /// A connection or DNS answer matched a C2 list.
    Network,
    /// A YARA rule matched in process memory.
    Memory,
    /// A decoy credential file was read.
    Decoy,
}

/// What has been done about a detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Shown and logged only (rule level or settings say so).
    Alerted,
    /// Learning mode: would have been stopped.
    Learning,
    /// Frozen; the automatic response will stop it and quarantine its program.
    Suspended,
    /// Frozen on weak evidence; a person decides ([`super::ask`]).
    Held,
    /// Its program exited before anyone answered.
    Ended,
    /// Stopped (and its program quarantined, when that was safe).
    Contained,
    /// A person resumed it as a false alarm.
    Released,
    /// Containment was tried and did not complete.
    Failed,
    /// Allowed by the allowlist (signed backup or sync tool).
    Allowed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcNode {
    pub pid: u32,
    pub image: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cmdline: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detection {
    /// `<unix ms>-<pid>`, unique per agent.
    pub id: String,
    pub at: UtcTimestamp,
    pub kind: Kind,
    pub title: String,
    /// `critical`, `high`, `medium`, `low`, `informational`.
    pub level: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rule_id: String,
    /// Rule author(s), shown with the detection (DRL 1.1).
    pub rule_author: String,
    pub rule_license: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rule_source: String,
    pub pid: u32,
    pub image: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cmdline: String,
    /// The process and its ancestors, root first.
    pub tree: Vec<ProcNode>,
    pub summary: String,
    /// `summary` as a string-table key with its arguments, for the app.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_key: Option<khandaq_core::Message>,
    #[serde(default)]
    pub evidence: BTreeMap<String, String>,
    pub state: State,
    /// Processes frozen by the monitor (for resume or kill).
    #[serde(default)]
    pub suspended: Vec<u32>,
    /// When each frozen process started (Unix seconds), for a question that may
    /// wait for days ([`super::ask`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub started: BTreeMap<u32, u64>,
    /// Quarantine id of the program, once quarantined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantined: Option<String>,
    /// Made by `khandaq-agent simulate`.
    #[serde(default)]
    pub simulated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack: Vec<String>,
}

impl Detection {
    pub fn tree_label(&self) -> String {
        self.tree
            .iter()
            .map(|n| format!("{} ({})", super::event::file_name(&n.image).unwrap_or("?"), n.pid))
            .collect::<Vec<_>>()
            .join(" › ")
    }
}

/// Canary status as last checked, for the Protection screen.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub running: bool,
    /// `etw`, `etw+sysmon`, `proc-connector+fanotify`, `polling`...
    pub sources: Vec<String>,
    pub rules: usize,
    #[serde(default)]
    pub rule_problems: Vec<String>,
    pub canaries: Vec<Canary>,
    /// The Controlled folder access settings under which a canary was last
    /// refused ([`crate::folder_access::settings`]); none when none was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused_under: Option<String>,
    pub learning_until: Option<UtcTimestamp>,
    pub events_seen: u64,
    pub started_at: Option<UtcTimestamp>,
    pub checked_at: Option<UtcTimestamp>,
    /// Sysmon found but not used, or not found: what to do about it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sysmon: Option<String>,
    /// CPU time the monitor used, as a share of one core since it started.
    #[serde(default)]
    pub cpu_percent: f64,
}

fn path() -> PathBuf {
    crate::config::data_dir().join("behaviour.json")
}

fn status_path() -> PathBuf {
    crate::config::data_dir().join("behaviour-status.json")
}

static LOCK: Mutex<()> = Mutex::new(());

pub fn load() -> Vec<Detection> {
    // path-ok: the agent's own state file.
    std::fs::read(path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save(list: &[Detection]) -> std::io::Result<()> {
    let p = path();
    if let Some(d) = p.parent() {
        // path-ok: the agent's own state folder (SYSTEM/root only).
        std::fs::create_dir_all(d)?;
    }
    let tmp = p.with_extension("json.tmp");
    // path-ok: the agent's own state folder (SYSTEM/root only).
    std::fs::write(&tmp, serde_json::to_vec_pretty(list).map_err(std::io::Error::other)?)?;
    // path-ok: the agent's own state folder (SYSTEM/root only).
    std::fs::rename(tmp, p)
}

/// Adds a detection (newest first), keeping [`KEEP`] and every open question.
pub fn record(d: Detection) -> std::io::Result<()> {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut list = load();
    list.insert(0, d);
    trim(&mut list);
    save(&list)
}

/// A program frozen for a person stays listed: dropped, nobody could resume it.
fn trim(list: &mut Vec<Detection>) {
    let mut n = 0;
    list.retain(|d| {
        n += 1;
        n <= KEEP || d.state == State::Held
    });
}

/// Changes every detection `f` returns `true` for.
pub fn update_all(mut f: impl FnMut(&mut Detection) -> bool) -> std::io::Result<()> {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut list = load();
    let mut changed = false;
    for d in &mut list {
        changed |= f(d);
    }
    if changed { save(&list) } else { Ok(()) }
}

/// Changes the detection with `id`. Returns the updated record.
pub fn update(id: &str, f: impl FnOnce(&mut Detection)) -> std::io::Result<Option<Detection>> {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut list = load();
    let Some(d) = list.iter_mut().find(|d| d.id == id) else { return Ok(None) };
    f(d);
    let out = d.clone();
    save(&list)?;
    Ok(Some(out))
}

pub fn get(id: &str) -> Option<Detection> {
    load().into_iter().find(|d| d.id == id)
}

pub fn load_status() -> Status {
    // path-ok: the agent's own state file.
    std::fs::read(status_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn save_status(s: &Status) {
    let p = status_path();
    if let Some(d) = p.parent() {
        // path-ok: the agent's own state folder (SYSTEM/root only).
        let _ = std::fs::create_dir_all(d);
    }
    let tmp = p.with_extension("json.tmp");
    // path-ok: the agent's own state folder (SYSTEM/root only).
    if std::fs::write(&tmp, serde_json::to_vec_pretty(s).unwrap_or_default()).is_ok() {
        // path-ok: the agent's own state folder (SYSTEM/root only).
        let _ = std::fs::rename(tmp, p);
    }
}

#[cfg(test)]
pub(crate) fn sample(id: &str, state: State) -> Detection {
    Detection {
        id: id.into(),
        at: UtcTimestamp::now(),
        kind: Kind::Ransomware,
        title: "Ransomware behaviour".into(),
        level: "critical".into(),
        rule_id: String::new(),
        rule_author: "Al-Khandaq".into(),
        rule_license: "GPL-3.0-only".into(),
        rule_source: "bundled".into(),
        pid: 4242,
        image: r"C:\Users\a\AppData\Local\Temp\x.exe".into(),
        cmdline: String::new(),
        tree: vec![
            ProcNode { pid: 1, image: "explorer.exe".into(), cmdline: String::new() },
            ProcNode { pid: 4242, image: "x.exe".into(), cmdline: String::new() },
        ],
        summary: "rewrote 20 files".into(),
        summary_key: None,
        evidence: BTreeMap::new(),
        state,
        suspended: vec![4242],
        started: BTreeMap::new(),
        quarantined: None,
        simulated: false,
        attack: vec!["T1486".into()],
    }
}

#[test]
fn an_open_question_is_never_trimmed() {
    let mut list = vec![sample("n", State::Contained); KEEP + 5];
    list.push(sample("q", State::Held));
    trim(&mut list);
    assert_eq!((list.len(), list.last().map(|d| d.id.as_str())), (KEEP + 1, Some("q")));
}
