//! Where the antivirus keeps its state, and its settings.
//!
//! Data lives under `%ProgramData%\Al-Khandaq` (Windows) or `/var/lib/khandaq`
//! (Linux), next to the agent's own state:
//!
//! - `av.json`: [`AvConfig`] (optional; defaults apply when missing). Only the
//!   audited `av.settings.set` action writes it.
//! - `quarantine\`: obfuscated files plus JSON sidecars
//! - `rules\`: downloaded rule pack and its manifest
//! - `scans\`: one JSON-lines log per scan (every file and its SHA-256),
//!   `history.json` (scan summaries), `detections.json`, `schedule.json`
//! - `cache.bin`: the verdict cache (see `cache.rs`)
//! - `iocs\`: known-bad hash lists added by updates or the customer (see `ioc.rs`)
//! - `selftest\`: the EICAR self-test's scratch folder, emptied after each run
//!
//! `KHANDAQ_AV_DIR` overrides the root, for development and tests.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use khandaq_time::UtcTimestamp;
use serde::{Deserialize, Serialize};

pub fn data_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("KHANDAQ_AV_DIR") {
        return PathBuf::from(dir);
    }
    if cfg!(windows) {
        let program_data = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        program_data.join("Al-Khandaq")
    } else if cfg!(target_os = "macos") {
        PathBuf::from("/Library/Application Support/Al-Khandaq")
    } else {
        PathBuf::from("/var/lib/khandaq")
    }
}

pub fn quarantine_dir() -> PathBuf {
    data_dir().join("quarantine")
}

pub fn rules_dir() -> PathBuf {
    data_dir().join("rules")
}

pub fn scans_dir() -> PathBuf {
    data_dir().join("scans")
}

pub fn iocs_dir() -> PathBuf {
    data_dir().join("iocs")
}

pub fn selftest_dir() -> PathBuf {
    data_dir().join("selftest")
}

/// Folders the antivirus writes itself; never watched or scanned.
pub fn own_dirs() -> Vec<PathBuf> {
    vec![quarantine_dir(), scans_dir(), rules_dir(), iocs_dir(), selftest_dir(), data_dir().join("content")]
}

/// What an exclusion matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExclusionKind {
    /// A file or folder (and everything inside it).
    Path,
    /// A file's SHA-256.
    Hash,
    /// A rule name: its matches are ignored everywhere.
    Rule,
}

/// One exclusion. Who added it and why are kept, and every change goes
/// through the audited `av.settings.set` action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exclusion {
    pub kind: ExclusionKind,
    pub value: String,
    #[serde(default)]
    pub reason: String,
    /// `reason` as a string-table key with its arguments, when the app or the
    /// agent wrote it (a person's own words have none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_key: Option<khandaq_core::Message>,
    #[serde(default)]
    pub added_by: String,
    #[serde(default)]
    pub added_at: Option<UtcTimestamp>,
}

impl Exclusion {
    pub fn new(kind: ExclusionKind, value: &str) -> Self {
        Self { kind, value: value.to_string(), reason: String::new(), reason_key: None, added_by: String::new(), added_at: None }
            .normalised()
    }

    /// Normalised value: hashes lowercase, everything trimmed.
    pub fn normalised(mut self) -> Self {
        self.value = self.value.trim().to_string();
        if self.kind == ExclusionKind::Hash {
            self.value = self.value.to_ascii_lowercase();
        }
        self
    }

    /// Whether the value is acceptable for its kind.
    pub fn validate(&self) -> Result<(), String> {
        let v = self.value.trim();
        match self.kind {
            ExclusionKind::Hash if v.len() != 64 || !v.chars().all(|c| c.is_ascii_hexdigit()) => {
                Err(format!("{v:?} is not a SHA-256 (64 hexadecimal characters)"))
            }
            ExclusionKind::Path if !is_absolute(v) => Err(format!("{v:?} is not a full path")),
            ExclusionKind::Path if is_too_broad(v) => {
                Err(format!("{v:?} would exclude a whole drive or a system folder; choose a narrower folder"))
            }
            ExclusionKind::Rule if v.is_empty() || !v.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':') => {
                Err(format!("{v:?} is not a rule name"))
            }
            _ => Ok(()),
        }
    }
}

fn is_absolute(v: &str) -> bool {
    Path::new(v).is_absolute() || (cfg!(windows) && v.len() >= 3 && v.as_bytes()[1] == b':' && matches!(v.as_bytes()[2], b'\\' | b'/'))
}

/// Drive roots, `/`, the Windows folder and the folders holding every profile.
fn is_too_broad(v: &str) -> bool {
    let s = v.replace('\\', "/").trim_end_matches('/').to_ascii_lowercase();
    let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()).replace('\\', "/").to_ascii_lowercase();
    s.is_empty()
        || (s.len() == 2 && s.ends_with(':'))
        || s == windir
        || s.ends_with(":/windows")
        || s.ends_with(":/windows/system32")
        || s.ends_with(":/users")
        || s.ends_with(":/program files")
        || ["/home", "/usr", "/etc", "/bin", "/usr/bin", "/tmp"].contains(&s.as_str())
}

/// The exclusions, split by kind for fast lookups.
#[derive(Debug, Clone, Default)]
pub struct Exclusions {
    pub paths: Vec<PathBuf>,
    pub hashes: HashSet<String>,
    pub rules: HashSet<String>,
}

impl Exclusions {
    pub fn from_list(list: &[Exclusion]) -> Self {
        let mut out = Self::default();
        for e in list {
            let v = e.value.trim();
            match e.kind {
                ExclusionKind::Path => out.paths.push(PathBuf::from(v)),
                ExclusionKind::Hash => {
                    out.hashes.insert(v.to_ascii_lowercase());
                }
                ExclusionKind::Rule => {
                    // "namespace:rule" or just "rule".
                    out.rules.insert(v.rsplit(':').next().unwrap_or(v).to_string());
                }
            }
        }
        out
    }

    pub fn path(&self, p: &Path) -> bool {
        self.paths.iter().any(|x| crate::scan::is_within(p, x))
    }

    pub fn hash(&self, sha256: &str) -> bool {
        self.hashes.contains(sha256)
    }

    pub fn rule(&self, rule: &str) -> bool {
        self.rules.contains(rule)
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty() && self.hashes.is_empty() && self.rules.is_empty()
    }
}

/// When the scheduled scan runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Schedule {
    pub enabled: bool,
    /// Days between scans (7: weekly).
    pub every_days: u32,
    /// Preferred day, 0 Sunday .. 6 Saturday; `None`: any day.
    pub weekday: Option<u8>,
    /// Preferred local hour to start, 0..23.
    pub hour: u8,
    /// Wait until the computer is idle (low CPU use).
    pub only_when_idle: bool,
    /// Wait while the computer runs on battery.
    pub skip_on_battery: bool,
    /// Local hours in which a scheduled scan does not start; `null`: none.
    pub quiet_hours: Option<QuietHours>,
    /// Wait while a signed-in person runs a full-screen app or game, up to
    /// a limit (see `schedule::due`), so a scan is delayed but never lost.
    pub defer_fullscreen: bool,
}

/// From `start` up to, not including, `end` (local hours 0..23); it may cross
/// midnight. `start == end` means no quiet hours.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuietHours {
    pub start: u8,
    pub end: u8,
}

impl QuietHours {
    pub fn contains(&self, hour: u32) -> bool {
        let (start, end) = (u32::from(self.start), u32::from(self.end));
        if start <= end { (start..end).contains(&hour) } else { hour >= start || hour < end }
    }
}

impl Default for Schedule {
    fn default() -> Self {
        Self {
            enabled: true,
            every_days: 7,
            weekday: None,
            hour: 12,
            only_when_idle: true,
            skip_on_battery: true,
            quiet_hours: Some(QuietHours { start: 23, end: 6 }),
            defer_fullscreen: true,
        }
    }
}

/// What happens on its own after a detection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoResponse {
    /// Quarantine Malicious detections from real-time and scheduled scans.
    pub quarantine_malicious: bool,
    /// Also quarantine Suspicious ones (off: they wait for a person).
    pub quarantine_suspicious: bool,
    /// Stop the processes running the file (and their children) first.
    pub kill_processes: bool,
}

impl Default for AutoResponse {
    fn default() -> Self {
        Self { quarantine_malicious: true, quarantine_suspicious: false, kill_processes: true }
    }
}

/// The behaviour layer (`av.behaviour`): event rules, ransomware
/// heuristics and canaries, memory scans of suspicious processes, network
/// indicators. See `behaviour/mod.rs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Behaviour {
    pub enabled: bool,
    /// Days after behaviour protection first starts during which heuristic
    /// ransomware verdicts only alert (and teach the allowlist) instead of
    /// stopping the process. Canaries and recovery tampering act from day one.
    pub learning_days: u32,
    /// Set by the agent when behaviour protection first starts.
    pub learning_started: Option<UtcTimestamp>,
    /// Plant canary files in Documents, Desktop and Pictures.
    pub canaries: bool,
    /// Plant decoy credential files (a fake AWS profile, a fake `.env`) in
    /// each home and report any program that reads one. Off by default:
    /// it writes files into people's homes.
    pub decoys: bool,
    /// On a ransomware verdict: suspend the process tree, then stop it and
    /// quarantine its program (through the automatic response).
    pub stop_ransomware: bool,
    /// Also stop processes that High/Critical rules flag (off: alert only).
    pub stop_on_rules: bool,
    /// Scan the memory of flagged processes with the YARA rules.
    pub memory_scan: bool,
    /// Match DNS answers and connections against C2 lists (Feodo Tracker).
    pub network_iocs: bool,
    /// Add a firewall rule blocking a C2 address on its own (off: offered as a fix).
    pub block_c2: bool,
    /// Program paths (or file names) the ransomware heuristics never flag,
    /// e.g. a backup tool. Added by hand or from a released detection; learning
    /// mode itself adds nothing.
    pub allow_programs: Vec<String>,
    /// Read the Sysmon channel when Sysmon is installed (Windows).
    pub use_sysmon: bool,
}

impl Default for Behaviour {
    fn default() -> Self {
        Self {
            enabled: true,
            learning_days: 3,
            learning_started: None,
            canaries: true,
            decoys: false,
            stop_ransomware: true,
            stop_on_rules: false,
            memory_scan: true,
            network_iocs: true,
            block_c2: false,
            allow_programs: Vec::new(),
            use_sysmon: true,
        }
    }
}

impl Behaviour {
    /// Whether the learning period is running at `now`.
    pub fn learning(&self, now: UtcTimestamp) -> bool {
        self.learning_days > 0
            && self.learning_started.is_none_or(|s| now < s + khandaq_time::Duration::days(i64::from(self.learning_days)))
    }

    /// When learning ends, if it is running.
    pub fn learning_until(&self) -> Option<UtcTimestamp> {
        (self.learning_days > 0)
            .then(|| self.learning_started.unwrap_or_else(UtcTimestamp::now) + khandaq_time::Duration::days(i64::from(self.learning_days)))
    }
}

/// Antivirus settings, read from `av.json` in [`data_dir`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AvConfig {
    /// Files larger than this are skipped (and counted) rather than scanned.
    pub max_file_size_mb: u64,
    /// Per-file YARA-X time limit.
    pub scan_timeout_secs: u64,
    /// Linux only, root only: deny execution of files matching Critical rules
    /// through fanotify (`av.realtime.exec`). Off by default. See
    /// `fanotify.rs` for the risks before turning it on.
    pub block_exec: bool,
    /// Time budget for one block-before-run decision; past it the file is allowed.
    pub block_exec_budget_ms: u64,
    /// Keep rule sets licensed GPL/AGPL/LGPL when installing a downloaded pack.
    pub allow_copyleft_rules: bool,
    /// Keep rule sets licensed for non-commercial use only (e.g. CC BY-NC).
    pub allow_noncommercial_rules: bool,
    /// Keep rule sets with no licence or a custom one. Off: only licences known
    /// to be permissive are loaded by default.
    pub allow_unspecified_rules: bool,
    /// Install the pinned rule pack on its own when none is present.
    pub auto_install_rules: bool,
    /// Folders the file watch covers in addition to the quick-scan folders.
    pub extra_watch_folders: Vec<PathBuf>,
    /// Also watch AppData\Roaming, ProgramData and the Public profile (risky
    /// file types only) and removable drives.
    pub watch_wide: bool,
    /// Scan a removable drive when it is connected.
    pub scan_removable: bool,
    /// The file watch reads at most this many MB of file content a second; 0: no limit.
    pub realtime_max_mb_per_sec: u32,
    /// The file watch scans at most this many files a second; 0: no limit.
    pub realtime_max_files_per_sec: u32,
    /// A file that keeps changing is scanned again at most this often, or
    /// every 30 s when it is a program or script; its last version is always
    /// scanned. 0: every change.
    pub realtime_rescan_cooldown_secs: u64,
    pub auto_response: AutoResponse,
    pub schedule: Schedule,
    pub exclusions: Vec<Exclusion>,
    /// Skip programs signed by Microsoft (embedded or catalog signature).
    pub skip_trusted_signed: bool,
    /// More publishers (signer common names) whose signed programs are skipped.
    pub trusted_publishers: Vec<String>,
    /// Ask CIRCL hashlookup (online; sends the SHA-256 of flagged files only)
    /// whether a flagged file is known-good. Off by default.
    pub known_good_online: bool,
    /// Look inside archives, disk images, installers and Office files.
    pub scan_archives: bool,
    /// Ask Microsoft Defender for a second opinion on our detections (Windows).
    pub defender_second_opinion: bool,
    pub behaviour: Behaviour,
}

impl Default for AvConfig {
    fn default() -> Self {
        Self {
            max_file_size_mb: 64,
            scan_timeout_secs: 10,
            block_exec: false,
            block_exec_budget_ms: 250,
            allow_copyleft_rules: false,
            allow_noncommercial_rules: false,
            allow_unspecified_rules: false,
            auto_install_rules: true,
            extra_watch_folders: Vec::new(),
            watch_wide: true,
            scan_removable: true,
            realtime_max_mb_per_sec: 32,
            realtime_max_files_per_sec: 200,
            realtime_rescan_cooldown_secs: 600,
            auto_response: AutoResponse::default(),
            schedule: Schedule::default(),
            exclusions: Vec::new(),
            skip_trusted_signed: true,
            trusted_publishers: Vec::new(),
            known_good_online: false,
            scan_archives: true,
            defender_second_opinion: true,
            behaviour: Behaviour::default(),
        }
    }
}

impl AvConfig {
    pub fn path() -> PathBuf {
        data_dir().join("av.json")
    }

    /// The settings in force: `av.json` with organisation policy laid over
    /// it (see `khandaq_core::managed`).
    pub fn load() -> Self {
        let mut cfg = Self::load_local();
        cfg.apply_policy(&khandaq_core::managed::current().av);
        cfg
    }

    /// Lays managed values over these settings.
    pub fn apply_policy(&mut self, p: &khandaq_core::managed::AvPolicy) {
        let r = &mut self.auto_response;
        for (field, v) in [
            (&mut r.quarantine_malicious, p.quarantine_malicious),
            (&mut r.quarantine_suspicious, p.quarantine_suspicious),
            (&mut r.kill_processes, p.kill_processes),
            (&mut self.schedule.enabled, p.schedule_enabled),
        ] {
            if let Some(v) = v {
                *field = v;
            }
        }
        if let Some(d) = p.schedule_every_days {
            self.schedule.every_days = d.clamp(1, 90);
        }
        if let Some(w) = p.schedule_weekday {
            self.schedule.weekday = (w <= 6).then_some(w);
        }
        if let Some(h) = p.schedule_hour.filter(|h| *h <= 23) {
            self.schedule.hour = h;
        }
        let b = &mut self.behaviour;
        for (field, v) in [
            (&mut b.enabled, p.behaviour_enabled),
            (&mut b.canaries, p.behaviour_canaries),
            (&mut b.stop_ransomware, p.behaviour_stop_ransomware),
            (&mut b.stop_on_rules, p.behaviour_stop_on_rules),
            (&mut b.memory_scan, p.behaviour_memory_scan),
            (&mut b.network_iocs, p.behaviour_network_iocs),
            (&mut b.block_c2, p.behaviour_block_c2),
        ] {
            if let Some(v) = v {
                *field = v;
            }
        }
        if let Some(d) = p.behaviour_learning_days {
            b.learning_days = d.min(30);
        }
        for prog in &p.behaviour_allow_programs {
            if !b.allow_programs.contains(prog) {
                b.allow_programs.push(prog.clone());
            }
        }
    }

    /// `av.json` only, without policy: what the settings action edits and saves.
    pub fn load_local() -> Self {
        let path = Self::path();
        // path-ok: the agent's own configuration.
        match std::fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text).unwrap_or_else(|e| {
                tracing::warn!("{}: {e}; using defaults", path.display());
                Self::default()
            }),
            Err(_) => Self::default(),
        }
    }

    /// Writes `av.json` atomically.
    pub fn save(&self) -> std::io::Result<()> {
        let path = Self::path();
        if let Some(dir) = path.parent() {
            // path-ok: the agent's own state folder (SYSTEM/root only).
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("json.tmp");
        // path-ok: the agent's own state folder (SYSTEM/root only).
        std::fs::write(&tmp, serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?)?;
        // path-ok: the agent's own state folder (SYSTEM/root only).
        std::fs::rename(tmp, path)
    }

    pub fn exclusion_set(&self) -> Exclusions {
        Exclusions::from_list(&self.exclusions)
    }

    pub fn max_file_size(&self) -> u64 {
        self.max_file_size_mb.saturating_mul(1024 * 1024)
    }

    pub fn scan_timeout(&self) -> Duration {
        Duration::from_secs(self.scan_timeout_secs.max(1))
    }

    pub fn block_exec_budget(&self) -> Duration {
        Duration::from_millis(self.block_exec_budget_ms.clamp(20, 5_000))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_wins_over_av_json_key_by_key() {
        let mut local = AvConfig::default();
        local.auto_response.quarantine_suspicious = true;
        local.schedule.hour = 9;
        let p = khandaq_core::managed::AvPolicy {
            quarantine_suspicious: Some(false),
            schedule_hour: Some(2),
            schedule_weekday: Some(7),
            schedule_every_days: Some(500),
            ..Default::default()
        };
        local.apply_policy(&p);
        assert!(!local.auto_response.quarantine_suspicious, "managed");
        assert!(local.auto_response.quarantine_malicious, "unmanaged keeps its value");
        assert_eq!((local.schedule.hour, local.schedule.weekday, local.schedule.every_days), (2, None, 90), "out-of-range values clamped");
    }

    #[test]
    fn partial_config_keeps_defaults() {
        let c: AvConfig = serde_json::from_str(r#"{"block_exec": true}"#).unwrap();
        assert!(c.block_exec);
        assert_eq!(c.max_file_size_mb, 64);
        assert!(!AvConfig::default().block_exec, "block-before-run must be off by default");
        let d = AvConfig::default();
        assert!(d.auto_response.quarantine_malicious && !d.auto_response.quarantine_suspicious);
        assert!(d.schedule.enabled && d.schedule.every_days == 7);
        assert!(!d.known_good_online, "no hash leaves the machine unless asked");
        assert!(d.behaviour.enabled && d.behaviour.stop_ransomware && !d.behaviour.stop_on_rules && !d.behaviour.block_c2);
    }

    #[test]
    fn behaviour_policy_and_learning() {
        let mut c = AvConfig::default();
        let p = khandaq_core::managed::AvPolicy {
            behaviour_enabled: Some(false),
            behaviour_learning_days: Some(90),
            behaviour_allow_programs: vec!["backup.exe".into()],
            ..Default::default()
        };
        c.apply_policy(&p);
        assert!(!c.behaviour.enabled);
        assert_eq!(c.behaviour.learning_days, 30, "clamped");
        assert_eq!(c.behaviour.allow_programs, ["backup.exe"]);
        let now = UtcTimestamp::now();
        let mut b = Behaviour { learning_days: 3, learning_started: Some(now - khandaq_time::Duration::days(1)), ..Default::default() };
        assert!(b.learning(now));
        b.learning_started = Some(now - khandaq_time::Duration::days(4));
        assert!(!b.learning(now));
        b.learning_days = 0;
        assert!(!b.learning(now) && b.learning_until().is_none());
    }

    #[test]
    fn exclusions_validate_and_match() {
        assert!(Exclusion::new(ExclusionKind::Hash, "abc").validate().is_err());
        assert!(Exclusion::new(ExclusionKind::Hash, &"A".repeat(64)).validate().is_ok());
        assert!(Exclusion::new(ExclusionKind::Path, "relative/dir").validate().is_err());
        assert!(Exclusion::new(ExclusionKind::Rule, "bad rule;").validate().is_err());
        assert!(Exclusion::new(ExclusionKind::Rule, "forge:SIGNATURE_BASE_X").validate().is_ok());
        let root = if cfg!(windows) { r"C:\" } else { "/" };
        assert!(Exclusion::new(ExclusionKind::Path, root).validate().is_err(), "a whole drive is refused");
        let dir = if cfg!(windows) { r"C:\Tools\Build" } else { "/opt/build" };
        assert!(Exclusion::new(ExclusionKind::Path, dir).validate().is_ok());

        let set = Exclusions::from_list(&[
            Exclusion::new(ExclusionKind::Path, dir),
            Exclusion::new(ExclusionKind::Hash, &"AB".repeat(32)),
            Exclusion::new(ExclusionKind::Rule, "forge:SIGNATURE_BASE_X"),
        ]);
        assert!(set.path(&Path::new(dir).join("out.exe")));
        assert!(!set.path(Path::new(if cfg!(windows) { r"C:\Tools\Builder\a" } else { "/opt/builder/a" })));
        assert!(set.hash(&"ab".repeat(32)));
        assert!(set.rule("SIGNATURE_BASE_X"));
    }
}
