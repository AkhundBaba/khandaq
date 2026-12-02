//! `av.selftest`: proves that both Al-Khandaq's scanner and Microsoft
//! Defender (Windows) catch the EICAR test file, then cleans up.
//!
//! 1. Our engine scans the EICAR bytes in memory (always possible).
//! 2. The file is written to `selftest\` under the antivirus data folder
//!    (which the file watch ignores) and our engine scans it on disk if it
//!    can still read it.
//! 3. Windows: Defender's real-time protection should remove or block it
//!    within seconds; if it is still there, a Defender custom scan of the
//!    file (`-DisableRemediation`) is the fallback. On Linux the engine
//!    includes clamd when it runs, and there is no Defender step.
//! 4. The file and folder are removed. The result is kept in
//!    `scans\selftest.json` for the Protection screen.
//!
//! EICAR is the industry's harmless test file; Defender lists it as
//! `Virus:DOS/EICAR_Test_File`, which `av.defender.detections` shows as Info.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use khandaq_core::{
    Action, ActionMeta, ActionOutcome, ActionPlan, CheckContext, CheckError, Domain, ItemOutcome, OutcomeStatus, PlanItem, Progress,
    Targets,
};
use khandaq_time::UtcTimestamp;
use serde::{Deserialize, Serialize};

use crate::config;
use crate::engine::{self, FileOutcome, ScanOptions};

/// The EICAR test string, assembled at runtime so no source or binary of
/// Al-Khandaq contains it whole. Only ever written inside the self-test
/// folder (or a test's temp dir), and removed again.
pub fn eicar() -> Vec<u8> {
    let parts = ["X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!", "$H+H*"];
    parts.concat().into_bytes()
}

/// How one engine did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Detected,
    Missed,
    NotAvailable,
}

/// Which engine caught the test file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaughtBy {
    Khandaq,
    Defender,
    Both,
    #[default]
    Nobody,
}

impl CaughtBy {
    pub fn of(khandaq: Verdict, khandaq_on_disk: Verdict, defender: Verdict) -> Self {
        let ours = khandaq == Verdict::Detected || khandaq_on_disk == Verdict::Detected;
        match (ours, defender == Verdict::Detected) {
            (true, true) => CaughtBy::Both,
            (true, false) => CaughtBy::Khandaq,
            (false, true) => CaughtBy::Defender,
            (false, false) => CaughtBy::Nobody,
        }
    }

    fn label(self) -> &'static str {
        match self {
            CaughtBy::Khandaq => "Al-Khandaq only",
            CaughtBy::Defender => "Microsoft Defender only",
            CaughtBy::Both => "both engines",
            CaughtBy::Nobody => "neither engine",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfTestResult {
    pub at: UtcTimestamp,
    pub khandaq: Verdict,
    /// Our engine also caught the file on disk (it may already be gone).
    pub khandaq_on_disk: Verdict,
    pub defender: Verdict,
    /// "real-time protection removed it", "custom scan found it", ...
    pub defender_how: String,
    /// `defender_how` as a string-table key, for the app.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defender_how_key: Option<khandaq_core::Message>,
    pub cleaned_up: bool,
    /// Which engine caught the file. Results saved before this field read as `Nobody`.
    #[serde(default)]
    pub caught_by: CaughtBy,
}

impl SelfTestResult {
    pub fn passed(&self) -> bool {
        self.khandaq == Verdict::Detected && self.defender != Verdict::Missed && self.cleaned_up
    }
}

fn result_path() -> std::path::PathBuf {
    config::scans_dir().join("selftest.json")
}

pub fn last_result() -> Option<SelfTestResult> {
    std::fs::read(result_path()).ok().and_then(|b| serde_json::from_slice(&b).ok())
}

/// How Defender reacted: the string-table key and the English text.
pub(crate) const HOW: [(&str, &str); 8] = [
    ("av.st.how.not_here", "not on this system"),
    ("av.st.how.blocked_write", "real-time protection blocked writing it"),
    ("av.st.how.removed", "real-time protection removed it"),
    ("av.st.how.blocked", "real-time protection blocked it"),
    ("av.st.how.replaced", "real-time protection replaced it"),
    ("av.st.how.custom_scan", "a custom scan found it (real-time protection did not react)"),
    ("av.st.how.missed", "neither real-time protection nor a custom scan caught it"),
    ("av.st.how.no_mpcmdrun", "MpCmdRun.exe could not be run"),
];

/// The key for one of the [`HOW`] texts.
pub(crate) fn how_key(key: &str) -> khandaq_core::Message {
    khandaq_core::Message { key: key.to_string(), args: Default::default() }
}

fn how(key: &'static str) -> (String, &'static str) {
    let text = HOW.iter().find(|(k, _)| *k == key).map_or(key, |(_, t)| *t);
    (text.to_string(), key)
}

/// Waits up to `wait` for Defender to remove or lock `path`. Returns the [`HOW`] key.
fn defender_reaction(path: &Path, wait: Duration) -> Option<&'static str> {
    let deadline = Instant::now() + wait;
    while Instant::now() < deadline {
        match std::fs::read(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some("av.st.how.removed"),
            Err(_) => return Some("av.st.how.blocked"),
            Ok(b) if b != eicar() => return Some("av.st.how.replaced"),
            Ok(_) => std::thread::sleep(Duration::from_millis(250)),
        }
    }
    None
}

/// Runs the self-test in `dir` (created and removed here).
pub fn run_in(dir: &Path, defender: bool) -> SelfTestResult {
    let engine = engine::shared().ok();
    let detected = |r: &engine::FileReport| r.detections.iter().any(|d| d.info.rule == "KQ_EICAR_Test_File" || d.engine == "clamd");
    let khandaq = match &engine {
        Some(e) if detected(&e.scanner(ScanOptions::default()).scan_bytes(Path::new("eicar.com"), &eicar())) => Verdict::Detected,
        Some(_) => Verdict::Missed,
        None => Verdict::NotAvailable,
    };
    let _ = std::fs::remove_dir_all(dir);
    let file = dir.join("khandaq-selftest-eicar.com");
    let written = std::fs::create_dir_all(dir).and_then(|_| std::fs::write(&file, eicar())).is_ok();
    // Read straight back: on Windows Defender may already be quarantining it.
    let khandaq_on_disk = match (&engine, written) {
        (Some(e), true) => match e.scanner(ScanOptions::default()).scan_path(&file) {
            FileOutcome::Scanned(r) if detected(&r) => Verdict::Detected,
            FileOutcome::Scanned(_) => Verdict::Missed,
            FileOutcome::Skipped { .. } => Verdict::NotAvailable,
        },
        _ => Verdict::NotAvailable,
    };
    let (defender, (defender_how, how_id)) = if !defender {
        (Verdict::NotAvailable, how("av.st.how.not_here"))
    } else if !written {
        // Defender can stop the write itself.
        (Verdict::Detected, how("av.st.how.blocked_write"))
    } else if let Some(key) = defender_reaction(&file, Duration::from_secs(15)) {
        (Verdict::Detected, how(key))
    } else {
        match crate::defender::second_opinion(&file) {
            Some(true) => (Verdict::Detected, how("av.st.how.custom_scan")),
            Some(false) => (Verdict::Missed, how("av.st.how.missed")),
            None => (Verdict::NotAvailable, how("av.st.how.no_mpcmdrun")),
        }
    };
    let _ = std::fs::remove_file(&file);
    let _ = std::fs::remove_dir_all(dir);
    let cleaned_up = !file.exists() && !dir.exists();
    SelfTestResult {
        at: UtcTimestamp::now(),
        khandaq,
        khandaq_on_disk,
        defender,
        defender_how,
        defender_how_key: Some(how_key(how_id)),
        cleaned_up,
        caught_by: CaughtBy::of(khandaq, khandaq_on_disk, defender),
    }
}

pub struct SelfTest {
    meta: ActionMeta,
}

impl SelfTest {
    pub fn new() -> Self {
        Self {
            meta: ActionMeta {
                id: "av.selftest",
                title: "Test the antivirus",
                domain: Domain::Software,
                targets: Targets::ALL.with(Targets::MACOS),
                description: "Checks that Al-Khandaq and Microsoft Defender both catch the harmless EICAR test file, then removes it.",
                requires_admin: false,
                reversible: true,
            },
        }
    }
}

impl Default for SelfTest {
    fn default() -> Self {
        Self::new()
    }
}

fn label(v: Verdict) -> &'static str {
    match v {
        Verdict::Detected => "caught it",
        Verdict::Missed => "missed it",
        Verdict::NotAvailable => "not available",
    }
}

impl Action for SelfTest {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, _ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let defender = crate::defender::mpcmdrun_present();
        let mut items = vec![PlanItem { name: "Al-Khandaq scanner".into(), from: None, to: Some("scan the EICAR test file".into()) }];
        if defender {
            items.push(PlanItem { name: "Microsoft Defender".into(), from: None, to: Some("should remove or block the file".into()) });
        }
        items.push(PlanItem { name: config::selftest_dir().display().to_string(), from: None, to: Some("removed afterwards".into()) });
        Ok(ActionPlan {
            action_id: self.meta.id.into(),
            args: args.clone(),
            summary: "Write the harmless EICAR test file, check that it is caught, and remove it".into(),
            items,
            reboot_may_be_required: false,
            warnings: if defender {
                vec!["Windows Security will show a \"Threat found\" notice for the test file. That is expected.".into()]
            } else {
                Vec::new()
            },
            planned_at: UtcTimestamp::now(),
        })
    }

    fn apply(
        &self,
        _ctx: &CheckContext,
        _plan: &ActionPlan,
        approved_by: &str,
        progress: &dyn Fn(Progress),
        _cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        let started_at = UtcTimestamp::now();
        progress(Progress { current: "EICAR test file".into(), done: 0, total: 1 });
        let r = run_in(&config::selftest_dir(), crate::defender::mpcmdrun_present());
        if let Ok(b) = serde_json::to_vec_pretty(&r) {
            let _ = std::fs::create_dir_all(config::scans_dir());
            let _ = std::fs::write(result_path(), b);
        }
        progress(Progress { current: "EICAR test file".into(), done: 1, total: 1 });
        let mut items = vec![ItemOutcome {
            name: "Al-Khandaq scanner".into(),
            succeeded: r.khandaq == Verdict::Detected,
            detail: Some(format!("{} (in memory); on disk: {}", label(r.khandaq), label(r.khandaq_on_disk))),
        }];
        if r.defender != Verdict::NotAvailable || crate::defender::mpcmdrun_present() {
            items.push(ItemOutcome {
                name: "Microsoft Defender".into(),
                succeeded: r.defender != Verdict::Missed,
                detail: Some(format!("{}: {}", label(r.defender), r.defender_how)),
            });
        }
        let raced = r.defender == Verdict::Detected && r.khandaq_on_disk != Verdict::Detected;
        items.push(ItemOutcome {
            name: "Caught by".into(),
            succeeded: r.caught_by != CaughtBy::Nobody,
            detail: Some(format!(
                "{}{}",
                r.caught_by.label(),
                if raced { " (Defender dealt with the file on disk first; Al-Khandaq was tested on the same bytes in memory)" } else { "" }
            )),
        });
        items.push(ItemOutcome {
            name: "Clean-up".into(),
            succeeded: r.cleaned_up,
            detail: Some(if r.cleaned_up { "test file removed" } else { "the test folder could not be removed" }.into()),
        });
        Ok(ActionOutcome {
            action_id: self.meta.id.into(),
            status: if r.passed() { OutcomeStatus::Succeeded } else { OutcomeStatus::Failed },
            started_at,
            finished_at: UtcTimestamp::now(),
            items,
            reboot_required: false,
            approved_by: approved_by.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_rules() {
        let r = |k, d, c| SelfTestResult {
            at: UtcTimestamp::now(),
            khandaq: k,
            khandaq_on_disk: Verdict::NotAvailable,
            defender: d,
            defender_how: String::new(),
            defender_how_key: None,
            cleaned_up: c,
            caught_by: CaughtBy::Nobody,
        };
        assert!(r(Verdict::Detected, Verdict::Detected, true).passed());
        assert!(r(Verdict::Detected, Verdict::NotAvailable, true).passed(), "Linux: no Defender");
        assert!(!r(Verdict::Detected, Verdict::Missed, true).passed());
        assert!(!r(Verdict::Missed, Verdict::Detected, true).passed());
        assert!(!r(Verdict::Detected, Verdict::Detected, false).passed());
        assert_eq!(eicar().len(), 68);
        use Verdict::*;
        assert_eq!(CaughtBy::of(Detected, NotAvailable, Detected), CaughtBy::Both);
        assert_eq!(CaughtBy::of(Detected, Missed, NotAvailable), CaughtBy::Khandaq);
        assert_eq!(CaughtBy::of(Missed, NotAvailable, Detected), CaughtBy::Defender);
        assert_eq!(CaughtBy::of(Missed, Missed, Missed), CaughtBy::Nobody);
        let old: SelfTestResult = serde_json::from_str(r#"{"at":"2026-01-01T00:00:00Z","khandaq":"detected","khandaq_on_disk":"missed","defender":"detected","defender_how":"","cleaned_up":true}"#).unwrap();
        assert_eq!(old.caught_by, CaughtBy::Nobody);
    }

    /// The self-test against the real Defender on this machine. Writes the
    /// EICAR file into a temp folder (Windows Security shows a notice).
    /// `cargo test -p khandaq-av live_selftest -- --ignored --nocapture`
    #[test]
    #[ignore = "writes the EICAR test file and triggers the installed antivirus"]
    fn live_selftest() {
        let dir = tempfile::tempdir().unwrap();
        let r = run_in(&dir.path().join("selftest"), crate::defender::mpcmdrun_present());
        eprintln!("{r:#?}");
        assert!(r.passed(), "{r:?}");
    }
}
