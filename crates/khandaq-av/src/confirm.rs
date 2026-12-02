//! Second opinions on a detection, before anyone acts on it.
//!
//! - **Microsoft Defender** (Windows, on by default): the flagged file is
//!   scanned with `MpCmdRun -Scan -ScanType 3 -File <path> -DisableRemediation`,
//!   so Defender reports but does not act. A Defender hit raises our
//!   Suspicious detections to Malicious; a clean answer is recorded and
//!   turns our Suspicious and PUA heuristics into an info note
//!   (Malicious rules and known-bad hits stay as they are: Defender misses
//!   things too).
//! - **CIRCL hashlookup** (online, off by default): a SHA-256 known as a
//!   published, clean file lowers our Suspicious and PUA heuristics to a note.
//!   Malicious detections and known-bad list hits are never lowered.

use khandaq_core::{Message, Severity};

use crate::config::AvConfig;
use crate::engine::FileReport;
use crate::rules::Confidence;

/// Second-opinion notes: the string-table key and the English text (logs,
/// the CLI, evidence, and apps older than the key).
pub(crate) const NOTES: [(&str, &str); 3] = [
    ("av.opinion.defender_found", "Microsoft Defender: threat found"),
    ("av.opinion.defender_clean", "Microsoft Defender: no threat found"),
    ("av.opinion.circl_known", "CIRCL hashlookup: known published file"),
];

fn note(key: &str) -> Message {
    Message { key: key.to_string(), args: Default::default() }
}

/// The English text of a note from [`apply`]; the key itself when unknown.
pub fn english(note: &Message) -> String {
    NOTES.iter().find(|(k, _)| *k == note.key).map_or_else(|| note.key.clone(), |(_, text)| (*text).to_string())
}

/// What the second opinions said, kept with the detection.
pub fn apply(report: &mut FileReport, cfg: &AvConfig) -> Vec<Message> {
    let mut notes = Vec::new();
    if report.detections.is_empty() {
        return notes;
    }
    if cfg.defender_second_opinion {
        match crate::defender::second_opinion(&report.path) {
            Some(true) => {
                notes.push(note("av.opinion.defender_found"));
                raise(report);
            }
            Some(false) => {
                notes.push(note("av.opinion.defender_clean"));
                downgrade_cleared(report);
            }
            None => {}
        }
    }
    let lowest_only = report.detections.iter().all(|d| d.info.confidence < Confidence::Malicious);
    if cfg.known_good_online && lowest_only && !report.sha256.is_empty() && crate::trust::circl_known(&report.sha256) == Some(true) {
        notes.push(note("av.opinion.circl_known"));
        lower(report);
    }
    notes
}

/// Defender agrees: our Suspicious detections become Malicious.
pub fn raise(report: &mut FileReport) {
    for d in &mut report.detections {
        if d.info.confidence == Confidence::Suspicious {
            d.info.confidence = Confidence::Malicious;
            d.info.severity = Severity::High;
        }
    }
}

/// Defender scanned the file and found it clean: our Suspicious and PUA
/// heuristics (not Malicious rules, not known-bad list hits) become an info
/// note, not a problem. Defender misses things, so the detection stays on record.
pub fn downgrade_cleared(report: &mut FileReport) {
    for d in &mut report.detections {
        if d.info.confidence <= Confidence::Suspicious && d.engine != "ioc" {
            d.info.confidence = Confidence::Pua;
            d.info.severity = Severity::Info;
        }
    }
}

/// A known-good hash: our heuristics drop to a note.
pub fn lower(report: &mut FileReport) {
    for d in &mut report.detections {
        if d.info.confidence == Confidence::Suspicious && d.engine != "ioc" {
            d.info.confidence = Confidence::Pua;
            d.info.severity = Severity::Low;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::engine::heuristic;

    /// The keys the agent sends for the app (second opinions, self-test,
    /// behaviour summaries) are in every string table, and the English table
    /// says what the agent says in English.
    #[test]
    fn agent_keys_are_in_every_string_table() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../khandaq-app/ui/i18n");
        let table = |code: &str| -> serde_json::Map<String, serde_json::Value> {
            serde_json::from_slice(&std::fs::read(dir.join(format!("{code}.json"))).unwrap()).unwrap()
        };
        let fixed: Vec<(&str, &str)> = NOTES.iter().chain(crate::selftest::HOW.iter()).copied().collect();
        let en = table("en");
        for (key, english) in &fixed {
            assert_eq!(en.get(*key).and_then(|v| v.as_str()), Some(*english), "{key}");
        }
        let with_args = ["bh.sum.rule", "bh.sum.canary", "bh.sum.encryption", "bh.sum.encryption_renamed", "sum.core.not_elevated"];
        for code in ["en", "ps", "fa-AF"] {
            let t = table(code);
            for key in fixed.iter().map(|(k, _)| *k).chain(with_args) {
                assert!(t.get(key).and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty()), "{key} missing in {code}");
            }
        }
        assert_eq!(english(&note("av.opinion.defender_found")), "Microsoft Defender: threat found");
    }

    /// Round 1 #5: a PUA rule (the coin-miner one) Defender finds clean is a note too.
    #[test]
    fn defender_clean_turns_pua_into_an_info_note() {
        let mut r = FileReport::clean(Path::new("config.json"), 1, "a".repeat(64));
        r.detections = vec![heuristic("KQ_Coin_Miner_Config", "m", Confidence::Pua, Severity::Low)];
        downgrade_cleared(&mut r);
        let f = r.detections[0].finding("av.scan.detections", Path::new(r"C:\x\config.json"), &r.sha256);
        assert_eq!((f.status, f.severity), (khandaq_core::Status::Pass, Severity::Info));
    }

    /// A suspicious heuristic Defender finds clean is an info note with nothing to quarantine.
    #[test]
    fn defender_clean_turns_suspicious_into_an_info_note() {
        let mut r = FileReport::clean(Path::new("_unins.tmp"), 1, "a".repeat(64));
        r.detections = vec![
            heuristic("S", "s", Confidence::Suspicious, Severity::Medium),
            heuristic("M", "m", Confidence::Malicious, Severity::Critical),
        ];
        downgrade_cleared(&mut r);
        let f = r.detections[0].finding("av.scan.detections", Path::new(r"C:\Temp\_unins.tmp"), &r.sha256);
        assert_eq!((f.status, f.severity), (khandaq_core::Status::Pass, Severity::Info));
        assert!(f.fix.is_none() && f.remediation.is_none(), "no Quarantine button for a note");
        let m = r.detections[1].finding("av.scan.detections", Path::new(r"C:\Temp\x.exe"), &r.sha256);
        assert_eq!((m.status, m.severity), (khandaq_core::Status::Fail, Severity::Critical));
        assert!(m.fix.is_some());
    }

    #[test]
    fn raise_and_lower_only_touch_the_middle_tier() {
        let mut r = FileReport::clean(Path::new("x"), 1, "a".repeat(64));
        r.detections = vec![
            heuristic("S", "s", Confidence::Suspicious, Severity::Medium),
            heuristic("M", "m", Confidence::Malicious, Severity::Critical),
            heuristic("P", "p", Confidence::Pua, Severity::Low),
        ];
        let mut up = r.clone();
        raise(&mut up);
        assert_eq!(
            up.detections.iter().map(|d| d.info.confidence).collect::<Vec<_>>(),
            [Confidence::Malicious, Confidence::Malicious, Confidence::Pua]
        );
        assert_eq!(up.detections[1].info.severity, Severity::Critical, "Malicious keeps its severity");
        let mut down = r.clone();
        lower(&mut down);
        assert_eq!(
            down.detections.iter().map(|d| d.info.confidence).collect::<Vec<_>>(),
            [Confidence::Pua, Confidence::Malicious, Confidence::Pua]
        );
        // Nothing to confirm: no lookups at all.
        let mut clean = FileReport::clean(Path::new("x"), 1, String::new());
        assert!(apply(&mut clean, &AvConfig::default()).is_empty());
    }
}
