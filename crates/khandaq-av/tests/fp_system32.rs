//! False-positive test for Al-Khandaq's own rules against a clean corpus:
//! a spread sample of programs and libraries from `C:\Windows\System32`
//! and `C:\Windows` (Windows only; skipped elsewhere).
//!
//! Each file is scanned twice: at its real path, and as if it had been
//! copied to `C:\Users\Public\Downloads` (where the path-sensitive rules
//! apply). Windows files are catalog-signed, so they carry no embedded
//! signature; the second pass is the strict one. No own rule may fire on
//! either pass, except the documented ones in `ALLOWED_STRICT`.

#![cfg(windows)]

use std::path::{Path, PathBuf};

use khandaq_av::engine::{Engine, ScanOptions};

/// Files sampled: every n-th program or library, sorted by name, at most this many.
const SAMPLE: usize = 400;
/// Rules allowed to fire on the strict pass, with the reason.
const ALLOWED_STRICT: &[(&str, &str)] = &[
    // YARA only sees embedded signatures, and Windows' own files are
    // catalog-signed. In the real pipeline a genuine copy still verifies
    // through the catalog (it is looked up by hash) and is skipped by the
    // known-good step before the rules run.
    ("KQ_PE_Fake_Microsoft_Unsigned", "Windows' own files are catalog-signed, so a copy outside System32 looks unsigned"),
    // The rule is about the name and place, not the content: a csrss.exe
    // in Downloads is the disguise it looks for. A genuine copy still
    // verifies through the catalog and is skipped by the known-good step.
    ("KQ_PE_System_Name_Outside_System32", "matches by name and folder by design"),
];

fn corpus() -> Vec<PathBuf> {
    let windir = PathBuf::from(std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into()));
    let mut files = Vec::new();
    for dir in [windir.join("System32"), windir.clone()] {
        if let Ok(rd) = std::fs::read_dir(&dir) {
            files.extend(rd.flatten().map(|e| e.path()).filter(|p| {
                p.is_file()
                    && p.extension().is_some_and(|x| {
                        ["exe", "dll", "ps1", "vbs", "js", "cmd", "bat"].contains(&x.to_string_lossy().to_lowercase().as_str())
                    })
            }));
        }
    }
    files.sort();
    let step = (files.len() / SAMPLE).max(1);
    files.into_iter().step_by(step).take(SAMPLE).collect()
}

#[test]
fn own_rules_stay_quiet_on_windows_system_files() {
    let engine = Engine::compile(None).expect("own rules compile");
    let mut scanner = engine.scanner(ScanOptions { max_size: 64 * 1024 * 1024, ..ScanOptions::default() });
    let files = corpus();
    assert!(files.len() > 200, "corpus too small: {}", files.len());
    let mut real_hits = Vec::new();
    let mut strict_hits = Vec::new();
    let mut scanned = 0;
    for p in &files {
        let Ok(data) = std::fs::read(p) else { continue };
        scanned += 1;
        let r = scanner.scan_file_bytes(p, &data);
        real_hits.extend(r.detections.iter().map(|d| format!("{}: {}", p.display(), d.info.rule)));
        let copied = Path::new(r"C:\Users\Public\Downloads").join(p.file_name().unwrap());
        let r = scanner.scan_file_bytes(&copied, &data);
        strict_hits.extend(
            r.detections
                .iter()
                .filter(|d| !ALLOWED_STRICT.iter().any(|(rule, _)| *rule == d.info.rule))
                .map(|d| format!("{} (as {}): {} [{}]", p.display(), copied.display(), d.info.rule, d.info.confidence.as_str())),
        );
    }
    eprintln!("scanned {scanned} Windows files twice");
    assert!(real_hits.is_empty(), "own rules fired on Windows files in place:\n{}", real_hits.join("\n"));
    assert!(strict_hits.is_empty(), "own rules fired on Windows files copied to a user folder:\n{}", strict_hits.join("\n"));
}
