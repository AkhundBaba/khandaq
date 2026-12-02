//! Detection evaluation: detection and false-positive rates of the real
//! scan pipeline, per category.
//!
//! Every file goes through `FileScanner` with the sandboxed scan worker in
//! `require` mode, the way the agent scans: unpacking, YARA-X in the
//! worker, attribution and the post-processing steps.
//!
//! - **Curated set** (`detect_eval/samples.rs`): inert reproductions of
//!   EICAR, Atomic Red Team test commands and malicious script patterns,
//!   built in memory and never written to disk (Defender and the installed
//!   agent never see them). Each must be caught by the own rules.
//! - **Lookalikes**: close but ordinary admin scripts. None may be flagged.
//! - **Benign corpora**: system programs, scripts, installed programs and
//!   installers on this machine, read in place and never copied or
//!   committed. No own rule may fire.
//!
//! The YARA Forge pack is measured too when `KQ_FORGE_RULES` points at its
//! `yara-rules-core.yar` (`KQ_FORGE_TAG` labels it); its rates are reported,
//! not asserted.
//!
//! Environment:
//! - `KQ_DETECT_FULL=1`: up to 400 files per benign corpus (100 installers),
//!   each up to 64 MB. The default quick run takes 40 (10 installers) up to 8 MB.
//! - `KQ_DETECT_REPORT=<file.md>`: write the markdown report there.
//! - `KQ_BENIGN_INSTALLERS=<dir>`: an extra folder of installers to read.
//!
//! `cargo test -p khandaq-av --test detect_eval -- --nocapture`

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use khandaq_av::engine::{Engine, FileOutcome, FileReport, ScanOptions};
use khandaq_av::rules::{self, FORGE_NAMESPACE};
use khandaq_av::worker::{self, Launch, Mode};

mod common;
#[path = "detect_eval/samples.rs"]
mod samples;

use samples::{Category, Lookalike, Sample};

/// Own-rule hits on benign files that are accepted, with the reason. Keep
/// this empty unless a rule is right by design (see `fp_system32.rs`).
const ALLOWED_BENIGN: &[(&str, &str)] = &[];

struct Engines {
    own: Engine,
    forge: Option<(String, Engine)>,
}

fn engines() -> Engines {
    let own = Engine::compile(None).expect("own rules compile");
    let forge = std::env::var_os("KQ_FORGE_RULES").map(|p| {
        let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("KQ_FORGE_RULES {}: {e}", PathBuf::from(&p).display()));
        // The agent's defaults: permissive licences only.
        let f = rules::filter_forge(&text, false, false, false);
        let e = Engine::compile(Some((&f.text, f.index))).expect("own + Forge rules compile");
        assert!(e.rule_count() > own.rule_count(), "the Forge pack did not compile (only the own rules were loaded)");
        let dropped: Vec<String> = f.dropped.iter().map(|(s, n)| format!("{} ({n}, {})", s.name, s.license)).collect();
        let tag = format!(
            "{}; left out by licence: {}",
            std::env::var("KQ_FORGE_TAG").unwrap_or_else(|_| "unknown release".into()),
            if dropped.is_empty() { "none".into() } else { dropped.join(", ") }
        );
        (tag, e)
    });
    Engines { own, forge }
}

fn options() -> ScanOptions {
    ScanOptions { timeout: Duration::from_secs(30), ..ScanOptions::default() }
}

/// Rule names that fired, own rules and Forge rules apart.
#[derive(Default, Clone)]
struct Hits {
    own: Vec<String>,
    forge: Vec<String>,
    error: Option<String>,
}

impl Hits {
    fn from(r: &FileReport) -> Self {
        let mut h = Hits { error: r.error.clone(), ..Hits::default() };
        for d in &r.detections {
            let label = format!("{} [{}]", d.info.rule, d.info.confidence.as_str());
            if d.info.namespace == FORGE_NAMESPACE { h.forge.push(label) } else { h.own.push(label) }
        }
        h.own.sort();
        h.own.dedup();
        h.forge.sort();
        h.forge.dedup();
        h
    }

    fn own_rule(&self, rule: &str) -> bool {
        self.own.iter().any(|h| h.split(' ').next() == Some(rule))
    }

    fn any(&self) -> bool {
        !self.own.is_empty() || !self.forge.is_empty()
    }

    /// Own hits not accepted by `ALLOWED_BENIGN`.
    fn own_fp(&self) -> Vec<&String> {
        self.own.iter().filter(|h| !ALLOWED_BENIGN.iter().any(|(r, _)| h.split(' ').next() == Some(*r))).collect()
    }
}

// --------------------------------------------------------------- benign corpora

struct Corpus {
    name: &'static str,
    roots: Vec<PathBuf>,
    exts: &'static [&'static str],
    max_depth: usize,
    /// Installers: slow to unpack, so a quarter of the sample.
    heavy: bool,
}

fn env_dir(var: &str) -> Option<PathBuf> {
    std::env::var_os(var).map(PathBuf::from).filter(|p| p.is_dir())
}

#[cfg(windows)]
fn corpora() -> Vec<Corpus> {
    let windir = env_dir("WINDIR").unwrap_or_else(|| r"C:\Windows".into());
    let pf: Vec<PathBuf> = ["ProgramFiles", "ProgramFiles(x86)"].iter().filter_map(|v| env_dir(v)).collect();
    let mut installers: Vec<PathBuf> = env_dir("ProgramData").map(|p| p.join("Package Cache")).into_iter().collect();
    installers.push(windir.join("Installer"));
    installers.extend(env_dir("KQ_BENIGN_INSTALLERS"));
    let mut scripts = vec![windir.join(r"System32\WindowsPowerShell\v1.0\Modules"), windir.join("diagnostics")];
    scripts.extend(pf.iter().map(|p| p.join("WindowsPowerShell").join("Modules")));
    vec![
        Corpus {
            name: "Windows system programs",
            roots: vec![windir.join("System32"), windir.clone()],
            exts: &["exe", "dll", "sys", "cpl", "scr"],
            max_depth: 1,
            heavy: false,
        },
        Corpus {
            name: "Windows scripts (PowerShell modules, diagnostics)",
            roots: scripts,
            exts: &["ps1", "psm1", "psd1", "vbs", "js", "cmd", "bat"],
            max_depth: 8,
            heavy: false,
        },
        Corpus {
            name: "Installed programs (Program Files)",
            roots: pf,
            exts: &["exe", "dll", "ps1", "js", "vbs", "bat", "cmd", "py", "jar"],
            max_depth: 6,
            heavy: false,
        },
        Corpus {
            name: "Installers (Package Cache, Windows Installer cache)",
            roots: installers,
            exts: &["exe", "msi", "msp", "cab", "zip", "msix", "appx"],
            max_depth: 4,
            heavy: true,
        },
    ]
}

#[cfg(not(windows))]
fn corpora() -> Vec<Corpus> {
    let mut windows_format =
        vec![PathBuf::from("/opt/microsoft/powershell"), PathBuf::from("/usr/share/dotnet"), PathBuf::from("/usr/lib/dotnet")];
    windows_format.retain(|p| p.is_dir());
    let mut installers = vec![PathBuf::from("/var/cache/apt/archives")];
    installers.extend(env_dir("KQ_BENIGN_INSTALLERS"));
    vec![
        Corpus {
            name: "System programs and libraries",
            roots: vec!["/usr/bin".into(), "/usr/sbin".into(), "/usr/lib/x86_64-linux-gnu".into(), "/usr/lib".into()],
            exts: &["", "so"],
            max_depth: 1,
            heavy: false,
        },
        Corpus {
            name: "System scripts (/usr/share, /etc)",
            roots: vec!["/usr/share".into(), "/etc".into(), "/usr/lib/python3".into()],
            exts: &["sh", "py", "pl", "js", "rb"],
            max_depth: 8,
            heavy: false,
        },
        Corpus {
            name: "Windows-format files on Linux (PowerShell, .NET)",
            roots: windows_format,
            exts: &["dll", "exe", "ps1", "psm1", "psd1"],
            max_depth: 6,
            heavy: false,
        },
        Corpus {
            name: "Installers (deb packages)",
            roots: installers,
            exts: &["deb", "rpm", "zip", "exe", "msi"],
            max_depth: 3,
            heavy: true,
        },
    ]
}

/// How much of each benign corpus to read.
#[derive(Clone, Copy)]
struct Budget {
    cap: usize,
    max_bytes: u64,
}

fn sample_files(c: &Corpus, b: Budget) -> Vec<PathBuf> {
    let cap = if c.heavy { b.cap / 4 } else { b.cap };
    let mut files: Vec<PathBuf> = Vec::new();
    for root in &c.roots {
        for e in walkdir::WalkDir::new(root).max_depth(c.max_depth).follow_links(false).into_iter().flatten() {
            if !e.file_type().is_file() {
                continue;
            }
            let ext = e.path().extension().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_default();
            let ok = c.exts.contains(&ext.as_str()) || (c.exts.contains(&"so") && e.file_name().to_string_lossy().contains(".so."));
            if ok && e.metadata().is_ok_and(|m| m.len() > 0 && m.len() <= b.max_bytes) {
                files.push(e.into_path());
            }
        }
    }
    files.sort();
    files.dedup();
    let step = (files.len() / cap.max(1)).max(1);
    files.into_iter().step_by(step).take(cap).collect()
}

#[derive(Default)]
struct BenignResult {
    name: String,
    scanned: usize,
    skipped: usize,
    own_flagged: Vec<(PathBuf, Vec<String>)>,
    forge_flagged: Vec<(PathBuf, Vec<String>)>,
    errors: Vec<String>,
    secs: f64,
}

fn scan_benign(engines: &Engines, c: &Corpus, b: Budget) -> BenignResult {
    let files = sample_files(c, b);
    let started = Instant::now();
    let mut r = BenignResult { name: c.name.to_string(), ..BenignResult::default() };
    let mut own = engines.own.scanner(options());
    let mut forge = engines.forge.as_ref().map(|(_, e)| e.scanner(options()));
    for p in &files {
        let report = match own.scan_path(p) {
            FileOutcome::Scanned(rep) => rep,
            FileOutcome::Skipped { .. } => {
                r.skipped += 1;
                continue;
            }
        };
        r.scanned += 1;
        let h = Hits::from(&report);
        if let Some(e) = &h.error {
            r.errors.push(format!("{}: {e}", p.display()));
        }
        let fp: Vec<String> = h.own_fp().into_iter().cloned().collect();
        if !fp.is_empty() {
            r.own_flagged.push((p.clone(), fp));
        }
        if let Some(f) = forge.as_mut()
            && let FileOutcome::Scanned(rep) = f.scan_path(p)
        {
            let h = Hits::from(&rep);
            if !h.forge.is_empty() {
                r.forge_flagged.push((p.clone(), h.forge));
            }
        }
    }
    r.secs = started.elapsed().as_secs_f64();
    r
}

// ------------------------------------------------------------------- the run

fn scan_bytes(scanner: &mut khandaq_av::engine::FileScanner<'_>, path: &str, data: &[u8]) -> Hits {
    Hits::from(&scanner.scan_file_bytes(Path::new(path), data))
}

fn pct(n: usize, d: usize) -> String {
    if d == 0 { "n/a".into() } else { format!("{:.1}%", 100.0 * n as f64 / d as f64) }
}

#[test]
fn detection_and_false_positive_rates() {
    worker::configure(Launch { exe: PathBuf::from(env!("CARGO_BIN_EXE_khandaq-scan-worker")), args: vec![], mode: Mode::Require });
    let engines = engines();
    let full = std::env::var_os("KQ_DETECT_FULL").is_some();
    let budget = if full { Budget { cap: 400, max_bytes: 64 << 20 } } else { Budget { cap: 40, max_bytes: 8 << 20 } };

    // Curated samples.
    let samples = samples::samples();
    let mut own = engines.own.scanner(options());
    let mut forge = engines.forge.as_ref().map(|(_, e)| e.scanner(options()));
    let mut results: Vec<(&Sample, Hits, Option<Hits>)> = Vec::new();
    for s in &samples {
        let h = scan_bytes(&mut own, &s.path, &s.data);
        let f = forge.as_mut().map(|f| scan_bytes(f, &s.path, &s.data));
        results.push((s, h, f));
    }
    let sandbox = worker::status().sandbox.unwrap_or_else(|| "none (worker did not start)".into());

    // Lookalikes.
    let looks = samples::lookalikes();
    let mut look_results: Vec<(&Lookalike, Hits, Option<Hits>)> = Vec::new();
    for l in &looks {
        let h = scan_bytes(&mut own, &l.path, &l.data);
        let f = forge.as_mut().map(|f| scan_bytes(f, &l.path, &l.data));
        look_results.push((l, h, f));
    }
    drop(own);
    drop(forge);

    // Benign corpora, read in place.
    let benign: Vec<BenignResult> = corpora().iter().map(|c| scan_benign(&engines, c, budget)).collect();

    let report = render(&engines, &sandbox, full, budget, &results, &look_results, &benign);
    println!("{report}");
    if let Some(path) = std::env::var_os("KQ_DETECT_REPORT") {
        std::fs::write(&path, &report).expect("write the report");
    }

    // The bar: every curated sample caught by its own rule through the
    // worker, no lookalike and no benign file flagged by an own rule.
    assert!(results.iter().all(|(_, h, _)| h.error.is_none()), "scan errors (is the worker running?): {sandbox}");
    let misses: Vec<String> = results
        .iter()
        .filter(|(s, h, _)| !h.own_rule(s.expect))
        .map(|(s, h, _)| format!("{} (expected {}, got {:?})", s.id, s.expect, h.own))
        .collect();
    assert!(misses.is_empty(), "own rules missed curated samples:\n{}", misses.join("\n"));
    let look_fp: Vec<String> =
        look_results.iter().filter(|(_, h, _)| !h.own.is_empty()).map(|(l, h, _)| format!("{}: {:?}", l.id, h.own)).collect();
    assert!(look_fp.is_empty(), "own rules fired on lookalike admin scripts:\n{}", look_fp.join("\n"));
    let benign_fp: Vec<String> =
        benign.iter().flat_map(|b| b.own_flagged.iter().map(|(p, r)| format!("{}: {}", p.display(), r.join(", ")))).collect();
    assert!(benign_fp.is_empty(), "own rules fired on benign files:\n{}", benign_fp.join("\n"));
    let scanned: usize = benign.iter().map(|b| b.scanned).sum();
    assert!(scanned >= 40, "benign corpus too small: {scanned} files");
}

fn render(
    engines: &Engines,
    sandbox: &str,
    full: bool,
    budget: Budget,
    results: &[(&Sample, Hits, Option<Hits>)],
    looks: &[(&Lookalike, Hits, Option<Hits>)],
    benign: &[BenignResult],
) -> String {
    let mut o = String::new();
    let mut line = |s: String| {
        o.push_str(&s);
        o.push('\n');
    };
    let has_forge = engines.forge.is_some();
    line(format!("# Detection evaluation, {}", khandaq_time::UtcTimestamp::now().strftime("%Y-%m-%d")));
    line(String::new());
    line(format!("- Platform: {} {}", std::env::consts::OS, std::env::consts::ARCH));
    line(format!("- Own rules: {} compiled rules", engines.own.rule_count()));
    match &engines.forge {
        Some((tag, e)) => {
            line(format!("- YARA Forge core pack {tag}, licence-filtered as the agent does: {} rules with the own rules", e.rule_count()))
        }
        None => line("- YARA Forge pack: not measured (set `KQ_FORGE_RULES`)".into()),
    }
    line(format!("- Scan path: `FileScanner` with the scan worker required; worker sandbox: {sandbox}"));
    line(format!(
        "- Benign sample: up to {} files per corpus (a quarter of that for installers), each up to {} MB{}",
        budget.cap,
        budget.max_bytes >> 20,
        if full { "" } else { " (quick run)" }
    ));
    line(String::new());

    line("## Detection rate (curated set)".into());
    line(String::new());
    line("A sample counts as detected when any rule of that engine set flags it. Own rules must also fire the expected rule.".into());
    line(String::new());
    line(if has_forge { "| Category | Samples | Own rules | Own + Forge |" } else { "| Category | Samples | Own rules |" }.into());
    line(if has_forge { "|---|---:|---:|---:|" } else { "|---|---:|---:|" }.into());
    let mut tot = (0, 0, 0);
    for c in Category::ALL {
        let in_c: Vec<_> = results.iter().filter(|(s, _, _)| s.category == c).collect();
        let own = in_c.iter().filter(|(_, h, _)| !h.own.is_empty()).count();
        let both = in_c.iter().filter(|(_, h, f)| h.any() || f.as_ref().is_some_and(Hits::any)).count();
        tot = (tot.0 + in_c.len(), tot.1 + own, tot.2 + both);
        let row = format!("| {} | {} | {}/{} ({}) |", c.label(), in_c.len(), own, in_c.len(), pct(own, in_c.len()));
        line(if has_forge { format!("{row} {}/{} ({}) |", both, in_c.len(), pct(both, in_c.len())) } else { row });
    }
    let row = format!("| **All** | {} | {}/{} ({}) |", tot.0, tot.1, tot.0, pct(tot.1, tot.0));
    line(if has_forge { format!("{row} {}/{} ({}) |", tot.2, tot.0, pct(tot.2, tot.0)) } else { row });
    line(String::new());

    line("## False-positive rate".into());
    line(String::new());
    line(
        if has_forge {
            "| Corpus | Files scanned | Skipped | Seconds | Own rules flagged | Forge rules flagged |"
        } else {
            "| Corpus | Files scanned | Skipped | Seconds | Own rules flagged |"
        }
        .into(),
    );
    line(if has_forge { "|---|---:|---:|---:|---:|---:|" } else { "|---|---:|---:|---:|---:|" }.into());
    let look_own = looks.iter().filter(|(_, h, _)| !h.own.is_empty()).count();
    let look_forge = looks.iter().filter(|(_, _, f)| f.as_ref().is_some_and(|f| !f.forge.is_empty())).count();
    let row = format!("| Lookalike admin scripts (synthetic) | {} | 0 | - | {} ({}) |", looks.len(), look_own, pct(look_own, looks.len()));
    line(if has_forge { format!("{row} {} ({}) |", look_forge, pct(look_forge, looks.len())) } else { row });
    let secs_all: f64 = benign.iter().map(|b| b.secs).sum();
    let (mut sc, mut ow, mut fo) = (0, 0, 0);
    for b in benign {
        sc += b.scanned;
        ow += b.own_flagged.len();
        fo += b.forge_flagged.len();
        let row = format!(
            "| {} | {} | {} | {:.0} | {} ({}) |",
            b.name,
            b.scanned,
            b.skipped,
            b.secs,
            b.own_flagged.len(),
            pct(b.own_flagged.len(), b.scanned)
        );
        line(if has_forge { format!("{row} {} ({}) |", b.forge_flagged.len(), pct(b.forge_flagged.len(), b.scanned)) } else { row });
    }
    let row = format!("| **All real files** | {sc} | | {secs_all:.0} | {ow} ({}) |", pct(ow, sc));
    line(if has_forge { format!("{row} {fo} ({}) |", pct(fo, sc)) } else { row });
    line(String::new());

    let errors: Vec<&String> = benign.iter().flat_map(|b| &b.errors).collect();
    line(format!("Benign scanning took {secs_all:.0} s; {} files ended in a scan error (counted as scanned, not flagged).", errors.len()));
    for e in errors.iter().take(10) {
        line(format!("- {e}"));
    }
    line(String::new());

    let mut fp_rules: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for b in benign {
        for (p, rs) in b.own_flagged.iter().chain(&b.forge_flagged) {
            for r in rs {
                fp_rules.entry(r.clone()).or_default().push(p.display().to_string());
            }
        }
    }
    for (l, h, f) in looks {
        for r in h.own.iter().chain(f.iter().flat_map(|f| &f.forge)) {
            fp_rules.entry(r.clone()).or_default().push(format!("lookalike `{}`", l.id));
        }
    }
    if !fp_rules.is_empty() {
        line("### Rules that fired on benign files".into());
        line(String::new());
        for (r, ps) in &fp_rules {
            let shown: Vec<&str> = ps.iter().take(4).map(String::as_str).collect();
            line(format!("- `{r}`: {} file(s), e.g. {}", ps.len(), shown.join("; ")));
        }
        line(String::new());
    }

    line("## Per sample".into());
    line(String::new());
    line("| Sample | Source | Expected own rule | Own rules | Forge rules |".into());
    line("|---|---|---|---|---|".into());
    for (s, h, f) in results {
        let mark = if h.own_rule(s.expect) { "" } else { " **MISSED**" };
        let forge = f.as_ref().map_or("-".to_string(), |f| if f.forge.is_empty() { "none".into() } else { f.forge.join(", ") });
        line(format!(
            "| `{}` | {} | `{}`{mark} | {} | {} |",
            s.id,
            s.source,
            s.expect,
            if h.own.is_empty() { "none".into() } else { h.own.join(", ") },
            forge
        ));
    }
    line(String::new());
    o
}
