//! Scans: `av.scan.quick`, `av.scan.full`, `av.scan.path`.
//!
//! Planning works out the targets (see [`plan_quick`], [`plan_full`]) and
//! estimates how many files they hold by walking them for a few seconds;
//! nothing is read. Applying walks the planned targets, scans every file on a
//! small worker pool, writes one JSON line per file (path, size, SHA-256,
//! result) to `scans\<started>-<kind>.jsonl`, records detections in
//! `scans\detections.json` (which the `av.scan.detections` check reports as
//! findings with a fix to quarantine) and a summary in `scans\history.json`.
//!
//! A quick scan with `trigger=scheduled` is the scheduled scan: it runs its
//! workers at background priority, its detections count as found by
//! `av.scan.scheduled` (so the automatic response acts on them), and it
//! records the run for the schedule. A quick scan also covers the programs
//! that start automatically (see `persist.rs`).

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use khandaq_core::{
    Action, ActionMeta, ActionOutcome, ActionPlan, Check, CheckContext, CheckError, CheckMeta, Domain, Finding, ItemOutcome, OutcomeStatus,
    PlanItem, Progress, Severity, Targets,
};
use khandaq_time::UtcTimestamp;
use serde::{Deserialize, Serialize};

use crate::config::{self, AvConfig};
use crate::engine::{self, Detection, Engine, FileOutcome, FileReport, ScanOptions};
use crate::locations::{self, Layout};

/// Something a scan covers: a folder (recursively) or a single file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub path: PathBuf,
    /// Why it is in the plan: "Downloads", "running program", ...
    pub label: String,
}

/// Quick scan targets: user and system folders, browser download folders,
/// and running programs. Folders nested inside another target are dropped
/// so nothing is scanned twice.
pub fn plan_quick(layout: &Layout) -> Vec<Target> {
    let mut targets = Vec::new();
    let label = |p: &Path, fallback: &str| {
        p.file_name().map(|n| n.to_string_lossy().into_owned()).filter(|n| !n.is_empty()).unwrap_or_else(|| fallback.to_string())
    };
    for p in &layout.user_folders {
        targets.push(Target { path: p.clone(), label: label(p, "user folder") });
    }
    for p in &layout.system_folders {
        targets.push(Target { path: p.clone(), label: label(p, "system folder") });
    }
    for p in &layout.browser_downloads {
        targets.push(Target { path: p.clone(), label: "browser downloads".into() });
    }
    for p in &layout.process_images {
        targets.push(Target { path: p.clone(), label: "running program".into() });
    }
    prune(targets)
}

/// Full scan targets: every root (fixed drive / `/`).
pub fn plan_full(roots: &[PathBuf]) -> Vec<Target> {
    prune(roots.iter().map(|r| Target { path: r.clone(), label: "drive".into() }).collect())
}

/// Removes duplicates and targets inside another target.
pub fn prune(mut targets: Vec<Target>) -> Vec<Target> {
    targets.sort_by(|a, b| a.path.cmp(&b.path));
    targets.dedup_by(|a, b| same_path(&a.path, &b.path));
    let all: Vec<PathBuf> = targets.iter().map(|t| t.path.clone()).collect();
    targets.retain(|t| !all.iter().any(|other| !same_path(other, &t.path) && is_within(&t.path, other)));
    targets
}

fn norm(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    // Verbatim forms (`\\?\C:\x`, `\\?\UNC\srv\x`) name the same file as the plain one.
    let s = if let Some(rest) = s.strip_prefix("//?/UNC/") {
        format!("//{rest}")
    } else if let Some(rest) = s.strip_prefix("//?/").or_else(|| s.strip_prefix("//./")) {
        rest.to_string()
    } else {
        s
    };
    let s = s.trim_end_matches('/');
    if cfg!(windows) { s.to_lowercase() } else { s.to_string() }
}

pub(crate) fn same_path(a: &Path, b: &Path) -> bool {
    norm(a) == norm(b)
}

/// Whether `path` is `dir` or inside it (case-insensitive on Windows).
pub fn is_within(path: &Path, dir: &Path) -> bool {
    let (p, d) = (norm(path), norm(dir));
    p == d || (p.starts_with(&d) && p[d.len()..].starts_with('/')) || (d.is_empty() && p.starts_with('/'))
}

/// Calls `f` for every regular file under the targets, skipping `excludes`
/// and never following links. Returns the number of folders that could not
/// be read. Stops early when `f` returns false.
pub fn walk(targets: &[Target], excludes: &[PathBuf], mut f: impl FnMut(&Path, u64) -> bool) -> u64 {
    let mut unreadable = 0;
    for t in targets {
        let mut it = walkdir::WalkDir::new(&t.path).follow_links(false).into_iter();
        loop {
            let entry = match it.next() {
                None => break,
                Some(Ok(e)) => e,
                Some(Err(_)) => {
                    unreadable += 1;
                    continue;
                }
            };
            if excludes.iter().any(|x| is_within(entry.path(), x)) {
                if entry.file_type().is_dir() {
                    it.skip_current_dir();
                }
                continue;
            }
            if entry.file_type().is_file() {
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                if !f(entry.path(), size) {
                    return unreadable;
                }
            }
        }
    }
    unreadable
}

/// File count for the plan: exact if the walk finishes within `budget`,
/// otherwise a lower bound (`exact == false`).
pub fn estimate(targets: &[Target], excludes: &[PathBuf], budget: Duration) -> (u64, bool) {
    let deadline = Instant::now() + budget;
    let mut n = 0u64;
    let mut exact = true;
    walk(targets, excludes, |_, _| {
        n += 1;
        if n.is_multiple_of(512) && Instant::now() > deadline {
            exact = false;
            return false;
        }
        true
    });
    (n, exact)
}

/// Totals of a finished (or stopped) scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSummary {
    pub scanned: u64,
    pub skipped: u64,
    pub timed_out: u64,
    pub unreadable_folders: u64,
    pub cancelled: bool,
    pub log: Option<PathBuf>,
    /// Files with at least one detection.
    pub infected: Vec<FileReport>,
    /// Verdicts taken from the cache, and programs skipped as trusted.
    #[serde(default)]
    pub cached: u64,
    #[serde(default)]
    pub trusted: u64,
}

impl ScanSummary {
    /// One finding per detection.
    pub fn findings(&self, check_id: &str) -> Vec<Finding> {
        self.infected.iter().flat_map(|r| r.detections.iter().map(|d| d.finding(check_id, &r.path, &r.sha256))).collect()
    }
}

/// Scans the targets with a few worker threads. `on_file` sees every outcome
/// on the calling thread (progress, logging); `stop` ends the scan early.
pub fn run(
    engine: &Engine,
    opts: ScanOptions,
    targets: &[Target],
    excludes: &[PathBuf],
    stop: &dyn Fn() -> bool,
    on_file: &mut dyn FnMut(&FileOutcome, u64),
) -> ScanSummary {
    let workers = if opts.background { 2 } else { std::thread::available_parallelism().map_or(2, |n| n.get()).clamp(1, 4) };
    let halt = AtomicBool::new(false);
    let mut summary = ScanSummary::default();
    let (path_tx, path_rx) = mpsc::sync_channel::<PathBuf>(256);
    let path_rx = std::sync::Mutex::new(path_rx);
    let (out_tx, out_rx) = mpsc::channel::<FileOutcome>();
    std::thread::scope(|s| {
        let halt = &halt;

        let walker =
            s.spawn(move || walk(targets, excludes, |p, _| !halt.load(Ordering::Relaxed) && path_tx.send(p.to_path_buf()).is_ok()));
        for _ in 0..workers {
            let out_tx = out_tx.clone();
            let path_rx = &path_rx;
            let opts = opts.clone();
            s.spawn(move || {
                if opts.background {
                    crate::schedule::background_thread();
                }
                let mut scanner = engine.scanner(opts);
                loop {
                    let next = path_rx.lock().unwrap_or_else(|e| e.into_inner()).recv();
                    let Ok(path) = next else { break };
                    // After a stop, keep draining so the walker never blocks on a full channel.
                    if !halt.load(Ordering::Relaxed) && out_tx.send(scanner.scan_path(&path)).is_err() {
                        halt.store(true, Ordering::Relaxed);
                    }
                }
            });
        }
        drop(out_tx);

        // Files with a stored detection that this scan finds clean (the rule
        // was tightened, the file replaced by a clean one): their records go.
        let known: std::collections::HashSet<String> = load_detections().iter().map(|r| norm(&r.path)).collect();
        let mut cleared: Vec<PathBuf> = Vec::new();
        let mut done = 0u64;
        for outcome in out_rx {
            done += 1;
            match &outcome {
                FileOutcome::Scanned(r) => {
                    if r.detections.is_empty() && !r.timed_out && r.error.is_none() && !known.is_empty() && known.contains(&norm(&r.path)) {
                        cleared.push(r.path.clone());
                    }
                    summary.scanned += 1;
                    summary.timed_out += u64::from(r.timed_out);
                    summary.cached += u64::from(r.cached);
                    summary.trusted += u64::from(r.trusted);
                    if !r.detections.is_empty() {
                        summary.infected.push(r.clone());
                    }
                }
                FileOutcome::Skipped { .. } => summary.skipped += 1,
            }
            on_file(&outcome, done);
            if !summary.cancelled && stop() {
                summary.cancelled = true;
                halt.store(true, Ordering::Relaxed);
            }
        }
        summary.unreadable_folders = walker.join().unwrap_or(0);
        if let Err(e) = forget_paths(&cleared) {
            tracing::warn!("cannot drop resolved detections: {e}");
        }
    });
    summary
}

/// Drops the stored detections of files that now scan clean.
pub fn forget_paths(paths: &[PathBuf]) -> std::io::Result<()> {
    if paths.is_empty() {
        return Ok(());
    }
    let mut all = load_detections();
    let before = all.len();
    all.retain(|r| !paths.iter().any(|p| same_path(p, &r.path)));
    if all.len() == before { Ok(()) } else { save_detections(&all) }
}

/// What a fresh look at the stored detections found.
#[derive(Debug, Default)]
pub struct Review {
    /// Records to drop.
    pub stale: Vec<DetectionRecord>,
    /// Files whose content changed and which still match, with who first found them.
    pub rescanned: Vec<(FileReport, String)>,
}

/// Judges stored records again. A record goes when its file is gone, when one
/// of our own noisy rules hit our own path, or when the current rules no
/// longer match the file (rules get tighter, and a match stored before that
/// otherwise stays for good on a file no quick scan revisits).
///
/// Only a finished rescan clears anything: a timeout, a read error or a skip
/// leaves the record alone. Only YARA matches can lapse on an unchanged file;
/// a clamd or known-bad-list answer may be missing just because that source
/// is unavailable now. Records already handled are kept as history.
pub fn review_records(
    records: &[DetectionRecord],
    is_gone: &dyn Fn(&Path) -> bool,
    is_noise: &dyn Fn(&Path) -> bool,
    rescan: &mut dyn FnMut(&Path) -> FileOutcome,
) -> Review {
    let mut by_path: BTreeMap<String, Vec<&DetectionRecord>> = BTreeMap::new();
    for r in records.iter().filter(|r| r.handled_by.is_none()) {
        by_path.entry(norm(&r.path)).or_default().push(r);
    }
    let mut review = Review::default();
    for recs in by_path.into_values() {
        let path = recs[0].path.as_path();
        if is_gone(path) {
            review.stale.extend(recs.into_iter().cloned());
            continue;
        }
        let noise = is_noise(path);
        let (dropped, live): (Vec<_>, Vec<_>) =
            recs.into_iter().partition(|r| noise && engine::SELF_NOISY_RULES.contains(&r.detection.info.rule.as_str()));
        review.stale.extend(dropped.into_iter().cloned());
        if live.is_empty() {
            continue;
        }
        let FileOutcome::Scanned(report) = rescan(path) else { continue };
        if report.timed_out || report.error.is_some() {
            continue;
        }
        let changed = !report.sha256.is_empty() && live.iter().any(|r| !r.sha256.eq_ignore_ascii_case(&report.sha256));
        if changed && !report.detections.is_empty() {
            // `record_detections` replaces every older record of this file.
            let found_by = live[0].found_by.clone();
            review.rescanned.push((report, found_by));
        } else if changed {
            review.stale.extend(live.into_iter().cloned());
        } else {
            let lapsed = |r: &&DetectionRecord| {
                r.detection.engine == "yara-x" && !report.detections.iter().any(|d| d.info.rule == r.detection.info.rule)
            };
            review.stale.extend(live.into_iter().filter(lapsed).cloned());
        }
    }
    review
}

/// Runs [`review_records`] on the store and drops what went stale. Returns
/// the records of changed files that still match, for the caller to store.
fn refresh_stored(engine: &Engine, opts: ScanOptions, cfg: &AvConfig) -> Vec<DetectionRecord> {
    let mut scanner = engine.scanner(ScanOptions { use_cache: false, ..opts });
    let review = review_records(&load_detections(), &khandaq_core::resources::file_is_gone, &engine::is_own_noise_path, &mut |p| {
        scanner.scan_path(p)
    });
    if let Err(e) = forget_records(&review.stale) {
        tracing::warn!("cannot drop stale detections: {e}");
    }
    let mut records = Vec::new();
    for (mut report, found_by) in review.rescanned {
        records.extend(confirmed_records(std::slice::from_mut(&mut report), cfg, &found_by));
    }
    records
}

/// Drops exactly these records (same file, rule and hash), so one the file
/// watch stored in the meantime survives.
fn forget_records(stale: &[DetectionRecord]) -> std::io::Result<()> {
    if stale.is_empty() {
        return Ok(());
    }
    let mut all = load_detections();
    let before = all.len();
    all.retain(|r| {
        !stale.iter().any(|s| {
            same_path(&s.path, &r.path) && s.detection.info.rule == r.detection.info.rule && s.sha256.eq_ignore_ascii_case(&r.sha256)
        })
    });
    if all.len() == before { Ok(()) } else { save_detections(&all) }
}

/// One finding per rule and file content: the same file in several places is
/// one problem. The worst record speaks for the group; `paths` lists every
/// copy, and the quarantine fix starts with the one the finding names.
pub fn grouped_findings(check_id: &str, records: Vec<DetectionRecord>) -> Vec<Finding> {
    let mut groups: BTreeMap<(String, String), Vec<DetectionRecord>> = BTreeMap::new();
    for r in records {
        groups.entry((r.detection.info.rule.clone(), r.sha256.to_ascii_lowercase())).or_default().push(r);
    }
    groups
        .into_values()
        .map(|mut g| {
            g.sort_by(|a, b| b.detection.info.severity.cmp(&a.detection.info.severity).then_with(|| a.path.cmp(&b.path)));
            let mut paths: Vec<&Path> = g.iter().map(|r| r.path.as_path()).collect();
            paths.sort();
            paths.dedup_by(|a, b| same_path(a, b));
            let list = paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join("; ");
            let mut f =
                g[0].finding(check_id).evidence("path_count", paths.len()).evidence("paths", crate::clip(&list, crate::MAX_EVIDENCE));
            if paths.len() > 1 {
                f.summary = format!("{} ({} copies)", f.summary, paths.len());
            }
            f
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Detection store, read by the `av.scan.detections` check.

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionRecord {
    pub path: PathBuf,
    pub sha256: String,
    pub detection: Detection,
    /// `av.scan.quick`, `av.scan.scheduled`, `av.realtime.files`, ...
    pub found_by: String,
    pub found_at: UtcTimestamp,
    /// What Defender (and the optional hash lookup) said.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub second_opinion: Vec<String>,
    /// The same notes as string-table keys, so the app shows them in its language.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub second_opinion_keys: Vec<khandaq_core::Message>,
    /// Verified signer of the file, when it is a signed program.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    /// Who quarantined it (`policy:av-response`, a person); set once handled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handled_by: Option<String>,
}

impl DetectionRecord {
    pub fn new(r: &FileReport, d: &Detection, found_by: &str, notes: &[khandaq_core::Message]) -> Self {
        Self {
            path: r.path.clone(),
            sha256: r.sha256.clone(),
            detection: d.clone(),
            found_by: found_by.to_string(),
            found_at: UtcTimestamp::now(),
            second_opinion: notes.iter().map(crate::confirm::english).collect(),
            second_opinion_keys: notes.to_vec(),
            signer: r.signer.clone(),
            handled_by: None,
        }
    }

    pub fn finding(&self, check_id: &str) -> Finding {
        let mut f = self
            .detection
            .finding(check_id, &self.path, &self.sha256)
            .evidence("found_by", &self.found_by)
            .evidence("found_at", self.found_at.to_rfc3339());
        if !self.second_opinion.is_empty() {
            f = f.evidence("second_opinion", self.second_opinion.join("; "));
        }
        if let Some(s) = &self.signer {
            f = f.evidence("signer", s);
        }
        f
    }
}

/// Records that the file `path` with `sha256` was dealt with by `by`.
pub fn mark_handled(path: &Path, sha256: &str, by: &str) {
    let mut all = load_detections();
    let mut changed = false;
    for r in &mut all {
        if same_path(&r.path, path) && r.sha256.eq_ignore_ascii_case(sha256) && r.handled_by.is_none() {
            r.handled_by = Some(by.to_string());
            changed = true;
        }
    }
    if changed && let Err(e) = save_detections(&all) {
        tracing::warn!("cannot update detections: {e}");
    }
}

fn save_detections(all: &[DetectionRecord]) -> std::io::Result<()> {
    fs::create_dir_all(config::scans_dir())?;
    let tmp = store_path().with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(all).map_err(std::io::Error::other)?)?;
    fs::rename(tmp, store_path())
}

/// Detection records kept: the newest this many.
const KEEP_DETECTIONS: usize = 500;

fn store_path() -> PathBuf {
    config::scans_dir().join("detections.json")
}

pub fn load_detections() -> Vec<DetectionRecord> {
    fs::read(store_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// Adds records, replacing every older one for the same files (a rescan is the whole truth about a file).
pub fn record_detections(new: Vec<DetectionRecord>) -> std::io::Result<()> {
    if new.is_empty() {
        return Ok(());
    }
    let mut all = load_detections();
    all.retain(|old| !new.iter().any(|n| same_path(&n.path, &old.path)));
    all.extend(dedupe_records(new));
    all.sort_by_key(|r| std::cmp::Reverse(r.found_at));
    all.truncate(KEEP_DETECTIONS);
    save_detections(&all)
}

/// One record per (normalised path, rule): a file hit by the same rule twice
/// (two archive members, a writer giving the path in another form) is one row.
pub fn dedupe_records(new: Vec<DetectionRecord>) -> Vec<DetectionRecord> {
    let mut seen = std::collections::HashSet::new();
    new.into_iter().filter(|r| seen.insert((norm(&r.path), r.detection.info.rule.clone()))).collect()
}

pub fn records_from(summary: &ScanSummary, found_by: &str) -> Vec<DetectionRecord> {
    summary.infected.iter().flat_map(|r| r.detections.iter().map(move |d| DetectionRecord::new(r, d, found_by, &[]))).collect()
}

/// Second opinions on each infected file, then one record per detection.
pub fn confirmed_records(infected: &mut [FileReport], cfg: &AvConfig, found_by: &str) -> Vec<DetectionRecord> {
    let mut out = Vec::new();
    for r in infected {
        let notes = crate::confirm::apply(r, cfg);
        out.extend(r.detections.iter().map(|d| DetectionRecord::new(r, d, found_by, &notes)));
    }
    out
}

// ---------------------------------------------------------------------------
// Per-scan logs (`scans/<yyyymmdd-hhmmss>-<kind>.jsonl`, every file and its hash).

/// Scan logs kept: the newest this many, and no more than [`SCAN_LOGS_MAX_BYTES`] together.
pub const KEEP_SCAN_LOGS: usize = 20;
pub const SCAN_LOGS_MAX_BYTES: u64 = 512 << 20;

/// A name this module gives a scan log, and nothing else.
fn is_scan_log(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".jsonl") else { return false };
    let (stamp, kind) = stem.split_at(stem.len().min(15));
    stamp.len() == 15
        && stamp.bytes().enumerate().all(|(i, b)| if i == 8 { b == b'-' } else { b.is_ascii_digit() })
        && kind.strip_prefix('-').is_some_and(|k| !k.is_empty() && k.bytes().all(|b| b.is_ascii_lowercase() || b == b'_' || b == b'.'))
}

/// Removes the oldest scan logs beyond `keep` files or `max_bytes` together;
/// the newest is always kept. Only regular files named like a scan log are
/// touched. Returns how many were removed.
pub fn prune_scan_logs(dir: &Path, keep: usize, max_bytes: u64) -> std::io::Result<usize> {
    let mut logs: Vec<(String, u64)> = Vec::new();
    for entry in fs::read_dir(dir)?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        // symlink_metadata: a link is never followed, let alone removed through.
        match fs::symlink_metadata(entry.path()) {
            Ok(m) if m.is_file() && is_scan_log(&name) => logs.push((name, m.len())),
            _ => {}
        }
    }
    // Names start with the time, so newest first is reverse name order.
    logs.sort_by(|a, b| b.0.cmp(&a.0));
    let mut total = 0u64;
    let mut removed = 0;
    for (i, (name, len)) in logs.iter().enumerate() {
        total += len;
        if i > 0 && (i >= keep || total > max_bytes) {
            fs::remove_file(dir.join(name))?;
            removed += 1;
        }
    }
    Ok(removed)
}

// ---------------------------------------------------------------------------
// Scan history, shown on the Protection screen.

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub kind: String,
    /// "manual", "scheduled", "usb".
    pub trigger: String,
    pub started_at: UtcTimestamp,
    pub finished_at: UtcTimestamp,
    pub scanned: u64,
    pub cached: u64,
    pub trusted: u64,
    pub skipped: u64,
    pub timed_out: u64,
    pub infected: u64,
    pub cancelled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<PathBuf>,
}

const KEEP_HISTORY: usize = 100;

fn history_path() -> PathBuf {
    config::scans_dir().join("history.json")
}

pub fn load_history() -> Vec<HistoryEntry> {
    fs::read(history_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// Adds a finished scan, newest first, keeping the last [`KEEP_HISTORY`].
pub fn record_history(e: HistoryEntry) {
    let mut all = load_history();
    all.insert(0, e);
    all.truncate(KEEP_HISTORY);
    let _ = fs::create_dir_all(config::scans_dir());
    if let Ok(b) = serde_json::to_vec_pretty(&all) {
        let tmp = history_path().with_extension("json.tmp");
        if fs::write(&tmp, b).is_ok() {
            let _ = fs::rename(tmp, history_path());
        }
    }
}

pub fn history_entry(kind: &str, trigger: &str, started_at: UtcTimestamp, s: &ScanSummary) -> HistoryEntry {
    HistoryEntry {
        kind: kind.into(),
        trigger: trigger.into(),
        started_at,
        finished_at: UtcTimestamp::now(),
        scanned: s.scanned,
        cached: s.cached,
        trusted: s.trusted,
        skipped: s.skipped,
        timed_out: s.timed_out,
        infected: s.infected.len() as u64,
        cancelled: s.cancelled,
        log: s.log.clone(),
    }
}

/// Detections whose file is still there, unchanged (quarantined, deleted or
/// replaced files drop out).
///
/// The agent asks every minute, so a file is hashed again only when its
/// identity, size or modification time changed. A file edited with its
/// timestamp put back stays listed; quarantine pins and re-checks the hash
/// itself, so that cannot quarantine the wrong content.
pub fn unresolved(records: Vec<DetectionRecord>) -> Vec<DetectionRecord> {
    let mut known = HASHED.lock().unwrap_or_else(|e| e.into_inner());
    let mut open = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for r in records {
        let hash = current_hash(&mut known, &r.path);
        seen.insert(r.path.clone());
        if hash.is_some_and(|h| h == r.sha256) {
            open.push(r);
        }
    }
    known.retain(|p, _| seen.contains(p));
    open
}

type HashedFile = (crate::cache::FileKey, crate::cache::FileState, String);

/// The last hash of each flagged file, with the state it was taken in.
static HASHED: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<PathBuf, HashedFile>>> =
    std::sync::LazyLock::new(Default::default);

fn current_hash(known: &mut std::collections::HashMap<PathBuf, HashedFile>, path: &Path) -> Option<String> {
    let Some((key, state)) = fs::File::open(path).ok().as_ref().and_then(crate::cache::identify) else {
        known.remove(path);
        return None;
    };
    if let Some((k, s, h)) = known.get(path)
        && *k == key
        && *s == state
    {
        return Some(h.clone());
    }
    let hash = engine::sha256_file(path).ok()?;
    known.insert(path.to_path_buf(), (key, state, hash.clone()));
    Some(hash)
}

/// `av.scan.detections`: files a scan or the file watch flagged that are still on disk.
pub struct Detections {
    meta: CheckMeta,
}

impl Detections {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "av.scan.detections",
                title: "Files flagged by Al-Khandaq scans",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                severity: Severity::High,
                description: "Files that matched a malware rule during a scan or in the file watch and are still on disk.",
                requires_admin: false,
                interval: Duration::from_secs(15 * 60),
            },
        }
    }
}

impl Default for Detections {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for Detections {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let open = unresolved(load_detections());
        if open.is_empty() {
            return Ok(vec![self.meta.pass("No flagged files remain on disk").key("sum.av.scan.detections.none", &[])]);
        }
        Ok(grouped_findings(self.meta.id, open))
    }
}

// ---------------------------------------------------------------------------
// Scan actions.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Quick,
    Full,
    Path,
}

pub struct ScanAction {
    kind: Kind,
    meta: ActionMeta,
}

impl ScanAction {
    pub fn quick() -> Self {
        Self::new(
            Kind::Quick,
            ActionMeta {
                id: "av.scan.quick",
                title: "Run a quick scan",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                description: "Scans Downloads, Desktop, Temp, start-up folders, browser download folders and running programs with YARA-X.",
                requires_admin: false,
                reversible: true,
            },
        )
    }

    pub fn full() -> Self {
        Self::new(
            Kind::Full,
            ActionMeta {
                id: "av.scan.full",
                title: "Run a full scan",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                description: "Scans every file on fixed drives, except folders only the operating system can read.",
                requires_admin: true,
                reversible: true,
            },
        )
    }

    pub fn path() -> Self {
        Self::new(
            Kind::Path,
            ActionMeta {
                id: "av.scan.path",
                title: "Scan a folder or file",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                description: "Scans the file or folder given in the `path` argument.",
                requires_admin: false,
                reversible: true,
            },
        )
    }

    fn new(kind: Kind, meta: ActionMeta) -> Self {
        Self { kind, meta }
    }

    fn targets(&self, args: &BTreeMap<String, String>) -> Result<Vec<Target>, CheckError> {
        Ok(match self.kind {
            Kind::Quick => {
                let cfg = AvConfig::load();
                let mut layout = Layout::detect();
                layout.user_folders.extend(cfg.extra_watch_folders.into_iter().filter(|p| p.exists()));
                let mut t = plan_quick(&layout);
                t.extend(crate::persist::targets().into_iter().map(|e| Target { path: e.binary, label: "starts automatically".into() }));
                prune(t)
            }
            Kind::Full => plan_full(&locations::full_scan_roots()),
            Kind::Path => {
                let p =
                    args.get("path").filter(|p| !p.trim().is_empty()).ok_or_else(|| CheckError::Other("missing argument `path`".into()))?;
                let path = PathBuf::from(p.trim());
                if !path.exists() {
                    return Err(CheckError::Other(format!("{} does not exist", path.display())));
                }
                vec![Target { path, label: "chosen".into() }]
            }
        })
    }

    fn excludes(&self) -> Vec<PathBuf> {
        let mut v = match self.kind {
            Kind::Full => locations::full_scan_excludes(),
            _ => Vec::new(),
        };
        v.extend(config::own_dirs());
        v.extend(AvConfig::load().exclusion_set().paths);
        v
    }
}

impl Action for ScanAction {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, _ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let targets = self.targets(args)?;
        let excludes = self.excludes();
        let budget = if self.kind == Kind::Full { Duration::from_secs(8) } else { Duration::from_secs(4) };
        let deadline = Instant::now() + budget;
        let mut total = 0u64;
        let mut all_exact = true;
        let mut items = Vec::new();
        for t in &targets {
            let left = deadline.saturating_duration_since(Instant::now());
            let (n, exact) = if t.path.is_file() { (1, true) } else { estimate(std::slice::from_ref(t), &excludes, left) };
            total += n;
            all_exact &= exact;
            let count = if t.path.is_file() {
                "1 file".to_string()
            } else {
                format!("{}{} file{}", if exact { "" } else { "at least " }, group(n), if n == 1 { "" } else { "s" })
            };
            items.push(PlanItem { name: t.path.display().to_string(), from: Some(t.label.clone()), to: Some(count) });
        }
        let engine = engine::shared()?;
        let mut args = args.clone();
        args.insert("estimated_files".into(), total.to_string());
        let mut warnings = Vec::new();
        if engine.pack().is_none() {
            warnings.push("Only the built-in starter rules are installed. Run \"Update antivirus rules\" for the full rule pack.".into());
        }
        if self.kind == Kind::Full {
            warnings.push("A full scan can take hours and slows the machine while it runs. You can stop it at any time.".into());
        }
        Ok(ActionPlan {
            action_id: self.meta.id.into(),
            args,
            summary: format!(
                "Scan {}{} files in {} location{} against {} rules",
                if all_exact { "" } else { "~" },
                group(total),
                targets.len(),
                if targets.len() == 1 { "" } else { "s" },
                group(engine.rule_count() as u64)
            ),
            items,
            reboot_may_be_required: false,
            warnings,
            planned_at: UtcTimestamp::now(),
        })
    }

    fn apply(
        &self,
        _ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        progress: &dyn Fn(Progress),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        let started_at = UtcTimestamp::now();
        // Only what the plan lists.
        let targets: Vec<Target> =
            plan.items.iter().map(|i| Target { path: PathBuf::from(&i.name), label: i.from.clone().unwrap_or_default() }).collect();
        let estimated: usize = plan.args.get("estimated_files").and_then(|n| n.parse().ok()).unwrap_or(0);
        let engine = engine::shared()?;
        let cfg = AvConfig::load();
        let trigger = plan.args.get("trigger").map(String::as_str).unwrap_or("manual").to_string();
        let scheduled = trigger == "scheduled";
        let found_by = if scheduled { "av.scan.scheduled" } else { self.meta.id };
        if scheduled {
            let mut st = crate::schedule::load_state();
            st.last_started = Some(started_at);
            crate::schedule::save_state(&st);
        }
        let mut opts = ScanOptions::from(&cfg);
        opts.background = scheduled || plan.args.get("background").is_some_and(|v| v == "1");

        fs::create_dir_all(config::scans_dir())?;
        let log_path = config::scans_dir().join(format!(
            "{}-{}.jsonl",
            started_at.strftime("%Y%m%d-%H%M%S"),
            self.meta.id.trim_start_matches("av.scan.")
        ));
        let mut log = BufWriter::new(fs::File::create(&log_path)?);
        let mut last = Instant::now() - Duration::from_secs(1);
        let review_opts = opts.clone();
        let mut summary = run(&engine, opts, &targets, &self.excludes(), cancelled, &mut |outcome, done| {
            if let Ok(line) = serde_json::to_string(outcome) {
                let _ = writeln!(log, "{line}");
            }
            if last.elapsed() >= Duration::from_millis(250) {
                last = Instant::now();
                let current = match outcome {
                    FileOutcome::Scanned(r) => r.path.display().to_string(),
                    FileOutcome::Skipped { path, .. } => path.display().to_string(),
                };
                progress(Progress { current, done: done as usize, total: estimated.max(done as usize) });
            }
        });
        log.flush()?;
        drop(log);
        match prune_scan_logs(&config::scans_dir(), KEEP_SCAN_LOGS, SCAN_LOGS_MAX_BYTES) {
            Ok(0) => {}
            Ok(n) => tracing::info!(removed = n, "old scan logs removed"),
            Err(e) => tracing::warn!("cannot prune old scan logs: {e}"),
        }
        summary.log = Some(log_path.clone());
        crate::cache::persist();
        let mut records = confirmed_records(&mut summary.infected, &cfg, found_by);
        if !summary.cancelled {
            records.extend(refresh_stored(&engine, review_opts, &cfg));
        }
        let auto = records.iter().any(|r| crate::respond::AUTO_SOURCES.contains(&r.found_by.as_str()));
        record_detections(records)?;
        if auto {
            crate::respond::wake_response();
        }
        record_history(history_entry(self.meta.id.trim_start_matches("av.scan."), &trigger, started_at, &summary));
        if scheduled {
            let mut st = crate::schedule::load_state();
            st.last_finished = Some(UtcTimestamp::now());
            crate::schedule::save_state(&st);
        }

        let mut items: Vec<ItemOutcome> = summary
            .infected
            .iter()
            .flat_map(|r| {
                r.detections.iter().map(move |d| ItemOutcome {
                    name: r.path.display().to_string(),
                    succeeded: true,
                    detail: Some(format!(
                        "matched {}{} ({}, {:?}) · rule by {}, {} ({}) · sha256 {}",
                        d.info.rule,
                        d.member.as_ref().map(|m| format!(" in {m}")).unwrap_or_default(),
                        d.info.confidence.as_str(),
                        d.info.severity,
                        d.info.author,
                        d.info.source,
                        d.info.license,
                        r.sha256
                    )),
                })
            })
            .collect();
        items.push(ItemOutcome {
            name: format!(
                "Scanned {} files ({} unchanged since the last scan, {} trusted programs), {} matched, {} skipped, {} timed out, {} unreadable folders",
                group(summary.scanned),
                group(summary.cached),
                group(summary.trusted),
                summary.infected.len(),
                group(summary.skipped),
                summary.timed_out,
                summary.unreadable_folders
            ),
            succeeded: true,
            detail: Some(format!("log: {}", log_path.display())),
        });
        Ok(ActionOutcome {
            action_id: self.meta.id.into(),
            status: if summary.cancelled { OutcomeStatus::Cancelled } else { OutcomeStatus::Succeeded },
            started_at,
            finished_at: UtcTimestamp::now(),
            items,
            reboot_required: false,
            approved_by: approved_by.into(),
        })
    }
}

/// 41000 -> "41,000".
pub fn group(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn old_scan_logs_are_rotated_by_count_and_size() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, len: usize| fs::write(dir.path().join(name), vec![b'x'; len]).unwrap();
        for day in 1..=5 {
            write(&format!("2026120{day}-120000-quick.jsonl"), 10);
        }
        write("notes.jsonl", 10);
        write("history.json", 10);
        write("20261201-1200-quick.jsonl", 10);
        assert!(super::is_scan_log("20261216-083015-full.jsonl") && super::is_scan_log("20261216-083015-custom.files.jsonl"));
        assert!(!super::is_scan_log("20261216-083015-.jsonl") && !super::is_scan_log("../20261216-083015-full.jsonl"));

        // By count: the newest three stay.
        assert_eq!(super::prune_scan_logs(dir.path(), 3, u64::MAX).unwrap(), 2);
        let mut left: Vec<String> = fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        left.sort();
        assert_eq!(
            left,
            [
                "20261201-1200-quick.jsonl",
                "20261203-120000-quick.jsonl",
                "20261204-120000-quick.jsonl",
                "20261205-120000-quick.jsonl",
                "history.json",
                "notes.jsonl"
            ],
            "other files are never touched"
        );
        // By size: 25 bytes allows two of the 10-byte logs.
        assert_eq!(super::prune_scan_logs(dir.path(), 10, 25).unwrap(), 1);
        assert!(!dir.path().join("20261203-120000-quick.jsonl").exists());
        // The newest is kept even when it alone is over the limit.
        write("20261206-120000-full.jsonl", 100);
        super::prune_scan_logs(dir.path(), 10, 25).unwrap();
        assert!(dir.path().join("20261206-120000-full.jsonl").exists() && !dir.path().join("20261205-120000-quick.jsonl").exists());
    }

    #[test]
    fn a_flagged_file_is_hashed_again_only_when_it_changes() {
        let dir = std::env::temp_dir().join(format!("kq-hash-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("flagged.bin");
        fs::write(&file, b"first").unwrap();
        let mut known = std::collections::HashMap::new();
        let real = current_hash(&mut known, &file).unwrap();
        assert_eq!(real, engine::sha256_file(&file).unwrap());
        // Marks the remembered hash: seeing it back proves the file was not read.
        known.get_mut(&file).unwrap().2 = "remembered".into();
        assert_eq!(current_hash(&mut known, &file).unwrap(), "remembered");
        fs::write(&file, b"second, longer").unwrap();
        assert_eq!(current_hash(&mut known, &file).unwrap(), engine::sha256_file(&file).unwrap());
        fs::remove_file(&file).unwrap();
        assert_eq!(current_hash(&mut known, &file), None);
        assert!(known.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    use super::*;

    fn t(p: &str) -> PathBuf {
        PathBuf::from(p)
    }

    fn rec(path: &str, rule: &str) -> DetectionRecord {
        let r = crate::engine::FileReport::clean(Path::new(path), 1, "a".repeat(64));
        let d = crate::engine::heuristic(rule, "d", crate::rules::Confidence::Pua, khandaq_core::Severity::Low);
        DetectionRecord::new(&r, &d, "av.scan.quick", &[])
    }

    #[cfg(windows)]
    #[test]
    fn verbatim_and_plain_paths_are_the_same_file() {
        assert!(same_path(Path::new(r"\\?\C:\Temp\X.json"), Path::new(r"c:\temp\x.json")));
        assert!(same_path(Path::new(r"\\?\UNC\srv\share\x"), Path::new(r"\\srv\share\x")));
    }

    fn yara(path: &str, rule: &str, sha: &str) -> DetectionRecord {
        let mut r = rec(path, rule);
        r.detection.engine = "yara-x".into();
        r.sha256 = sha.into();
        r
    }

    fn scanned(path: &Path, sha: &str, rules: &[&str]) -> FileOutcome {
        let mut r = FileReport::clean(path, 1, sha.to_string());
        r.detections = rules.iter().map(|rule| crate::engine::heuristic(rule, "d", crate::rules::Confidence::Pua, Severity::Low)).collect();
        FileOutcome::Scanned(r)
    }

    /// (stale paths, number of rescanned files, number of rescans run), with nothing gone or noisy unless said.
    fn review_with(
        records: &[DetectionRecord],
        gone: bool,
        noise: bool,
        outcome: &dyn Fn(&Path) -> FileOutcome,
    ) -> (Vec<String>, usize, usize) {
        let mut rescans = 0;
        let r = review_records(records, &|_| gone, &|_| noise, &mut |p| {
            rescans += 1;
            outcome(p)
        });
        (r.stale.iter().map(|s| format!("{}:{}", s.path.display(), s.detection.info.rule)).collect(), r.rescanned.len(), rescans)
    }

    #[test]
    fn deleted_file_is_dropped_without_a_rescan() {
        let v = [yara("/x/a.json", "R1", "aa")];
        let (stale, _, rescans) = review_with(&v, true, false, &|p| scanned(p, "aa", &["R1"]));
        assert_eq!((stale.len(), rescans), (1, 0));
    }

    #[test]
    fn a_handled_record_stays_as_history() {
        let mut r = yara("/x/a.json", "R1", "aa");
        r.handled_by = Some("policy:av-response".into());
        assert_eq!(review_with(&[r], true, false, &|p| scanned(p, "aa", &[])), (vec![], 0, 0));
    }

    /// The path decides only for our own noisy rules; any other rule still gets rescanned.
    #[test]
    fn own_path_drops_only_self_noisy_rules() {
        let v = [yara("/x/a.json", "KQ_Coin_Miner_Config", "aa"), yara("/x/a.json", "Real_Trojan", "aa")];
        let (stale, _, rescans) = review_with(&v, false, true, &|p| scanned(p, "aa", &["Real_Trojan"]));
        assert_eq!((stale, rescans), (vec!["/x/a.json:KQ_Coin_Miner_Config".to_string()], 1));
    }

    #[test]
    fn changed_hash_is_rescanned_not_carried_over() {
        let v = [yara("/x/a.json", "R1", "aa")];
        let (stale, rescanned, _) = review_with(&v, false, false, &|p| scanned(p, "bb", &["R2"]));
        assert_eq!((stale.len(), rescanned), (0, 1), "new verdict replaces the record");
        let (stale, rescanned, _) = review_with(&v, false, false, &|p| scanned(p, "bb", &[]));
        assert_eq!((stale.len(), rescanned), (1, 0), "now clean");
    }

    /// The 7-8 Nov records: same file, same hash, a rule that has been tightened since.
    #[test]
    fn an_old_match_the_current_rules_no_longer_make_goes() {
        let v = [yara("/src/own_rules.rs", "KQ_Coin_Miner_Config", "aa")];
        assert_eq!(review_with(&v, false, false, &|p| scanned(p, "aa", &[])).0.len(), 1);
        assert_eq!(review_with(&v, false, false, &|p| scanned(p, "aa", &["KQ_Coin_Miner_Config"])), (vec![], 0, 1), "still matches: kept");
    }

    #[test]
    fn only_a_finished_yara_rescan_can_clear_a_record() {
        let v = [yara("/x/a.json", "R1", "aa")];
        let skipped = |p: &Path| FileOutcome::Skipped { path: p.to_path_buf(), reason: "locked".into() };
        assert!(review_with(&v, false, false, &skipped).0.is_empty());
        let timed_out = |p: &Path| {
            let FileOutcome::Scanned(mut r) = scanned(p, "aa", &[]) else { unreachable!() };
            r.timed_out = true;
            FileOutcome::Scanned(r)
        };
        assert!(review_with(&v, false, false, &timed_out).0.is_empty());
        let mut clamd = yara("/x/a.json", "Win.Trojan", "aa");
        clamd.detection.engine = "clamd".into();
        assert!(review_with(&[clamd], false, false, &|p| scanned(p, "aa", &[])).0.is_empty(), "clamd may just be down");
    }

    #[test]
    fn same_rule_and_hash_in_several_places_is_one_problem() {
        let mut worst = yara("/b/copy.json", "R1", "AA");
        worst.detection.info.severity = Severity::High;
        let v = vec![yara("/a/copy.json", "R1", "aa"), worst, yara("/a/copy.json", "R2", "aa"), yara("/c/other.json", "R1", "bb")];
        let f = grouped_findings("av.scan.detections", v);
        assert_eq!(f.len(), 3);
        let group = f.iter().find(|x| x.evidence["path_count"] == "2").unwrap();
        assert_eq!(group.evidence["paths"], "/a/copy.json; /b/copy.json");
        assert_eq!(group.evidence["path"], "/b/copy.json", "the worst copy leads");
        assert_eq!(group.severity, Severity::High);
        assert!(group.summary.ends_with("(2 copies)"), "{}", group.summary);
    }

    /// One row per (path, rule), whichever writer and path form.
    #[test]
    fn dedupe_keeps_one_row_per_path_and_rule() {
        let v = vec![rec("/x/a.json", "R1"), rec("/x/a.json/", "R1"), rec("/x/a.json", "R2"), rec("/x/b.json", "R1")];
        let out = dedupe_records(v);
        assert_eq!(
            out.iter().map(|r| (r.path.display().to_string(), r.detection.info.rule.clone())).collect::<Vec<_>>(),
            [
                ("/x/a.json".to_string(), "R1".to_string()),
                ("/x/a.json".to_string(), "R2".to_string()),
                ("/x/b.json".to_string(), "R1".to_string())
            ]
        );
    }

    #[test]
    fn quick_plan_dedups_and_drops_nested() {
        let layout = Layout {
            user_folders: vec![t("/home/a/Downloads"), t("/home/a/Desktop")],
            system_folders: vec![t("/tmp"), t("/tmp")],
            browser_downloads: vec![t("/home/a/Downloads/firefox"), t("/data/incoming")],
            process_images: vec![t("/usr/bin/bash"), t("/tmp/x/payload")],
        };
        let plan: Vec<String> = plan_quick(&layout).iter().map(|t| norm(&t.path)).collect();
        let want: Vec<String> = ["/data/incoming", "/home/a/Desktop", "/home/a/Downloads", "/tmp", "/usr/bin/bash"]
            .iter()
            .map(|p| norm(Path::new(p)))
            .collect();
        assert_eq!(plan, want);
        let labels: Vec<String> = plan_quick(&layout).into_iter().map(|t| t.label).collect();
        assert!(labels.contains(&"running program".to_string()));
        assert!(labels.contains(&"browser downloads".to_string()));
    }

    #[test]
    fn within_is_component_wise() {
        assert!(is_within(Path::new("/home/a/Downloads/x"), Path::new("/home/a/Downloads")));
        assert!(!is_within(Path::new("/home/a/Downloads2"), Path::new("/home/a/Downloads")));
        assert!(is_within(Path::new("/anything"), Path::new("/")));
        if cfg!(windows) {
            assert!(is_within(Path::new(r"C:\Users\A\Downloads\x.exe"), Path::new(r"c:\users\a\downloads")));
        }
    }

    #[test]
    fn full_plan_and_walk_respect_excludes() {
        let dir = tempfile::tempdir().unwrap();
        for f in ["a.txt", "sub/b.txt", "skip/c.txt"] {
            let p = dir.path().join(f);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, b"x").unwrap();
        }
        let targets = plan_full(&[dir.path().to_path_buf(), dir.path().join("sub")]);
        assert_eq!(targets.len(), 1, "nested root pruned");
        let mut seen = Vec::new();
        walk(&targets, &[dir.path().join("skip")], |p, _| {
            seen.push(p.file_name().unwrap().to_string_lossy().into_owned());
            true
        });
        seen.sort();
        assert_eq!(seen, ["a.txt", "b.txt"]);
        assert_eq!(estimate(&targets, &[], Duration::from_secs(5)), (3, true));
    }

    /// Writes the EICAR test file to disk, which makes Microsoft Defender (or
    /// any other antivirus) raise a "Threat blocked" alert. Opt-in only:
    /// `cargo test -p khandaq-av -- --ignored`. The in-memory engine tests
    /// cover detection on every run without touching the disk.
    #[test]
    #[ignore = "writes the EICAR test file to disk and triggers the installed antivirus"]
    fn scan_run_finds_eicar_in_temp_folder() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("readme.txt"), b"hello").unwrap();
        let eicar_path = dir.path().join("eicar.com");
        fs::write(&eicar_path, crate::engine::tests::eicar()).unwrap();
        let engine = crate::engine::tests::starter();
        let targets = vec![Target { path: dir.path().to_path_buf(), label: "test".into() }];
        let mut outcomes = 0;
        let summary = run(&engine, ScanOptions::default(), &targets, &[], &|| false, &mut |_, _| outcomes += 1);
        let _ = fs::remove_file(&eicar_path);
        assert_eq!(outcomes, 2);
        // Another AV on the machine may remove or lock the test file first.
        if summary.skipped == 0 {
            assert_eq!(summary.scanned, 2);
            assert_eq!(summary.infected.len(), 1);
            let f = summary.findings("av.scan.path");
            assert_eq!(f[0].severity, Severity::Critical);
            assert_eq!(f[0].evidence["rule"], "KQ_EICAR_Test_File");
        }
    }

    #[test]
    fn history_entry_counts() {
        let s = ScanSummary { scanned: 10, cached: 4, trusted: 2, skipped: 1, cancelled: true, ..Default::default() };
        let e = history_entry("quick", "scheduled", UtcTimestamp::now(), &s);
        assert_eq!((e.scanned, e.cached, e.trusted, e.skipped, e.infected), (10, 4, 2, 1, 0));
        assert!(e.cancelled && e.trigger == "scheduled");
    }

    #[test]
    fn grouping() {
        assert_eq!(group(0), "0");
        assert_eq!(group(999), "999");
        assert_eq!(group(41000), "41,000");
        assert_eq!(group(1234567), "1,234,567");
    }
}
