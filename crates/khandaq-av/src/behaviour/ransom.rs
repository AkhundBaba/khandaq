//! Ransomware heuristics: per-process file activity over a sliding window.
//!
//! Signals, per process:
//! - **encrypted rewrites**: files it wrote or renamed whose content now
//!   looks encrypted (high byte entropy and no known file-format header),
//!   sampled by [`looks_encrypted`];
//! - **mass extension change**: many renames to the same new, unfamiliar
//!   extension (`report.docx` -> `report.docx.locked`);
//! - **breadth**: how many distinct files it changed;
//! - **canaries**: any change to a canary file is decisive on its own.
//!
//! The tracker is pure (time is passed in) and holds bounded state, so it is
//! unit-tested with synthetic event streams. Deciding what to do about a
//! verdict (learning mode, allowlists, response) is the monitor's job.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// What happened to a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileOp {
    Write,
    Create,
    Rename { from: PathBuf },
    Delete,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Thresholds {
    pub window: Duration,
    /// Encrypted-looking rewrites needed (with `min_files` breadth).
    pub encrypted: u32,
    pub min_files: usize,
    /// Renames to one new extension needed (with at least 2 encrypted samples).
    pub same_ext_renames: u32,
    /// Most samples taken per process per window.
    pub max_samples: u32,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self { window: Duration::from_secs(60), encrypted: 6, min_files: 8, same_ext_renames: 10, max_samples: 40 }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    Canary {
        path: PathBuf,
        op: String,
    },
    Encryption {
        files: usize,
        encrypted: u32,
        renames: u32,
        new_extension: Option<String>,
        examples: Vec<PathBuf>,
        simulated: bool,
        /// Many files that were there before got new names.
        mass_renames: bool,
    },
}

impl Verdict {
    /// Only the look of the contents speaks for encryption: no canary was
    /// touched and no files were renamed in bulk.
    pub fn is_weak(&self) -> bool {
        matches!(self, Self::Encryption { new_extension: None, mass_renames: false, .. })
    }

    pub fn summary(&self) -> String {
        match self {
            Self::Canary { path, op } => format!("changed a ransomware canary file ({op} {})", path.display()),
            Self::Encryption { files, encrypted, renames, new_extension, .. } => {
                let mut s = format!("rewrote {files} files in a minute, {encrypted} of them now look encrypted");
                if let Some(ext) = new_extension {
                    s.push_str(&format!(", {renames} renamed to .{ext}"));
                }
                s
            }
        }
    }
}

impl Verdict {
    /// [`Verdict::summary`] as a string-table key with its arguments.
    pub fn summary_key(&self) -> khandaq_core::Message {
        let args = |pairs: &[(&str, String)]| pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
        match self {
            Self::Canary { path, op } => khandaq_core::Message {
                key: "bh.sum.canary".into(),
                args: args(&[("op", op.clone()), ("path", path.display().to_string())]),
            },
            Self::Encryption { files, encrypted, renames, new_extension, .. } => {
                let mut a = vec![("n", files.to_string()), ("encrypted", encrypted.to_string())];
                let key = match new_extension {
                    Some(ext) => {
                        a.push(("renamed", renames.to_string()));
                        a.push(("ext", ext.clone()));
                        "bh.sum.encryption_renamed"
                    }
                    None => "bh.sum.encryption",
                };
                khandaq_core::Message { key: key.into(), args: args(&a) }
            }
        }
    }
}

#[derive(Debug, Default)]
struct Activity {
    /// (time, path) of every change in the window.
    changes: VecDeque<(Instant, PathBuf)>,
    encrypted: VecDeque<(Instant, PathBuf)>,
    /// (time, new extension) of renames that changed the extension.
    ext_renames: VecDeque<(Instant, String)>,
    /// Renames of files that were there before, whatever the new extension.
    renames: VecDeque<Instant>,
    samples: VecDeque<Instant>,
    /// Files this process created new (or renamed from a new file): an
    /// encrypted-looking new file only counts when it replaces an original.
    created: HashSet<PathBuf>,
    /// Files it deleted or renamed away (possible originals).
    removed: HashSet<PathBuf>,
    simulated: bool,
    reported: bool,
    /// Reported on [`Verdict::is_weak`] evidence only: stronger evidence is still reported.
    weak_reported: bool,
}

const MAX_CHANGES: usize = 4096;
const MAX_PROCS: usize = 4096;

/// Per-process file activity.
#[derive(Debug, Default)]
pub struct Tracker {
    pub t: Thresholds,
    procs: HashMap<u32, Activity>,
    canaries: HashSet<PathBuf>,
}

fn key(p: &Path) -> PathBuf {
    if cfg!(windows) { PathBuf::from(p.to_string_lossy().to_lowercase()) } else { p.to_path_buf() }
}

fn ext_of(p: &Path) -> Option<String> {
    p.extension().map(|e| e.to_string_lossy().to_lowercase()).filter(|e| !e.is_empty() && e.len() <= 16)
}

/// Folders of developer tools and caches that write compressed data all
/// day (git objects, package caches, the web cache of Chromium browsers and
/// Electron apps): never counted.
const QUIET_DIRS: &[&str] =
    &[".git", ".svn", ".hg", "node_modules", "__pycache__", ".cargo", ".rustup", ".npm", ".gradle", ".m2", ".nuget", "cache_data"];

/// Compiler and linker output: rewritten in bulk by every build. Archives
/// (zip, gz, jar...) are left out: encrypting a user's backups in place must still count.
const BUILD_OUTPUT_EXT: &[&str] = &["rlib", "rmeta", "o", "obj", "pdb", "a", "lib", "ilk"];

fn in_quiet_dir(p: &Path) -> bool {
    let parts: Vec<String> = p.components().map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase()).collect();
    parts.iter().any(|s| QUIET_DIRS.contains(&s.as_str()))
        // Cargo's build folder: target/debug, target/release, target/<triple>/...
        || parts.windows(2).any(|w| w[0] == "target" && (w[1] == "debug" || w[1] == "release" || w[1].matches('-').count() >= 2))
}

/// A build output written in place. A rename *to* such a name is still
/// counted: `report.docx` -> `report.docx.zip` is how some ransomware hides.
fn is_build_output(op: &FileOp, p: &Path) -> bool {
    !matches!(op, FileOp::Rename { .. }) && ext_of(p).is_some_and(|e| BUILD_OUTPUT_EXT.contains(&e.as_str()))
}

/// The letters of an extension that is a generation stamp (`4_13442582344573047`),
/// one with a run of at least eight digits; `None` for any other.
fn generation(p: &Path) -> Option<String> {
    let ext = p.extension()?.to_string_lossy();
    let stamped = ext.split(|c: char| !c.is_ascii_digit()).any(|run| run.len() >= 8);
    stamped.then(|| ext.chars().filter(|c| !c.is_ascii_digit()).collect())
}

/// Whether `new` (created by the process) replaces a file it removed:
/// `a.docx` deleted and `a.docx.locked` written, or `a.docx` -> `a.enc`.
/// A newer generation of a stamped file (Chrome's Safe Browsing lists:
/// `UrlMalware.store.4_<time>` written, the older `<time>` deleted) is not
/// one: the *removed* file must carry the stamp too, and a program that
/// encrypts someone's files cannot choose the names those had.
fn replaces(new: &Path, removed: &HashSet<PathBuf>) -> bool {
    let k = key(new);
    if removed.contains(&k.with_extension("")) {
        return true;
    }
    let (Some(dir), Some(stem)) = (k.parent(), k.file_stem()) else { return false };
    let stamp = generation(&k);
    removed.iter().any(|r| r.parent() == Some(dir) && r.file_stem() == Some(stem) && (stamp.is_none() || generation(r) != stamp))
}

/// Extensions programs commonly rename files to on their own (downloads in
/// progress, atomic saves, backups): not a sign of ransomware.
const ORDINARY_RENAME_EXT: &[&str] = &[
    "tmp",
    "temp",
    "part",
    "partial",
    "crdownload",
    "download",
    "bak",
    "old",
    "orig",
    "swp",
    "lock",
    "log",
    "txt",
    "json",
    "dat",
    "db",
    "etl",
];

impl Tracker {
    pub fn new(t: Thresholds) -> Self {
        Self { t, ..Self::default() }
    }

    pub fn set_canaries(&mut self, paths: impl IntoIterator<Item = PathBuf>) {
        self.canaries = paths.into_iter().map(|p| key(&p)).collect();
    }

    pub fn is_canary(&self, p: &Path) -> bool {
        !self.canaries.is_empty() && self.canaries.contains(&key(p))
    }

    fn prune(a: &mut Activity, now: Instant, window: Duration) {
        let old = |t: &Instant| now.saturating_duration_since(*t) > window;
        while a.changes.front().is_some_and(|(t, _)| old(t)) {
            a.changes.pop_front();
        }
        while a.encrypted.front().is_some_and(|(t, _)| old(t)) {
            a.encrypted.pop_front();
        }
        while a.ext_renames.front().is_some_and(|(t, _)| old(t)) {
            a.ext_renames.pop_front();
        }
        while a.renames.front().is_some_and(old) {
            a.renames.pop_front();
        }
        while a.samples.front().is_some_and(old) {
            a.samples.pop_front();
        }
        if a.changes.is_empty() {
            a.created.clear();
            a.removed.clear();
        }
    }

    /// Records a change. Returns `Some` once a process crosses a threshold
    /// (then not again until [`Tracker::forget`]), and whether the file
    /// should be sampled (`want_sample`).
    pub fn on_file(&mut self, pid: u32, op: FileOp, path: &Path, now: Instant) -> (Option<Verdict>, bool) {
        // A file moved in from elsewhere still counts: a quiet folder is no place to hide documents.
        let moved_in = matches!(&op, FileOp::Rename { from } if !in_quiet_dir(from));
        if (in_quiet_dir(path) && !moved_in || is_build_output(&op, path)) && !self.is_canary(path) {
            return (None, false);
        }
        if self.is_canary(path) || matches!(&op, FileOp::Rename { from } if self.is_canary(from)) {
            let canary = match &op {
                FileOp::Rename { from } if self.is_canary(from) => from.clone(),
                _ => path.to_path_buf(),
            };
            let opname = match op {
                FileOp::Write | FileOp::Create => "wrote",
                FileOp::Rename { .. } => "renamed",
                FileOp::Delete => "deleted",
            };
            let a = self.procs.entry(pid).or_default();
            if a.reported {
                return (None, false);
            }
            a.reported = true;
            return (Some(Verdict::Canary { path: canary, op: opname.into() }), false);
        }
        if self.procs.len() >= MAX_PROCS && !self.procs.contains_key(&pid) {
            let window = self.t.window;
            self.procs.retain(|_, a| a.changes.back().is_some_and(|(t, _)| now.saturating_duration_since(*t) <= window));
            if self.procs.len() >= MAX_PROCS {
                return (None, false);
            }
        }
        let t = self.t;
        let a = self.procs.entry(pid).or_default();
        Self::prune(a, now, t.window);
        if a.changes.len() < MAX_CHANGES {
            a.changes.push_back((now, key(path)));
        }
        const MAX_SET: usize = 8192;
        let was_there = matches!(&op, FileOp::Rename { from } if !a.created.contains(&key(from)));
        match &op {
            FileOp::Create if a.created.len() < MAX_SET => {
                a.created.insert(key(path));
            }
            FileOp::Delete if a.removed.len() < MAX_SET => {
                a.removed.insert(key(path));
            }
            FileOp::Rename { from } => {
                if a.created.remove(&key(from)) && a.created.len() < MAX_SET {
                    a.created.insert(key(path));
                } else if a.removed.len() < MAX_SET {
                    a.removed.insert(key(from));
                }
            }
            _ => {}
        }
        if let FileOp::Rename { from } = &op {
            let (old, new) = (ext_of(from), ext_of(path));
            if was_there && !new.as_deref().is_some_and(|e| ORDINARY_RENAME_EXT.contains(&e)) && a.renames.len() < MAX_CHANGES {
                a.renames.push_back(now);
            }
            if let Some(new) = new
                && old.as_deref() != Some(new.as_str())
                && !ORDINARY_RENAME_EXT.contains(&new.as_str())
                && a.ext_renames.len() < MAX_CHANGES
            {
                a.ext_renames.push_back((now, new));
            }
        }
        let distinct = a.changes.iter().map(|(_, p)| p).collect::<HashSet<_>>().len();
        // Sample once a process is busy enough to matter, within budget.
        let busy = distinct >= 3 || !a.ext_renames.is_empty();
        let want = !a.reported && busy && !matches!(op, FileOp::Delete) && (a.samples.len() as u32) < t.max_samples;
        if want {
            a.samples.push_back(now);
        }
        (self.evaluate(pid, now), want)
    }

    /// Feeds back a sample's result for a file `pid` changed.
    pub fn on_sample(&mut self, pid: u32, path: &Path, encrypted: bool, simulated: bool, now: Instant) -> Option<Verdict> {
        let a = self.procs.get_mut(&pid)?;
        a.simulated |= simulated;
        // A brand-new file that replaces nothing (a download, an archive,
        // a build output) is not an encrypted document.
        let fresh = a.created.contains(&key(path)) && !replaces(path, &a.removed);
        if encrypted && !fresh && !a.encrypted.iter().any(|(_, p)| p == &key(path)) {
            a.encrypted.push_back((now, key(path)));
        }
        self.evaluate(pid, now)
    }

    fn evaluate(&mut self, pid: u32, now: Instant) -> Option<Verdict> {
        let t = self.t;
        let a = self.procs.get_mut(&pid)?;
        if a.reported {
            return None;
        }
        Self::prune(a, now, t.window);
        let distinct = a.changes.iter().map(|(_, p)| p).collect::<HashSet<_>>().len();
        let encrypted = a.encrypted.len() as u32;
        let mut by_ext: HashMap<&str, u32> = HashMap::new();
        for (_, e) in &a.ext_renames {
            *by_ext.entry(e.as_str()).or_default() += 1;
        }
        let top = by_ext.iter().max_by_key(|(_, n)| **n).map(|(e, n)| (e.to_string(), *n));
        let mass_ext = top.as_ref().is_some_and(|(_, n)| *n >= t.same_ext_renames) && encrypted >= 2;
        let mass_encrypt = encrypted >= t.encrypted && distinct >= t.min_files;
        if !(mass_ext || mass_encrypt) {
            return None;
        }
        let renames = top.as_ref().map_or(0, |(_, n)| *n);
        let v = Verdict::Encryption {
            files: distinct,
            encrypted,
            renames,
            new_extension: top.filter(|(_, n)| *n >= 3).map(|(e, _)| e),
            examples: a.encrypted.iter().rev().take(5).map(|(_, p)| p.clone()).collect(),
            simulated: a.simulated,
            mass_renames: a.renames.len() as u32 >= t.same_ext_renames,
        };
        if v.is_weak() {
            if std::mem::replace(&mut a.weak_reported, true) {
                return None;
            }
        } else {
            a.reported = true;
        }
        Some(v)
    }

    /// Drops what is known about `pid` (it exited, or was handled).
    pub fn forget(&mut self, pid: u32) {
        self.procs.remove(&pid);
    }

    pub fn tracked(&self) -> usize {
        self.procs.len()
    }
}

/// Shannon entropy of `data`, in bits per byte (0..=8).
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for b in data {
        counts[*b as usize] += 1;
    }
    let n = data.len() as f64;
    counts.iter().filter(|c| **c > 0).map(|c| f64::from(*c) / n).map(|p| -p * p.log2()).sum()
}

/// Headers of formats that are compressed or encrypted by design: high
/// entropy in them is normal.
const KNOWN_MAGIC: &[&[u8]] = &[
    b"PK\x03\x04", // zip, docx, xlsx, jar, apk
    b"7z\xBC\xAF\x27\x1C",
    b"Rar!",
    b"\x1F\x8B", // gzip
    b"\xFD7zXZ",
    b"BZh",
    b"\x28\xB5\x2F\xFD", // zstd
    b"\xFF\xD8\xFF",     // jpeg
    b"\x89PNG",
    b"GIF8",
    b"RIFF", // webp, wav, avi
    b"%PDF",
    b"ID3",
    b"\xFF\xFB",
    b"OggS",
    b"fLaC",
    b"MSCF",             // cab
    b"\xD0\xCF\x11\xE0", // OLE (doc, xls, msi)
    b"MZ",
    b"\x7FELF",
    b"SQLite format 3",
    b"\x00\x00\x00\x18ftyp",
    b"\x00\x00\x00\x1Cftyp",
    b"\x00\x00\x00\x20ftyp",
    b"wOFF",
    b"wOF2",
    b"\x1A\x45\xDF\xA3", // mkv/webm
    b"-----BEGIN",
    b"KDBX",
    b"\x03\xD9\xA2\x9A", // KeePass
    b"\x78\x01",         // zlib (git loose objects)
    b"\x78\x5E",
    b"\x78\x9C",
    b"\x78\xDA",
    b"PACK",             // git pack
    b"\x04\x22\x4D\x18", // lz4 frame
    b"\x1F\x9D",
    b"ITSF",
];

/// Marker the simulator writes at the start of every "encrypted" file.
pub const SIMULATION_MARKER: &[u8] = b"KHANDAQ-SIMULATION-ENCRYPTED\n";

/// Whether `head` (the first bytes of a file, ideally 64 KB) looks like
/// encrypted data: high entropy and no known format header. Returns
/// (encrypted, simulated).
pub fn looks_encrypted(head: &[u8]) -> (bool, bool) {
    if let Some(rest) = head.strip_prefix(SIMULATION_MARKER) {
        return (rest.len() >= 256 && entropy(rest) >= 7.2, true);
    }
    if head.len() < 256 {
        return (false, false);
    }
    // ftyp is at offset 4 with a variable box size.
    if KNOWN_MAGIC.iter().any(|m| head.starts_with(m)) || head.get(4..8) == Some(b"ftyp") {
        return (false, false);
    }
    (entropy(head) >= 7.2, false)
}

/// Reads up to 64 KB of `path` and checks it.
pub fn sample_file(path: &Path) -> std::io::Result<(bool, bool)> {
    use std::io::Read;
    // path-ok: a file a watched process just wrote, sampled like the scanner reads it (by path below link-free watch folders).
    let mut f = std::fs::File::open(path)?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut n = 0;
    while n < buf.len() {
        match f.read(&mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    buf.truncate(n);
    Ok(looks_encrypted(&buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_key_carries_the_same_numbers() {
        let v = Verdict::Encryption {
            files: 14,
            encrypted: 9,
            renames: 12,
            new_extension: Some("locked".into()),
            examples: vec![],
            simulated: false,
            mass_renames: true,
        };
        assert_eq!(v.summary(), "rewrote 14 files in a minute, 9 of them now look encrypted, 12 renamed to .locked");
        let m = v.summary_key();
        assert_eq!(m.key, "bh.sum.encryption_renamed");
        let arg = |k: &str| m.args.get(k).map(String::as_str);
        assert_eq!((arg("n"), arg("encrypted"), arg("renamed"), arg("ext")), (Some("14"), Some("9"), Some("12"), Some("locked")));
        let plain = Verdict::Encryption {
            files: 8,
            encrypted: 6,
            renames: 0,
            new_extension: None,
            examples: vec![],
            simulated: false,
            mass_renames: false,
        };
        assert_eq!(plain.summary_key().key, "bh.sum.encryption");
    }

    fn noise(n: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    #[test]
    fn entropy_and_encryption_test() {
        assert!(entropy(&[0u8; 1000]) < 0.01);
        assert!(entropy(&noise(65536, 7)) > 7.9);
        assert_eq!(looks_encrypted(&noise(4096, 3)), (true, false));
        let mut zip = b"PK\x03\x04".to_vec();
        zip.extend(noise(4096, 3));
        assert_eq!(looks_encrypted(&zip), (false, false), "a zip is compressed by design");
        assert_eq!(looks_encrypted(b"hello world, plain text ".repeat(100).as_slice()), (false, false));
        let mut sim = SIMULATION_MARKER.to_vec();
        sim.extend(noise(4096, 9));
        assert_eq!(looks_encrypted(&sim), (true, true));
        assert_eq!(looks_encrypted(&noise(100, 1)), (false, false), "too short to judge");
    }

    fn p(i: usize, ext: &str) -> PathBuf {
        PathBuf::from(format!("/home/a/Documents/file{i}.{ext}"))
    }

    #[test]
    fn mass_encryption_with_rename_is_caught_once() {
        let mut t = Tracker::new(Thresholds::default());
        let t0 = Instant::now();
        let mut verdict = None;
        for i in 0..20 {
            let now = t0 + Duration::from_millis(i as u64 * 50);
            let (v, sample) = t.on_file(42, FileOp::Write, &p(i, "docx"), now);
            assert!(v.is_none());
            let (v, _) = t.on_file(42, FileOp::Rename { from: p(i, "docx") }, &p(i, "docx.locked"), now);
            verdict = verdict.or(v);
            if sample || i > 2 {
                verdict = verdict.or(t.on_sample(42, &p(i, "docx.locked"), true, false, now));
            }
            if verdict.is_some() {
                break;
            }
        }
        let Some(Verdict::Encryption { encrypted, new_extension, .. }) = verdict else { panic!("not caught: {verdict:?}") };
        assert!(encrypted >= 2);
        assert_eq!(new_extension.as_deref(), Some("locked"));
        // Reported once.
        assert!(t.on_sample(42, &p(99, "x"), true, false, t0 + Duration::from_secs(2)).is_none());
    }

    #[test]
    fn busy_but_benign_processes_are_not_flagged() {
        let mut t = Tracker::new(Thresholds::default());
        let t0 = Instant::now();
        // A build tool writing hundreds of files, none encrypted-looking.
        for i in 0..500 {
            let now = t0 + Duration::from_millis(i as u64 * 10);
            let (v, sample) = t.on_file(7, FileOp::Write, &p(i, "o"), now);
            assert!(v.is_none());
            if sample {
                assert!(t.on_sample(7, &p(i, "o"), false, false, now).is_none());
            }
        }
        // Downloads renamed from .part: an ordinary extension change.
        for i in 0..50 {
            let (v, _) = t.on_file(8, FileOp::Rename { from: p(i, "part") }, &p(i, "zip"), t0);
            assert!(v.is_none());
        }
        // A few encrypted files spread over longer than the window.
        for i in 0..20 {
            let now = t0 + Duration::from_secs(i as u64 * 30);
            t.on_file(9, FileOp::Write, &p(i, "bin"), now);
            assert!(t.on_sample(9, &p(i, "bin"), true, false, now).is_none(), "slow writer at {i}");
        }
    }

    #[test]
    fn new_compressed_files_and_dev_folders_are_not_ransomware() {
        let mut t = Tracker::new(Thresholds::default());
        let t0 = Instant::now();
        // A downloader / archiver creating many new high-entropy files.
        for i in 0..40 {
            let f = p(i, "bin");
            t.on_file(3, FileOp::Create, &f, t0);
            t.on_file(3, FileOp::Write, &f, t0);
            assert!(t.on_sample(3, &f, true, false, t0).is_none(), "new file {i}");
        }
        // git: objects written to a temp name, then renamed into place.
        for i in 0..40 {
            let tmp = PathBuf::from(format!("/home/a/src/.git/objects/tmp_obj_{i}"));
            let (v, s) = t.on_file(4, FileOp::Create, &tmp, t0);
            assert!(v.is_none() && !s, "inside .git: ignored");
        }
        // Ransomware that writes encrypted copies and deletes the originals is still caught.
        let mut verdict = None;
        for i in 0..20 {
            let orig = p(i, "docx");
            let enc = PathBuf::from(format!("{}.enc", orig.display()));
            t.on_file(5, FileOp::Create, &enc, t0);
            t.on_file(5, FileOp::Write, &enc, t0);
            t.on_file(5, FileOp::Delete, &orig, t0);
            verdict = verdict.or(t.on_sample(5, &enc, true, false, t0));
        }
        assert!(matches!(verdict, Some(Verdict::Encryption { .. })), "{verdict:?}");
    }

    /// A browser updating its Safe Browsing lists: each list gets a new
    /// high-entropy file named after the time, and the old one is deleted.
    #[test]
    fn newer_generations_of_stamped_files_are_not_ransomware() {
        let dir = "/home/a/browser/Safe Browsing";
        let list = |i: usize, end: &str| PathBuf::from(format!("{dir}/List{i}.store{end}"));
        let mut t = Tracker::new(Thresholds::default());
        let t0 = Instant::now();
        // The same running browser updates again and again, both stamp styles.
        for n in 0..100 {
            let (i, round) = (n % 20, n / 20);
            let stamp = |r: usize| list(i, &format!("{}1344258234{r:03}{i:04}", [".4_", "."][i % 2]));
            let (new, old) = (stamp(round + 1), stamp(round));
            let ops = [
                (FileOp::Create, list(i, "_new")),
                (FileOp::Create, new.clone()),
                (FileOp::Write, new.clone()),
                (FileOp::Rename { from: list(i, "_new") }, list(i, "")),
                (FileOp::Delete, old),
            ];
            for (op, path) in ops {
                assert_eq!(t.on_file(20, op, &path, t0).0, None, "list {i}");
            }
            assert_eq!(t.on_sample(20, &new, true, false, t0), None, "list {i}");
            assert_eq!(t.on_sample(20, &list(i, ""), true, false, t0), None, "list {i}");
        }
        // No way round it: documents replaced by stamped names, and stamped files encrypted in
        // place or given another ending, still count.
        type Case = (&'static str, fn(usize) -> (PathBuf, PathBuf));
        let cases: [Case; 3] = [
            ("documents", |i| (p(i, "docx"), p(i, &format!("4_1344258234457{i:04}")))),
            ("appended stamp", |i| (p(i, "docx"), p(i, &format!("docx.4_1344258234457{i:04}")))),
            ("stamped originals", |i| (p(i, "20261201"), p(i, "locked"))),
        ];
        for (pid, (what, files)) in (30..).zip(cases) {
            let mut verdict = None;
            for i in 0..20 {
                let (old, new) = files(i);
                t.on_file(pid, FileOp::Create, &new, t0);
                t.on_file(pid, FileOp::Delete, &old, t0);
                verdict = verdict.or(t.on_sample(pid, &new, true, false, t0));
            }
            assert!(matches!(verdict, Some(Verdict::Encryption { .. })), "{what}: {verdict:?}");
        }
        let mut verdict = None;
        for i in 0..20 {
            let f = p(i, "4_13442582344573047");
            verdict = verdict.or(t.on_file(40, FileOp::Write, &f, t0).0);
            verdict = verdict.or(t.on_sample(40, &f, true, false, t0));
        }
        assert!(matches!(verdict, Some(Verdict::Encryption { .. })), "in place: {verdict:?}");
    }

    #[test]
    fn a_web_cache_is_quiet_but_hides_no_documents() {
        let mut t = Tracker::new(Thresholds::default());
        let t0 = Instant::now();
        let cached = |i: usize| PathBuf::from(format!("/home/a/app/Cache/Cache_Data/56d23884ffe64c{i:02}_0"));
        for i in 0..40 {
            assert_eq!(t.on_file(50, FileOp::Write, &cached(i), t0), (None, false));
        }
        let mut verdict = None;
        for i in 0..20 {
            verdict = verdict.or(t.on_file(51, FileOp::Rename { from: p(i, "docx") }, &cached(i), t0).0);
            verdict = verdict.or(t.on_sample(51, &cached(i), true, false, t0));
        }
        assert!(matches!(verdict, Some(Verdict::Encryption { .. })), "{verdict:?}");
    }

    #[test]
    fn build_output_is_not_ransomware() {
        let mut t = Tracker::new(Thresholds::default());
        let t0 = Instant::now();
        let outputs = [
            "/home/a/src/app/target/debug/deps/libfoo-1a2b.rlib",
            "/home/a/src/app/target/debug/deps/libfoo-1a2b.rmeta",
            "/home/a/src/app/target/release/build/x/out/y.o",
            "/home/a/src/app/target/x86_64-pc-windows-msvc/release/incremental/q/dep-graph.bin",
            "/home/a/src/app/target/debug/deps/app.pdb",
            "/home/a/src/c/build/main.obj",
            "/home/a/src/web/node_modules/.cache/x.bin",
        ];
        // rustc overwriting existing outputs (Write, not Create) many times.
        for round in 0..10 {
            for f in outputs {
                let now = t0 + Duration::from_millis(round * 100);
                let (v, sample) = t.on_file(11, FileOp::Write, Path::new(f), now);
                assert!(v.is_none() && !sample, "{f} counted");
            }
        }
        assert!(!is_build_output(&FileOp::Rename { from: p(1, "docx") }, Path::new("/home/a/Documents/file1.docx.zip")));
        // The same names outside a build folder still count: documents encrypted in place.
        let mut verdict = None;
        for i in 0..20 {
            let f = PathBuf::from(format!("/home/a/Documents/target/report{i}.docx"));
            verdict = verdict.or(t.on_file(12, FileOp::Write, &f, t0).0);
            verdict = verdict.or(t.on_sample(12, &f, true, false, t0));
        }
        assert!(matches!(verdict, Some(Verdict::Encryption { .. })), "{verdict:?}");
        // Archives outside a build folder still count: backups encrypted in place.
        let mut verdict = None;
        for i in 0..20 {
            let f = PathBuf::from(format!("/home/a/Backups/photos{i}.zip"));
            verdict = verdict.or(t.on_file(13, FileOp::Write, &f, t0).0);
            verdict = verdict.or(t.on_sample(13, &f, true, false, t0));
        }
        assert!(matches!(verdict, Some(Verdict::Encryption { .. })), "{verdict:?}");
    }

    #[test]
    fn bulk_renames_are_clear_evidence_whatever_the_extension() {
        for (renamed, weak) in [(0, true), (12, false)] {
            let mut t = Tracker::new(Thresholds::default());
            let now = Instant::now();
            let mut seen = Vec::new();
            for i in 0..12 {
                let (doc, new) = (p(i, "docx"), p(i, &format!("docx.q{i}x")));
                let last = if i < renamed { new } else { doc.clone() };
                let op = if i < renamed { FileOp::Rename { from: doc } } else { FileOp::Write };
                seen.extend(t.on_file(9, op, &last, now).0);
                seen.extend(t.on_sample(9, &last, true, false, now));
            }
            assert_eq!(seen.last().map(Verdict::is_weak), Some(weak), "{seen:?}");
        }
    }

    #[test]
    fn canary_is_decisive() {
        let mut t = Tracker::new(Thresholds::default());
        let c = PathBuf::from("/home/a/Documents/~$khandaq-canary.docx");
        t.set_canaries([c.clone()]);
        let (v, _) = t.on_file(5, FileOp::Rename { from: c.clone() }, Path::new("/home/a/Documents/x.enc"), Instant::now());
        assert_eq!(v, Some(Verdict::Canary { path: c, op: "renamed".into() }));
    }

    #[test]
    fn state_is_bounded() {
        let mut t = Tracker::new(Thresholds::default());
        let t0 = Instant::now();
        for pid in 0..(MAX_PROCS as u32 + 100) {
            t.on_file(pid, FileOp::Write, &p(1, "a"), t0);
        }
        assert!(t.tracked() <= MAX_PROCS);
    }
}
