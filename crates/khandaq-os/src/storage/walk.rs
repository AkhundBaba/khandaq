//! Measuring folders for the storage reports (`os.storage.dev`,
//! `os.storage.dumps`, and `khandaq-ai`'s `os.storage.ai`): sizes that count
//! a hard-linked file once, "reclaimable" bytes that really come back when a
//! folder goes, the newest change inside, and limits so one huge folder
//! cannot stall a scan (a deadline, an entry cap, a depth cap). Links and
//! junctions are never followed and no file is opened for its contents.
//!
//! Scans already run at low priority (the agent lowers its scan threads on
//! Linux and the whole process during a scan on Windows), and
//! [`Walker::measure_cached`] keeps big, slow-changing folders' sizes for
//! days, so each scan measures folders it has not seen yet and the daily scan
//! stays cheap.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime};

/// How far one check may go.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub deadline: Instant,
    /// Directory entries looked at over the whole check.
    pub max_entries: usize,
    /// Folder levels below each measured folder.
    pub max_depth: usize,
}

impl Limits {
    /// A storage check's share of the runner's 30-second limit.
    pub fn for_check() -> Self {
        Limits { deadline: Instant::now() + Duration::from_secs(20), max_entries: 1_000_000, max_depth: 32 }
    }
}

/// What one measured folder takes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Usage {
    /// Bytes on disk, each file once even when several of its hard links are inside.
    pub bytes: u64,
    /// Bytes that come back if the folder goes: files with no hard link outside it.
    pub reclaimable: u64,
    /// The newest change seen inside (the folder itself included).
    pub newest: Option<SystemTime>,
    /// `false`: stopped at a limit, so the numbers are a lower bound and `newest` may be wrong.
    pub complete: bool,
}

/// One file as the walk sees it.
#[derive(Debug, Clone, Copy)]
pub struct FileFacts {
    /// Volume and file number when known (Unix always; Windows for folders measured with `links`).
    pub id: Option<(u64, u64)>,
    /// Hard links to the file (1 when unknown).
    pub links: u64,
    pub size: u64,
    pub modified: Option<SystemTime>,
}

/// Adds up files under one or more folders: [`Tally::begin`] per folder,
/// [`Tally::add`] per file, [`Tally::finish`] for its [`Usage`]. A file
/// counted under an earlier folder adds no bytes again (a pnpm store and the
/// `node_modules` folders linked to it count once). Pure, so it is tested
/// with fixed files.
#[derive(Debug, Default)]
pub struct Tally {
    /// Files with more than one link already counted in this check.
    seen: HashSet<(u64, u64)>,
    /// Links of each multi-link file met in the current folder, and its size and link count.
    here: HashMap<(u64, u64), (u64, u64, u64)>,
    current: Usage,
}

impl Tally {
    pub fn begin(&mut self, newest: Option<SystemTime>) {
        self.here.clear();
        self.current = Usage { newest, complete: true, ..Usage::default() };
    }

    pub fn add(&mut self, f: FileFacts) {
        self.current.newest = self.current.newest.max(f.modified);
        match f.id.filter(|_| f.links > 1) {
            None => {
                self.current.bytes += f.size;
                self.current.reclaimable += f.size;
            }
            Some(id) => {
                if self.seen.insert(id) {
                    self.current.bytes += f.size;
                }
                self.here.entry(id).or_insert((0, f.size, f.links)).0 += 1;
            }
        }
    }

    pub fn finish(&mut self, complete: bool) -> Usage {
        // A multi-link file comes back only when every one of its links is in this folder.
        let inside: u64 = self.here.values().filter(|(met, _, links)| met >= links).map(|(_, size, _)| size).sum();
        let mut u = std::mem::take(&mut self.current);
        u.reclaimable += inside;
        u.complete = complete;
        u
    }
}

/// Walks folders under shared [`Limits`]; one per check run.
pub struct Walker {
    pub limits: Limits,
    entries: usize,
    tally: Tally,
}

impl Walker {
    pub fn new(limits: Limits) -> Self {
        Walker { limits, entries: 0, tally: Tally::default() }
    }

    /// Out of time or entries: callers report what they have.
    pub fn exhausted(&self) -> bool {
        self.entries >= self.limits.max_entries || Instant::now() >= self.limits.deadline
    }

    /// Measures `dir` (`None`: missing, a link, or not a folder). `links`
    /// asks Windows for each file's link count and number, which costs an
    /// open per file: only for folders that hold hard links (pnpm, uv).
    pub fn measure(&mut self, dir: &Path, links: bool) -> Option<Usage> {
        self.measure_with(dir, links, &[])
    }

    /// [`Walker::measure`], but changes inside folders named in `quiet`
    /// (build output such as `target`) and the folder's own entry do not
    /// count for [`Usage::newest`]: what is left are the files a person or
    /// agent edits. Their bytes still count.
    pub fn measure_with(&mut self, dir: &Path, links: bool, quiet: &[&str]) -> Option<Usage> {
        let (root, modified) = open_root(dir)?;
        self.tally.begin(if quiet.is_empty() { modified } else { None });
        // Each pending folder keeps its parent's handle and is opened only when
        // popped, so the handles held at once are the folders on the current
        // path with children still waiting, not every folder seen.
        let root = std::rc::Rc::new(root);
        let mut stack = vec![(dir.to_path_buf(), 0usize, false, root, None::<std::ffi::OsString>)];
        let mut complete = true;
        'walk: while let Some((d, depth, hushed, parent, name)) = stack.pop() {
            let held = match name {
                None => parent,
                Some(n) => {
                    let opened = open_child(&parent, &d, &n);
                    drop(parent);
                    match opened {
                        Some(h) => std::rc::Rc::new(h),
                        None => continue,
                    }
                }
            };
            for e in read(&held, &d) {
                self.entries += 1;
                if self.exhausted() {
                    complete = false;
                    break 'walk;
                }
                let hush = hushed || (depth == 0 && quiet.iter().any(|q| e.name.eq_ignore_ascii_case(q)));
                let when = |t: Option<SystemTime>| if hush { None } else { t };
                if e.dir {
                    self.tally.add(FileFacts { id: None, links: 1, size: 0, modified: when(e.modified) });
                    if depth < self.limits.max_depth {
                        stack.push((d.join(&e.name), depth + 1, hush, held.clone(), Some(e.name.clone())));
                    } else {
                        complete = false;
                    }
                } else {
                    let f = facts(&held, &d, &e, links);
                    self.tally.add(FileFacts { modified: when(f.modified), ..f });
                }
            }
        }
        Some(self.tally.finish(complete))
    }

    /// [`Walker::measure`] (no hard links) through a cache of complete
    /// results younger than `ttl`. A cached folder costs nothing, so a scan
    /// that runs out of time leaves the rest for the next one. `None` also
    /// when out of time.
    pub fn measure_cached(&mut self, dir: &Path, ttl: Duration) -> Option<(Usage, bool)> {
        static SIZES: LazyLock<Mutex<HashMap<PathBuf, (Instant, Usage)>>> = LazyLock::new(Mutex::default);
        let sizes = || SIZES.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, u)) = sizes().get(dir)
            && at.elapsed() < ttl
        {
            return Some((u.clone(), false));
        }
        if self.exhausted() {
            return None;
        }
        let u = self.measure(dir, false)?;
        if u.complete {
            let mut map = sizes();
            map.retain(|_, (at, _)| at.elapsed() < ttl);
            map.insert(dir.to_path_buf(), (Instant::now(), u.clone()));
        }
        Some((u, true))
    }

    /// Entries of one folder (no links), counted against the limits. A
    /// `dir` that is itself a link or junction (on Windows: or has one
    /// anywhere on its path) is not listed.
    pub fn list(&mut self, dir: &Path) -> Vec<(PathBuf, Entry)> {
        let Some((held, _)) = open_root(dir) else { return Vec::new() };
        let mut out = Vec::new();
        for e in read(&held, dir) {
            self.entries += 1;
            if self.exhausted() {
                break;
            }
            out.push((dir.join(&e.name), e));
        }
        out
    }
}

/// One folder entry the walk may use: never a link or junction.
#[derive(Debug, Clone)]
pub struct Entry {
    pub name: std::ffi::OsString,
    dir: bool,
    size: u64,
    modified: Option<SystemTime>,
    /// Unix: device, inode and link count.
    #[cfg_attr(not(unix), allow(dead_code))]
    unix: Option<((u64, u64), u64, u64)>,
}

impl Entry {
    pub fn is_dir(&self) -> bool {
        self.dir
    }

    pub fn is_file(&self) -> bool {
        !self.dir
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn modified(&self) -> Option<SystemTime> {
        self.modified
    }
}

// Windows: folders are opened from the drive root down, each name relative to
// the handle of the folder above it (`safe::windows::open_dir_beneath`), and
// listed and entered through handles, so a junction or link anywhere on the
// path, or swapped in while walking, is never followed (one to a share would
// make the SYSTEM agent connect out). Unix lists by path, links skipped by
// `DirEntry::file_type`; see `safe::userfile` for why links higher up stay.

#[cfg(windows)]
type Held = std::fs::File;
#[cfg(not(windows))]
type Held = ();

/// The folder `dir` opened for walking, and its last change; `None` for a missing folder or a link.
#[cfg(windows)]
fn open_root(dir: &Path) -> Option<(Held, Option<SystemTime>)> {
    let f = khandaq_core::safe::windows::open_dir_beneath(dir).ok()?;
    let modified = f.metadata().ok().and_then(|m| m.modified().ok());
    Some((f, modified))
}

#[cfg(not(windows))]
fn open_root(dir: &Path) -> Option<(Held, Option<SystemTime>)> {
    let m = std::fs::symlink_metadata(dir).ok().filter(|m| m.is_dir())?;
    Some(((), m.modified().ok()))
}

#[cfg(windows)]
fn open_child(parent: &Held, _path: &Path, name: &std::ffi::OsStr) -> Option<Held> {
    khandaq_core::safe::windows::open_dir_read_in(parent, name).ok()
}

#[cfg(not(windows))]
fn open_child(_parent: &Held, _path: &Path, _name: &std::ffi::OsStr) -> Option<Held> {
    Some(())
}

/// The entries of an open folder, links left out.
#[cfg(windows)]
fn read(held: &Held, _path: &Path) -> Vec<Entry> {
    let Ok(list) = khandaq_core::safe::windows::list_entries(held) else { return Vec::new() };
    list.into_iter()
        .filter(|e| !e.is_link())
        .map(|e| Entry { dir: e.is_dir(), size: e.size, modified: e.modified, unix: None, name: e.name })
        .collect()
}

#[cfg(not(windows))]
fn read(_held: &Held, path: &Path) -> Vec<Entry> {
    let Ok(rd) = std::fs::read_dir(path) else { return Vec::new() };
    rd.flatten()
        .filter(|e| e.file_type().is_ok_and(|t| !t.is_symlink()))
        .filter_map(|e| {
            let m = e.metadata().ok()?;
            #[cfg(unix)]
            let unix = {
                use std::os::unix::fs::MetadataExt;
                Some(((m.dev(), m.ino()), m.nlink(), m.blocks() * 512))
            };
            #[cfg(not(unix))]
            let unix = None;
            Some(Entry { name: e.file_name(), dir: m.is_dir(), size: m.len(), modified: m.modified().ok(), unix })
        })
        .collect()
}

/// Bytes a file really takes: allocated blocks on Unix (sparse disk images
/// are smaller than their length), the length on Windows.
#[cfg(unix)]
fn facts(_held: &Held, _dir: &Path, e: &Entry, _links: bool) -> FileFacts {
    let (id, links, size) = e.unix.map_or((None, 1, e.size), |(id, n, blocks)| (Some(id), n, blocks));
    FileFacts { id, links, size, modified: e.modified }
}

#[cfg(windows)]
fn facts(held: &Held, _dir: &Path, e: &Entry, links: bool) -> FileFacts {
    let (id, n) = if links { file_id(held, &e.name).map_or((None, 1), |(id, n)| (Some(id), n)) } else { (None, 1) };
    FileFacts { id, links: n, size: e.size, modified: e.modified }
}

#[cfg(not(any(unix, windows)))]
fn facts(_held: &Held, _dir: &Path, e: &Entry, _links: bool) -> FileFacts {
    FileFacts { id: None, links: 1, size: e.size, modified: e.modified }
}

/// Volume serial and file index, and the link count, from a handle opened
/// relative to the folder's handle on the name itself (never a link's target).
#[cfg(windows)]
fn file_id(dir: &Held, name: &std::ffi::OsStr) -> Option<((u64, u64), u64)> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, FILE_READ_ATTRIBUTES, GetFileInformationByHandle};
    let f = khandaq_core::safe::windows::open_in(dir, name, FILE_READ_ATTRIBUTES.0).ok()?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `f` is an open handle for the duration of the call and `info` is a valid out-pointer.
    unsafe { GetFileInformationByHandle(HANDLE(f.as_raw_handle()), &mut info) }.ok()?;
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Some(((u64::from(info.dwVolumeSerialNumber), index), u64::from(info.nNumberOfLinks)))
}

// Paths under a user's control are probed without following links:
// `Path::exists`, `is_file` and `is_dir` follow them, and a link to a network
// share would make the SYSTEM agent connect out with the machine account.
// On Windows the probe opens each name relative to the folder above it, so a
// link partway along the path is not followed either.

/// What is at `p`: `None` when nothing (or a link partway on Windows), else
/// (is a link, is a folder). The last name is never followed.
#[cfg(windows)]
fn probe(p: &Path) -> Option<(bool, bool)> {
    use khandaq_core::safe::windows as w;
    let f = w::open_beneath(p, windows::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES.0, None).ok()?;
    let (kind, dir) = w::kind(&f).ok()?;
    Some((matches!(kind, w::Reparse::Link | w::Reparse::Unknown), dir))
}

#[cfg(not(windows))]
fn probe(p: &Path) -> Option<(bool, bool)> {
    std::fs::symlink_metadata(p).ok().map(|m| (m.file_type().is_symlink(), m.is_dir()))
}

/// Something is at `p`, a link included (never followed).
pub fn present(p: &Path) -> bool {
    probe(p).is_some()
}

/// A real file at `p`, not a link.
pub fn is_file(p: &Path) -> bool {
    probe(p).is_some_and(|(link, dir)| !link && !dir)
}

/// A real folder at `p`, not a link or junction.
pub fn is_dir(p: &Path) -> bool {
    probe(p).is_some_and(|(link, dir)| !link && dir)
}

/// Every name in the folder `dir`, links included (listed, never followed);
/// `None` when it cannot be listed (on Windows: also a link anywhere on its path).
#[cfg(windows)]
pub fn names(dir: &Path) -> Option<Vec<std::ffi::OsString>> {
    use khandaq_core::safe::windows as w;
    w::open_dir_beneath(dir).and_then(|d| w::list_dir(&d)).ok()
}

#[cfg(not(windows))]
pub fn names(dir: &Path) -> Option<Vec<std::ffi::OsString>> {
    std::fs::read_dir(dir).ok().map(|rd| rd.flatten().map(|e| e.file_name()).collect())
}

/// Whether a folder may be walked for one of `owners`: a real folder owned
/// by one of them (`safe::userfile::dir_checked`; on Windows also no link
/// anywhere on the path), so one user's settings cannot make the agent list
/// another user's folders.
pub fn owned_by(dir: &Path, owners: &[khandaq_core::safe::userfile::Owner]) -> bool {
    owners.iter().any(|o| khandaq_core::safe::userfile::dir_checked(dir, o))
}

/// Whole days from `then` to `now` (0 when `then` is later or unknown).
pub fn days_since(then: Option<SystemTime>, now: SystemTime) -> u64 {
    then.and_then(|t| now.duration_since(t).ok()).map_or(0, |d| d.as_secs() / 86_400)
}

/// Whether a file name matches a pattern with at most one `*` (`*.dmp`, `core*`), ignoring case.
pub fn name_matches(pattern: &str, name: &str) -> bool {
    let (p, n) = (pattern.to_lowercase(), name.to_lowercase());
    match p.split_once('*') {
        Some((pre, post)) => n.len() >= pre.len() + post.len() && n.starts_with(pre) && n.ends_with(post),
        None => p == n,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(id: Option<(u64, u64)>, links: u64, size: u64) -> FileFacts {
        FileFacts { id, links, size, modified: None }
    }

    #[test]
    fn hard_links_count_once_and_come_back_only_when_all_are_inside() {
        let mut t = Tally::default();
        // A pnpm store: two files, each also linked from one node_modules.
        t.begin(None);
        t.add(file(Some((1, 10)), 2, 100));
        t.add(file(Some((1, 11)), 2, 50));
        t.add(file(None, 1, 7));
        let store = t.finish(true);
        assert_eq!((store.bytes, store.reclaimable), (157, 7));
        // The node_modules: its links add no bytes again, and removing it frees nothing they hold.
        t.begin(None);
        t.add(file(Some((1, 10)), 2, 100));
        t.add(file(Some((1, 11)), 2, 50));
        let nm = t.finish(true);
        assert_eq!((nm.bytes, nm.reclaimable), (0, 0));
        // A file whose every link is inside one folder comes back.
        t.begin(None);
        t.add(file(Some((1, 20)), 2, 30));
        t.add(file(Some((1, 20)), 2, 30));
        let u = t.finish(false);
        assert_eq!((u.bytes, u.reclaimable, u.complete), (30, 30, false));
    }

    #[test]
    fn newest_change_and_days() {
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        let mut t = Tally::default();
        t.begin(Some(base));
        t.add(FileFacts { modified: Some(base + Duration::from_secs(86_400 * 3)), ..file(None, 1, 1) });
        let u = t.finish(true);
        assert_eq!(days_since(u.newest, base + Duration::from_secs(86_400 * 10)), 7);
        assert_eq!(days_since(None, base), 0);
        assert_eq!(days_since(Some(base + Duration::from_secs(5)), base), 0);
    }

    #[test]
    fn probes_never_follow_links() {
        let dir = std::env::temp_dir().join(format!("khandaq-probe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let link = dir.join(".env");
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(dir.join("missing"), &link).is_ok();
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_file(dir.join("missing"), &link).is_ok();
        // Creating links needs Developer Mode or admin on Windows; skip the link part without it.
        if made {
            assert!(!link.exists(), "a dangling link looks absent to exists()");
            assert!(present(&link) && !is_file(&link) && !is_dir(&link));
        }
        assert!(is_dir(&dir) && !is_file(&dir) && !present(&dir.join("nothing")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A junction (any user can make one) or a directory link partway along
    /// the path, or inside a measured folder, is never followed.
    #[cfg(windows)]
    #[test]
    fn links_partway_are_never_followed() {
        let dir = std::env::temp_dir().join(format!("khandaq-walk-partway-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let real = dir.join("real").join("inner");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("f"), [0u8; 7]).unwrap();
        assert_eq!(Walker::new(Limits::for_check()).measure(&dir.join("real"), false).map(|u| u.bytes), Some(7));
        let junction = dir.join("j");
        std::fs::create_dir(&junction).unwrap();
        khandaq_core::safe::windows::set_mount_point(&junction, &dir.join("real")).unwrap();
        assert!(junction.join("inner").join("f").exists(), "the junction works for others");
        let mut links = vec![junction.clone()];
        let sym = dir.join("s");
        // Needs Developer Mode or admin; skipped without.
        if std::os::windows::fs::symlink_dir(dir.join("real"), &sym).is_ok() {
            links.push(sym);
        }
        for l in &links {
            let partway = l.join("inner");
            let mut w = Walker::new(Limits::for_check());
            assert_eq!(w.measure(&partway, false), None, "{}", partway.display());
            assert!(w.list(&partway).is_empty());
            assert!(!present(&partway.join("f")) && !is_file(&partway.join("f")) && !is_dir(&partway));
            assert!(present(l) && !is_dir(l), "the link itself is seen, not followed");
        }
        // Inside a measured folder: counted as nothing.
        let u = Walker::new(Limits::for_check()).measure(&dir, false).unwrap();
        assert_eq!(u.bytes, 7, "the linked folder adds nothing");
        assert!(is_file(&real.join("f")) && is_dir(&real));
        for l in &links {
            let _ = std::fs::remove_dir(l);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn patterns() {
        assert!(name_matches("*.dmp", "App.12.DMP"));
        assert!(name_matches("core*", "core.1234"));
        assert!(name_matches("MEMORY.DMP", "memory.dmp"));
        assert!(!name_matches("*.dmp", "dmp"));
        assert!(!name_matches("core*", "score"));
    }

    #[test]
    fn walker_measures_skips_links_and_stops_at_limits() {
        let dir = std::env::temp_dir().join(format!("khandaq-walk-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("a").join("b")).unwrap();
        std::fs::write(dir.join("x"), [0u8; 10]).unwrap();
        std::fs::write(dir.join("a").join("b").join("y"), [0u8; 5]).unwrap();
        let mut w = Walker::new(Limits::for_check());
        let u = w.measure(&dir, true).unwrap();
        assert!(u.complete && u.newest.is_some());
        if cfg!(windows) {
            assert_eq!((u.bytes, u.reclaimable), (15, 15));
        }
        // Changes inside a quiet top-level folder do not count as the newest.
        let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        std::fs::File::options().write(true).open(dir.join("x")).unwrap().set_modified(old).unwrap();
        let u = Walker::new(Limits::for_check()).measure_with(&dir, false, &["A"]).unwrap();
        assert_eq!(u.newest, Some(old));
        assert!(u.bytes > 0);
        // Depth 0: the sub-folder is not entered, so the result is partial.
        let mut w = Walker::new(Limits { max_depth: 0, ..Limits::for_check() });
        assert!(!w.measure(&dir, false).unwrap().complete);
        // One entry allowed: stops at once.
        let mut w = Walker::new(Limits { max_entries: 1, ..Limits::for_check() });
        assert!(!w.measure(&dir, false).unwrap().complete);
        assert!(w.exhausted());
        // A complete result is reused, even by a walker that is out of time; a partial one is not kept.
        let (full, fresh) = Walker::new(Limits::for_check()).measure_cached(&dir, Duration::from_secs(60)).unwrap();
        assert!(fresh);
        assert_eq!(w.measure_cached(&dir, Duration::from_secs(60)), Some((full, false)));
        let sub = dir.join("a");
        let mut shallow = Walker::new(Limits { max_depth: 0, ..Limits::for_check() });
        assert!(!shallow.measure_cached(&sub, Duration::from_secs(60)).unwrap().0.complete);
        assert_eq!(w.measure_cached(&sub, Duration::from_secs(60)), None);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(Walker::new(Limits::for_check()).measure(&dir, false), None);
    }
}
