//! Reading files in other users' homes from the root/SYSTEM agent.
//!
//! A user controls everything under their home, so a file there may be a
//! link to someone else's file, a pipe, a pty or a device. A file is read
//! only when it is reached without a link in its last name (anywhere on the
//! path on Windows, where each name is opened relative to the folder above it,
//! so a link partway is refused before anything past it is parsed), is a
//! regular file on a disk, and the open handle says
//! it belongs to the user whose home it is (or to root or an administrator
//! for machine-wide files). Every check runs on the opened handle.
//!
//! The one copy of these rules: `khandaq-ai`, `khandaq-software` and
//! `khandaq-network` all read users' files through here, and the agent's
//! AI fixes write them back through [`write_checked`].

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Who a file must belong to before it is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    /// The account whose home this is: its SID (Windows) or uid (Unix).
    #[cfg(windows)]
    User(String),
    #[cfg(unix)]
    User(u32),
    /// Machine-wide files: root, SYSTEM, Administrators or TrustedInstaller.
    Machine,
    /// The account could not be determined: nothing of it is read.
    Unknown,
}

/// The owner a home's files must have. Windows takes the account SID from
/// `ProfileList` (the profile folder itself may belong to SYSTEM); Unix
/// takes the owner of the home folder.
pub fn owner_of_home(home: &Path) -> Owner {
    #[cfg(windows)]
    let id = super::windows::profile_sid(home);
    #[cfg(unix)]
    let id = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(home).ok().map(|m| m.uid())
    };
    #[cfg(not(any(windows, unix)))]
    let id: Option<u32> = None;
    id.map_or(Owner::Unknown, Owner::User)
}

/// Whether a path a user wrote (a config value) may be touched at all: an
/// absolute path on a local drive, with no `..`. On Windows only a drive
/// letter path (`C:\...`) passes: UNC (`\\host\share`), WebDAV, `\\?\` and
/// `\\.\` device paths would make the SYSTEM agent connect out (and send the
/// machine's credentials) or reach devices before any owner check. Pure:
/// no I/O happens here.
pub fn local_path(p: &Path) -> bool {
    use std::path::{Component, Prefix};
    let mut parts = p.components();
    let first_ok = if cfg!(windows) {
        matches!(parts.next(), Some(Component::Prefix(pre)) if matches!(pre.kind(), Prefix::Disk(_)))
            && matches!(parts.next(), Some(Component::RootDir))
    } else {
        matches!(parts.next(), Some(Component::RootDir))
    };
    first_ok && !p.components().any(|c| c == Component::ParentDir)
}

/// What reading one file found.
#[derive(Debug, PartialEq, Eq)]
pub enum Got {
    Bytes(Vec<u8>),
    /// A link or a special file where a plain file should be: not read.
    Link,
    /// Missing, too big, unreadable or belonging to someone else.
    Skip,
}

impl Got {
    /// The contents as UTF-8 text (a leading BOM removed), if read.
    pub fn text(self) -> Option<String> {
        match self {
            Got::Bytes(b) => String::from_utf8(b).ok().map(|s| s.strip_prefix('\u{feff}').map(str::to_string).unwrap_or(s)),
            _ => None,
        }
    }
}

/// Opens `path` for reading under the rules above.
#[cfg(windows)]
pub fn open_checked(path: &Path, owner: &Owner) -> Result<fs::File, Got> {
    open_as(path, owner, false).map_err(|(g, _)| g)
}

#[cfg(windows)]
/// The error says what was found, and whether another program has the file open for writing.
fn open_as(path: &Path, owner: &Owner, write: bool) -> Result<fs::File, (Got, bool)> {
    use super::windows as w;
    // FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL.
    const READ: u32 = 0x0001 | 0x0080 | 0x0002_0000;
    // GENERIC_WRITE: write the data, set the length, flush.
    const WRITE: u32 = 0x4000_0000;
    if *owner == Owner::Unknown || !local_path(path) {
        return Err((Got::Skip, false));
    }
    let path = PathBuf::from(path.to_string_lossy().replace('/', "\\"));
    // Opens each name relative to the folder above it, never through a
    // junction or link (one partway, even to a share, is never followed),
    // and the last name itself, never a link's target (`verify_file` below
    // refuses anything but a plain file). A write lets others only read the
    // file until it is done.
    let (access, share) = if write { (READ | WRITE, w::SHARE_READ) } else { (READ, w::SHARE_ALL) };
    let f = w::open_beneath_shared(&path, access, None, share)
        .map_err(|e| (if w::is_link_refused(&e) { Got::Link } else { Got::Skip }, e.raw_os_error() == Some(32)))?;
    // A regular file on a disk whose real path is the one asked for.
    w::verify_file(&f, &path).map_err(|_| (Got::Link, false))?;
    let sid = w::owner_sid(&f).map_err(|_| (Got::Skip, false))?;
    let allowed = match owner {
        Owner::User(user) => *user == sid,
        _ => w::is_admin_sid(&sid),
    };
    if allowed { Ok(f) } else { Err((Got::Skip, false)) }
}

/// Unix: `O_NOFOLLOW` refuses a link as the last name, `O_NOCTTY` keeps a pty
/// from becoming the agent's terminal, `O_NONBLOCK` keeps a FIFO from hanging
/// the scan. Links higher up are followed, on purpose: the last names are
/// fixed, users cannot make device nodes, the owner check on the open handle
/// stops other users' files, and unlike Windows a Unix path lookup never
/// connects to a network share by itself (a share is only reached through a
/// mount an administrator set up). Refusing them would also break the many homes and
/// project folders that are themselves links (`/home` → `/data/home`).
#[cfg(unix)]
pub fn open_checked(path: &Path, owner: &Owner) -> Result<fs::File, Got> {
    open_as(path, owner, false).map_err(|(g, _)| g)
}

#[cfg(unix)]
fn open_as(path: &Path, owner: &Owner, write: bool) -> Result<fs::File, (Got, bool)> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    #[cfg(target_os = "linux")]
    const FLAGS: (i32, i32, i32, i32) = (0o4000, 0o400, 0o400000, 40);
    // macOS and the BSDs: O_NONBLOCK, O_NOCTTY, O_NOFOLLOW, ELOOP.
    #[cfg(not(target_os = "linux"))]
    const FLAGS: (i32, i32, i32, i32) = (0x0004, 0x20000, 0x0100, 62);
    let (nonblock, noctty, nofollow, eloop) = FLAGS;
    let uid = match owner {
        Owner::User(uid) => *uid,
        Owner::Machine => 0,
        Owner::Unknown => return Err((Got::Skip, false)),
    };
    if !local_path(path) {
        return Err((Got::Skip, false));
    }
    let f = fs::OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(nonblock | noctty | nofollow)
        .open(path)
        .map_err(|e| (if e.raw_os_error() == Some(eloop) { Got::Link } else { Got::Skip }, false))?;
    let m = f.metadata().map_err(|_| (Got::Skip, false))?;
    if !m.is_file() {
        return Err((Got::Link, false));
    }
    if m.uid() == uid { Ok(f) } else { Err((Got::Skip, false)) }
}

#[cfg(not(any(windows, unix)))]
pub fn open_checked(_path: &Path, _owner: &Owner) -> Result<fs::File, Got> {
    Err(Got::Skip)
}

#[cfg(not(any(windows, unix)))]
fn open_as(_path: &Path, _owner: &Owner, _write: bool) -> Result<fs::File, (Got, bool)> {
    Err((Got::Skip, false))
}

/// Why [`write_checked`] did not finish.
#[derive(Debug)]
pub enum WriteError {
    /// Nothing was written: the file is as it was.
    Refused(std::io::Error),
    /// The write started and failed (disk full, a flush error): the file may
    /// hold part of the new text. `restored`: the old bytes were put back.
    Failed { error: std::io::Error, restored: bool },
}

impl std::fmt::Display for WriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WriteError::Refused(e) => write!(f, "{e}"),
            WriteError::Failed { error, restored: true } => write!(f, "{error}; the old text was put back"),
            WriteError::Failed { error, restored: false } => write!(f, "{error}; the file may be partly changed"),
        }
    }
}

/// Rewrites a file [`open_checked`] allows, in place and only while it still
/// holds `expected`: the same handle is read, compared and written, so a
/// file swapped after a plan is never overwritten. In place keeps its owner,
/// permissions and ACL (a new file made by SYSTEM would belong to SYSTEM, and
/// the checks would stop reading it). A file with a second name (hard link)
/// is refused: the change would reach that name too. On Windows no other
/// program may write the file while this does.
pub fn write_checked(path: &Path, owner: &Owner, expected: &[u8], new: &[u8]) -> Result<(), WriteError> {
    use std::io::{Error, ErrorKind};
    let refused = WriteError::Refused;
    let mut f = open_as(path, owner, true).map_err(|(g, busy)| {
        let why = if busy {
            "is in use by another program; try again"
        } else if matches!(g, Got::Link) {
            "is a link or a special file, or has a link or file partway along its path"
        } else {
            "cannot be opened as its owner's own file"
        };
        refused(Error::new(ErrorKind::PermissionDenied, format!("{} {why}", path.display())))
    })?;
    #[cfg(windows)]
    let links = super::windows::link_count(&f).map_err(refused)? as u64;
    #[cfg(unix)]
    let links = std::os::unix::fs::MetadataExt::nlink(&f.metadata().map_err(refused)?);
    #[cfg(not(any(windows, unix)))]
    let links = 1;
    if links != 1 {
        return Err(refused(Error::new(ErrorKind::PermissionDenied, format!("{} has more than one name (a hard link)", path.display()))));
    }
    let mut now = Vec::new();
    (&f).take(expected.len() as u64 + 1).read_to_end(&mut now).map_err(refused)?;
    if now != expected {
        return Err(refused(Error::other(format!("{} changed since it was read", path.display()))));
    }
    put(&mut f, expected, new)
}

/// What [`put`] writes to: a file, or a failing one in tests.
trait Sink: std::io::Write + std::io::Seek {
    fn truncate(&mut self, len: u64) -> std::io::Result<()>;
    fn sync(&mut self) -> std::io::Result<()>;
}

impl Sink for fs::File {
    fn truncate(&mut self, len: u64) -> std::io::Result<()> {
        self.set_len(len)
    }
    fn sync(&mut self) -> std::io::Result<()> {
        self.sync_all()
    }
}

/// Writes `new` over `old`; if that fails part-way, tries once to put `old` back.
fn put(f: &mut impl Sink, old: &[u8], new: &[u8]) -> Result<(), WriteError> {
    fn replace(f: &mut impl Sink, bytes: &[u8]) -> std::io::Result<()> {
        f.seek(std::io::SeekFrom::Start(0))?;
        f.write_all(bytes)?;
        f.truncate(bytes.len() as u64)?;
        f.sync()
    }
    // A failed seek has written nothing.
    f.seek(std::io::SeekFrom::Start(0)).map_err(WriteError::Refused)?;
    replace(f, new).map_err(|error| WriteError::Failed { error, restored: replace(f, old).is_ok() })
}

/// Reads a file [`open_checked`] allows, if it is at most `max` bytes.
pub fn read_checked(path: &Path, owner: &Owner, max: u64) -> Got {
    let f = match open_checked(path, owner) {
        Ok(f) => f,
        Err(r) => return r,
    };
    if f.metadata().map_or(true, |m| m.len() > max) {
        return Got::Skip;
    }
    let mut bytes = Vec::new();
    // `take` also caps a file that grows while it is read.
    match f.take(max + 1).read_to_end(&mut bytes) {
        Ok(n) if n as u64 <= max => Got::Bytes(bytes),
        _ => Got::Skip,
    }
}

/// [`read_checked`] as text, `None` for anything not read.
pub fn read_text(path: &Path, owner: &Owner, max: u64) -> Option<String> {
    read_checked(path, owner, max).text()
}

/// Whether a folder may be listed: a real folder (not itself a link or
/// junction; on Windows no link anywhere on the path) owned by `owner`, or
/// by root or an administrator for machine-wide folders. Entries are never
/// followed (`DirEntry::file_type` does not follow links).
#[cfg(windows)]
pub fn dir_checked(dir: &Path, owner: &Owner) -> bool {
    use super::windows as w;
    let dir = PathBuf::from(dir.to_string_lossy().replace('/', "\\"));
    if !local_path(&dir) {
        return false;
    }
    let Ok(sid) = w::open_dir_beneath(&dir).and_then(|d| w::verify_dir(&d, &dir).and_then(|()| w::owner_sid(&d))) else { return false };
    match owner {
        Owner::User(user) => *user == sid,
        Owner::Machine => w::is_admin_sid(&sid),
        Owner::Unknown => false,
    }
}

/// Unix: as on Windows, but a link higher up the path is followed.
/// shortcut: checked by path, then listed by path; a swap in between could
/// only show another folder's names, never contents.
#[cfg(unix)]
pub fn dir_checked(dir: &Path, owner: &Owner) -> bool {
    use std::os::unix::fs::MetadataExt;
    let uid = match owner {
        Owner::User(uid) => *uid,
        Owner::Machine => 0,
        Owner::Unknown => return false,
    };
    local_path(dir) && fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_dir() && m.uid() == uid)
}

#[cfg(not(any(windows, unix)))]
pub fn dir_checked(_dir: &Path, _owner: &Owner) -> bool {
    false
}

/// What a name in a user's folder is, found without following it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    File,
    Dir,
    /// A link, junction or special file (pipe, device, socket): never entered or read.
    Link,
}

/// What is at `p`, never following it; `None` when nothing is there (on
/// Windows also when a junction or link lies anywhere above it, which is
/// refused before anything past it is opened). The probe for per-user paths
/// in place of `exists`, `is_file` and `is_dir`.
#[cfg(windows)]
pub fn kind(p: &Path) -> Option<Kind> {
    use super::windows as w;
    // FILE_READ_ATTRIBUTES: enough for the attributes and reparse tag.
    let f = w::open_beneath(&windows_path(p)?, 0x0080, None).ok()?;
    let (reparse, dir) = w::kind(&f).ok()?;
    Some(match reparse {
        w::Reparse::Link | w::Reparse::Unknown => Kind::Link,
        _ if dir => Kind::Dir,
        _ => Kind::File,
    })
}

/// Unix: `lstat`; a link higher up the path is followed (see [`open_checked`]).
#[cfg(unix)]
pub fn kind(p: &Path) -> Option<Kind> {
    local_path(p).then(|| fs::symlink_metadata(p).ok()).flatten().map(|m| unix_kind(m.file_type()))
}

#[cfg(unix)]
fn unix_kind(t: fs::FileType) -> Kind {
    if t.is_dir() {
        Kind::Dir
    } else if t.is_file() {
        Kind::File
    } else {
        Kind::Link
    }
}

#[cfg(not(any(windows, unix)))]
pub fn kind(_p: &Path) -> Option<Kind> {
    None
}

/// When the plain file at `p` last changed, read without following a link
/// (on Windows from the handle [`kind`]'s walk opens, so none partway either).
#[cfg(windows)]
pub fn file_modified(p: &Path) -> Option<std::time::SystemTime> {
    use super::windows as w;
    let f = w::open_beneath(&windows_path(p)?, 0x0080, Some(false)).ok()?;
    matches!(w::kind(&f).ok()?, (w::Reparse::None | w::Reparse::Data, false)).then(|| f.metadata().ok()?.modified().ok()).flatten()
}

#[cfg(not(windows))]
pub fn file_modified(p: &Path) -> Option<std::time::SystemTime> {
    local_path(p).then(|| fs::symlink_metadata(p).ok()).flatten().filter(|m| m.file_type().is_file())?.modified().ok()
}

/// Every name in the folder `dir` with its [`Kind`] (links listed, never
/// followed); `None` when it cannot be listed. On Windows the folder is opened from the drive root down
/// through handles and listed through its handle, so a link anywhere on its
/// path, `dir` itself included, is never followed. The listing for per-user folders in place of
/// `read_dir`; check the folder's owner with [`dir_checked`] first.
#[cfg(windows)]
pub fn list(dir: &Path) -> Option<Vec<(std::ffi::OsString, Kind)>> {
    use super::windows as w;
    let d = w::open_dir_beneath(&windows_path(dir)?).ok()?;
    let kind = |e: &w::DirEntry| {
        if e.is_link() {
            Kind::Link
        } else if e.is_dir() {
            Kind::Dir
        } else {
            Kind::File
        }
    };
    Some(w::list_entries(&d).ok()?.into_iter().map(|e| (e.name.clone(), kind(&e))).collect())
}

/// Unix: listed by path, as `read_dir` always did here: links on the way to
/// `dir` are followed (see [`open_checked`]), the entries never are.
#[cfg(unix)]
pub fn list(dir: &Path) -> Option<Vec<(std::ffi::OsString, Kind)>> {
    if !local_path(dir) {
        return None;
    }
    Some(fs::read_dir(dir).ok()?.flatten().filter_map(|e| Some((e.file_name(), unix_kind(e.file_type().ok()?)))).collect())
}

#[cfg(not(any(windows, unix)))]
pub fn list(_dir: &Path) -> Option<Vec<(std::ffi::OsString, Kind)>> {
    None
}

/// `p` with backslashes, if it is a [`local_path`].
#[cfg(windows)]
fn windows_path(p: &Path) -> Option<PathBuf> {
    let p = PathBuf::from(p.to_string_lossy().replace('/', "\\"));
    local_path(&p).then_some(p)
}

/// A person's home folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Home {
    /// The folder name (the account name on Linux and macOS).
    pub name: String,
    pub path: PathBuf,
    pub owner: Owner,
}

/// Profiles the per-user checks cannot see into because their folder, or its
/// `AppData`, `AppData\Local` or `AppData\Roaming`, is a junction or link
/// (a profile moved to another drive, say): nothing is ever read through it,
/// so they are reported as not checked rather than passing in silence.
/// Windows only: on Unix links above the last name are followed.
pub fn linked_profiles() -> Vec<String> {
    if !cfg!(windows) {
        return Vec::new();
    }
    let root = std::env::var_os("PUBLIC").map(PathBuf::from).and_then(|p| p.parent().map(Path::to_path_buf));
    // `All Users` and `Default User` are Windows' own junctions, not people.
    let mut out: Vec<String> = root
        .and_then(|r| list(&r))
        .unwrap_or_default()
        .into_iter()
        .filter(|(n, k)| *k == Kind::Link && !["all users", "default user"].contains(&n.to_string_lossy().to_lowercase().as_str()))
        .map(|(n, _)| n.to_string_lossy().into_owned())
        .collect();
    for h in homes() {
        if ["AppData", r"AppData\Local", r"AppData\Roaming"].iter().any(|s| kind(&h.path.join(s)) == Some(Kind::Link)) {
            out.push(h.name);
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Adds [`linked_profiles`] to a per-user check's findings: a lone pass
/// becomes a warning "N user profiles not checked (reached through a link)",
/// otherwise that warning is added. Never a plain pass while profiles went unread.
pub fn report_linked(meta: &crate::CheckMeta, findings: Vec<crate::Finding>) -> Vec<crate::Finding> {
    with_linked(meta, findings, &linked_profiles())
}

fn with_linked(meta: &crate::CheckMeta, mut findings: Vec<crate::Finding>, linked: &[String]) -> Vec<crate::Finding> {
    use crate::{Severity, Status};
    let n = linked.len();
    if n == 0 {
        return findings;
    }
    let (summary, key) = if n == 1 {
        ("1 user profile not checked (reached through a link)".to_string(), "sum.common.profiles_linked.one")
    } else {
        (format!("{n} user profiles not checked (reached through a link)"), "sum.common.profiles_linked.many")
    };
    let mut gap = meta
        .warn(summary)
        .key(key, &[("n", &n.to_string())])
        .evidence("profiles_through_link", linked.join("; "))
        .remediation("Their profile or AppData folder is a junction or link to another place, and the service never reads through one. Point the profile at its real folder to have it checked.")
        .remedy_with(crate::Tier::Manual, "rem.common.profiles_linked", &[], |r| r);
    gap.severity = meta.severity.min(Severity::Low);
    match findings.as_mut_slice() {
        [only] if only.status == Status::Pass => {
            let checked = std::mem::replace(&mut only.summary, gap.summary);
            only.summary_key = gap.summary_key;
            only.status = Status::Warn;
            only.severity = gap.severity;
            only.remediation = gap.remediation;
            only.remedy = gap.remedy;
            only.evidence.insert("checked".into(), checked);
            for (k, v) in gap.evidence {
                only.evidence.entry(k).or_insert(v);
            }
        }
        _ => findings.push(gap),
    }
    findings
}

/// Every home folder this process can list (all of them as root/SYSTEM):
/// `C:\Users\*`, `/Users/*`, `/home/*` and `/root`, plus the current one.
pub fn homes() -> Vec<Home> {
    let mut paths: Vec<PathBuf> = Vec::new();
    let (root, skip): (Option<PathBuf>, &[&str]) = if cfg!(windows) {
        (
            std::env::var_os("PUBLIC").map(PathBuf::from).and_then(|p| p.parent().map(Path::to_path_buf)),
            &["public", "default", "default user", "all users"],
        )
    } else if cfg!(target_os = "macos") {
        (Some(PathBuf::from("/Users")), &["shared"])
    } else {
        (Some(PathBuf::from("/home")), &[])
    };
    if let Some(Ok(rd)) = root.map(fs::read_dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_lowercase();
            if !skip.contains(&name.as_str()) && e.file_type().is_ok_and(|t| t.is_dir()) && fs::read_dir(e.path()).is_ok() {
                paths.push(e.path());
            }
        }
    }
    if cfg!(target_os = "linux") && fs::read_dir("/root").is_ok() {
        paths.push(PathBuf::from("/root"));
    }
    if let Some(h) = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }) {
        paths.push(PathBuf::from(h));
    }
    // SYSTEM's own profile (the agent's USERPROFILE on Windows) is not a person.
    paths.retain(|h| !h.file_name().is_some_and(|n| n.eq_ignore_ascii_case("systemprofile")));
    paths.sort();
    paths.dedup();
    paths
        .into_iter()
        .map(|path| Home {
            name: path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
            owner: owner_of_home(&path),
            path,
        })
        .collect()
}

#[cfg(test)]
mod path_tests {
    use super::*;

    #[test]
    fn only_local_absolute_paths() {
        for bad in [
            r"\\example.invalid\share\p",
            r"\\example.invalid@SSL\DavWWWRoot\p",
            r"\\?\UNC\example.invalid\s\p",
            "relative/p",
            "/home/a/../b",
        ] {
            assert!(!local_path(Path::new(bad)), "{bad}");
        }
        #[cfg(windows)]
        {
            assert!(local_path(Path::new(r"C:\Users\a\x")));
            for bad in [r"\\?\C:\Users\a", r"\\.\pipe\x", r"\\?\GLOBALROOT\Device\x", r"C:relative", r"\Users\a"] {
                assert!(!local_path(Path::new(bad)), "{bad}");
            }
        }
        #[cfg(unix)]
        assert!(local_path(Path::new("/home/a/x")));
        // The readers refuse them before any I/O.
        assert_eq!(read_checked(Path::new(r"\\example.invalid\share\p"), &Owner::Machine, 10), Got::Skip);
        assert!(!dir_checked(Path::new(r"\\example.invalid\share\p"), &Owner::Machine));
    }

    /// A file that fails once its `budget` of written bytes runs out, or on every flush.
    struct Fails {
        data: std::io::Cursor<Vec<u8>>,
        budget: Option<usize>,
        sync_fails: bool,
    }

    impl std::io::Write for Fails {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let n = match self.budget.take() {
                Some(0) => return Err(std::io::Error::other("disk full")),
                Some(b) => {
                    self.budget = Some(b - b.min(buf.len()));
                    b.min(buf.len())
                }
                None => buf.len(),
            };
            self.data.write(&buf[..n])
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl std::io::Seek for Fails {
        fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
            self.data.seek(to)
        }
    }

    impl Sink for Fails {
        fn truncate(&mut self, len: u64) -> std::io::Result<()> {
            self.data.get_mut().truncate(len as usize);
            Ok(())
        }
        fn sync(&mut self) -> std::io::Result<()> {
            if self.sync_fails { Err(std::io::Error::other("flush failed")) } else { Ok(()) }
        }
    }

    #[test]
    fn a_write_failing_part_way_says_so_and_puts_the_old_text_back() {
        let old = b"{\"a\": 1, \"b\": 2}";
        // Disk full after 4 bytes: the old text goes back (the budget is spent once).
        let mut f = Fails { data: std::io::Cursor::new(old.to_vec()), budget: Some(4), sync_fails: false };
        let e = put(&mut f, old, b"{\"b\": 2}").unwrap_err();
        assert!(matches!(e, WriteError::Failed { restored: true, .. }), "{e}");
        assert_eq!(f.data.get_ref(), old);
        // Every flush fails: the file may be changed, and that is what is said.
        let mut f = Fails { data: std::io::Cursor::new(old.to_vec()), budget: None, sync_fails: true };
        let e = put(&mut f, old, b"{}").unwrap_err();
        assert!(matches!(e, WriteError::Failed { restored: false, .. }) && e.to_string().contains("partly changed"), "{e}");
        let mut f = Fails { data: std::io::Cursor::new(old.to_vec()), budget: None, sync_fails: false };
        put(&mut f, old, b"{}").unwrap();
        assert_eq!(f.data.get_ref(), b"{}");
    }

    /// Makes `link` a folder link to `target`: a junction on Windows (no
    /// privilege needed), a symbolic link on Unix. `false` where neither works.
    fn link_dir(target: &Path, link: &Path) -> bool {
        #[cfg(windows)]
        return fs::create_dir(link).is_ok() && super::super::windows::set_mount_point(link, target).is_ok();
        #[cfg(unix)]
        return std::os::unix::fs::symlink(target, link).is_ok();
        #[cfg(not(any(windows, unix)))]
        false
    }

    #[test]
    fn profiles_through_a_link_are_reported_never_a_silent_pass() {
        use crate::{CheckMeta, Domain, Severity, Status, Targets};
        let meta = CheckMeta {
            id: "x.test",
            title: "T",
            domain: Domain::Software,
            targets: Targets::EVERYWHERE,
            severity: Severity::High,
            description: "",
            requires_admin: false,
            interval: std::time::Duration::from_secs(60),
        };
        let pass = || vec![meta.pass("All fine")];
        assert_eq!(with_linked(&meta, pass(), &[])[0].status, Status::Pass);
        let one = with_linked(&meta, pass(), &["bob".into()]);
        assert_eq!(one.len(), 1);
        assert_eq!((one[0].status, one[0].severity), (Status::Warn, Severity::Low));
        assert_eq!(one[0].summary_key.as_ref().unwrap().key, "sum.common.profiles_linked.one");
        assert_eq!(one[0].evidence["checked"], "All fine");
        assert_eq!(one[0].evidence["profiles_through_link"], "bob");
        assert!(format!("{:?}", one[0].remedy).contains("rem.common.profiles_linked"), "translatable advice");
        let two = with_linked(&meta, vec![meta.pass("a"), meta.fail("b")], &["a".into(), "b".into()]);
        assert_eq!(two.len(), 3);
        assert_eq!(two[2].summary_key.as_ref().unwrap().key, "sum.common.profiles_linked.many");
    }

    #[test]
    fn kind_and_list_never_follow_links() {
        let dir = std::env::temp_dir().join(format!("khandaq-userfile-kind-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("real").join("sub")).unwrap();
        fs::write(dir.join("real").join("a.txt"), "x").unwrap();
        assert_eq!(kind(&dir.join("real")), Some(Kind::Dir));
        assert_eq!(kind(&dir.join("real").join("a.txt")), Some(Kind::File));
        assert_eq!(kind(&dir.join("missing")), None);
        assert!(file_modified(&dir.join("real").join("a.txt")).is_some());
        let mut names = list(&dir.join("real")).unwrap();
        names.sort();
        assert_eq!(names, vec![("a.txt".into(), Kind::File), ("sub".into(), Kind::Dir)]);
        if !link_dir(&dir.join("real"), &dir.join("link")) {
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        // The link itself is listed and probed as a link, never as what it leads to.
        assert_eq!(kind(&dir.join("link")), Some(Kind::Link));
        assert!(list(&dir).unwrap().contains(&("link".into(), Kind::Link)));
        assert!(file_modified(&dir.join("link")).is_none());
        // Windows: nothing past a link partway is opened or listed.
        #[cfg(windows)]
        {
            assert!(dir.join("link").join("a.txt").exists(), "the junction works");
            assert_eq!(kind(&dir.join("link").join("a.txt")), None);
            assert!(list(&dir.join("link")).is_none());
            assert!(list(&dir.join("link").join("sub")).is_none());
            assert!(file_modified(&dir.join("link").join("a.txt")).is_none());
            let _ = fs::remove_dir(dir.join("link"));
        }
        // Unix: links above the last name are followed, by design (see `open_checked`).
        #[cfg(unix)]
        assert_eq!(kind(&dir.join("link").join("a.txt")), Some(Kind::File));
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn reads_own_plain_files_only() {
        let dir = std::env::temp_dir().join(format!("khandaq-userfile-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("a.conf");
        fs::write(&file, "hello").unwrap();
        std::os::unix::fs::symlink(&file, dir.join("link")).unwrap();
        let me = owner_of_home(&dir);
        assert_eq!(read_text(&file, &me, 100).as_deref(), Some("hello"));
        assert_eq!(read_checked(&file, &me, 3), Got::Skip, "too big");
        assert_eq!(read_checked(&dir.join("link"), &me, 100), Got::Link);
        assert_eq!(read_checked(&file, &Owner::Unknown, 100), Got::Skip);
        assert!(dir_checked(&dir, &me));
        assert!(!dir_checked(&dir.join("link"), &me));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn writes_own_plain_files_in_place_only() {
        let dir = std::env::temp_dir().join(format!("khandaq-userfile-w-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("a.conf");
        fs::write(&file, "hello world").unwrap();
        let me = owner_of_home(&dir);
        write_checked(&file, &me, b"hello world", b"hi").unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"hi");
        assert!(write_checked(&file, &me, b"hello world", b"x").is_err(), "changed since read");
        std::os::unix::fs::symlink(&file, dir.join("link")).unwrap();
        assert!(write_checked(&dir.join("link"), &me, b"hi", b"x").is_err());
        fs::hard_link(&file, dir.join("second")).unwrap();
        assert!(write_checked(&file, &me, b"hi", b"x").is_err(), "a second name");
        assert_eq!(fs::read(&file).unwrap(), b"hi");
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn reads_own_plain_files_only() {
        let dir = std::env::temp_dir().join(format!("khandaq-userfile-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("a.conf");
        fs::write(&file, "\u{feff}hello").unwrap();
        let f = super::super::windows::open_no_follow(&file, 0x0002_0000).unwrap();
        let me = Owner::User(super::super::windows::owner_sid(&f).unwrap());
        drop(f);
        assert_eq!(read_text(&file, &me, 100).as_deref(), Some("hello"));
        assert_eq!(read_checked(&file, &me, 3), Got::Skip, "too big");
        assert_eq!(read_checked(&file, &Owner::Unknown, 100), Got::Skip);
        // A junction anywhere on the path is refused, even to the user's own file,
        // and so is one to a system folder.
        let link = dir.join("link");
        fs::create_dir(&link).unwrap();
        super::super::windows::set_mount_point(&link, &dir).unwrap();
        assert!(link.join("a.conf").exists());
        assert_eq!(read_checked(&link.join("a.conf"), &me, 100), Got::Link);
        assert_eq!(read_checked(&link, &me, 100), Got::Link, "a junction as the last name");
        let sys = dir.join("sys");
        fs::create_dir(&sys).unwrap();
        super::super::windows::set_mount_point(&sys, Path::new(&std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())))
            .unwrap();
        assert_eq!(read_checked(&sys.join("win.ini"), &me, 1 << 20), Got::Link);
        // Partway along a longer path, and for folders too.
        fs::create_dir_all(dir.join("deep").join("er")).unwrap();
        fs::write(dir.join("deep").join("er").join("b.conf"), "x").unwrap();
        assert_eq!(read_checked(&link.join("deep").join("er").join("b.conf"), &me, 100), Got::Link);
        assert_eq!(read_text(&dir.join("deep").join("er").join("b.conf"), &me, 100).as_deref(), Some("x"));
        assert!(dir_checked(&dir.join("deep").join("er"), &me));
        assert!(!dir_checked(&link.join("deep").join("er"), &me));
        assert!(!dir_checked(&link, &me));
        // A directory symbolic link partway (needs Developer Mode or admin to make; skipped without).
        let sym = dir.join("sym");
        if std::os::windows::fs::symlink_dir(&dir, &sym).is_ok() {
            assert!(sym.join("deep").join("er").join("b.conf").exists());
            assert_eq!(read_checked(&sym.join("deep").join("er").join("b.conf"), &me, 100), Got::Link);
            assert!(!dir_checked(&sym.join("deep"), &me));
            let _ = fs::remove_dir(&sym);
        }
        let _ = fs::remove_dir(&link);
        let _ = fs::remove_dir(&sys);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn writes_own_plain_files_in_place_only() {
        let dir = std::env::temp_dir().join(format!("khandaq-userfile-w-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("a.conf");
        fs::write(&file, "hello world").unwrap();
        let f = super::super::windows::open_no_follow(&file, 0x0002_0000).unwrap();
        let sid = super::super::windows::owner_sid(&f).unwrap();
        drop(f);
        let me = Owner::User(sid.clone());
        write_checked(&file, &me, b"hello world", b"hi").unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"hi");
        let f = super::super::windows::open_no_follow(&file, 0x0002_0000).unwrap();
        assert_eq!(super::super::windows::owner_sid(&f).unwrap(), sid, "the owner stays");
        drop(f);
        assert!(write_checked(&file, &me, b"hello world", b"x").is_err(), "changed since read");
        // Another program writing the file keeps us out, and nothing changes.
        let other = fs::OpenOptions::new().write(true).open(&file).unwrap();
        let e = write_checked(&file, &me, b"hi", b"x").unwrap_err();
        assert!(matches!(e, WriteError::Refused(_)) && e.to_string().contains("in use"), "{e}");
        drop(other);
        // A file partway along the path (error 267) is refused, and said to be one.
        let e = write_checked(&file.join("b.conf"), &me, b"hi", b"x").unwrap_err();
        assert!(e.to_string().contains("file partway"), "{e}");
        let link = dir.join("link");
        fs::create_dir(&link).unwrap();
        super::super::windows::set_mount_point(&link, &dir).unwrap();
        assert!(write_checked(&link.join("a.conf"), &me, b"hi", b"x").is_err(), "a junction on the path");
        fs::hard_link(&file, dir.join("second")).unwrap();
        assert!(write_checked(&file, &me, b"hi", b"x").is_err(), "a second name");
        assert_eq!(fs::read(&file).unwrap(), b"hi");
        let _ = fs::remove_dir(&link);
        let _ = fs::remove_dir_all(&dir);
    }
}
