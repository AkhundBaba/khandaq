//! On-disk layout, and locking it down before the agent writes anything.
//!
//! Windows (and any `--data-dir DIR`): everything under one directory,
//! `DIR\state\latest.json`, `DIR\khandaq.db`, `DIR\logs`, `DIR\cache`,
//! `DIR\quarantine`; the default is `%ProgramData%\Al-Khandaq`.
//!
//! Linux defaults follow the FHS (and systemd's `StateDirectory=`,
//! `LogsDirectory=`, `CacheDirectory=`): `/var/lib/khandaq` (state, db,
//! quarantine), `/var/log/khandaq` (logs) and `/var/cache/khandaq`.
//!
//! macOS: `/Library/Application Support/Al-Khandaq` (state, db, quarantine,
//! cache) and `/Library/Logs/Al-Khandaq`. Both parents are root's and not
//! writable by others; `/Library/Caches` is world-writable, so the cache
//! stays under the data folder. The Linux hardening below applies as is.
//!
//! # Hardening ([`Paths::prepare`])
//!
//! The data holds other users' privacy events, the webhook secret and
//! quarantined files, and the service writes and later trusts what is
//! there, so only SYSTEM/Administrators (root on Linux) may have any access.
//! Ordinary users can create folders in `%ProgramData%`, so the folder may
//! have been created, and filled with links, by someone else before the
//! first start, and they may hold it open or keep re-creating it while the
//! agent works. Windows checks a handle's rights only when it is opened, so
//! a user who opened their own folder with `WRITE_DAC` keeps that right after
//! any change of owner or DACL: a folder someone else created can never be
//! made safe in place. Before any write or log, an elevated agent therefore:
//!
//! 1. refuses to run if a parent folder is a reparse point / symlink (or, on
//!    Linux, is not owned by root, or is world-writable without the sticky bit);
//! 2. settles the data folder's name ([`settle_root`]). It keeps the folder
//!    only if it proves it is the agent's own: on Windows a real folder owned
//!    by SYSTEM/Administrators holding the marker file [`MARKER`], which
//!    holds this installation's random 256-bit id (`install_id`, kept in a
//!    SYSTEM-only registry key); on Linux a real directory owned by root that
//!    neither group nor others can write (only root can create one in
//!    `/var/lib`). Anything else (a link, a file, someone else's folder, or an
//!    administrators' folder without the marker, such as one an installer
//!    re-owned) is moved aside to `<folder>.untrusted-<random>`, and a fresh
//!    folder is created with the locked-down security descriptor (mode)
//!    already in place, then marked. If anything appears between those steps
//!    the create fails, the name is inspected again, and this repeats a
//!    bounded number of times. What someone else created is never adopted
//!    and never taken over in place. If it cannot be moved because another
//!    process holds it open, the agent refuses to start ("Data folder is held
//!    open by another process (PID …)", also written to the event log): a
//!    user can keep the agent from starting for as long as their process
//!    runs, but never get it to write into their folder;
//! 3. walks it without following links and moves aside every link, every
//!    entry owned by anyone else and every file with more than one name
//!    (hard link), into one more `.untrusted-<random>` folder;
//! 4. resets owner and permissions on everything left: SYSTEM owner (or
//!    Administrators when not running as SYSTEM) and a protected DACL of
//!    SYSTEM and Administrators full control; on Linux root:root,
//!    directories 0750 and no group-write or other access on files;
//! 5. creates `state`, `logs`, `cache` and `quarantine` relative to the
//!    verified folder's handle (`mkdirat`/`openat` on Linux), and keeps those
//!    handles: the log files and `latest.json` are written through them
//!    ([`crate::dir::Dir`]), never by path.
//!
//! On Windows steps 3 and 4 work only through handles: each entry is opened
//! relative to its verified parent's handle without following reparse
//! points, listed through the handle, moved by handle, and given its
//! descriptor with `SetKernelObjectSecurity` on the handle. No by-name ACL
//! API runs on a path a user could have created.
//!
//! Nothing non-admin users need is kept on disk: the tray and app get
//! everything through IPC, so there is no public subfolder.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use crate::dir::{self, Dir};

/// The file in the data folder that proves the agent created it (Windows).
#[cfg_attr(not(windows), allow(dead_code))]
pub const MARKER: &str = ".khandaq-install-id";

#[derive(Debug, Clone)]
pub struct Paths {
    root: PathBuf,
    logs: PathBuf,
    cache: PathBuf,
    /// Handles of the folders, once [`Paths::prepare`] or [`Paths::create`] made them.
    opened: Arc<OnceLock<Opened>>,
}

#[derive(Debug)]
struct Opened {
    state: Dir,
    logs: Arc<Dir>,
    /// Held so the folders cannot be renamed while the agent runs.
    _held: Vec<Dir>,
}

impl Paths {
    /// Everything under `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        Self { logs: root.join("logs"), cache: root.join("cache"), root, opened: Arc::default() }
    }

    /// The platform's default layout.
    #[cfg(windows)]
    pub fn system() -> Self {
        Self::new(Self::default_root())
    }

    #[cfg(target_os = "macos")]
    pub fn system() -> Self {
        let root = PathBuf::from("/Library/Application Support/Al-Khandaq");
        Self { logs: PathBuf::from("/Library/Logs/Al-Khandaq"), cache: root.join("cache"), root, opened: Arc::default() }
    }

    /// Any other Unix: one folder, like `--data-dir`.
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    pub fn system() -> Self {
        Self::new("/var/lib/khandaq")
    }

    #[cfg(target_os = "linux")]
    pub fn system() -> Self {
        Self {
            root: PathBuf::from("/var/lib/khandaq"),
            logs: PathBuf::from("/var/log/khandaq"),
            cache: PathBuf::from("/var/cache/khandaq"),
            opened: Arc::default(),
        }
    }

    /// `%ProgramData%\Al-Khandaq`, falling back to `C:\ProgramData\Al-Khandaq`.
    #[cfg(windows)]
    fn default_root() -> PathBuf {
        let program_data = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        program_data.join("Al-Khandaq")
    }

    /// The state directory root (holds `state/` and `khandaq.db`).
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn state_dir(&self) -> PathBuf {
        self.root.join("state")
    }

    pub fn latest_json(&self) -> PathBuf {
        self.state_dir().join("latest.json")
    }

    pub fn db(&self) -> PathBuf {
        self.root.join("khandaq.db")
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn logs(&self) -> PathBuf {
        self.logs.clone()
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn cache(&self) -> PathBuf {
        self.cache.clone()
    }

    /// The open log folder, once prepared.
    pub fn log_dir(&self) -> Option<Arc<Dir>> {
        self.opened.get().map(|o| o.logs.clone())
    }

    /// The open `state` folder, once prepared.
    pub fn state(&self) -> io::Result<&Dir> {
        self.opened.get().map(|o| &o.state).ok_or_else(|| io::Error::other("the data folder was not prepared"))
    }

    /// Creates the layout without changing permissions (unelevated runs, in
    /// folders the user owns anyway). The subfolders are still made and
    /// opened relative to the top folders' handles.
    pub fn create(&self) -> io::Result<()> {
        let mut tops = Vec::new();
        for d in self.dirs() {
            std::fs::create_dir_all(d)?;
            tops.push(dir::open(d)?);
        }
        self.open_layout(tops)
    }

    /// Every top-level directory the agent writes to.
    pub fn dirs(&self) -> Vec<&Path> {
        let mut dirs = vec![self.root.as_path()];
        for d in [&self.logs, &self.cache] {
            if !d.starts_with(&self.root) {
                dirs.push(d);
            }
        }
        dirs
    }

    /// `state`, `quarantine`, and `logs` and `cache` when they are under the
    /// root, made relative to the handles in `tops` (in [`Paths::dirs`] order).
    fn open_layout(&self, tops: Vec<Dir>) -> io::Result<()> {
        let mut tops = tops.into_iter();
        let root = tops.next().ok_or_else(|| io::Error::other("no data folder"))?;
        let state = root.child("state")?;
        let quarantine = root.child("quarantine")?;
        let mut sub = |p: &Path| -> io::Result<Dir> {
            match p.strip_prefix(&self.root).ok().and_then(|rel| rel.to_str()) {
                Some(name) => root.child(name),
                None => tops.next().ok_or_else(|| io::Error::other(format!("{} was not opened", p.display()))),
            }
        };
        let logs = sub(&self.logs)?;
        let cache = sub(&self.cache)?;
        let _ = self.opened.set(Opened { state, logs: Arc::new(logs), _held: vec![cache, quarantine, root] });
        Ok(())
    }

    /// Hardens (see the module docs) and creates the layout. Call before
    /// anything is written or logged; `elevated` false only creates it.
    /// Returns what was repaired, for the log once logging is up.
    pub fn prepare(&self, elevated: bool) -> io::Result<Vec<String>> {
        if !elevated {
            self.create()?;
            return Ok(Vec::new());
        }
        let mut notes = Vec::new();
        let mut tops = Vec::new();
        for dir in self.dirs() {
            tops.push(secure_tree(dir, &mut notes)?);
        }
        self.open_layout(tops)?;
        Ok(notes)
    }
}

/// What a directory entry turned out to be, without following links.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    Missing,
    /// A symlink, junction or other reparse point.
    Link,
    /// Owned by SYSTEM or Administrators (root on Linux).
    Trusted {
        dir: bool,
    },
    /// Owned by someone else, or its owner could not be read.
    Untrusted,
}

/// What to do with an entry of the data tree (the Linux walk; on Windows
/// [`settle_root`] and the handle walk decide inline).
#[cfg_attr(windows, allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The data folder does not exist: create it locked down.
    Create,
    /// Keep it; reset owner and permissions (and descend into a directory).
    Keep { descend: bool },
    /// Move it out of the tree, untouched.
    MoveAside,
}

/// The pure decision for one entry: links and other people's files never stay.
#[cfg_attr(windows, allow(dead_code))]
pub fn decide(seen: Seen) -> Step {
    match seen {
        Seen::Missing => Step::Create,
        Seen::Trusted { dir } => Step::Keep { descend: dir },
        Seen::Link | Seen::Untrusted => Step::MoveAside,
    }
}

/// A parent folder of the data folder that makes it unsafe, if any.
pub fn unsafe_parent(parents: &[(PathBuf, Seen)]) -> Option<&Path> {
    parents.iter().find(|(_, seen)| !matches!(seen, Seen::Trusted { .. })).map(|(p, _)| p.as_path())
}

/// 64 unpredictable bits: the OS-seeded keys of `RandomState`, the time and
/// the process id.
fn random_suffix() -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos()));
    h.write_u32(std::process::id());
    format!("{:016x}", h.finish())
}

/// Where untrusted entries of `root` are moved: a sibling with a random
/// name, outside the tree the agent uses and resets. Random, so no one can
/// block the agent by creating the name first.
fn aside_dir(root: &Path) -> PathBuf {
    let name = root.file_name().map_or_else(|| "data".into(), |n| n.to_string_lossy().into_owned());
    root.with_file_name(format!("{name}.untrusted-{}", random_suffix()))
}

/// How many times the data folder's name is inspected again when something
/// keeps appearing there between a check and a create.
const SETTLE_TRIES: usize = 8;

/// Operations on the data folder's own name, so [`settle_root`] can be
/// tested with a stand-in for a racing user.
trait RootOps {
    fn inspect(&mut self, root: &Path) -> Seen;
    /// Whether the existing administrators' folder `root` proves the agent
    /// created it (the marker holding this installation's id on Windows).
    fn proven(&mut self, root: &Path) -> bool;
    /// Creates `root` with the locked-down descriptor already in place, and
    /// marks it as ours; `AlreadyExists` if anything at all is there.
    fn create_locked(&mut self, root: &Path) -> io::Result<()>;
    /// Renames `root` itself (a link is moved, not followed) to `to`.
    fn move_aside(&mut self, root: &Path, to: &Path) -> io::Result<()>;
    /// The processes holding `root`, or something inside it, open.
    fn holders(&mut self, root: &Path) -> Vec<u32>;
}

/// A move that failed because someone holds the folder or an entry open.
fn in_use(e: &io::Error) -> bool {
    // ERROR_SHARING_VIOLATION, ERROR_ACCESS_DENIED; EBUSY.
    let codes: &[i32] = if cfg!(windows) { &[32, 5] } else { &[16] };
    e.raw_os_error().is_some_and(|c| codes.contains(&c))
}

/// The refusal when `path` cannot be moved aside because it is open.
fn held_open(path: &Path, pids: &[u32], e: &io::Error) -> io::Error {
    let who = if pids.is_empty() {
        "PID unknown".to_string()
    } else {
        format!("PID {}", pids.iter().map(u32::to_string).collect::<Vec<_>>().join(", "))
    };
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "Data folder is held open by another process ({who}): {} was not created by this agent and cannot be moved aside \
             while it is open ({e}). Refusing to start rather than use it; end that process and start the agent again.",
            path.display()
        ),
    )
}

/// Test hook: called after each inspection of the data folder's name, so a
/// test can deterministically act as a user winning the race at that moment.
#[cfg(test)]
pub(crate) mod hook {
    use std::cell::RefCell;
    use std::path::Path;

    use super::Seen;

    type Hook = Box<dyn FnMut(&Path, Seen)>;

    thread_local! {
        static AFTER_INSPECT: RefCell<Option<Hook>> = RefCell::new(None);
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn set(f: impl FnMut(&Path, Seen) + 'static) {
        AFTER_INSPECT.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn clear() {
        AFTER_INSPECT.with(|h| *h.borrow_mut() = None);
    }

    pub(super) fn after_inspect(root: &Path, seen: Seen) {
        AFTER_INSPECT.with(|h| {
            if let Some(f) = h.borrow_mut().as_mut() {
                f(root, seen);
            }
        });
    }
}

/// Gets `root` to a folder the agent can prove it created: one already
/// proven, or one it creates now with the locked-down descriptor and marks.
/// Anything else is moved aside, never adopted or taken over in place, and
/// the agent refuses to start if it cannot be moved. Never adopts something
/// that appeared between a check and a create: the create itself fails on
/// anything present, and then the name is inspected again.
fn settle_root(root: &Path, ops: &mut impl RootOps, notes: &mut Vec<String>) -> io::Result<()> {
    for _ in 0..SETTLE_TRIES {
        let seen = ops.inspect(root);
        #[cfg(test)]
        hook::after_inspect(root, seen);
        match seen {
            Seen::Missing => match ops.create_locked(root) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(io::Error::new(e.kind(), format!("cannot create {}: {e}", root.display()))),
            },
            Seen::Trusted { dir: true } if ops.proven(root) => return Ok(()),
            // A link, a file, someone else's folder, or an administrators'
            // folder the agent did not create (no marker).
            _ => {
                let to = aside_dir(root);
                let what = match seen {
                    Seen::Link => "a link",
                    Seen::Trusted { dir: false } => "a file",
                    Seen::Trusted { dir: true } => "a folder this agent did not create",
                    _ => "someone else's folder",
                };
                match ops.move_aside(root, &to) {
                    Ok(()) => notes.push(format!("{} was {what}; moved it to {}", root.display(), to.display())),
                    Err(e) if in_use(&e) => return Err(held_open(root, &ops.holders(root), &e)),
                    Err(e) => return Err(io::Error::new(e.kind(), format!("{} is {what} and cannot be moved aside: {e}", root.display()))),
                }
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("{} kept being re-created by someone else while it was secured; refusing to use it", root.display()),
    ))
}

/// Hardens `root` and everything under it (see the module docs), and
/// returns it open.
fn secure_tree(root: &Path, notes: &mut Vec<String>) -> io::Result<Dir> {
    let parents: Vec<(PathBuf, Seen)> =
        root.ancestors().skip(1).filter(|p| !p.as_os_str().is_empty()).map(|p| (p.to_path_buf(), imp::inspect_parent(p))).collect();
    if let Some(bad) = unsafe_parent(&parents) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to use {}: its parent {} is a link, not owned by an administrator, or writable by anyone",
                root.display(),
                bad.display()
            ),
        ));
    }
    let _privileges = imp::Privileges::enable();
    settle_root(root, &mut imp::Ops, notes)?;
    imp::harden(root, notes)
}

/// SeBackup, SeRestore and SeTakeOwnership for the life of the value (Windows).
#[cfg(windows)]
pub use imp::Privileges;

/// Records that the agent refused to start where an administrator will see
/// it: the Application event log on Windows (source `Khandaq`). On Linux
/// stderr, which systemd puts in the journal, is enough.
pub fn report_refusal(message: &str) {
    #[cfg(windows)]
    imp::report_event(message);
    #[cfg(not(windows))]
    let _ = message;
}

#[cfg(windows)]
mod imp {
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};

    use khandaq_core::safe::windows::{self as w, Reparse};
    use windows::Win32::Foundation::{CloseHandle, ERROR_INVALID_OWNER, HANDLE, HLOCAL, LUID, LocalFree};
    use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows::Win32::Security::{
        AdjustTokenPrivileges, DACL_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SE_BACKUP_NAME, SE_PRIVILEGE_ENABLED, SE_RESTORE_NAME,
        SE_TAKE_OWNERSHIP_NAME, SECURITY_ATTRIBUTES, SetKernelObjectSecurity, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateDirectoryW, DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
        FILE_TRAVERSE, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
    };
    use windows::Win32::System::EventLog::{DeregisterEventSource, EVENTLOG_ERROR_TYPE, RegisterEventSourceW, ReportEventW};
    use windows::Win32::System::RestartManager::{
        CCH_RM_SESSION_KEY, RM_PROCESS_INFO, RmEndSession, RmGetList, RmRegisterResources, RmStartSession,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows::core::{HSTRING, PCWSTR, PWSTR, w};

    use std::io::{Read, Write};

    use super::{MARKER, Seen, aside_dir, held_open};
    use crate::dir::{self, Dir};
    use crate::install_id;

    /// Owner SYSTEM, protected DACL: SYSTEM and Administrators full control,
    /// inherited by what is created inside later.
    const DIR_SYSTEM: PCWSTR = w!("O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    /// The same with Administrators as owner, for an elevated admin (not
    /// SYSTEM) when SYSTEM cannot be assigned.
    const DIR_ADMINS: PCWSTR = w!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    const FILE_SYSTEM: PCWSTR = w!("O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)");
    const FILE_ADMINS: PCWSTR = w!("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)");

    struct Sd(PSECURITY_DESCRIPTOR);
    impl Sd {
        fn parse(sddl: PCWSTR) -> io::Result<Self> {
            let mut sd = PSECURITY_DESCRIPTOR::default();
            unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &mut sd, None) }
                .map_err(io::Error::other)?;
            Ok(Self(sd))
        }
    }
    impl Drop for Sd {
        fn drop(&mut self) {
            unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
        }
    }

    fn win_err(e: windows::core::Error) -> io::Error {
        io::Error::from_raw_os_error(e.code().0 & 0xFFFF)
    }

    fn is_invalid_owner(e: &io::Error) -> bool {
        e.raw_os_error() == Some(ERROR_INVALID_OWNER.0 as i32)
    }

    /// SYSTEM or Administrators. (TrustedInstaller owns nothing here.)
    fn trusted_owner(sid: &str) -> bool {
        sid == w::SYSTEM_SID || sid == w::ADMINISTRATORS_SID
    }

    /// SeBackup, SeRestore and SeTakeOwnership, enabled while the data folder
    /// is secured (opens with backup intent, setting SYSTEM as owner, taking
    /// over a folder a user denied us) and put back as they were afterwards.
    pub struct Privileges {
        token: HANDLE,
        previous: Box<TokenPrivileges3>,
    }

    #[repr(C)]
    #[derive(Default)]
    struct TokenPrivileges3 {
        count: u32,
        privileges: [LUID_AND_ATTRIBUTES; 3],
    }

    impl Privileges {
        pub fn enable() -> Option<Self> {
            let mut token = HANDLE::default();
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) }.ok()?;
            let mut wanted = TokenPrivileges3 { count: 3, ..Default::default() };
            for (slot, name) in wanted.privileges.iter_mut().zip([SE_BACKUP_NAME, SE_RESTORE_NAME, SE_TAKE_OWNERSHIP_NAME]) {
                let mut luid = LUID::default();
                if unsafe { LookupPrivilegeValueW(PCWSTR::null(), name, &mut luid) }.is_err() {
                    unsafe { CloseHandle(token) }.ok();
                    return None;
                }
                *slot = LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED };
            }
            let mut previous = Box::<TokenPrivileges3>::default();
            let mut len = 0u32;
            // Succeeds with ERROR_NOT_ALL_ASSIGNED when unelevated; nothing is lost then.
            let adjusted = unsafe {
                AdjustTokenPrivileges(
                    token,
                    false,
                    Some((&wanted as *const TokenPrivileges3).cast::<TOKEN_PRIVILEGES>()),
                    size_of::<TokenPrivileges3>() as u32,
                    Some((&mut *previous as *mut TokenPrivileges3).cast::<TOKEN_PRIVILEGES>()),
                    Some(&mut len),
                )
            };
            if adjusted.is_err() {
                unsafe { CloseHandle(token) }.ok();
                return None;
            }
            Some(Self { token, previous })
        }
    }

    impl Drop for Privileges {
        fn drop(&mut self) {
            unsafe {
                let _ = AdjustTokenPrivileges(
                    self.token,
                    false,
                    Some((&*self.previous as *const TokenPrivileges3).cast::<TOKEN_PRIVILEGES>()),
                    0,
                    None,
                    None,
                );
                let _ = CloseHandle(self.token);
            }
        }
    }

    /// Inspects `path` itself (never a link's target) through a handle.
    pub fn inspect(path: &Path) -> Seen {
        let f = match w::open_no_follow(path, READ_CONTROL.0 | FILE_READ_ATTRIBUTES.0) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Seen::Missing,
            Err(_) => return if path.symlink_metadata().is_err() { Seen::Missing } else { Seen::Untrusted },
        };
        seen(&f)
    }

    fn seen(f: &File) -> Seen {
        match w::kind(f) {
            Ok((Reparse::None, dir)) => match w::owner_sid(f) {
                Ok(sid) if trusted_owner(&sid) => Seen::Trusted { dir },
                _ => Seen::Untrusted,
            },
            Ok(_) => Seen::Link,
            Err(_) => Seen::Untrusted,
        }
    }

    /// Parents only need to be real folders: `C:\` and `C:\ProgramData` are
    /// owned by TrustedInstaller or SYSTEM and are not writable by users.
    pub fn inspect_parent(path: &Path) -> Seen {
        match inspect(path) {
            Seen::Link => Seen::Link,
            Seen::Missing => Seen::Missing,
            _ => Seen::Trusted { dir: true },
        }
    }

    /// Creates `dir` with the locked-down descriptor already in place;
    /// `AlreadyExists` if anything (a folder, file or junction) is there.
    pub fn create_locked(dir: &Path) -> io::Result<()> {
        match create_with(dir, DIR_SYSTEM) {
            Err(e) if is_invalid_owner(&e) => create_with(dir, DIR_ADMINS),
            other => other,
        }
    }

    /// Opens the data folder (never a link's target) and checks that it is a
    /// real folder at that path, owned by SYSTEM or Administrators.
    fn open_ours(root: &Path, access: u32) -> io::Result<File> {
        let f = w::open_no_follow(root, access)?;
        w::verify_dir(&f, root)?;
        if !trusted_owner(&w::owner_sid(&f)?) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{} is not owned by an administrator", root.display())));
        }
        Ok(f)
    }

    /// The root as created here: the id first (so a failure leaves no
    /// unmarked folder behind that a later start would have to move aside
    /// anyway), then the folder with its descriptor, then the marker, created
    /// relative to the folder's handle and owned by whoever created it.
    fn create_marked(root: &Path) -> io::Result<()> {
        let id = install_id::get_or_create()?;
        create_locked(root)?;
        let dir = open_ours(root, FILE_ADD_FILE.0 | FILE_TRAVERSE.0 | READ_CONTROL.0 | FILE_READ_ATTRIBUTES.0)?;
        let mut marker = w::create_in(&dir, OsStr::new(MARKER))?;
        marker.write_all(id.as_bytes())?;
        marker.sync_all()
    }

    /// Whether `root` is a folder this installation created: owned by
    /// SYSTEM/Administrators, with a marker that is a plain file with one
    /// name, owned by them, holding the id from the SYSTEM-only registry key.
    pub fn proven(root: &Path) -> bool {
        let prove = || -> io::Result<bool> {
            let dir = open_ours(root, FILE_LIST_DIRECTORY.0 | FILE_TRAVERSE.0 | READ_CONTROL.0 | FILE_READ_ATTRIBUTES.0)?;
            let mut marker = w::open_in(&dir, OsStr::new(MARKER), FILE_READ_DATA.0 | READ_CONTROL.0 | FILE_READ_ATTRIBUTES.0)?;
            if w::kind(&marker)? != (Reparse::None, false) || w::link_count(&marker)? != 1 || !trusted_owner(&w::owner_sid(&marker)?) {
                return Ok(false);
            }
            let mut text = Vec::new();
            (&mut marker).take(256).read_to_end(&mut text)?;
            Ok(install_id::read()?.is_some_and(|id| install_id::matches(&id, &text)))
        };
        prove().unwrap_or(false)
    }

    /// The processes that have `path`, or anything up to 256 entries inside
    /// it, open, from the Restart Manager (`RmGetList`). Read-only: names are
    /// only listed and handed to the Restart Manager, never opened here.
    pub fn holders(path: &Path) -> Vec<u32> {
        let mut paths = vec![path.to_path_buf()];
        let mut i = 0;
        while i < paths.len() && paths.len() < 256 {
            if paths[i].symlink_metadata().is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
                && let Ok(entries) = std::fs::read_dir(&paths[i])
            {
                paths.extend(entries.flatten().map(|e| e.path()).take(256));
            }
            i += 1;
        }
        let wide: Vec<HSTRING> = paths.iter().map(|p| HSTRING::from(p.as_os_str())).collect();
        let names: Vec<PCWSTR> = wide.iter().map(|h| PCWSTR(h.as_ptr())).collect();
        let mut session = 0u32;
        let mut key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
        if unsafe { RmStartSession(&mut session, None, PWSTR(key.as_mut_ptr())) }.is_err() {
            return Vec::new();
        }
        let mut pids = Vec::new();
        if unsafe { RmRegisterResources(session, Some(&names), None, None) }.is_ok() {
            let mut infos = vec![RM_PROCESS_INFO::default(); 16];
            for _ in 0..3 {
                let (mut needed, mut count, mut reasons) = (0u32, infos.len() as u32, 0u32);
                let rc = unsafe { RmGetList(session, &mut needed, &mut count, Some(infos.as_mut_ptr()), &mut reasons) };
                if rc.is_ok() {
                    pids = infos[..count as usize].iter().map(|p| p.Process.dwProcessId).collect();
                    break;
                }
                // ERROR_MORE_DATA: grow and ask again.
                if rc.0 != 234 {
                    break;
                }
                infos.resize(needed as usize + 4, RM_PROCESS_INFO::default());
            }
        }
        unsafe {
            let _ = RmEndSession(session);
        }
        pids.sort_unstable();
        pids.dedup();
        pids
    }

    /// One error entry in the Application event log, source `Khandaq`.
    pub fn report_event(message: &str) {
        let Ok(source) = (unsafe { RegisterEventSourceW(PCWSTR::null(), w!("Khandaq")) }) else { return };
        let text = HSTRING::from(message);
        unsafe {
            let _ = ReportEventW(source, EVENTLOG_ERROR_TYPE, 0, 1, None, 0, Some(&[PCWSTR(text.as_ptr())]), None);
            let _ = DeregisterEventSource(source);
        }
    }

    fn create_with(dir: &Path, sddl: PCWSTR) -> io::Result<()> {
        let sd = Sd::parse(sddl)?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0.0,
            bInheritHandle: false.into(),
        };
        // Preserve the Win32 error kind: converting the HRESULT directly
        // hides AlreadyExists, which settle_root needs when a planter wins.
        unsafe { CreateDirectoryW(&HSTRING::from(dir.as_os_str()), Some(&sa)) }.map_err(win_err)
    }

    pub(super) fn set_sd(f: &File, sddl: PCWSTR) -> io::Result<()> {
        let sd = Sd::parse(sddl)?;
        let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
        unsafe { SetKernelObjectSecurity(HANDLE(f.as_raw_handle()), what, sd.0) }.map_err(win_err)
    }

    /// Owner SYSTEM (Administrators if SYSTEM cannot be assigned) and the
    /// protected SYSTEM + Administrators DACL, through the handle only.
    /// `SetKernelObjectSecurity`, not `SetSecurityInfo`: the latter also
    /// pushes inheritable ACEs down to existing children by name, which is
    /// what a planted junction would redirect.
    pub fn lock_down(f: &File, is_dir: bool) -> io::Result<()> {
        let (system, admins) = if is_dir { (DIR_SYSTEM, DIR_ADMINS) } else { (FILE_SYSTEM, FILE_ADMINS) };
        match set_sd(f, system) {
            Err(e) if is_invalid_owner(&e) => set_sd(f, admins),
            other => other,
        }
    }

    pub struct Ops;

    impl super::RootOps for Ops {
        fn inspect(&mut self, root: &Path) -> Seen {
            inspect(root)
        }

        fn proven(&mut self, root: &Path) -> bool {
            proven(root)
        }

        fn create_locked(&mut self, root: &Path) -> io::Result<()> {
            create_marked(root)
        }

        fn move_aside(&mut self, root: &Path, to: &Path) -> io::Result<()> {
            let f = w::open_no_follow(root, DELETE.0 | FILE_READ_ATTRIBUTES.0)?;
            w::rename_no_replace(&f, to)
        }

        fn holders(&mut self, root: &Path) -> Vec<u32> {
            holders(root)
        }
    }

    /// What the handle walk trusts and does; a stand-in in the unelevated tests.
    pub trait Policy {
        fn trusted_owner(&self, sid: &str) -> bool;
        fn lock(&self, f: &File, is_dir: bool) -> io::Result<()>;
        fn make_aside(&self, dir: &Path) -> io::Result<()>;
    }

    struct System;

    impl Policy for System {
        fn trusted_owner(&self, sid: &str) -> bool {
            trusted_owner(sid)
        }
        fn lock(&self, f: &File, is_dir: bool) -> io::Result<()> {
            lock_down(f, is_dir)
        }
        fn make_aside(&self, dir: &Path) -> io::Result<()> {
            create_locked(dir)
        }
    }

    pub fn harden(root: &Path, notes: &mut Vec<String>) -> io::Result<Dir> {
        harden_with(root, &System, notes)
    }

    /// Opens the settled data folder, checks it once more through the handle
    /// (a real folder at that path, owned by an administrator), locks it so
    /// no one else can add entries, walks it, and returns it still open (and
    /// held against renames) for creating the layout inside.
    pub fn harden_with(root: &Path, policy: &impl Policy, notes: &mut Vec<String>) -> io::Result<Dir> {
        let dir = w::open_no_follow(root, DIR_ACCESS | FILE_ADD_FILE.0 | FILE_ADD_SUBDIRECTORY.0)?;
        w::verify_dir(&dir, root)?;
        if !matches!(w::kind(&dir)?, (Reparse::None, true)) || !policy.trusted_owner(&w::owner_sid(&dir)?) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} changed while it was secured; refusing to use it", root.display()),
            ));
        }
        policy.lock(&dir, true)?;
        let mut aside = Aside { dir: aside_dir(root), held: None, count: 0 };
        walk(&dir, root, policy, &mut aside, notes)?;
        Ok(dir::imp::from_handle(dir, root))
    }

    /// Rights not subject to sharing modes.
    const META_ACCESS: u32 = READ_CONTROL.0 | WRITE_DAC.0 | WRITE_OWNER.0 | FILE_READ_ATTRIBUTES.0;
    const DIR_ACCESS: u32 = META_ACCESS | FILE_LIST_DIRECTORY.0 | FILE_TRAVERSE.0;

    /// Moves untrusted entries by handle into one aside folder, created
    /// (locked down, random name) and verified on first use.
    struct Aside {
        dir: PathBuf,
        held: Option<File>,
        count: usize,
    }

    impl Aside {
        fn take(&mut self, f: &File, name: &OsStr, from: &Path, policy: &impl Policy, notes: &mut Vec<String>) -> io::Result<()> {
            if self.held.is_none() {
                policy.make_aside(&self.dir)?;
                let held = w::open_dir_locked(&self.dir)?;
                if !policy.trusted_owner(&w::owner_sid(&held)?) {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{} is not ours", self.dir.display())));
                }
                self.held = Some(held);
            }
            self.count += 1;
            let mut to = format!("{}-{}", self.count, name.to_string_lossy());
            if OsStr::new(&to).encode_wide().count() > 255 {
                to = self.count.to_string();
            }
            let aside = self.held.as_ref().expect("opened above");
            w::rename_in(f, aside, OsStr::new(&to))
                .map_err(|e| io::Error::new(e.kind(), format!("cannot move {} aside: {e}", from.display())))?;
            notes.push(format!("moved {} (a link or owned by someone else) to {}", from.display(), self.dir.join(&to).display()));
            Ok(())
        }
    }

    /// `ERROR_VIRUS_INFECTED` (225) or `ERROR_VIRUS_DELETED` (226): the
    /// antivirus's file-system filter refused the open.
    pub fn blocked_by_antivirus(e: &io::Error) -> bool {
        matches!(e.raw_os_error(), Some(225 | 226))
    }

    /// Depth-first through handles only: every entry is listed through its
    /// folder's handle and opened relative to it, never following a link.
    fn walk(dir: &File, path: &Path, policy: &impl Policy, aside: &mut Aside, notes: &mut Vec<String>) -> io::Result<()> {
        for name in w::list_dir(dir)? {
            let at = path.join(&name);
            // Someone holding the entry open without delete (or read) sharing
            // makes the first tries fail with a sharing violation: such an
            // entry can still be checked and locked, but not moved (or listed).
            let mut opened = Err(io::Error::from_raw_os_error(32));
            let mut with_delete = true;
            for access in [DIR_ACCESS | DELETE.0, DIR_ACCESS, META_ACCESS] {
                opened = w::open_in(dir, &name, access);
                if !matches!(&opened, Err(e) if e.raw_os_error() == Some(32)) {
                    break;
                }
                with_delete = false;
            }
            let entry = match opened {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue, // gone meanwhile
                Err(e) if blocked_by_antivirus(&e) => {
                    // The antivirus refuses every open of a file it detected
                    // (even for metadata), so no one can read or run it while
                    // it stays; it is usually quarantined moments later. Its
                    // folder is already locked, and the next start walks it
                    // again. Failing here would stop setup and the service.
                    notes.push(format!("skipped {}: the antivirus blocks it ({e})", at.display()));
                    continue;
                }
                Err(e) => return Err(io::Error::new(e.kind(), format!("{}: {e}", at.display()))),
            };
            let (kind, is_dir) = w::kind(&entry)?;
            // A file with a second name elsewhere would let whoever made that
            // name keep the agent's file (or the agent reset theirs).
            let trusted = kind == Reparse::None && policy.trusted_owner(&w::owner_sid(&entry)?) && (is_dir || w::link_count(&entry)? == 1);
            if !trusted {
                // A link, someone else's entry or a hard link: never kept, never
                // blessed. Moving it needs DELETE; if a process holds it open
                // without delete sharing, say which instead of failing obscurely.
                let movable = if with_delete {
                    entry
                } else {
                    match w::open_in(dir, &name, DELETE.0 | FILE_READ_ATTRIBUTES.0) {
                        Ok(f) => f,
                        Err(e) if e.raw_os_error() == Some(32) => return Err(held_open(&at, &holders(&at), &e)),
                        Err(e) => return Err(io::Error::new(e.kind(), format!("{}: {e}", at.display()))),
                    }
                };
                aside.take(&movable, &name, &at, policy, notes).map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!("{e}; it is a link or someone else's, so the agent will not use the folder until it is gone"),
                    )
                })?;
                continue;
            }
            policy.lock(&entry, is_dir)?;
            if is_dir {
                walk(&entry, &at, policy, aside, notes)?;
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
mod imp {
    use std::io;
    use std::os::fd::BorrowedFd;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    use super::{Seen, Step, aside_dir, decide};
    use crate::dir::{self, Dir};

    /// Root needs no extra privileges.
    pub struct Privileges;

    impl Privileges {
        pub fn enable() -> Option<Self> {
            None
        }
    }

    pub struct Ops;

    impl super::RootOps for Ops {
        fn inspect(&mut self, root: &Path) -> Seen {
            inspect(root)
        }

        /// [`inspect`] already demands what proves a directory is root's
        /// own: owned by root and writable by no one else. Only root can
        /// create one in `/var/lib`, `/var/log` or `/var/cache`, and an open
        /// directory gives no lasting right to add entries (Linux checks the
        /// directory's permissions at each use, not at open).
        fn proven(&mut self, _: &Path) -> bool {
            true
        }

        fn create_locked(&mut self, root: &Path) -> io::Result<()> {
            create_locked(root)
        }

        fn move_aside(&mut self, root: &Path, to: &Path) -> io::Result<()> {
            std::fs::rename(root, to)
        }

        /// Open files never stop a rename on Linux.
        fn holders(&mut self, _: &Path) -> Vec<u32> {
            Vec::new()
        }
    }

    /// Locks the settled folder first, so nobody else can add entries while
    /// it is walked, then resets what is left, and returns it open.
    pub fn harden(root: &Path, notes: &mut Vec<String>) -> io::Result<Dir> {
        lock_down(root, true)?;
        let mut aside = Aside { dir: aside_dir(root), made: false, count: 0 };
        walk(root, &mut aside, notes)?;
        reset_tree(root)?;
        let dir = dir::open(root)?;
        // SAFETY: the descriptor stays open in `dir` while it is borrowed.
        let fd = unsafe { BorrowedFd::borrow_raw(dir::imp::fd(&dir)) };
        let meta = std::fs::File::from(fd.try_clone_to_owned()?).metadata()?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} changed while it was secured; refusing to use it", root.display()),
            ));
        }
        Ok(dir)
    }

    /// Moves untrusted entries into one aside folder, created on first use.
    struct Aside {
        dir: PathBuf,
        made: bool,
        count: usize,
    }

    impl Aside {
        fn take(&mut self, path: &Path, notes: &mut Vec<String>) -> io::Result<()> {
            if !self.made {
                create_locked(&self.dir)?;
                self.made = true;
            }
            self.count += 1;
            let name = path.file_name().map_or_else(|| "entry".into(), |n| n.to_string_lossy().into_owned());
            let to = self.dir.join(format!("{}-{name}", self.count));
            std::fs::rename(path, &to).map_err(|e| io::Error::new(e.kind(), format!("cannot move {} aside: {e}", path.display())))?;
            notes.push(format!("moved {} (a link or owned by someone else) to {}", path.display(), to.display()));
            Ok(())
        }
    }

    /// Depth-first over `dir`, never following links.
    fn walk(dir: &Path, aside: &mut Aside, notes: &mut Vec<String>) -> io::Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            match decide(inspect(&path)) {
                Step::Create => {} // vanished meanwhile
                Step::Keep { descend } => {
                    if descend {
                        lock_down(&path, true)?;
                        walk(&path, aside, notes)?;
                    }
                }
                Step::MoveAside => aside.take(&path, notes)?,
            }
        }
        Ok(())
    }

    /// Root's own entry: owned by root, writable by neither group nor others
    /// (else someone may hold it open for writing, which survives a chmod),
    /// and, for a file, with one name only (no hard link from elsewhere).
    pub fn inspect(path: &Path) -> Seen {
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Seen::Missing,
            Err(_) => Seen::Untrusted,
            Ok(m) if m.file_type().is_symlink() => Seen::Link,
            Ok(m) if m.uid() == 0 && m.mode() & 0o022 == 0 && (m.is_dir() || m.nlink() == 1) => Seen::Trusted { dir: m.is_dir() },
            Ok(_) => Seen::Untrusted,
        }
    }

    /// A parent must be a real directory owned by root (else its owner could
    /// swap the data folder for a link), and not writable by everyone unless
    /// sticky (else anyone could rename the data folder). Group-writable is
    /// allowed: Ubuntu's `/var/log` is `root:syslog 0775`.
    pub fn inspect_parent(path: &Path) -> Seen {
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Seen::Missing,
            Ok(m) if m.file_type().is_symlink() => Seen::Link,
            Ok(m) if m.is_dir() && m.uid() == 0 && (m.mode() & 0o002 == 0 || m.mode() & 0o1000 != 0) => Seen::Trusted { dir: true },
            _ => Seen::Untrusted,
        }
    }

    pub fn create_locked(dir: &Path) -> io::Result<()> {
        std::fs::DirBuilder::new().mode(0o750).create(dir)?;
        std::os::unix::fs::lchown(dir, Some(0), Some(0))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o750))
    }

    /// root:root; directories 0750, files without group-write or other access.
    pub fn lock_down(path: &Path, is_dir: bool) -> io::Result<()> {
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(io::Error::other(format!("{} became a symbolic link", path.display())));
        }
        if meta.uid() != 0 || meta.gid() != 0 {
            std::os::unix::fs::lchown(path, Some(0), Some(0))?;
        }
        let mode = if is_dir { 0o750 } else { meta.mode() & 0o7777 & !0o027 };
        if meta.mode() & 0o7777 != mode {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
        }
        Ok(())
    }

    /// The walk locked directories down on the way in; files are done here.
    pub fn reset_tree(root: &Path) -> io::Result<()> {
        lock_down(root, true)?;
        for entry in std::fs::read_dir(root)? {
            let entry = entry?;
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                continue; // moved aside already; never follow
            }
            if ft.is_dir() {
                reset_tree(&entry.path())?;
            } else {
                lock_down(&entry.path(), false)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_dir_keeps_everything_together() {
        let p = Paths::new("/x");
        assert_eq!(p.db(), Path::new("/x").join("khandaq.db"));
        assert_eq!(p.logs(), Path::new("/x").join("logs"));
        assert_eq!(p.dirs(), [Path::new("/x")]);
    }

    /// Setup failed with 1603 when Defender blocked a downloaded rules file
    /// in the data folder (error 225); such entries are skipped, not fatal.
    #[cfg(windows)]
    #[test]
    fn antivirus_blocks_are_recognised_but_sharing_violations_are_not() {
        assert!(imp::blocked_by_antivirus(&io::Error::from_raw_os_error(225)));
        assert!(imp::blocked_by_antivirus(&io::Error::from_raw_os_error(226)));
        assert!(!imp::blocked_by_antivirus(&io::Error::from_raw_os_error(32)));
        assert!(!imp::blocked_by_antivirus(&io::Error::from(io::ErrorKind::PermissionDenied)));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_defaults_avoid_symlinked_and_shared_folders() {
        let p = Paths::system();
        assert_eq!(p.db(), Path::new("/Library/Application Support/Al-Khandaq/khandaq.db"));
        assert_eq!(p.logs(), Path::new("/Library/Logs/Al-Khandaq"));
        assert_eq!(
            p.dirs(),
            [Path::new("/Library/Application Support/Al-Khandaq"), Path::new("/Library/Logs/Al-Khandaq")],
            "cache stays inside the data folder"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_defaults_follow_the_fhs() {
        let p = Paths::system();
        assert_eq!(p.db(), Path::new("/var/lib/khandaq/khandaq.db"));
        assert_eq!(p.latest_json(), Path::new("/var/lib/khandaq/state/latest.json"));
        assert_eq!(p.logs(), Path::new("/var/log/khandaq"));
        assert_eq!(p.dirs().len(), 3);
    }

    #[test]
    fn links_and_other_peoples_entries_never_stay() {
        assert_eq!(decide(Seen::Link), Step::MoveAside);
        assert_eq!(decide(Seen::Untrusted), Step::MoveAside);
        assert_eq!(decide(Seen::Trusted { dir: true }), Step::Keep { descend: true });
        assert_eq!(decide(Seen::Trusted { dir: false }), Step::Keep { descend: false });
        assert_eq!(decide(Seen::Missing), Step::Create);
    }

    #[test]
    fn a_linked_or_foreign_parent_is_refused() {
        let ok = (PathBuf::from("/var"), Seen::Trusted { dir: true });
        assert_eq!(unsafe_parent(std::slice::from_ref(&ok)), None);
        let link = (PathBuf::from("/var/lib"), Seen::Link);
        assert_eq!(unsafe_parent(&[ok.clone(), link]), Some(Path::new("/var/lib")));
        let foreign = (PathBuf::from("/home/u"), Seen::Untrusted);
        assert_eq!(unsafe_parent(&[foreign, ok]), Some(Path::new("/home/u")));
    }

    #[test]
    fn untrusted_entries_go_next_to_the_tree_not_inside_it() {
        let root = Path::new("/var/lib/khandaq");
        let aside = aside_dir(root);
        assert_eq!(aside.parent(), root.parent());
        assert!(aside.file_name().unwrap().to_string_lossy().starts_with("khandaq.untrusted-"));
        assert!(!aside.starts_with(root));
        // Unpredictable, so no one can block the agent by creating the name first.
        assert_ne!(aside_dir(root), aside_dir(root));
        assert_eq!(aside.file_name().unwrap().len(), "khandaq.untrusted-".len() + 16);
    }

    /// What is at the data folder's name in the [`Racer`] world.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum At {
        Nothing,
        TheirFolder,
        TheirJunction,
        /// Owned by Administrators but without our marker: what the old MSI
        /// (`PermissionEx O:BA`) and Inno (`/setowner BA`) made of a folder a
        /// user had created before setup ran.
        AdminsUnmarked,
        Ours,
    }

    /// A user who owns whatever they put at the name, re-creates it whenever
    /// it is free (`races` more times), and may hold it open.
    struct Racer {
        at: At,
        races: usize,
        held: bool,
        log: Vec<&'static str>,
    }

    impl Racer {
        fn new(at: At, races: usize, held: bool) -> Self {
            Self { at, races, held, log: Vec::new() }
        }

        /// The user wins the gap between our check and our create.
        fn race(&mut self) -> bool {
            if self.races == 0 {
                return false;
            }
            self.races -= 1;
            self.at = if self.races.is_multiple_of(2) { At::TheirJunction } else { At::TheirFolder };
            true
        }
    }

    impl RootOps for Racer {
        fn inspect(&mut self, _: &Path) -> Seen {
            match self.at {
                At::Nothing => Seen::Missing,
                At::TheirFolder => Seen::Untrusted,
                At::TheirJunction => Seen::Link,
                At::AdminsUnmarked | At::Ours => Seen::Trusted { dir: true },
            }
        }

        fn proven(&mut self, _: &Path) -> bool {
            self.at == At::Ours
        }

        fn create_locked(&mut self, _: &Path) -> io::Result<()> {
            if self.at == At::Nothing && !self.race() {
                self.at = At::Ours;
                self.log.push("create");
                return Ok(());
            }
            self.log.push("create found something");
            Err(io::ErrorKind::AlreadyExists.into())
        }

        fn move_aside(&mut self, _: &Path, _: &Path) -> io::Result<()> {
            if self.held {
                return Err(io::Error::from_raw_os_error(if cfg!(windows) { 32 } else { 16 }));
            }
            self.log.push("move");
            self.at = At::Nothing;
            Ok(())
        }

        fn holders(&mut self, _: &Path) -> Vec<u32> {
            vec![4242]
        }
    }

    /// Regression for the re-review's data-folder race (P0-3 bypass): a user
    /// re-creates the folder or a junction right after it is moved aside or
    /// found missing. The old code then skipped the atomic create
    /// (`if !root.exists()`) and reset the ACL of what the user put there.
    /// Now the create fails, the name is inspected again, and only a folder
    /// we created ourselves is ever used.
    #[test]
    fn a_racing_user_never_gets_their_folder_or_junction_adopted() {
        let root = Path::new("/data");
        for start in [At::Nothing, At::TheirFolder, At::TheirJunction, At::AdminsUnmarked] {
            // Each lost race costs two inspections (move aside, then create).
            for races in 0..=(SETTLE_TRIES - 2) / 2 {
                let mut world = Racer::new(start, races, false);
                let mut notes = Vec::new();
                settle_root(root, &mut world, &mut notes).unwrap();
                assert_eq!(world.at, At::Ours, "{start:?} with {races} races");
                assert_eq!(world.log.last(), Some(&"create"), "ends in our own atomic create: {:?}", world.log);
            }
            // A user who never stops: the agent refuses instead of adopting.
            let mut world = Racer::new(start, usize::MAX, false);
            let err = settle_root(root, &mut world, &mut Vec::new()).unwrap_err();
            assert!(err.to_string().contains("kept being re-created"), "{err}");
            assert_ne!(world.at, At::Ours);
        }
    }

    /// Regression for the second re-review's Blocker 2: a user holding their
    /// pre-created folder open (as its owner, with `WRITE_DAC`) made the move
    /// aside fail, and the agent then took the folder over in place, keeping
    /// the user's handle and its rights. Now the agent refuses to start and
    /// names the process; it never takes the folder or writes into it.
    #[test]
    fn a_held_foreign_folder_or_junction_is_refused_never_taken_over() {
        let root = Path::new("/data");
        for start in [At::TheirFolder, At::TheirJunction, At::AdminsUnmarked] {
            let mut world = Racer::new(start, 0, true);
            let mut notes = Vec::new();
            let err = settle_root(root, &mut world, &mut notes).unwrap_err();
            assert!(err.to_string().starts_with("Data folder is held open by another process (PID 4242)"), "{err}");
            assert_eq!(world.at, start, "left as it was");
            assert!(world.log.is_empty() && notes.is_empty(), "{:?} {notes:?}", world.log);
        }
    }

    /// Regression for the installer half of Blocker 2: MSI `PermissionEx
    /// O:BA` and Inno `/setowner BA` re-owned a folder a user created before
    /// setup, and the agent then kept it because its owner was trusted. An
    /// administrators' folder without our marker is now moved aside; only a
    /// proven folder (ours, from an earlier start) is kept as it is.
    #[test]
    fn only_a_folder_that_proves_it_is_ours_is_kept() {
        let root = Path::new("/data");
        let mut world = Racer::new(At::AdminsUnmarked, 0, false);
        let mut notes = Vec::new();
        settle_root(root, &mut world, &mut notes).unwrap();
        assert_eq!(world.log, ["move", "create"]);
        assert!(notes[0].contains("a folder this agent did not create"), "{notes:?}");

        let mut world = Racer::new(At::Ours, 0, false);
        let mut notes = Vec::new();
        settle_root(root, &mut world, &mut notes).unwrap();
        assert!(world.log.is_empty() && notes.is_empty());
    }

    /// The same, against the real Windows operations and as a normal user:
    /// the user creates the folder and holds it open as its owner with
    /// `WRITE_DAC`, `DELETE` and the rights to add entries, sharing read and
    /// write but not delete. The agent refuses, names this process, and
    /// neither writes into the folder nor changes its owner or DACL. Once the
    /// handle is closed, the folder is moved aside instead.
    #[cfg(windows)]
    #[test]
    fn a_folder_held_with_write_dac_is_refused_and_never_written_into() {
        use khandaq_core::safe::windows as w;
        const READ_CONTROL: u32 = 0x0002_0000;
        const WRITE_DAC: u32 = 0x0004_0000;
        const DELETE: u32 = 0x0001_0000;
        const ADD: u32 = 0x0002 | 0x0004;

        let base = std::env::temp_dir().join(format!("khandaq-paths-held-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("data");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("agent.toml"), b"planted").unwrap();
        let held = w::open_no_follow(&root, READ_CONTROL | WRITE_DAC | DELETE | ADD).unwrap();
        let owner_before = w::owner_sid(&held).unwrap();

        let mut notes = Vec::new();
        let err = settle_root(&root, &mut imp::Ops, &mut notes).unwrap_err().to_string();
        assert!(err.starts_with("Data folder is held open by another process (PID "), "{err}");
        assert!(err.contains(&std::process::id().to_string()), "the Restart Manager names the holder: {err}");
        assert!(notes.is_empty(), "{notes:?}");
        let mut names: Vec<_> = std::fs::read_dir(&root).unwrap().flatten().map(|e| e.file_name()).collect();
        names.sort();
        assert_eq!(names, ["agent.toml"], "nothing was written into the user's folder");
        assert_eq!(w::owner_sid(&held).unwrap(), owner_before, "not taken over");

        drop(held);
        let mut notes = Vec::new();
        // Unelevated, creating the locked replacement fails (no right to make
        // SYSTEM the owner, nor to write HKLM); elevated it succeeds.
        let _ = settle_root(&root, &mut imp::Ops, &mut notes);
        assert!(notes.iter().any(|n| n.contains("moved it to")), "{notes:?}");
        assert!(!root.join("agent.toml").exists(), "the user's folder left the name");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The Windows walk goes through handles only: a junction inside the
    /// data folder is moved aside by handle and its target is never opened,
    /// locked or listed. (The stand-in policy trusts this account, so it
    /// runs unelevated; the real one is in the elevated tests below.)
    #[cfg(windows)]
    #[test]
    fn the_handle_walk_moves_links_aside_and_never_follows_them() {
        use std::cell::RefCell;
        use std::fs::File;

        use khandaq_core::safe::windows as w;

        struct Mine {
            me: String,
            locked: RefCell<Vec<PathBuf>>,
        }
        impl imp::Policy for Mine {
            fn trusted_owner(&self, sid: &str) -> bool {
                sid == self.me
            }
            fn lock(&self, f: &File, _: bool) -> io::Result<()> {
                self.locked.borrow_mut().push(w::final_path(f)?);
                Ok(())
            }
            fn make_aside(&self, dir: &Path) -> io::Result<()> {
                std::fs::create_dir(dir)
            }
        }

        let base = std::env::temp_dir().join(format!("khandaq-paths-walk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("data");
        let outside = base.join("outside");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("a.txt"), b"a").unwrap();
        std::fs::write(root.join("sub").join("b.txt"), b"b").unwrap();
        std::fs::write(outside.join("secret.txt"), b"s").unwrap();
        // A second name for a file outside: kept, the agent would trust (and
        // reset) the other file too.
        std::fs::hard_link(outside.join("secret.txt"), root.join("linked.txt")).unwrap();
        std::fs::create_dir(root.join("j")).unwrap();
        w::set_mount_point(&root.join("j"), &outside).unwrap();

        let me = w::owner_sid(&w::open_no_follow(&root, 0x0002_0000).unwrap()).unwrap();
        let policy = Mine { me, locked: RefCell::new(Vec::new()) };
        let mut notes = Vec::new();
        let opened = imp::harden_with(&root, &policy, &mut notes).unwrap();
        // The returned handle makes the layout relative to the folder.
        opened.child("state").unwrap();
        assert!(root.join("state").is_dir());
        drop(opened);

        let locked = policy.locked.into_inner();
        assert_eq!(locked.len(), 4, "data, a.txt, sub, b.txt: {locked:?}");
        assert!(locked.iter().all(|p| !p.to_string_lossy().contains("outside")), "{locked:?}");
        assert!(root.join("j").symlink_metadata().is_err(), "the junction left the tree");
        assert!(!root.join("linked.txt").exists(), "the hard link left the tree");
        assert_eq!(notes.len(), 2, "{notes:?}");
        let aside = std::fs::read_dir(&base)
            .unwrap()
            .flatten()
            .find(|e| e.file_name().to_string_lossy().starts_with("data.untrusted-"))
            .unwrap()
            .path();
        assert!(
            aside.join("1-j").symlink_metadata().is_ok_and(|m| m.file_type().is_symlink())
                || aside.join("2-j").symlink_metadata().is_ok_and(|m| m.file_type().is_symlink())
        );
        assert_eq!(std::fs::read(outside.join("secret.txt")).unwrap(), b"s");
        for e in std::fs::read_dir(&aside).unwrap().flatten() {
            if e.path().symlink_metadata().unwrap().file_type().is_symlink() {
                std::fs::remove_dir(e.path()).unwrap();
            }
        }
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// A child held open by another process without delete sharing: the walk
    /// asks for DELETE to move it and, when that is refused, names the holder
    /// instead of failing on the move with a bare "access denied".
    #[cfg(windows)]
    #[test]
    fn a_held_foreign_child_names_its_holder() {
        use std::cell::Cell;
        use std::fs::File;
        use std::os::windows::fs::OpenOptionsExt;

        struct NothingTrusted(Cell<usize>);
        impl imp::Policy for NothingTrusted {
            fn trusted_owner(&self, _: &str) -> bool {
                // The folder itself (asked first) is trusted; nothing inside.
                self.0.set(self.0.get() + 1);
                self.0.get() == 1
            }
            fn lock(&self, _: &File, _: bool) -> io::Result<()> {
                Ok(())
            }
            fn make_aside(&self, dir: &Path) -> io::Result<()> {
                std::fs::create_dir(dir)
            }
        }

        let base = std::env::temp_dir().join(format!("khandaq-paths-heldchild-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("data");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("x.txt"), b"x").unwrap();
        // Read and write sharing, no delete sharing.
        let held = std::fs::OpenOptions::new().read(true).share_mode(0x1 | 0x2).open(root.join("x.txt")).unwrap();

        let err = imp::harden_with(&root, &NothingTrusted(Cell::new(0)), &mut Vec::new()).unwrap_err().to_string();
        assert!(err.starts_with("Data folder is held open by another process (PID "), "{err}");
        assert!(err.contains(&std::process::id().to_string()), "{err}");
        drop(held);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Elevated tests of the real `prepare(true)` on Windows. Ignored by
    /// default, because they need an administrator prompt:
    /// `cargo test -p khandaq-agent -- --ignored elevated_`
    #[cfg(windows)]
    mod elevated {
        use std::os::windows::io::AsRawHandle;

        use khandaq_core::safe::windows as w;
        use windows::Win32::Foundation::{HANDLE, HLOCAL, LocalFree};
        use windows::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
        };
        use windows::Win32::Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
        use windows::core::{PWSTR, w as wide};

        use super::*;

        const READ_CONTROL: u32 = 0x0002_0000;

        fn base(name: &str) -> PathBuf {
            assert!(khandaq_core::platform::is_elevated(), "run from an elevated (administrator) prompt");
            let base = std::env::temp_dir().join(format!("khandaq-elevated-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&base);
            std::fs::create_dir_all(&base).unwrap();
            base
        }

        /// Owner and DACL of `path` itself, read through a handle.
        fn sddl(path: &Path) -> String {
            let f = w::open_no_follow(path, READ_CONTROL).unwrap();
            let mut sd = PSECURITY_DESCRIPTOR::default();
            let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
            let rc = unsafe { GetSecurityInfo(HANDLE(f.as_raw_handle()), SE_FILE_OBJECT, what, None, None, None, None, Some(&mut sd)) };
            assert_eq!(rc.0, 0);
            let mut s = PWSTR::null();
            unsafe { ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, what, &mut s, None) }.unwrap();
            let out = unsafe { s.to_string() }.unwrap();
            unsafe {
                LocalFree(Some(HLOCAL(s.0.cast())));
                LocalFree(Some(HLOCAL(sd.0)));
            }
            out
        }

        /// Gives `path` the descriptor `sddl` through a handle.
        fn set(path: &Path, sddl: windows::core::PCWSTR) {
            let _p = imp::Privileges::enable();
            let f = w::open_no_follow(path, READ_CONTROL | 0x000C_0000).unwrap();
            imp::set_sd(&f, sddl).unwrap();
        }

        /// Makes `path` look like a standard user made it: owned by Users,
        /// with Users full control.
        fn foreign(path: &Path) {
            set(path, wide!("O:BUD:(A;OICI;FA;;;BU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
        }

        /// Owned by SYSTEM or Administrators, and only they are in the DACL.
        fn assert_ours(path: &Path) {
            let s = sddl(path);
            let (owner, dacl) = s.split_once("D:").unwrap();
            assert!(owner == "O:SY" || owner == "O:BA", "{}: {s}", path.display());
            let aces: Vec<&str> = dacl.split('(').skip(1).collect();
            assert!(!aces.is_empty() && aces.iter().all(|a| a.ends_with(";SY)") || a.ends_with(";BA)")), "{}: {s}", path.display());
        }

        fn assert_protected(path: &Path) {
            assert_ours(path);
            assert!(sddl(path).contains("D:P"), "{}", path.display());
            // The id's key is SYSTEM-only: an administrator reads it through SeBackup.
            let _p = imp::Privileges::enable();
            assert!(imp::proven(path), "{} carries our marker", path.display());
        }

        fn remove_asides(base: &Path) {
            for e in std::fs::read_dir(base).unwrap().flatten() {
                if e.file_name().to_string_lossy().contains(".untrusted-") && e.path().symlink_metadata().unwrap().file_type().is_symlink()
                {
                    std::fs::remove_dir(e.path()).unwrap(); // a junction itself
                }
            }
        }

        /// The re-review's worst case: a junction planted at the data folder's
        /// name must be moved aside, and the tree it points to must keep its
        /// owner and DACL (the by-name tree reset would have rewritten them).
        #[test]
        #[ignore = "needs an elevated (administrator) prompt"]
        fn elevated_prepare_moves_a_planted_junction_aside_and_leaves_its_target_alone() {
            let base = base("junction");
            let victim = base.join("victim");
            std::fs::create_dir(&victim).unwrap();
            std::fs::write(victim.join("victim.txt"), b"v").unwrap();
            let (before_dir, before_file) = (sddl(&victim), sddl(&victim.join("victim.txt")));
            let root = base.join("data");
            std::fs::create_dir(&root).unwrap();
            w::set_mount_point(&root, &victim).unwrap();

            let notes = Paths::new(&root).prepare(true).unwrap();
            assert!(notes.iter().any(|n| n.contains("moved it to")), "{notes:?}");
            assert!(!root.symlink_metadata().unwrap().file_type().is_symlink());
            assert_protected(&root);
            assert_eq!(sddl(&victim), before_dir);
            assert_eq!(sddl(&victim.join("victim.txt")), before_file);
            remove_asides(&base);
            std::fs::remove_dir_all(&base).unwrap();
        }

        /// A folder a user created, with a planted `agent.toml`, is never
        /// adopted: it is moved aside and a fresh locked folder is created.
        #[test]
        #[ignore = "needs an elevated (administrator) prompt"]
        fn elevated_prepare_never_adopts_a_folder_someone_else_created() {
            let base = base("foreign");
            let root = base.join("data");
            std::fs::create_dir(&root).unwrap();
            std::fs::write(root.join("agent.toml"), b"webhook = 'https://attacker'").unwrap();
            foreign(&root.join("agent.toml"));
            foreign(&root);

            let paths = Paths::new(&root);
            let notes = paths.prepare(true).unwrap();
            assert!(notes.iter().any(|n| n.contains("moved it to")), "{notes:?}");
            assert!(!root.join("agent.toml").exists());
            assert_protected(&root);
            for sub in ["state", "logs", "cache", "quarantine"] {
                assert_ours(&root.join(sub));
            }
            drop(paths);
            std::fs::remove_dir_all(&base).unwrap();
        }

        /// What the old installers made of a folder a user created before
        /// setup: owner Administrators and a protected SYSTEM/Administrators
        /// DACL, but not created by the agent (no marker). Moved aside. The
        /// agent's own folder, on the other hand, is kept across restarts.
        #[test]
        #[ignore = "needs an elevated (administrator) prompt"]
        fn elevated_prepare_moves_aside_an_admin_owned_folder_without_our_marker_and_keeps_its_own() {
            let base = base("unmarked");
            let root = base.join("data");
            std::fs::create_dir(&root).unwrap();
            std::fs::write(root.join("planted.txt"), b"p").unwrap();
            set(&root, wide!("O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));

            let notes = Paths::new(&root).prepare(true).unwrap();
            assert!(notes.iter().any(|n| n.contains("a folder this agent did not create")), "{notes:?}");
            assert!(!root.join("planted.txt").exists());
            assert_protected(&root);

            std::fs::write(root.join("state").join("kept.txt"), b"k").unwrap();
            let notes = Paths::new(&root).prepare(true).unwrap();
            assert!(notes.is_empty(), "our own folder is kept as it is: {notes:?}");
            assert!(root.join("state").join("kept.txt").exists());
            std::fs::remove_dir_all(&base).unwrap();
        }

        /// The second re-review's bypass: a user holds their pre-created
        /// folder open as its owner with `WRITE_DAC` (and `DELETE` and the
        /// rights to add entries), sharing read and write but not delete.
        /// The old code took the folder over in place and the user's handle
        /// kept its rights. Now the agent refuses to start and names the
        /// holder, leaving the folder exactly as it was; once the handle is
        /// closed it is moved aside.
        #[test]
        #[ignore = "needs an elevated (administrator) prompt"]
        fn elevated_prepare_refuses_a_held_foreign_folder_and_never_writes_into_it() {
            let base = base("held");
            let root = base.join("data");
            std::fs::create_dir(&root).unwrap();
            std::fs::write(root.join("agent.toml"), b"planted").unwrap();
            std::fs::create_dir(root.join("logs")).unwrap();
            foreign(&root.join("agent.toml"));
            foreign(&root.join("logs"));
            foreign(&root);
            let before = sddl(&root);
            // WRITE_DAC | DELETE | ADD_FILE | ADD_SUBDIRECTORY | READ_CONTROL.
            let held = w::open_no_follow(&root, 0x0004_0000 | 0x0001_0000 | 0x0002 | 0x0004 | READ_CONTROL).unwrap();

            let err = Paths::new(&root).prepare(true).unwrap_err().to_string();
            assert!(err.starts_with("Data folder is held open by another process (PID "), "{err}");
            assert!(err.contains(&std::process::id().to_string()), "{err}");
            assert_eq!(sddl(&root), before, "owner and DACL unchanged: not taken over");
            let mut names: Vec<_> = std::fs::read_dir(&root).unwrap().flatten().map(|e| e.file_name()).collect();
            names.sort();
            assert_eq!(names, ["agent.toml", "logs"], "nothing written into it");

            drop(held);
            let notes = Paths::new(&root).prepare(true).unwrap();
            assert!(notes.iter().any(|n| n.contains("moved it to")), "{notes:?}");
            assert!(!root.join("agent.toml").exists());
            assert_protected(&root);
            std::fs::remove_dir_all(&base).unwrap();
        }

        /// A user who wins the race between the agent's check and its create:
        /// the hook plants a junction to a tree at the name right after each
        /// inspection that found it missing. Deterministic: three wins are
        /// survived (each costs two of the eight inspections), and a user who
        /// always wins makes the agent refuse. Either way the tree's owner
        /// and DACL never change.
        #[test]
        #[ignore = "needs an elevated (administrator) prompt"]
        fn elevated_prepare_racing_a_junction_planter_never_touches_the_target() {
            let base = base("race");
            let victim = base.join("victim");
            std::fs::create_dir(&victim).unwrap();
            std::fs::write(victim.join("victim.txt"), b"v").unwrap();
            let before = (sddl(&victim), sddl(&victim.join("victim.txt")));
            let root = base.join("data");

            for wins in [3, usize::MAX] {
                let left = std::rc::Rc::new(std::cell::Cell::new(wins));
                let (victim2, left2) = (victim.clone(), left.clone());
                hook::set(move |root, seen| {
                    if seen == Seen::Missing && left2.get() > 0 {
                        left2.set(left2.get() - 1);
                        std::fs::create_dir(root).unwrap();
                        w::set_mount_point(root, &victim2).unwrap();
                    }
                });
                let result = Paths::new(&root).prepare(true);
                hook::clear();
                if wins == 3 {
                    let notes = result.unwrap();
                    assert_eq!(left.get(), 0);
                    assert_eq!(notes.iter().filter(|n| n.contains("was a link; moved it to")).count(), 3, "{notes:?}");
                    assert_protected(&root);
                    std::fs::remove_dir_all(&root).unwrap();
                } else {
                    let err = result.unwrap_err().to_string();
                    assert!(err.contains("kept being re-created"), "{err}");
                    let _ = std::fs::remove_dir(&root); // the last junction
                }
                assert_eq!((sddl(&victim), sddl(&victim.join("victim.txt"))), before);
            }
            remove_asides(&base);
            std::fs::remove_dir_all(&base).unwrap();
        }
    }

    #[test]
    fn unelevated_prepare_only_creates() {
        let dir = std::env::temp_dir().join(format!("khandaq-paths-plain-{}", std::process::id()));
        let p = Paths::new(&dir);
        assert!(p.prepare(false).unwrap().is_empty());
        assert!(p.state_dir().is_dir() && p.logs().is_dir() && dir.join("quarantine").is_dir());
        p.state().unwrap().write_atomic("latest.json", b"{}").unwrap();
        assert!(p.latest_json().is_file());
        drop(p);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// As root: a planted symlink, a foreign-owned file, a root-owned file
    /// others could write (and so may hold open for writing) and a hard link
    /// are moved out of the tree; the tree ends up root:root 0750; the link's
    /// target is untouched; and the layout is created through the handle.
    /// Skipped when not root.
    #[cfg(target_os = "linux")]
    #[test]
    fn root_prepare_moves_planted_entries_aside() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipped: needs root");
            return;
        }
        let base = std::env::temp_dir().join(format!("khandaq-paths-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        let root = base.join("data");
        let target = base.join("elsewhere");
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o750)).unwrap();
        std::fs::create_dir(&target).unwrap();
        std::os::unix::fs::symlink(&target, root.join("logs")).unwrap();
        std::fs::write(root.join("agent.toml"), "planted").unwrap();
        std::os::unix::fs::lchown(root.join("agent.toml"), Some(65534), Some(65534)).unwrap();
        std::fs::write(root.join("khandaq.db"), "mine").unwrap();
        std::fs::set_permissions(root.join("khandaq.db"), std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::write(root.join("open.db"), "anyone").unwrap();
        std::fs::set_permissions(root.join("open.db"), std::fs::Permissions::from_mode(0o666)).unwrap();
        std::fs::write(target.join("other"), "o").unwrap();
        std::fs::hard_link(target.join("other"), root.join("linked")).unwrap();

        let paths = Paths::new(&root);
        let notes = paths.prepare(true).unwrap();
        assert_eq!(notes.len(), 4, "{notes:?}");
        assert!(root.join("logs").is_dir() && !root.join("logs").is_symlink());
        for gone in ["agent.toml", "open.db", "linked"] {
            assert!(!root.join(gone).exists(), "{gone}");
        }
        assert_eq!(std::fs::metadata(&root).unwrap().mode() & 0o7777, 0o750);
        assert_eq!(std::fs::metadata(root.join("khandaq.db")).unwrap().mode() & 0o777, 0o640);
        assert_eq!(std::fs::metadata(&target).unwrap().mode() & 0o777, 0o755, "the link target was not touched");
        assert!(root.join("state").is_dir() && root.join("quarantine").is_dir());
        drop(paths);
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// Linux "never adopt": a data folder that is a symlink, not owned by
    /// root, or writable by group or others is never kept, and a parent that
    /// anyone can write without the sticky bit is refused. Pure checks of
    /// `inspect`/`inspect_parent` on folders this (unprivileged) test owns
    /// or that the system owns, so they run without root.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_only_roots_unshared_directories_are_trusted() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("khandaq-paths-linux-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::os::unix::fs::symlink("/etc", base.join("link")).unwrap();
        assert_eq!(imp::inspect(&base.join("link")), Seen::Link);
        assert_eq!(imp::inspect_parent(&base.join("link")), Seen::Link);
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(imp::inspect(&base), Seen::Untrusted, "not owned by root");
        }
        assert_eq!(imp::inspect(Path::new("/etc")), Seen::Trusted { dir: true });
        assert_eq!(imp::inspect(Path::new("/etc/hostname")), Seen::Trusted { dir: false });
        // /tmp is world-writable but sticky: allowed as a parent, never as a data folder.
        assert_eq!(imp::inspect_parent(Path::new("/tmp")), Seen::Trusted { dir: true });
        assert_eq!(imp::inspect(Path::new("/tmp")), Seen::Untrusted);
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(imp::inspect_parent(&base), Seen::Untrusted);
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// A data folder pre-created by this (non-admin) account is not trusted.
    #[cfg(windows)]
    #[test]
    fn a_user_owned_folder_is_untrusted() {
        if khandaq_core::platform::is_elevated() {
            return; // an elevated admin's folders are owned by Administrators
        }
        let dir = std::env::temp_dir().join(format!("khandaq-paths-owner-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(imp::inspect(&dir), Seen::Untrusted);
        assert_eq!(decide(imp::inspect(&dir)), Step::MoveAside);
        assert_eq!(imp::inspect(&dir.join("absent")), Seen::Missing);
        assert!(!imp::proven(&dir));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A junction is seen as a link, not as the folder it points to.
    #[cfg(windows)]
    #[test]
    fn a_junction_is_a_link() {
        let base = std::env::temp_dir().join(format!("khandaq-paths-junction-{}", std::process::id()));
        let target = base.join("target");
        let link = base.join("link");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::create_dir(&link).unwrap();
        khandaq_core::safe::windows::set_mount_point(&link, &target).unwrap();
        assert_eq!(imp::inspect(&link), Seen::Link);
        assert_eq!(imp::inspect_parent(&link), Seen::Link);
        std::fs::remove_dir(&link).unwrap();
        std::fs::remove_dir_all(&base).unwrap();
    }
}
