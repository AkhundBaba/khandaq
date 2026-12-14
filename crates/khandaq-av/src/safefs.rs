//! Link-safe file operations for quarantine and restore, which run as SYSTEM
//! or root on paths that ordinary users control.
//!
//! - Nothing follows a junction or symbolic link. Windows opens every handle
//!   with `FILE_FLAG_OPEN_REPARSE_POINT` and checks the handle's final path;
//!   Linux and macOS walk the path from `/` with `openat(O_NOFOLLOW)`. On
//!   macOS `/tmp`, `/var` and `/etc` are links into `/private`, protected by
//!   SIP; they are rewritten to their real path first, and only they.
//! - Files are read, deleted and renamed through those handles, so swapping a
//!   folder for a link after the checks does not redirect anything.
//! - Restore never creates folders and never replaces an existing file.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::path::{Component, Path};

/// Who owned a quarantined file, given back on restore where the OS allows.
/// Windows: the owner SID (the restored file inherits its folder's ACL).
/// Linux and macOS: `uid:gid` and the permission bits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ownership {
    pub owner: Option<String>,
    pub mode: Option<u32>,
}

fn plain_absolute(path: &Path) -> io::Result<()> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a plain absolute path", path.display())));
    }
    Ok(())
}

/// A folder a restored file may go into: owned by an administrator (root) or
/// by whoever owned the file before.
fn owner_allowed(is_admin: bool, owner: &str, original: Option<&str>) -> bool {
    is_admin || original == Some(owner)
}

fn foreign_owner(path: &Path, owner: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "{} is owned by {owner}, neither an administrator nor the file's original owner; refusing to restore into it",
            path.display()
        ),
    )
}

#[cfg(windows)]
mod imp {
    use std::path::PathBuf;

    use khandaq_core::safe::windows as w;

    use super::*;

    /// A regular file opened for quarantine: read it, then remove it.
    pub struct Removal {
        file: File,
    }

    impl Removal {
        pub fn open(path: &Path) -> io::Result<Self> {
            Ok(Self { file: w::open_file_for_removal(path)? })
        }

        pub fn file(&mut self) -> &mut File {
            &mut self.file
        }

        pub fn ownership(&self) -> Ownership {
            Ownership { owner: w::owner_sid(&self.file).ok(), mode: None }
        }

        /// Deletes the file that was opened (it goes when the handle closes).
        pub fn remove(self) -> io::Result<()> {
            w::delete_by_handle(&self.file)
        }
    }

    /// The folder a file is restored into, with every folder from the drive
    /// root down held open so none can be renamed or swapped meanwhile.
    ///
    /// Holding a folder does not stop its owner from turning it into a
    /// junction while it is empty, so the restored file is created and
    /// renamed relative to the held handle of the last folder, never through
    /// its path, and every held folder is checked again before and after.
    pub struct Destination {
        held: Vec<(PathBuf, File)>,
        dir: PathBuf,
    }

    impl Destination {
        pub fn open(dir: &Path, original_owner: Option<&str>) -> io::Result<Self> {
            plain_absolute(dir)?;
            let mut held = Vec::new();
            let mut current = PathBuf::new();
            for part in dir.components() {
                current.push(part.as_os_str());
                if matches!(part, Component::Prefix(_)) {
                    continue;
                }
                let f = w::open_dir_locked(&current)?;
                let sid = w::owner_sid(&f)?;
                if !owner_allowed(w::is_admin_sid(&sid), &sid, original_owner) {
                    return Err(foreign_owner(&current, &sid));
                }
                held.push((current.clone(), f));
            }
            Ok(Self { held, dir: dir.to_path_buf() })
        }

        fn leaf(&self) -> io::Result<&File> {
            self.held.last().map(|(_, f)| f).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no folder to restore into"))
        }

        /// No held folder has become a junction or link since it was opened.
        fn still_real(&self) -> io::Result<()> {
            self.held.iter().try_for_each(|(path, f)| w::verify_dir(f, path))
        }

        pub fn create(&self, name: &OsStr) -> io::Result<File> {
            self.still_real()?;
            w::create_in(self.leaf()?, name)
        }

        pub fn commit(&self, tmp: &File, _tmp_name: &OsStr, name: &OsStr, _ownership: &Ownership) -> io::Result<()> {
            self.still_real()?;
            w::rename_in(tmp, self.leaf()?, name)?;
            // The rename went through the held handle; this is a second check
            // that the file is where the path says, with no link on the way.
            let placed = self.still_real().and_then(|()| w::verify_file(tmp, &self.dir.join(name)));
            if placed.is_err() {
                let _ = w::delete_by_handle(tmp);
            }
            placed
        }

        pub fn discard(&self, tmp: &File, _tmp_name: &OsStr) {
            let _ = w::delete_by_handle(tmp);
        }

        /// Goes into the folder `name`, creating it when `create` and it is
        /// missing; says whether it was created. A link there is refused, and
        /// an existing folder must belong to an administrator or `owner`.
        pub fn enter(mut self, name: &OsStr, create: bool, owner: &str) -> io::Result<(Self, bool)> {
            self.still_real()?;
            let (f, made) = match w::open_dir_in(self.leaf()?, name) {
                Ok(f) => (f, false),
                Err(e) if e.kind() == io::ErrorKind::NotFound && create => (w::create_dir_in(self.leaf()?, name)?, true),
                Err(e) => return Err(e),
            };
            let path = self.dir.join(name);
            if !matches!(w::kind(&f)?, (w::Reparse::None, true)) {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is a link, not a folder", path.display())));
            }
            let sid = w::owner_sid(&f)?;
            if !owner_allowed(w::is_admin_sid(&sid), &sid, Some(owner)) {
                return Err(foreign_owner(&path, &sid));
            }
            w::verify_dir(&f, &path)?;
            self.held.push((path.clone(), f));
            self.dir = path;
            Ok((self, made))
        }

        /// [`Self::create`]; the new file inherits the folder's permissions.
        pub fn create_owned(&self, name: &OsStr, _owner: &str) -> io::Result<File> {
            self.create(name)
        }
    }

    /// The owner of a folder, as [`Destination::open`] compares it.
    pub fn dir_owner(path: &Path) -> io::Result<String> {
        w::owner_sid(&w::open_dir_locked(path)?)
    }
}

/// macOS's system links: `/tmp/x` is really `/private/tmp/x`. Anything else,
/// including a link further down the path, is left for the walk to refuse.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn without_system_link(path: &Path) -> std::path::PathBuf {
    for link in ["/tmp", "/var", "/etc"] {
        if let Ok(rest) = path.strip_prefix(link) {
            return Path::new("/private").join(&link[1..]).join(rest);
        }
    }
    path.to_path_buf()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod imp {
    use std::ffi::CString;
    use std::fs::Metadata;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::PathBuf;

    use super::*;

    fn cstr(s: &OsStr) -> io::Result<CString> {
        CString::new(s.as_bytes()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))
    }

    fn check(rc: libc::c_int) -> io::Result<()> {
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    fn openat(dir: &OwnedFd, name: &OsStr, flags: libc::c_int, mode: libc::c_uint) -> io::Result<OwnedFd> {
        let name = cstr(name)?;
        let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags | libc::O_CLOEXEC, mode) };
        check(fd)?;
        // SAFETY: openat returned a fresh descriptor that nothing else owns.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn metadata(fd: &OwnedFd) -> io::Result<Metadata> {
        File::from(fd.try_clone()?).metadata()
    }

    /// ELOOP (O_NOFOLLOW hit a symlink) and ENOTDIR (a symlink to a file
    /// where a folder was expected) both mean a link was on the path.
    fn at(path: &Path, e: io::Error) -> io::Error {
        match e.raw_os_error() {
            Some(libc::ELOOP) | Some(libc::ENOTDIR) => {
                io::Error::new(io::ErrorKind::InvalidInput, format!("{} is a symbolic link; refusing to follow it", path.display()))
            }
            _ => io::Error::new(e.kind(), format!("{}: {e}", path.display())),
        }
    }

    /// Opens `dir` one component at a time from `/` without following links,
    /// calling `inspect` on each folder on the way.
    fn walk(dir: &Path, mut inspect: impl FnMut(&Path, &Metadata) -> io::Result<()>) -> io::Result<OwnedFd> {
        plain_absolute(dir)?;
        #[cfg(target_os = "macos")]
        let dir = without_system_link(dir);
        #[cfg(target_os = "macos")]
        let dir = dir.as_path();
        let root = CString::new("/").expect("no NUL");
        let raw = unsafe { libc::open(root.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        check(raw)?;
        let mut fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut current = PathBuf::from("/");
        inspect(&current, &metadata(&fd)?)?;
        for part in dir.components() {
            let Component::Normal(name) = part else { continue };
            current.push(name);
            fd = openat(&fd, name, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW, 0).map_err(|e| at(&current, e))?;
            inspect(&current, &metadata(&fd)?)?;
        }
        Ok(fd)
    }

    fn split(path: &Path) -> io::Result<(&Path, &OsStr)> {
        plain_absolute(path)?;
        match (path.parent(), path.file_name()) {
            (Some(parent), Some(name)) => Ok((parent, name)),
            _ => Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} has no file name", path.display()))),
        }
    }

    /// A regular file opened for quarantine: read it, then remove it.
    pub struct Removal {
        file: File,
        dir: OwnedFd,
        name: CString,
        path: PathBuf,
    }

    impl Removal {
        pub fn open(path: &Path) -> io::Result<Self> {
            let (parent, name) = split(path)?;
            let dir = walk(parent, |_, _| Ok(()))?;
            let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY;
            let file = File::from(openat(&dir, name, flags, 0).map_err(|e| at(path, e))?);
            if !file.metadata()?.is_file() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a regular file", path.display())));
            }
            Ok(Self { file, dir, name: cstr(name)?, path: path.to_path_buf() })
        }

        pub fn file(&mut self) -> &mut File {
            &mut self.file
        }

        pub fn ownership(&self) -> Ownership {
            match self.file.metadata() {
                Ok(m) => Ownership { owner: Some(format!("{}:{}", m.uid(), m.gid())), mode: Some(m.mode() & 0o7777) },
                Err(_) => Ownership::default(),
            }
        }

        /// Unlinks the name in the folder that was opened, only while it
        /// still refers to the file that was read.
        pub fn remove(self) -> io::Result<()> {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            check(unsafe { libc::fstatat(self.dir.as_raw_fd(), self.name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) })?;
            let m = self.file.metadata()?;
            if st.st_dev as u64 != m.dev() || st.st_ino as u64 != m.ino() {
                return Err(io::Error::other(format!("{} was replaced while it was being quarantined", self.path.display())));
            }
            check(unsafe { libc::unlinkat(self.dir.as_raw_fd(), self.name.as_ptr(), 0) })
        }
    }

    /// The folder a file is restored into, reached without following links.
    pub struct Destination {
        dir: OwnedFd,
    }

    impl Destination {
        pub fn open(dir: &Path, original_owner: Option<&str>) -> io::Result<Self> {
            let original_uid = original_owner.and_then(|o| o.split(':').next());
            let dir = walk(dir, |path, m| {
                let uid = m.uid().to_string();
                if owner_allowed(m.uid() == 0, &uid, original_uid) { Ok(()) } else { Err(foreign_owner(path, &format!("uid {uid}"))) }
            })?;
            Ok(Self { dir })
        }

        pub fn create(&self, name: &OsStr) -> io::Result<File> {
            let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
            openat(&self.dir, name, flags, 0o600).map(File::from)
        }

        /// Gives the file its owner and permission bits back (never set-id
        /// bits), then renames it into place unless something is there.
        pub fn commit(&self, tmp: &File, tmp_name: &OsStr, name: &OsStr, ownership: &Ownership) -> io::Result<()> {
            if let Some((uid, gid)) = ownership.owner.as_deref().and_then(|o| o.split_once(':')) {
                let (Ok(uid), Ok(gid)) = (uid.parse(), gid.parse()) else {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "recorded owner is not uid:gid"));
                };
                check(unsafe { libc::fchown(tmp.as_raw_fd(), uid, gid) })?;
            }
            if let Some(mode) = ownership.mode {
                check(unsafe { libc::fchmod(tmp.as_raw_fd(), (mode & 0o777) as libc::mode_t) })?;
            }
            let (from, to) = (cstr(tmp_name)?, cstr(name)?);
            let d = self.dir.as_raw_fd();
            #[cfg(target_os = "linux")]
            let renamed = check(unsafe { libc::renameat2(d, from.as_ptr(), d, to.as_ptr(), libc::RENAME_NOREPLACE) });
            #[cfg(target_os = "macos")]
            let renamed = check(unsafe { libc::renameatx_np(d, from.as_ptr(), d, to.as_ptr(), libc::RENAME_EXCL) });
            match renamed {
                // File systems without a no-replace rename: link() also refuses an existing name.
                Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL) | Some(libc::ENOSYS) | Some(libc::ENOTSUP)) => {
                    check(unsafe { libc::linkat(d, from.as_ptr(), d, to.as_ptr(), 0) })?;
                    check(unsafe { libc::unlinkat(d, from.as_ptr(), 0) })
                }
                other => other,
            }
        }

        pub fn discard(&self, _tmp: &File, tmp_name: &OsStr) {
            if let Ok(name) = cstr(tmp_name) {
                unsafe {
                    libc::unlinkat(self.dir.as_raw_fd(), name.as_ptr(), 0);
                }
            }
        }

        /// Goes into the folder `name` without following a link, creating it
        /// (mode 700, given to `owner`) when `create` and it is missing; says
        /// whether it was created. An existing one must belong to root or `owner`.
        pub fn enter(self, name: &OsStr, create: bool, owner: &str) -> io::Result<(Self, bool)> {
            let (uid, gid) = ids(owner)?;
            let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
            let (fd, made) = match openat(&self.dir, name, flags, 0) {
                Ok(fd) => (fd, false),
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) && create => {
                    let c = cstr(name)?;
                    check(unsafe { libc::mkdirat(self.dir.as_raw_fd(), c.as_ptr(), 0o700) })?;
                    let fd = openat(&self.dir, name, flags, 0)?;
                    check(unsafe { libc::fchown(fd.as_raw_fd(), uid, gid) })?;
                    (fd, true)
                }
                Err(e) => return Err(at(Path::new(name), e)),
            };
            let m = metadata(&fd)?;
            if !made && m.uid() != 0 && m.uid() != uid {
                return Err(foreign_owner(Path::new(name), &format!("uid {}", m.uid())));
            }
            Ok((Self { dir: fd }, made))
        }

        /// [`Self::create`] (mode 600), then given to `owner` (`uid:gid`).
        pub fn create_owned(&self, name: &OsStr, owner: &str) -> io::Result<File> {
            let (uid, gid) = ids(owner)?;
            let f = self.create(name)?;
            check(unsafe { libc::fchown(f.as_raw_fd(), uid, gid) })?;
            Ok(f)
        }
    }

    fn ids(owner: &str) -> io::Result<(libc::uid_t, libc::gid_t)> {
        match owner.split_once(':').map(|(u, g)| (u.parse(), g.parse())) {
            Some((Ok(u), Ok(g))) => Ok((u, g)),
            _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "owner is not uid:gid")),
        }
    }

    /// The owner of a folder (`uid:gid`), as [`Destination::open`] compares it.
    pub fn dir_owner(path: &Path) -> io::Result<String> {
        let m = std::fs::symlink_metadata(path)?;
        if !m.is_dir() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a folder", path.display())));
        }
        Ok(format!("{}:{}", m.uid(), m.gid()))
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod imp {
    use super::*;

    fn unsupported<T>() -> io::Result<T> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "quarantine is only supported on Windows, Linux and macOS"))
    }

    pub struct Removal(File);

    impl Removal {
        pub fn open(_: &Path) -> io::Result<Self> {
            unsupported()
        }
        pub fn file(&mut self) -> &mut File {
            &mut self.0
        }
        pub fn ownership(&self) -> Ownership {
            Ownership::default()
        }
        pub fn remove(self) -> io::Result<()> {
            unsupported()
        }
    }

    pub struct Destination;

    impl Destination {
        pub fn open(_: &Path, _: Option<&str>) -> io::Result<Self> {
            let _ = (owner_allowed(false, "", None), foreign_owner(Path::new(""), ""));
            unsupported()
        }
        pub fn create(&self, _: &OsStr) -> io::Result<File> {
            unsupported()
        }
        pub fn commit(&self, _: &File, _: &OsStr, _: &OsStr, _: &Ownership) -> io::Result<()> {
            unsupported()
        }
        pub fn discard(&self, _: &File, _: &OsStr) {}
        pub fn enter(self, _: &OsStr, _: bool, _: &str) -> io::Result<(Self, bool)> {
            unsupported()
        }
        pub fn create_owned(&self, _: &OsStr, _: &str) -> io::Result<File> {
            unsupported()
        }
    }

    pub fn dir_owner(_: &Path) -> io::Result<String> {
        unsupported()
    }
}

pub use imp::{Destination, Removal, dir_owner};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_system_links_are_rewritten() {
        let p = |s: &str| without_system_link(Path::new(s));
        assert_eq!(p("/tmp/a"), Path::new("/private/tmp/a"));
        assert_eq!(p("/var/folders/x"), Path::new("/private/var/folders/x"));
        assert_eq!(p("/etc"), Path::new("/private/etc"));
        assert_eq!(p("/tmpfiles/a"), Path::new("/tmpfiles/a"));
        assert_eq!(p("/Users/a/tmp/b"), Path::new("/Users/a/tmp/b"));
    }

    #[test]
    fn restore_folders_must_belong_to_an_admin_or_the_original_owner() {
        assert!(owner_allowed(true, "S-1-5-18", None));
        assert!(owner_allowed(false, "S-1-5-21-1-2-3-1001", Some("S-1-5-21-1-2-3-1001")));
        assert!(!owner_allowed(false, "S-1-5-21-1-2-3-1002", Some("S-1-5-21-1-2-3-1001")));
        assert!(!owner_allowed(false, "1000", None));
    }

    #[test]
    fn relative_and_dotted_paths_are_refused() {
        assert!(plain_absolute(Path::new("a/b")).is_err());
        let dotted = std::env::temp_dir().join("..").join("x");
        assert!(plain_absolute(&dotted).is_err());
        assert!(plain_absolute(&std::env::temp_dir().join("x")).is_ok());
    }
}
