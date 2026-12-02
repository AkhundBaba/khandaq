//! An open, verified folder, and everything the agent creates or writes in
//! its data folders done relative to that handle: subfolders, the log files
//! and `latest.json`. Only a single name is ever resolved, never a path, and
//! a link at that name is refused rather than followed, so nothing that
//! happens to the path above the handle (or a link planted in the folder)
//! can redirect a write made as SYSTEM or root.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub struct Dir {
    #[cfg(windows)]
    handle: File,
    #[cfg(unix)]
    fd: std::os::fd::OwnedFd,
    path: PathBuf,
}

/// One plain name: no separators, not empty, `.` or `..`.
fn plain(name: &OsStr) -> io::Result<()> {
    let s = name.to_string_lossy();
    if s.is_empty() || s == "." || s == ".." || s.contains(['/', '\\', '\0']) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{s} is not a plain name")));
    }
    Ok(())
}

impl Dir {
    /// Where the folder was when it was opened (for messages only).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The subfolder `name`, created (inheriting this folder's permissions)
    /// if it is missing. A link or file at `name` is refused.
    pub fn child(&self, name: &str) -> io::Result<Dir> {
        plain(OsStr::new(name))?;
        let path = self.path.join(name);
        for _ in 0..2 {
            match imp::open_child(self, OsStr::new(name)) {
                Ok(dir) => return Ok(Dir { path, ..dir }),
                Err(e) if e.kind() == io::ErrorKind::NotFound => match imp::create_child(self, OsStr::new(name)) {
                    Ok(dir) => return Ok(Dir { path, ..dir }),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(io::Error::new(e.kind(), format!("cannot create {}: {e}", path.display()))),
                },
                Err(e) => return Err(io::Error::new(e.kind(), format!("cannot open {}: {e}", path.display()))),
            }
        }
        Err(io::Error::other(format!("{} keeps changing", path.display())))
    }

    /// The regular file `name`, opened for appending and created if missing.
    pub fn append(&self, name: &str) -> io::Result<File> {
        plain(OsStr::new(name))?;
        imp::append(self, OsStr::new(name)).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", self.path.join(name).display())))
    }

    /// Replaces the file `name` with `bytes` atomically: a temporary file in
    /// this folder, flushed, then renamed over the old one.
    pub fn write_atomic(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        plain(OsStr::new(name))?;
        let tmp = format!("{name}.tmp");
        match self.remove_file(&tmp) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let mut f = imp::create_new(self, OsStr::new(&tmp))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        imp::rename_over(self, f, OsStr::new(&tmp), OsStr::new(name))
    }

    /// [`Dir::write_atomic`] for secrets: on Linux the file is 0600 (owner
    /// only) before any byte is written; on Windows it inherits the data
    /// folder's SYSTEM/Administrators-only DACL like every other file.
    pub fn write_private(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        plain(OsStr::new(name))?;
        let tmp = format!("{name}.tmp");
        match self.remove_file(&tmp) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let mut f = imp::create_new(self, OsStr::new(&tmp))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(bytes)?;
        f.sync_all()?;
        imp::rename_over(self, f, OsStr::new(&tmp), OsStr::new(name))
    }

    /// Names in this folder, without `.` and `..`.
    pub fn list(&self) -> io::Result<Vec<OsString>> {
        imp::list(self)
    }

    /// Removes the regular file `name` (a folder or link is refused).
    pub fn remove_file(&self, name: &str) -> io::Result<()> {
        plain(OsStr::new(name))?;
        imp::remove_file(self, OsStr::new(name))
    }
}

#[cfg(windows)]
pub(crate) mod imp {
    use super::*;

    use khandaq_core::safe::windows::{self as w, Reparse};

    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const DELETE: u32 = 0x0001_0000;
    const DIR_ACCESS: u32 = 0x0001 | 0x0002 | 0x0004 | 0x0020 | FILE_READ_ATTRIBUTES | 0x0002_0000;

    /// Opens the folder at `path` (the link itself if it is one) and checks
    /// that it is a real folder reached with no link anywhere on the way.
    pub fn open(path: &Path) -> io::Result<Dir> {
        let handle = w::open_no_follow(path, DIR_ACCESS)?;
        w::verify_dir(&handle, path)?;
        Ok(Dir { handle, path: path.to_path_buf() })
    }

    /// Wraps a handle that was verified when it was opened.
    pub fn from_handle(handle: File, path: &Path) -> Dir {
        Dir { handle, path: path.to_path_buf() }
    }

    fn real_dir(f: File, name: &OsStr) -> io::Result<Dir> {
        match w::kind(&f)? {
            (Reparse::None, true) => Ok(Dir { handle: f, path: PathBuf::from(name) }),
            _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "a link or a file is where the folder belongs")),
        }
    }

    pub fn open_child(dir: &Dir, name: &OsStr) -> io::Result<Dir> {
        real_dir(w::open_dir_in(&dir.handle, name)?, name)
    }

    pub fn create_child(dir: &Dir, name: &OsStr) -> io::Result<Dir> {
        real_dir(w::create_dir_in(&dir.handle, name)?, name)
    }

    pub fn append(dir: &Dir, name: &OsStr) -> io::Result<File> {
        w::open_append_in(&dir.handle, name)
    }

    pub fn create_new(dir: &Dir, name: &OsStr) -> io::Result<File> {
        w::create_in(&dir.handle, name)
    }

    pub fn rename_over(dir: &Dir, f: File, _from: &OsStr, to: &OsStr) -> io::Result<()> {
        w::rename_in_replace(&f, &dir.handle, to)
    }

    pub fn list(dir: &Dir) -> io::Result<Vec<OsString>> {
        w::list_dir(&dir.handle)
    }

    pub fn remove_file(dir: &Dir, name: &OsStr) -> io::Result<()> {
        let f = w::open_in(&dir.handle, name, DELETE | FILE_READ_ATTRIBUTES)?;
        if w::kind(&f)? != (Reparse::None, false) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a regular file", name.to_string_lossy())));
        }
        w::delete_by_handle(&f)
    }
}

#[cfg(unix)]
pub(crate) mod imp {
    use super::*;

    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    fn cstr(name: &OsStr) -> io::Result<CString> {
        CString::new(name.as_bytes()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in a name"))
    }

    fn check(rc: libc::c_int) -> io::Result<libc::c_int> {
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(rc) }
    }

    const DIR_FLAGS: libc::c_int = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

    /// Opens the folder at `path`; a symbolic link as its last part fails.
    pub fn open(path: &Path) -> io::Result<Dir> {
        let c = cstr(path.as_os_str())?;
        let fd = check(unsafe { libc::open(c.as_ptr(), DIR_FLAGS) })?;
        // SAFETY: a fresh descriptor that nothing else owns.
        Ok(Dir { fd: unsafe { OwnedFd::from_raw_fd(fd) }, path: path.to_path_buf() })
    }

    pub fn fd(dir: &Dir) -> libc::c_int {
        dir.fd.as_raw_fd()
    }

    /// `ENOENT` is NotFound and `EEXIST` AlreadyExists; `ELOOP` (a symbolic
    /// link at the name, with `O_NOFOLLOW`) and `ENOTDIR` are refusals.
    pub fn open_child(dir: &Dir, name: &OsStr) -> io::Result<Dir> {
        let c = cstr(name)?;
        let fd = check(unsafe { libc::openat(dir.fd.as_raw_fd(), c.as_ptr(), DIR_FLAGS) })?;
        // SAFETY: as above.
        Ok(Dir { fd: unsafe { OwnedFd::from_raw_fd(fd) }, path: PathBuf::from(name) })
    }

    pub fn create_child(dir: &Dir, name: &OsStr) -> io::Result<Dir> {
        let c = cstr(name)?;
        check(unsafe { libc::mkdirat(dir.fd.as_raw_fd(), c.as_ptr(), 0o750) })?;
        open_child(dir, name)
    }

    fn regular(fd: libc::c_int) -> io::Result<File> {
        // SAFETY: a fresh descriptor that nothing else owns.
        let f = unsafe { File::from_raw_fd(fd) };
        if !f.metadata()?.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"));
        }
        Ok(f)
    }

    pub fn append(dir: &Dir, name: &OsStr) -> io::Result<File> {
        let c = cstr(name)?;
        let flags = libc::O_WRONLY | libc::O_APPEND | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
        regular(check(unsafe { libc::openat(dir.fd.as_raw_fd(), c.as_ptr(), flags, 0o640 as libc::c_uint) })?)
    }

    pub fn create_new(dir: &Dir, name: &OsStr) -> io::Result<File> {
        let c = cstr(name)?;
        let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        regular(check(unsafe { libc::openat(dir.fd.as_raw_fd(), c.as_ptr(), flags, 0o640 as libc::c_uint) })?)
    }

    pub fn rename_over(dir: &Dir, f: File, from: &OsStr, to: &OsStr) -> io::Result<()> {
        drop(f);
        let (from, to) = (cstr(from)?, cstr(to)?);
        check(unsafe { libc::renameat(dir.fd.as_raw_fd(), from.as_ptr(), dir.fd.as_raw_fd(), to.as_ptr()) }).map(drop)
    }

    pub fn list(dir: &Dir) -> io::Result<Vec<OsString>> {
        let fd = check(unsafe { libc::dup(dir.fd.as_raw_fd()) })?;
        let stream = unsafe { libc::fdopendir(fd) };
        if stream.is_null() {
            let e = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }
        unsafe { libc::rewinddir(stream) };
        let mut names = Vec::new();
        loop {
            let entry = unsafe { libc::readdir(stream) };
            if entry.is_null() {
                break;
            }
            // SAFETY: readdir returned a valid entry with a NUL-terminated name.
            let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes().to_vec();
            if name != b"." && name != b".." {
                names.push(OsString::from_vec(name));
            }
        }
        unsafe { libc::closedir(stream) };
        Ok(names)
    }

    pub fn remove_file(dir: &Dir, name: &OsStr) -> io::Result<()> {
        let c = cstr(name)?;
        // Without AT_REMOVEDIR a folder is refused; a symbolic link is removed itself.
        check(unsafe { libc::unlinkat(dir.fd.as_raw_fd(), c.as_ptr(), 0) }).map(drop)
    }
}

pub use imp::open;

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("khandaq-dir-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn children_files_and_atomic_writes_stay_inside_the_handle() {
        let base = temp("basic");
        let dir = open(&base).unwrap();
        let state = dir.child("state").unwrap();
        assert!(base.join("state").is_dir());
        assert_eq!(dir.child("state").unwrap().path(), base.join("state"), "an existing child is opened");
        state.write_atomic("latest.json", b"one").unwrap();
        state.write_atomic("latest.json", b"two").unwrap();
        assert_eq!(std::fs::read(base.join("state").join("latest.json")).unwrap(), b"two");
        assert!(!base.join("state").join("latest.json.tmp").exists());
        let mut log = dir.append("a.log").unwrap();
        log.write_all(b"x").unwrap();
        drop(log);
        dir.append("a.log").unwrap().write_all(b"y").unwrap();
        assert_eq!(std::fs::read(base.join("a.log")).unwrap(), b"xy");
        let mut names = dir.list().unwrap();
        names.sort();
        assert_eq!(names, ["a.log", "state"]);
        dir.remove_file("a.log").unwrap();
        assert!(!base.join("a.log").exists());
        assert!(dir.child("../x").is_err() && dir.append("a/b").is_err());
        drop((dir, state));
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// Regression for the second re-review: `logs`, `state` and `cache` were
    /// made with `create_dir_all` and written by path, so a link planted at
    /// one of those names was followed as SYSTEM. Now a link at the name is
    /// refused for folders, log files and `latest.json` alike, and nothing
    /// lands in its target.
    #[test]
    fn a_link_at_a_child_name_is_refused_never_followed() {
        let base = temp("link");
        let root = base.join("data");
        let target = base.join("target");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&target).unwrap();
        #[cfg(windows)]
        {
            std::fs::create_dir(root.join("logs")).unwrap();
            khandaq_core::safe::windows::set_mount_point(&root.join("logs"), &target).unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, root.join("logs")).unwrap();
        let dir = open(&root).unwrap();
        assert!(dir.child("logs").is_err(), "a link where a folder belongs is refused");
        #[cfg(windows)]
        assert!(dir.append("logs").is_err(), "and never written through");
        // A file link at the name of a file the agent writes.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target.join("owned"), root.join("agent.log")).unwrap();
            assert!(dir.append("agent.log").is_err());
        }
        assert!(open(&root.join("logs")).is_err(), "opening the link by path fails too");
        assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0, "nothing landed in the target");
        drop(dir);
        #[cfg(windows)]
        std::fs::remove_dir(root.join("logs")).unwrap();
        std::fs::remove_dir_all(&base).unwrap();
    }
}
