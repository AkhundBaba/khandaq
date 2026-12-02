//! On-disk cache for downloaded feeds (KEV catalog, OSV results).
//!
//! An elevated process (the agent service, or `sudo khandaq scan`) uses only
//! the machine-wide directory, which only administrators can write:
//! `/var/cache/khandaq` (the unit's `CacheDirectory=`),
//! `/Library/Application Support/Al-Khandaq/cache` (macOS, inside the agent's
//! data folder) or `%ProgramData%\Al-Khandaq\cache`. It never reads a per-user or temp-folder
//! copy, which another user could plant to hide KEV or OSV matches (review
//! 1.9). Unelevated runs use their own cache folder, then the temp folder,
//! and on Unix only files they own.
//!
//! A copy whose modification time lies in the future is ignored rather than
//! treated as brand new.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// The machine-wide cache directory.
fn machine_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        std::env::var_os("ProgramData").map(|p| PathBuf::from(p).join("Al-Khandaq").join("cache"))
    } else if cfg!(target_os = "macos") {
        Some(PathBuf::from("/Library/Application Support/Al-Khandaq/cache"))
    } else {
        Some(PathBuf::from("/var/cache/khandaq"))
    }
}

/// Candidate cache directories, most preferred first.
pub fn dirs() -> Vec<PathBuf> {
    candidates(crate::platform::is_elevated())
}

fn candidates(elevated: bool) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = machine_dir().into_iter().collect();
    if elevated {
        return out;
    }
    if !cfg!(windows) {
        let user = std::env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")));
        if let Some(dir) = user {
            out.push(dir.join("khandaq"));
        }
    }
    out.push(std::env::temp_dir().join("Al-Khandaq").join("cache"));
    out
}

/// Age of a copy modified at `modified`; `None` when it claims to be from the future.
fn age(modified: SystemTime, now: SystemTime) -> Option<Duration> {
    now.duration_since(modified).ok()
}

/// May this process trust a cached file with these metadata? On Unix it must
/// be owned by this user or root; elsewhere the directory choice suffices.
#[cfg(unix)]
fn owned_acceptably(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid has no preconditions. (`/proc/self` would also do on
    // Linux, but macOS has no `/proc`.)
    let me = unsafe { geteuid() };
    meta.uid() == 0 || meta.uid() == me
}

#[cfg(not(unix))]
fn owned_acceptably(_meta: &fs::Metadata) -> bool {
    true
}

/// The most recently written copy of `name` and its age.
pub fn newest(name: &str) -> Option<(PathBuf, Duration)> {
    newest_in(&dirs(), name, SystemTime::now())
}

fn newest_in(dirs: &[PathBuf], name: &str, now: SystemTime) -> Option<(PathBuf, Duration)> {
    dirs.iter()
        .map(|dir| dir.join(name))
        .filter_map(|path| {
            let meta = fs::symlink_metadata(&path).ok().filter(|m| m.is_file() && owned_acceptably(m))?;
            let age = age(meta.modified().ok()?, now)?;
            Some((path, age))
        })
        .min_by_key(|(_, age)| *age)
}

/// Writes `name` to the first writable cache directory.
pub fn store(name: &str, body: &str) -> Option<PathBuf> {
    for dir in dirs() {
        match write_atomic(&dir, name, body) {
            Ok(path) => return Some(path),
            Err(err) => {
                tracing::debug!(dir = %dir.display(), error = %err, "cache dir not writable")
            }
        }
    }
    None
}

fn write_atomic(dir: &Path, name: &str, body: &str) -> io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!("{name}.{}.tmp", std::process::id()));
    let path = dir.join(name);
    fs::write(&tmp, body)?;
    fs::rename(&tmp, &path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elevated_runs_use_only_the_machine_cache() {
        let elevated = candidates(true);
        assert_eq!(elevated.len(), 1);
        assert!(!elevated[0].starts_with(std::env::temp_dir()), "{elevated:?}");
        if cfg!(target_os = "macos") {
            assert_eq!(elevated[0], Path::new("/Library/Application Support/Al-Khandaq/cache"));
        } else if !cfg!(windows) {
            assert_eq!(elevated[0], Path::new("/var/cache/khandaq"));
        }
        assert!(candidates(false).iter().any(|d| d.starts_with(std::env::temp_dir())));
    }

    #[test]
    fn future_copies_do_not_count_as_fresh() {
        let now = SystemTime::now();
        assert_eq!(age(now - Duration::from_secs(60), now), Some(Duration::from_secs(60)));
        assert_eq!(age(now + Duration::from_secs(3600), now), None);
    }

    /// A copy planted with a far-future mtime is skipped; a real one is used.
    #[test]
    fn a_planted_future_copy_is_ignored() {
        let base = std::env::temp_dir().join(format!("khandaq-cache-test-{}", std::process::id()));
        let (planted, real) = (base.join("planted"), base.join("real"));
        fs::create_dir_all(&planted).unwrap();
        fs::create_dir_all(&real).unwrap();
        fs::write(planted.join("kev.json"), "{}").unwrap();
        let future = SystemTime::now() + Duration::from_secs(365 * 24 * 3600);
        fs::File::options().write(true).open(planted.join("kev.json")).unwrap().set_modified(future).unwrap();
        assert_eq!(newest_in(std::slice::from_ref(&planted), "kev.json", SystemTime::now()), None);

        fs::write(real.join("kev.json"), "{}").unwrap();
        let (path, _) = newest_in(&[planted.clone(), real.clone()], "kev.json", SystemTime::now()).unwrap();
        assert_eq!(path, real.join("kev.json"));
        fs::remove_dir_all(&base).unwrap();
    }
}
