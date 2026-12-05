//! Linux and macOS reads: free space from `df -Pk /`, the tmpfiles timer and
//! journald's size limit (Linux), and the temp and cache folders.

use std::path::PathBuf;
use std::process::Command;

use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

use super::parse_df;
#[cfg(target_os = "macos")]
use super::subdirs;

#[cfg(target_os = "linux")]
pub const CLEAN_ADVICE: &str = "Use the system's own cleanup: sudo apt-get clean (or sudo dnf clean packages) for downloaded packages, and sudo journalctl --vacuum-size=500M for old logs. Al-Khandaq does not delete these files itself.";
#[cfg(not(target_os = "linux"))]
pub const CLEAN_ADVICE: &str = "Use macOS's own cleanup: System Settings > General > Storage lists what is safe to remove. Al-Khandaq does not delete these files itself.";

pub fn system_drive() -> Result<(String, u64, u64), CheckError> {
    let out = Command::new("/bin/df").args(["-Pk", "/"]).env("LC_ALL", "C").output().map_err(|e| CheckError::Other(format!("df: {e}")))?;
    let (free, total) = parse_df(&String::from_utf8_lossy(&out.stdout)).ok_or_else(|| CheckError::Other("df: unexpected output".into()))?;
    Ok(("/".into(), free, total))
}

#[cfg(target_os = "linux")]
pub fn auto_cleanup(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
    use crate::linux::sys;
    let timer = sys::unit_active("systemd-tmpfiles-clean.timer");
    // Later files override earlier ones, /etc over /usr/lib, as journald reads them.
    let mut files = vec![sys::read("/etc/systemd/journald.conf").unwrap_or_default()];
    for dir in ["/usr/lib/systemd/journald.conf.d", "/etc/systemd/journald.conf.d"] {
        let mut names = sys::list_dir(dir);
        names.sort();
        files.extend(names.iter().filter(|n| n.ends_with(".conf")).filter_map(|n| sys::read(format!("{dir}/{n}"))));
    }
    let max_use = super::journald_max_use(files.iter().map(String::as_str));
    // shortcut: sizes the default from the root file system, which is where /var/log lives on most installs.
    let (_, _, total) = system_drive()?;
    Ok(super::evaluate_linux_cleanup(meta, timer, max_use, total))
}

#[cfg(not(target_os = "linux"))]
pub fn auto_cleanup(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
    Ok(vec![meta.not_applicable("Not available on this platform").key("sum.common.not_available_platform", &[])])
}

#[cfg(target_os = "linux")]
pub fn cache_places() -> Vec<(&'static str, PathBuf)> {
    [
        ("tmp", "/tmp"),
        ("var_tmp", "/var/tmp"),
        ("apt_cache", "/var/cache/apt/archives"),
        ("dnf_cache", "/var/cache/dnf"),
        ("journal", "/var/log/journal"),
    ]
    .into_iter()
    .map(|(id, p)| (id, PathBuf::from(p)))
    .collect()
}

#[cfg(not(target_os = "linux"))]
pub fn cache_places() -> Vec<(&'static str, PathBuf)> {
    let mut places = vec![("system_caches", PathBuf::from("/Library/Caches"))];
    places.extend(subdirs(std::path::Path::new("/Users")).into_iter().map(|home| ("user_caches", home.join("Library/Caches"))));
    places
}
