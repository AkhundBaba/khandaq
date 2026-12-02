//! Settings → "Collect diagnostics": asks the agent for its diagnostics zip
//! (`collect_diagnostics`, administrators only) and saves it in the person's
//! Downloads folder. A non-administrator goes through the elevated helper
//! (`--diagnostics <folder>`, see `elevate.rs`), which saves it there itself.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use khandaq_core::ipc::DiagnosticsBundle;

/// Bundle names start with this (`khandaq_agent::diag::file_name`).
pub const PREFIX: &str = "AlKhandaq-diag-";

/// The signed-in person's Downloads folder (falls back to the profile).
pub fn downloads_dir() -> PathBuf {
    #[cfg(windows)]
    let home = std::env::var_os("USERPROFILE");
    #[cfg(not(windows))]
    let home = std::env::var_os("HOME");
    let home = home.map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let downloads = home.join("Downloads");
    if downloads.is_dir() { downloads } else { home }
}

/// Writes `bundle` into `dir` under its own (plain) file name; never
/// replaces a file or follows a link at that name.
pub fn save(bundle: &DiagnosticsBundle, dir: &Path) -> Result<PathBuf, String> {
    let bytes =
        base64::engine::general_purpose::STANDARD.decode(&bundle.zip_base64).map_err(|e| format!("bad bundle from the agent: {e}"))?;
    let name = Path::new(&bundle.file_name).file_name().filter(|n| n.to_string_lossy().starts_with(PREFIX));
    let name = name.map(PathBuf::from).unwrap_or_else(|| PathBuf::from(format!("{PREFIX}bundle.zip")));
    let path = dir.join(name);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, &bytes))
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(path)
}

/// The bundle the elevated helper just wrote into `dir`: the newest
/// `AlKhandaq-diag-*.zip` changed in the last few minutes.
pub fn newest(dir: &Path) -> Option<PathBuf> {
    let recent = SystemTime::now() - Duration::from_secs(300);
    std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(PREFIX) && e.file_name().to_string_lossy().ends_with(".zip"))
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .filter(|(t, _)| *t >= recent)
        .max()
        .map(|(_, p)| p)
}

/// Shows `path` selected in Explorer (Windows) or opens its folder (Linux).
pub fn reveal(path: &Path) {
    #[cfg(windows)]
    {
        let explorer = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join("explorer.exe");
        let _ = std::process::Command::new(explorer).arg(format!("/select,{}", path.display())).spawn();
    }
    #[cfg(not(windows))]
    if let Some(dir) = path.parent() {
        let _ = std::process::Command::new("xdg-open").arg(dir).spawn();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saves_under_its_own_name_and_never_replaces() {
        let dir = std::env::temp_dir().join(format!("khandaq-app-diag-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let b = DiagnosticsBundle { file_name: format!("{PREFIX}PC-1.zip"), zip_base64: "UEsFBgAAAAAAAAAAAAAAAAAAAAAAAA==".into() };
        let path = save(&b, &dir).unwrap();
        assert_eq!(path, dir.join(format!("{PREFIX}PC-1.zip")));
        assert!(save(&b, &dir).is_err(), "an existing file is never replaced");
        assert_eq!(newest(&dir), Some(path));
        // A path in the name from the agent is ignored.
        let evil = DiagnosticsBundle { file_name: r"..\..\evil.zip".into(), ..b };
        assert_eq!(save(&evil, &dir).unwrap(), dir.join(format!("{PREFIX}bundle.zip")));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
