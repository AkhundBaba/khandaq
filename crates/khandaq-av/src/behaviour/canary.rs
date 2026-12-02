//! Ransomware canaries: decoy documents in each person's Documents, Desktop
//! and Pictures folders. Nothing legitimate edits them, so a process that
//! writes, renames or deletes one is treated as ransomware at once.
//!
//! - Named `~$khandaq-canary-*.docx` and `.xlsx`: OneDrive, Dropbox and
//!   Google Drive leave `~$` files (Office lock files) out of sync, so the
//!   decoys stay on this computer. Marked hidden on Windows (dot-prefixed
//!   names elsewhere would hide them from ransomware too, so they are not).
//! - Content is a small, valid-looking ZIP container with a recognisable
//!   payload, so a hash check finds tampering the event stream missed.
//! - A person deleting a canary in Explorer or Finder is not an attack: the
//!   monitor recreates it (see `is_shell`).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The canary names placed in each folder. The leading `~$` keeps them out
/// of cloud sync; `0` and `z` place them at both ends of a sorted listing.
pub const NAMES: &[&str] = &["~$khandaq-canary-0.docx", "~$khandaq-canary-z.xlsx"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Ok,
    Missing,
    Changed,
    /// Could not be created (no permission, read-only folder).
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Canary {
    pub path: PathBuf,
    pub sha256: String,
    pub state: State,
}

/// Canary bytes: a stored (uncompressed) ZIP with one member. Distinct per
/// folder (the folder path is in the payload) so a copied canary elsewhere
/// is not mistaken for this one.
pub fn content(folder: &Path) -> Vec<u8> {
    let name = b"docProps/app.xml";
    let body = format!(
        "<?xml version=\"1.0\"?><Properties><Application>Al-Khandaq canary</Application><Notes>This file protects {} against ransomware. Please leave it in place; it is hidden and not synced.</Notes></Properties>",
        folder.display()
    );
    let body = body.as_bytes();
    let crc = crc32(body);
    let mut z = Vec::new();
    // Local file header.
    z.extend_from_slice(b"PK\x03\x04");
    z.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    z.extend_from_slice(&crc.to_le_bytes());
    z.extend_from_slice(&(body.len() as u32).to_le_bytes());
    z.extend_from_slice(&(body.len() as u32).to_le_bytes());
    z.extend_from_slice(&(name.len() as u16).to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(name);
    z.extend_from_slice(body);
    let central = z.len() as u32;
    z.extend_from_slice(b"PK\x01\x02");
    z.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    z.extend_from_slice(&crc.to_le_bytes());
    z.extend_from_slice(&(body.len() as u32).to_le_bytes());
    z.extend_from_slice(&(body.len() as u32).to_le_bytes());
    z.extend_from_slice(&(name.len() as u16).to_le_bytes());
    z.extend_from_slice(&[0; 12]);
    z.extend_from_slice(&0u32.to_le_bytes());
    z.extend_from_slice(name);
    let central_len = z.len() as u32 - central;
    z.extend_from_slice(b"PK\x05\x06");
    z.extend_from_slice(&[0, 0, 0, 0, 1, 0, 1, 0]);
    z.extend_from_slice(&central_len.to_le_bytes());
    z.extend_from_slice(&central.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for b in data {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// Folders that get canaries: Documents, Desktop and Pictures of every
/// profile (and their OneDrive-redirected copies), when they exist.
pub fn folders() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for home in homes() {
        for sub in ["Documents", "Desktop", "Pictures", "OneDrive/Documents", "OneDrive/Desktop", "OneDrive/Pictures"] {
            let d = home.join(sub);
            if d.is_dir() && !out.contains(&d) {
                out.push(d);
            }
        }
    }
    out
}

fn homes() -> Vec<PathBuf> {
    let root = if cfg!(windows) {
        PathBuf::from(std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into()) + "\\Users")
    } else if cfg!(target_os = "macos") {
        PathBuf::from("/Users")
    } else {
        PathBuf::from("/home")
    };
    let skip = ["public", "default", "default user", "all users", "shared", "guest"];
    let mut out: Vec<PathBuf> = std::fs::read_dir(&root)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter(|e| !skip.contains(&e.file_name().to_string_lossy().to_lowercase().as_str()))
        .map(|e| e.path())
        .collect();
    // Not running as a service (tests, a person's own session): their home only.
    if out.is_empty()
        && let Some(h) = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
    {
        out.push(PathBuf::from(h));
    }
    out
}

/// Creates (or repairs) canaries in `folders`. Returns every canary with its state.
pub fn plant(folders: &[PathBuf]) -> Vec<Canary> {
    let mut out = Vec::new();
    for folder in folders {
        let bytes = content(folder);
        let sha = crate::engine::sha256_hex(&bytes);
        for name in NAMES {
            let path = folder.join(name);
            let state = match std::fs::read(&path) {
                Ok(existing) if existing == bytes => State::Ok,
                _ => match write_canary(&path, &bytes) {
                    Ok(()) => State::Ok,
                    Err(e) => {
                        tracing::debug!(path = %path.display(), error = %e, "could not place a canary");
                        State::Failed
                    }
                },
            };
            out.push(Canary { path, sha256: sha.clone(), state });
        }
    }
    out
}

fn write_canary(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(windows)]
    clear_attributes(path);
    std::fs::write(path, bytes)?;
    #[cfg(windows)]
    hide(path);
    Ok(())
}

/// Re-checks every canary's content.
pub fn verify(canaries: &mut [Canary]) {
    for c in canaries.iter_mut().filter(|c| c.state != State::Failed) {
        c.state = match std::fs::read(&c.path) {
            Ok(b) if crate::engine::sha256_hex(&b) == c.sha256 => State::Ok,
            Ok(_) => State::Changed,
            Err(_) => State::Missing,
        };
    }
}

/// Removes every canary (behaviour protection turned off).
pub fn remove(folders: &[PathBuf]) {
    for f in folders {
        for name in NAMES {
            let p = f.join(name);
            #[cfg(windows)]
            clear_attributes(&p);
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Explorer / Finder / a desktop file manager: a person tidying files.
pub fn is_shell(image: &str) -> bool {
    let name = super::event::file_name(image).unwrap_or_default().to_ascii_lowercase();
    ["explorer.exe", "finder", "nautilus", "dolphin", "thunar", "nemo", "pcmanfm"].contains(&name.as_str())
}

#[cfg(windows)]
fn hide(path: &Path) {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, SetFileAttributesW};
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: `wide` is a NUL-terminated UTF-16 path that outlives the call.
    let _ = unsafe { SetFileAttributesW(windows::core::PCWSTR(wide.as_ptr()), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED) };
}

#[cfg(windows)]
fn clear_attributes(path: &Path) {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_NORMAL, SetFileAttributesW};
    if !path.exists() {
        return;
    }
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: as above.
    let _ = unsafe { SetFileAttributesW(windows::core::PCWSTR(wide.as_ptr()), FILE_ATTRIBUTE_NORMAL) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plant_verify_remove() {
        let dir = tempfile::tempdir().unwrap();
        let folders = vec![dir.path().to_path_buf()];
        let mut c = plant(&folders);
        assert_eq!(c.len(), NAMES.len());
        assert!(c.iter().all(|c| c.state == State::Ok));
        let bytes = std::fs::read(&c[0].path).unwrap();
        assert!(bytes.starts_with(b"PK\x03\x04"));
        assert!(zip::ZipArchive::new(std::io::Cursor::new(bytes)).is_ok(), "a valid zip");
        // Planting again leaves good canaries alone.
        assert!(plant(&folders).iter().all(|c| c.state == State::Ok));
        #[cfg(windows)]
        clear_attributes(&c[0].path);
        std::fs::write(&c[0].path, b"encrypted!").unwrap();
        #[cfg(windows)]
        clear_attributes(&c[1].path);
        std::fs::remove_file(&c[1].path).unwrap();
        verify(&mut c);
        assert_eq!((c[0].state, c[1].state), (State::Changed, State::Missing));
        assert!(plant(&folders).iter().all(|c| c.state == State::Ok), "repaired");
        remove(&folders);
        assert!(!c[0].path.exists() && !c[1].path.exists());
    }

    #[test]
    fn shells_are_recognised() {
        assert!(is_shell(r"C:\Windows\explorer.exe"));
        assert!(is_shell("/usr/bin/nautilus"));
        assert!(!is_shell(r"C:\Users\a\evil.exe"));
    }
}
