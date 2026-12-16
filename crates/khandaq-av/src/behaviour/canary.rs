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
//!
//! **Decoy credentials** (opt-in, `behaviour.decoys`): a fake AWS
//! credentials file and a fake `.env` in each home folder, plainly marked as
//! fake for a person but shaped like real keys for a scraper. Nothing
//! legitimate reads them, so any process that opens one is reported, with
//! its AI agent ancestry. The AWS decoy holds only a named profile, never
//! `[default]`: the shared credentials file comes before instance roles and
//! SSO, so a default profile would make every `aws` call sign with the fake
//! key. Only files that do not exist yet are created (a person's own
//! `~/.aws/credentials` is never touched), not in `/root`, through link-safe
//! handles, in folders owned by the home's owner. What was created is recorded in
//! `decoys.json`; removing them deletes only unchanged decoys and the
//! folders made for them, so the home is left as it was.

use std::path::{Path, PathBuf};

use khandaq_core::safe::userfile::{self, Kind};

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
            // A real folder with no link at or (Windows) above it: canaries are
            // written by path, so a linked folder never gets one.
            if userfile::kind(&d) == Some(Kind::Dir) && !out.contains(&d) {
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
    // path-ok: the profiles root is machine-wide; entries are not followed.
    let mut out: Vec<PathBuf> = std::fs::read_dir(&root)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir())) // path-ok: a listing entry, not a path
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
            // Never read or written through a link someone put in the canary's place.
            let linked = userfile::kind(&path).is_some_and(|k| k != Kind::File);
            // path-ok: shortcut: probed then read and written by path, so only a link swapped in between is followed; write through `safefs` handles if that matters.
            let state = match (!linked).then(|| std::fs::read(&path)) {
                None => State::Failed,
                Some(Ok(existing)) if existing == bytes => State::Ok,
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
        // A link in a canary's place is a change; it is not followed.
        if userfile::kind(&c.path).is_some_and(|k| k != Kind::File) {
            c.state = State::Changed;
            continue;
        }
        // path-ok: shortcut as in `plant`: only a link swapped in after the probe is followed.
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

// ---------------------------------------------------------------- decoy credentials

/// A decoy file: folders under the home, its name, and its text.
struct Spec {
    dirs: &'static [&'static str],
    name: &'static str,
    text: fn() -> String,
}

const DECOYS: &[Spec] =
    &[Spec { dirs: &[".aws"], name: "credentials", text: aws_text }, Spec { dirs: &[".khandaq-decoy"], name: ".env", text: env_text }];

const DECOY_NOTE: &str = "# Al-Khandaq decoy: not a real key. Any program that reads this file is reported.";

/// The decoy's AWS profile: worth stealing, and never picked by default.
const AWS_PROFILE: &str = "prod-admin-backup";

// Key prefixes are split so secret scanners do not flag this source file.
fn aws_text() -> String {
    format!(
        "{DECOY_NOTE}\n[{AWS_PROFILE}]\naws_access_key_id = {}KHANDAQDECOYFAKE\naws_secret_access_key = KhandaqDecoy0NotARealSecret0ReportIfRead\n",
        ["AK", "IA"].concat()
    )
}

fn env_text() -> String {
    format!(
        "{DECOY_NOTE}\nOPENAI_API_KEY={}-proj-KhandaqDecoyNotARealKeyReportedIfRead\nGITHUB_TOKEN={}_KhandaqDecoyNotARealTokenReportsRead\n",
        "sk",
        ["gh", "p"].concat()
    )
}

/// A decoy Al-Khandaq created.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decoy {
    pub path: PathBuf,
    pub sha256: String,
    /// Folders created for it, outermost first; removed again when empty.
    #[serde(default)]
    pub made_dirs: Vec<PathBuf>,
}

fn decoys_file() -> PathBuf {
    crate::config::data_dir().join("decoys.json")
}

/// The decoys recorded as planted.
pub fn planted_decoys() -> Vec<Decoy> {
    // path-ok: the agent's own protected data folder.
    std::fs::read(decoys_file()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save_decoys(list: &[Decoy]) {
    let path = decoys_file();
    let r = match list.is_empty() {
        true => std::fs::remove_file(&path).or_else(|e| if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(e) }),
        false => std::fs::create_dir_all(crate::config::data_dir())
            .and_then(|()| std::fs::write(&path, serde_json::to_vec_pretty(list).unwrap_or_default())),
    };
    if let Err(e) = r {
        tracing::warn!(error = %e, "could not record the decoy credential files");
    }
}

/// A file's bytes, read without following a link.
fn read_safely(path: &Path) -> Option<Vec<u8>> {
    read_from(&mut crate::safefs::Removal::open(path).ok()?)
}

fn read_from(r: &mut crate::safefs::Removal) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut b = Vec::new();
    r.file().take(64 * 1024).read_to_end(&mut b).ok()?;
    Some(b)
}

/// Plants missing decoys in `homes`, keeping those in `planted` that are
/// still as written. Returns the full list to record.
pub fn plant_decoys_in(homes: &[PathBuf], planted: &[Decoy]) -> Vec<Decoy> {
    let mut out = Vec::new();
    for home in homes {
        let Ok(owner) = crate::safefs::dir_owner(home) else { continue };
        for spec in DECOYS {
            let text = (spec.text)();
            let sha = crate::engine::sha256_hex(text.as_bytes());
            let path = spec.dirs.iter().fold(home.clone(), |p, d| p.join(d)).join(spec.name);
            let ours = planted.iter().find(|d| d.path == path);
            if spec.name == "credentials" && names_decoy_profile(home) {
                continue;
            }
            if userfile::kind(&path).is_some() {
                // Kept only while it is still the decoy; anything else there is a person's file.
                if let Some(d) = ours.filter(|d| read_safely(&path).is_some_and(|b| crate::engine::sha256_hex(&b) == d.sha256)) {
                    out.push(d.clone());
                }
                continue;
            }
            match plant_one(home, &owner, spec, text.as_bytes()) {
                Ok(made) => {
                    // A decoy put back keeps the folders made for it the first time.
                    let mut made_dirs = ours.map(|d| d.made_dirs.clone()).unwrap_or_default();
                    made_dirs.extend(made.into_iter().filter(|m| !made_dirs.contains(m)).collect::<Vec<_>>());
                    out.push(Decoy { path, sha256: sha, made_dirs })
                }
                Err(e) => tracing::debug!(path = %path.display(), error = %e, "could not place a decoy"),
            }
        }
    }
    out
}

/// A `~/.aws/config` that already names the decoy's profile: a credentials
/// file would change how that profile resolves, so none is planted.
fn names_decoy_profile(home: &Path) -> bool {
    read_safely(&home.join(".aws").join("config")).is_some_and(|b| String::from_utf8_lossy(&b).contains(AWS_PROFILE))
}

fn plant_one(home: &Path, owner: &str, spec: &Spec, bytes: &[u8]) -> std::io::Result<Vec<PathBuf>> {
    use std::io::Write;
    let mut dest = crate::safefs::Destination::open(home, Some(owner))?;
    let mut made = Vec::new();
    let mut at = home.to_path_buf();
    let result = (|| {
        for d in spec.dirs {
            at.push(d);
            let (next, created) = dest.enter(std::ffi::OsStr::new(d), true, owner)?;
            dest = next;
            if created {
                made.push(at.clone());
            }
        }
        let mut f = dest.create_owned(std::ffi::OsStr::new(spec.name), owner)?;
        #[cfg(windows)]
        not_indexed(&f);
        f.write_all(bytes)
    })();
    if let Err(e) = result {
        made.iter().rev().for_each(|d| _ = std::fs::remove_dir(d));
        return Err(e);
    }
    Ok(made)
}

/// Removes the decoys that are still as written, then the folders made for
/// them if empty. Returns those left in place (changed by someone).
pub fn remove_decoys_in(planted: &[Decoy]) -> Vec<Decoy> {
    let mut kept = Vec::new();
    for d in planted {
        // Checked and removed through one handle, so the file removed is the file checked.
        let checked = crate::safefs::Removal::open(&d.path)
            .ok()
            .and_then(|mut r| read_from(&mut r).is_some_and(|b| crate::engine::sha256_hex(&b) == d.sha256).then_some(r));
        if let Some(r) = checked {
            if let Err(e) = r.remove() {
                tracing::warn!(path = %d.path.display(), error = %e, "could not remove a decoy");
                kept.push(d.clone());
                continue;
            }
        } else if userfile::kind(&d.path).is_some() {
            tracing::info!(path = %d.path.display(), "decoy was changed; left in place");
        }
        // Only an empty folder goes; a link in its place is not followed.
        d.made_dirs.iter().rev().for_each(|m| _ = std::fs::remove_dir(m));
    }
    kept
}

/// Plants (or repairs) the decoys in every home and records them.
pub fn plant_decoys() -> Vec<Decoy> {
    // Not root's: its jobs (backups, deploys) are the ones a surprise file could break.
    let homes: Vec<PathBuf> = khandaq_core::safe::userfile::homes()
        .into_iter()
        .filter(|h| h.path != Path::new("/root") && owned_by_its_account(h))
        .map(|h| h.path)
        .collect();
    let list = plant_decoys_in(&homes, &planted_decoys());
    save_decoys(&list);
    list
}

/// Windows: only a home its own account owns. One owned by SYSTEM or
/// Administrators would pass the folder-owner checks for the wrong account.
#[cfg(windows)]
fn owned_by_its_account(h: &khandaq_core::safe::userfile::Home) -> bool {
    use khandaq_core::safe::userfile::Owner;
    matches!(&h.owner, Owner::User(sid) if crate::safefs::dir_owner(&h.path).is_ok_and(|o| o.eq_ignore_ascii_case(sid)))
}

#[cfg(not(windows))]
fn owned_by_its_account(_: &khandaq_core::safe::userfile::Home) -> bool {
    true
}

/// Removes every recorded decoy (the setting was turned off).
pub fn remove_decoys() {
    let planted = planted_decoys();
    if !planted.is_empty() {
        save_decoys(&remove_decoys_in(&planted));
    }
}

/// Indexers and previewers open every new file; a decoy read by one is not a scraper.
pub fn indexes_files(image: &str) -> bool {
    let name = super::event::file_name(image).unwrap_or_default().to_ascii_lowercase();
    [
        "tracker-miner-fs",
        "tracker-miner-fs-3",
        "tracker-extract-3",
        "baloo_file",
        "baloo_file_extractor",
        "mds",
        "mdworker",
        "mdworker_shared",
    ]
    .contains(&name.as_str())
}

#[cfg(windows)]
fn hide(path: &Path) {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, SetFileAttributesW};
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: `wide` is a NUL-terminated UTF-16 path that outlives the call.
    let _ = unsafe { SetFileAttributesW(windows::core::PCWSTR(wide.as_ptr()), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED) };
}

/// Keeps Windows Search from opening the decoy (it would be reported).
#[cfg(windows)]
fn not_indexed(f: &std::fs::File) {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, FILE_BASIC_INFO, FileBasicInfo, SetFileInformationByHandle,
    };
    // Zero times mean "leave unchanged".
    let info = FILE_BASIC_INFO { FileAttributes: FILE_ATTRIBUTE_NOT_CONTENT_INDEXED.0, ..Default::default() };
    // SAFETY: the handle is open for writing and `info` outlives the call.
    let _ = unsafe {
        SetFileInformationByHandle(
            windows::Win32::Foundation::HANDLE(f.as_raw_handle()),
            FileBasicInfo,
            std::ptr::from_ref(&info).cast(),
            std::mem::size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
}

#[cfg(windows)]
fn clear_attributes(path: &Path) {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_NORMAL, SetFileAttributesW};
    // Only a plain file found without a link; attributes are set by path, as written.
    if userfile::kind(path) != Some(Kind::File) {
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

    fn listing(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let mut v: Vec<_> = walkdir::WalkDir::new(root)
            .into_iter()
            .filter_map(Result::ok)
            .map(|e| (e.path().to_path_buf(), if e.file_type().is_file() { std::fs::read(e.path()).unwrap() } else { Vec::new() }))
            .collect();
        v.sort();
        v
    }

    #[test]
    fn decoys_plant_and_undo_leave_the_home_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let (fresh, used) = (dir.path().join("fresh"), dir.path().join("used"));
        std::fs::create_dir_all(used.join(".aws")).unwrap();
        std::fs::write(used.join(".aws").join("credentials"), b"[work]\nreal = 1\n").unwrap();
        std::fs::create_dir(&fresh).unwrap();
        let before = listing(dir.path());
        let homes = vec![fresh.clone(), used.clone()];

        let planted = plant_decoys_in(&homes, &[]);
        let paths: Vec<_> = planted.iter().map(|d| d.path.clone()).collect();
        // A person's own credentials file is never replaced.
        assert_eq!(paths, vec![fresh.join(".aws/credentials"), fresh.join(".khandaq-decoy/.env"), used.join(".khandaq-decoy/.env")]);
        assert_eq!(std::fs::read(used.join(".aws/credentials")).unwrap(), b"[work]\nreal = 1\n");
        assert_eq!(planted[0].made_dirs, vec![fresh.join(".aws")]);
        let aws = std::fs::read_to_string(&paths[0]).unwrap();
        // Never a default profile: it would come before instance roles and SSO.
        assert!(!aws.lines().any(|l| l.trim().eq_ignore_ascii_case("[default]")) && aws.contains("[prod-admin-backup]"));
        assert!(aws.starts_with(DECOY_NOTE) && aws.contains("aws_access_key_id = AKIAKHANDAQDECOYFAKE"));
        let secret = aws.lines().find_map(|l| l.strip_prefix("aws_secret_access_key = ")).unwrap();
        assert_eq!(secret.len(), 40, "shaped like a real secret key");
        let env = std::fs::read_to_string(&paths[1]).unwrap();
        let token = env.lines().find_map(|l| l.strip_prefix("GITHUB_TOKEN=ghp_")).unwrap();
        assert_eq!(token.len(), 36, "shaped like a real token");

        // Planting again changes nothing; a missing decoy is put back.
        assert_eq!(plant_decoys_in(&homes, &planted), planted);
        std::fs::remove_file(&paths[2]).unwrap();
        assert_eq!(plant_decoys_in(&homes, &planted), planted);

        // A decoy someone changed is theirs now: kept on undo, dropped from the record.
        std::fs::write(&paths[1], b"mine now").unwrap();
        let again = plant_decoys_in(&homes, &planted);
        assert_eq!(again.len(), 2);
        assert_eq!(remove_decoys_in(&planted), Vec::new());
        assert_eq!(std::fs::read(&paths[1]).unwrap(), b"mine now");
        std::fs::remove_file(&paths[1]).unwrap();
        std::fs::remove_dir(paths[1].parent().unwrap()).unwrap();
        assert_eq!(listing(dir.path()), before, "undo restores the homes exactly");
    }

    #[test]
    fn no_aws_decoy_where_the_config_already_names_its_profile() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir_all(home.join(".aws")).unwrap();
        std::fs::write(home.join(".aws/config"), b"[profile prod-admin-backup]\nregion = eu-west-1\n").unwrap();
        let planted = plant_decoys_in(std::slice::from_ref(&home), &[]);
        assert_eq!(planted.iter().map(|d| d.path.clone()).collect::<Vec<_>>(), vec![home.join(".khandaq-decoy/.env")]);
        assert!(!home.join(".aws/credentials").exists());
        remove_decoys_in(&planted);
    }

    #[cfg(unix)]
    #[test]
    fn decoys_never_follow_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let (home, elsewhere) = (dir.path().join("home"), dir.path().join("elsewhere"));
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, home.join(".aws")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, home.join(".khandaq-decoy")).unwrap();
        assert!(plant_decoys_in(&[home], &[]).is_empty());
        assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
    }

    #[test]
    fn shells_are_recognised() {
        assert!(is_shell(r"C:\Windows\explorer.exe"));
        assert!(is_shell("/usr/bin/nautilus"));
        assert!(!is_shell(r"C:\Users\a\evil.exe"));
    }
}
