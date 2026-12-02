//! Quarantine: move a file somewhere it cannot run, reversibly.
//!
//! The file is streamed into `<quarantine>\<id>.kqq`, XOR-obfuscated so it is
//! neither executable nor matched again by any scanner (ours or Defender's),
//! and described by a JSON sidecar `<id>.json` (original path, SHA-256, owner,
//! the rule that matched, when). Only then is the original removed; if that
//! fails the quarantine copy is rolled back. Restore reverses it and verifies
//! the hash before putting the file back.
//!
//! Both directions run as SYSTEM or root on paths users control, so they go
//! through [`crate::safefs`]: no junction or symbolic link is ever followed,
//! the file is hashed, read and deleted through one handle, its hash must equal
//! the detection's, and restore neither creates folders nor replaces files.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use khandaq_time::UtcTimestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::safefs::{Destination, Ownership, Removal};

/// Repeating XOR key. Obfuscation, not encryption: it only has to stop the
/// bytes from being runnable or matching signatures.
const KEY: &[u8; 16] = b"Al-Khandaq:qrntn";
const DATA_EXT: &str = "kqq";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub id: String,
    pub original_path: PathBuf,
    pub sha256: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_source: Option<String>,
    /// Action or monitor that found it, e.g. `av.realtime.files`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_by: Option<String>,
    pub quarantined_at: UtcTimestamp,
    /// Owner SID (Windows) or `uid:gid` (Linux) of the original file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Linux permission bits of the original file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
}

/// Why the file is being quarantined; stored in the sidecar.
#[derive(Debug, Clone, Default)]
pub struct Reason {
    pub rule: Option<String>,
    pub rule_source: Option<String>,
    pub detected_by: Option<String>,
}

/// What [`Quarantine::restore_all`] did.
#[derive(Debug, Default)]
pub struct RestoreAll {
    pub restored: Vec<PathBuf>,
    /// Still in quarantine, with the reason.
    pub failed: Vec<(QuarantineItem, String)>,
}

#[derive(Debug, Clone)]
pub struct Quarantine {
    root: PathBuf,
}

impl Quarantine {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// `%ProgramData%\Al-Khandaq\quarantine` or `/var/lib/khandaq/quarantine`.
    pub fn system() -> Self {
        Self::new(crate::config::quarantine_dir())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn data_path(&self, id: &str) -> PathBuf {
        self.root.join(format!("{id}.{DATA_EXT}"))
    }

    fn sidecar_path(&self, id: &str) -> PathBuf {
        self.root.join(format!("{id}.json"))
    }

    /// Moves `path` into quarantine, but only if its SHA-256 still equals
    /// `expected_sha256` (the detection's): a file swapped after the scan, or
    /// a path that now leads through a link, is refused and left alone.
    pub fn quarantine(&self, path: &Path, expected_sha256: &str, reason: Reason) -> io::Result<QuarantineItem> {
        let original = absolute(path);
        let mut victim = Removal::open(&original)?;
        create_private_dir(&self.root)?;
        refuse_link(&self.root)?;
        let now = UtcTimestamp::now();
        let id = self.new_id(now);
        let data = self.data_path(&id);
        let tmp = self.root.join(format!("{id}.partial"));

        let result = (|| {
            let (sha256, size) = xor_copy(&mut BufReader::new(victim.file()), &tmp, true)?;
            if !sha256.eq_ignore_ascii_case(expected_sha256.trim()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{} changed since it was detected (SHA-256 is now {sha256}); scan it again", original.display()),
                ));
            }
            // The same file (same content, same place) found again by another
            // scanner: it is removed, but listed once.
            if let Some(existing) = self
                .list()?
                .into_iter()
                .find(|i| i.sha256.eq_ignore_ascii_case(&sha256) && crate::scan::same_path(&i.original_path, &original))
            {
                fs::remove_file(&tmp)?;
                victim.remove()?;
                return Ok(existing);
            }
            let Ownership { owner, mode } = victim.ownership();
            let item = QuarantineItem {
                id: id.clone(),
                original_path: original.clone(),
                sha256,
                size,
                rule: reason.rule,
                rule_source: reason.rule_source,
                detected_by: reason.detected_by,
                quarantined_at: now,
                owner,
                mode,
            };
            write_private(&self.sidecar_path(&id), &serde_json::to_vec_pretty(&item).map_err(io::Error::other)?)?;
            fs::rename(&tmp, &data)?;
            victim.remove()?;
            Ok(item)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
            let _ = fs::remove_file(&data);
            let _ = fs::remove_file(self.sidecar_path(&id));
        }
        result
    }

    /// Puts an item back where it came from, verifying its hash. Every folder
    /// on the way must already exist, be no link, and belong to an
    /// administrator or the file's original owner; an existing file at the
    /// original path is never replaced.
    pub fn restore(&self, id: &str) -> io::Result<PathBuf> {
        let item = self.get(id)?;
        let target = item.original_path.clone();
        let (Some(parent), Some(name)) = (target.parent(), target.file_name()) else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{} is not a file path", target.display())));
        };
        let dest = Destination::open(parent, item.owner.as_deref())?;
        #[cfg(test)]
        tests::pause_point();
        let tmp_name = OsString::from(format!(".{}.khandaq-restore", name.to_string_lossy()));
        let mut tmp = dest.create(&tmp_name)?;
        let ownership = Ownership { owner: item.owner.clone(), mode: item.mode };
        let result = (|| {
            let (sha256, _) = xor_stream(&mut BufReader::new(File::open(self.data_path(id))?), &mut BufWriter::new(&mut tmp), false)?;
            tmp.sync_all()?;
            if sha256 != item.sha256 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "quarantined data does not match its recorded SHA-256"));
            }
            dest.commit(&tmp, &tmp_name, name, &ownership).map_err(|e| {
                if e.kind() == io::ErrorKind::AlreadyExists {
                    io::Error::new(io::ErrorKind::AlreadyExists, format!("{} already exists; move it away first", target.display()))
                } else {
                    e
                }
            })
        })();
        if result.is_err() {
            dest.discard(&tmp, &tmp_name);
            result?;
        }
        drop(tmp);
        fs::remove_file(self.data_path(id))?;
        fs::remove_file(self.sidecar_path(id))?;
        Ok(target)
    }

    /// Puts every item back through [`Self::restore`], with all its checks,
    /// newest first: of two copies from one path the latest wins and the older
    /// one stays quarantined. An item that cannot go back is reported and left
    /// in place; the rest still go.
    pub fn restore_all(&self) -> io::Result<RestoreAll> {
        let mut done = RestoreAll::default();
        for item in self.list()? {
            match self.restore(&item.id) {
                Ok(path) => done.restored.push(path),
                Err(e) => done.failed.push((item, e.to_string())),
            }
        }
        Ok(done)
    }

    /// Permanently deletes an item.
    pub fn delete(&self, id: &str) -> io::Result<QuarantineItem> {
        let item = self.get(id)?;
        refuse_link(&self.root)?;
        match fs::remove_file(self.data_path(id)) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        fs::remove_file(self.sidecar_path(id))?;
        Ok(item)
    }

    pub fn get(&self, id: &str) -> io::Result<QuarantineItem> {
        if !valid_id(id) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("not a quarantine id: {id:?}")));
        }
        let bytes = fs::read(self.sidecar_path(id))?;
        serde_json::from_slice(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// All items, newest first. A missing folder means an empty quarantine.
    pub fn list(&self) -> io::Result<Vec<QuarantineItem>> {
        let entries = match fs::read_dir(&self.root) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut items: Vec<QuarantineItem> = entries
            .filter_map(Result::ok)
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                let id = name.strip_suffix(".json")?;
                self.get(id).ok()
            })
            .collect();
        items.sort_by_key(|i| std::cmp::Reverse(i.quarantined_at));
        Ok(items)
    }

    fn new_id(&self, now: UtcTimestamp) -> String {
        let base = now.strftime("%Y%m%d-%H%M%S-%3f").to_string();
        let mut id = base.clone();
        let mut n = 1;
        while self.sidecar_path(&id).exists() || self.data_path(&id).exists() {
            n += 1;
            id = format!("{base}-{n}");
        }
        id
    }
}

/// SHA-256 and size of `path`, read the way quarantine reads it: through a
/// handle opened without following any junction or symbolic link.
pub fn fingerprint(path: &Path) -> io::Result<(String, u64)> {
    let mut file = Removal::open(&absolute(path))?;
    xor_stream(&mut BufReader::new(file.file()), &mut io::sink(), true)
}

/// Ids are generated by us: digits and dashes only, so they can never
/// escape the quarantine folder.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_digit() || b == b'-')
}

/// Streams `src` to a new private file `dst` XOR-ing with [`KEY`]; returns the
/// SHA-256 and size of the *plain* bytes (input when `src_is_plain`, output otherwise).
fn xor_copy(src: &mut impl Read, dst: &Path, src_is_plain: bool) -> io::Result<(String, u64)> {
    let file = create_private_file(dst)?;
    let mut out = BufWriter::new(file);
    let result = xor_stream(src, &mut out, src_is_plain)?;
    out.into_inner().map_err(|e| e.into_error())?.sync_all()?;
    Ok(result)
}

fn xor_stream(src: &mut impl Read, out: &mut impl Write, src_is_plain: bool) -> io::Result<(String, u64)> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut offset: u64 = 0;
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if src_is_plain {
            hasher.update(&buf[..n]);
        }
        for (i, b) in buf[..n].iter_mut().enumerate() {
            *b ^= KEY[((offset + i as u64) % KEY.len() as u64) as usize];
        }
        if !src_is_plain {
            hasher.update(&buf[..n]);
        }
        out.write_all(&buf[..n])?;
        offset += n as u64;
    }
    out.flush()?;
    Ok((hasher.finalize().iter().map(|b| format!("{b:02x}")).collect(), offset))
}

/// The quarantine folder itself must not be a junction or symbolic link.
fn refuse_link(dir: &Path) -> io::Result<()> {
    if fs::symlink_metadata(dir)?.file_type().is_symlink() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is a link; refusing to use it", dir.display())));
    }
    Ok(())
}

fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> io::Result<()> {
    // Inherits %ProgramData%\Al-Khandaq's ACL (admins and SYSTEM write).
    fs::create_dir_all(dir)
}

fn create_private_file(path: &Path) -> io::Result<File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    opts.open(path)
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = create_private_file(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::sha256_file;

    #[test]
    fn restore_all_returns_what_it_can_and_keeps_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let q = Quarantine::new(dir.path().join("q"));
        let (a, b) = (dir.path().join("a.bin"), dir.path().join("b.bin"));
        for (p, body) in [(&a, b"first".as_slice()), (&b, b"second".as_slice())] {
            fs::write(p, body).unwrap();
            q.quarantine(p, &sha256_file(p).unwrap(), Reason::default()).unwrap();
        }
        // Something new took b.bin's place: never replaced.
        fs::write(&b, b"new").unwrap();
        let done = q.restore_all().unwrap();
        assert_eq!(done.restored, vec![a.clone()]);
        assert_eq!(done.failed.len(), 1);
        assert_eq!(fs::read(&a).unwrap(), b"first");
        assert_eq!(fs::read(&b).unwrap(), b"new");
        assert_eq!(q.list().unwrap().len(), 1, "what could not go back stays");
        assert!(Quarantine::new(dir.path().join("none")).restore_all().unwrap().restored.is_empty());
    }

    /// Scan, real-time and behaviour all quarantining the same file gives one item.
    #[test]
    fn same_file_quarantined_again_is_listed_once() {
        let dir = tempfile::tempdir().unwrap();
        let q = Quarantine::new(dir.path().join("q"));
        let file = dir.path().join("miner.exe");
        fs::write(&file, b"same bytes every time").unwrap();
        let hash = sha256_file(&file).unwrap();
        let first = q.quarantine(&file, &hash, Reason::default()).unwrap();
        fs::write(&file, b"same bytes every time").unwrap();
        let second = q.quarantine(&file, &hash, Reason::default()).unwrap();
        assert_eq!(first.id, second.id);
        assert!(!file.exists(), "the copy found again is still removed");
        assert_eq!(q.list().unwrap().len(), 1);
        // Same content somewhere else is a separate item.
        let other = dir.path().join("other.exe");
        fs::write(&other, b"same bytes every time").unwrap();
        q.quarantine(&other, &hash, Reason::default()).unwrap();
        assert_eq!(q.list().unwrap().len(), 2);
    }

    /// Where `safefs` has no implementation, quarantine must refuse rather
    /// than touch the file by path.
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    #[test]
    fn quarantine_fails_closed_where_unsupported() {
        let dir = tempfile::tempdir().unwrap();
        let q = Quarantine::new(dir.path().join("q"));
        let file = dir.path().join("sample.exe");
        fs::write(&file, b"not really malware").unwrap();
        let hash = sha256_file(&file).unwrap();
        let err = q.quarantine(&file, &hash, Reason::default()).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
        assert!(file.exists(), "the file must be left where it was");
    }

    #[test]
    fn quarantine_then_restore_gives_identical_hash() {
        let dir = tempfile::tempdir().unwrap();
        let q = Quarantine::new(dir.path().join("q"));
        let file = dir.path().join("docs").join("report.pdf.exe");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        let content: Vec<u8> = (0..200_000u32).map(|i| (i * 7 % 251) as u8).collect();
        fs::write(&file, &content).unwrap();
        let before = sha256_file(&file).unwrap();

        let reason = Reason { rule: Some("KQ_Double_Extension_Executable".into()), ..Default::default() };
        let item = q.quarantine(&file, &before, reason).unwrap();
        assert!(!file.exists(), "original must be gone");
        assert_eq!(item.sha256, before);
        assert_eq!(item.size, content.len() as u64);

        // Stored bytes are obfuscated, not a copy.
        let stored = fs::read(q.data_path(&item.id)).unwrap();
        assert_eq!(stored.len(), content.len());
        assert_ne!(stored, content);
        assert_eq!(q.list().unwrap(), vec![item.clone()]);

        let restored = q.restore(&item.id).unwrap();
        assert_eq!(restored, std::path::absolute(&file).unwrap());
        assert_eq!(sha256_file(&file).unwrap(), before);
        assert!(q.list().unwrap().is_empty());
    }

    #[test]
    fn restore_refuses_to_overwrite_and_delete_is_final() {
        let dir = tempfile::tempdir().unwrap();
        let q = Quarantine::new(dir.path().join("q"));
        let file = dir.path().join("a.bin");
        fs::write(&file, b"one").unwrap();
        let item = q.quarantine(&file, &sha256_file(&file).unwrap(), Reason::default()).unwrap();
        fs::write(&file, b"new file at the same path").unwrap();
        assert_eq!(q.restore(&item.id).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        q.delete(&item.id).unwrap();
        assert!(q.get(&item.id).is_err());
        assert!(q.list().unwrap().is_empty());
    }

    fn sha(path: &Path) -> String {
        sha256_file(path).unwrap()
    }

    /// Makes `link` a junction (Windows; `mklink /J` needs no privilege) or a
    /// symbolic link (Linux) to the folder `target`.
    fn link_dir(target: &Path, link: &Path) {
        #[cfg(windows)]
        {
            let cmd = PathBuf::from(std::env::var("SystemRoot").unwrap()).join(r"System32\cmd.exe");
            let out = std::process::Command::new(cmd).args(["/c", "mklink", "/J"]).arg(link).arg(target).output().unwrap();
            assert!(out.status.success(), "mklink /J failed");
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).unwrap();
    }

    fn unlink_dir(link: &Path) {
        #[cfg(windows)]
        fs::remove_dir(link).unwrap();
        #[cfg(unix)]
        fs::remove_file(link).unwrap();
    }

    fn is_link_refusal(e: &io::Error) -> bool {
        let text = e.to_string();
        text.contains("link") || text.contains("junction")
    }

    /// Regression for P0-2: a file changed after detection is left alone.
    #[test]
    fn quarantine_refuses_a_file_that_changed_since_detection() {
        let dir = tempfile::tempdir().unwrap();
        let q = Quarantine::new(dir.path().join("q"));
        let file = dir.path().join("a.bin");
        fs::write(&file, b"detected").unwrap();
        let detected = sha(&file);
        fs::write(&file, b"swapped for something else").unwrap();
        let err = q.quarantine(&file, &detected, Reason::default()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
        assert_eq!(fs::read(&file).unwrap(), b"swapped for something else");
        assert!(q.list().unwrap().is_empty());
    }

    /// Regression for P0-2 scenario A: the folder is swapped for a link to a
    /// protected folder before apply; nothing there is read or deleted.
    #[test]
    fn quarantine_does_not_follow_a_folder_link() {
        let dir = tempfile::tempdir().unwrap();
        let q = Quarantine::new(dir.path().join("q"));
        let protected = dir.path().join("protected");
        fs::create_dir(&protected).unwrap();
        fs::write(protected.join("driver.sys"), b"important").unwrap();
        let user = dir.path().join("t");
        link_dir(&protected, &user);
        let hash = sha(&protected.join("driver.sys"));
        let err = q.quarantine(&user.join("driver.sys"), &hash, Reason::default()).unwrap_err();
        assert!(is_link_refusal(&err), "{err}");
        assert_eq!(fs::read(protected.join("driver.sys")).unwrap(), b"important");
        assert!(q.list().unwrap().is_empty());
        unlink_dir(&user);
    }

    #[cfg(unix)]
    #[test]
    fn quarantine_does_not_follow_a_file_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let q = Quarantine::new(dir.path().join("q"));
        let target = dir.path().join("passwd");
        fs::write(&target, b"root:x:0:0").unwrap();
        let link = dir.path().join("evil");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = q.quarantine(&link, &sha(&target), Reason::default()).unwrap_err();
        assert!(is_link_refusal(&err), "{err}");
        assert!(target.exists() && fs::symlink_metadata(&link).is_ok());
    }

    /// Regression for P0-2 scenario B: after quarantine the folder becomes a
    /// link to another folder; restore refuses and writes nothing there.
    #[test]
    fn restore_does_not_follow_a_folder_link() {
        let dir = tempfile::tempdir().unwrap();
        let q = Quarantine::new(dir.path().join("q"));
        let user = dir.path().join("t");
        fs::create_dir(&user).unwrap();
        let file = user.join("evil.dll");
        fs::write(&file, b"payload").unwrap();
        let item = q.quarantine(&file, &sha(&file), Reason::default()).unwrap();
        fs::remove_dir(&user).unwrap();
        let search_order = dir.path().join("system");
        fs::create_dir(&search_order).unwrap();
        link_dir(&search_order, &user);
        let err = q.restore(&item.id).unwrap_err();
        assert!(is_link_refusal(&err), "{err}");
        assert!(fs::read_dir(&search_order).unwrap().next().is_none(), "nothing may be written through the link");
        assert_eq!(q.list().unwrap().len(), 1, "the item stays in quarantine");
        unlink_dir(&user);
    }

    thread_local! {
        static PAUSE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    }

    /// Runs the closure set by a test once, after restore has checked and
    /// opened the destination folders and before it creates anything.
    pub(super) fn pause_point() {
        if let Some(f) = PAUSE.with(|p| p.borrow_mut().take()) {
            f();
        }
    }

    /// Regression for the re-review's Windows restore race (P0-2 bypass,
    /// reviewer's PoC): the item's owner empties the original folder and,
    /// after restore has verified and opened it, turns it into a junction to
    /// a folder on a SYSTEM process's DLL search path. Nothing may be written
    /// there; the item stays in quarantine.
    #[cfg(windows)]
    #[test]
    fn restore_does_not_follow_a_folder_turned_into_a_mount_point_meanwhile() {
        let dir = tempfile::tempdir().unwrap();
        let q = Quarantine::new(dir.path().join("q"));
        let user = dir.path().join("x");
        fs::create_dir(&user).unwrap();
        let file = user.join("evil.dll");
        fs::write(&file, b"payload").unwrap();
        let item = q.quarantine(&file, &sha(&file), Reason::default()).unwrap();
        let search_order = dir.path().join("system");
        fs::create_dir(&search_order).unwrap();
        let (leaf, target) = (user.clone(), search_order.clone());
        PAUSE.with(|p| *p.borrow_mut() = Some(Box::new(move || khandaq_core::safe::windows::set_mount_point(&leaf, &target).unwrap())));
        let err = q.restore(&item.id).unwrap_err();
        assert!(is_link_refusal(&err), "{err}");
        assert!(fs::read_dir(&search_order).unwrap().next().is_none(), "nothing may be written through the junction");
        assert_eq!(q.list().unwrap().len(), 1, "the item stays in quarantine");
        unlink_dir(&user);
    }

    /// WOF-compressed files (`compact /exe`, which any user may run) are
    /// quarantined with their real bytes. wof.sys hides their reparse tag
    /// from most opens; OneDrive placeholders, which it does not hide, are
    /// covered in `khandaq_core::safe::windows`.
    #[cfg(windows)]
    #[test]
    fn a_wof_compressed_file_is_quarantined_with_its_real_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let q = Quarantine::new(dir.path().join("q"));
        let file = dir.path().join("packed.exe");
        fs::write(&file, b"MZ compressible ".repeat(4096)).unwrap();
        let hash = sha(&file);
        let compact = PathBuf::from(std::env::var("SystemRoot").unwrap()).join(r"System32\compact.exe");
        let out = std::process::Command::new(compact).args(["/c", "/exe:xpress4k"]).arg(&file).output().unwrap();
        assert!(out.status.success(), "compact /exe failed");
        let item = q.quarantine(&file, &hash, Reason::default()).unwrap();
        assert!(!file.exists());
        q.restore(&item.id).unwrap();
        assert_eq!(sha(&file), hash);
    }

    #[test]
    fn restore_never_creates_folders() {
        let dir = tempfile::tempdir().unwrap();
        let q = Quarantine::new(dir.path().join("q"));
        let gone = dir.path().join("gone");
        fs::create_dir(&gone).unwrap();
        let file = gone.join("x.bin");
        fs::write(&file, b"x").unwrap();
        let item = q.quarantine(&file, &sha(&file), Reason::default()).unwrap();
        fs::remove_dir(&gone).unwrap();
        assert_eq!(q.restore(&item.id).unwrap_err().kind(), io::ErrorKind::NotFound);
        assert!(!gone.exists());
        assert_eq!(q.list().unwrap().len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn restore_gives_back_permission_bits_but_never_set_id_bits() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let q = Quarantine::new(dir.path().join("q"));
        let file = dir.path().join("tool");
        fs::write(
            &file,
            b"#!/bin/sh
",
        )
        .unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o4755)).unwrap();
        let item = q.quarantine(&file, &sha(&file), Reason::default()).unwrap();
        assert_eq!(item.mode.map(|m| m & 0o7777), Some(0o4755));
        q.restore(&item.id).unwrap();
        assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o7777, 0o755);
    }

    #[test]
    fn ids_cannot_escape() {
        assert!(valid_id("20261031-101500-123"));
        assert!(!valid_id("../x"));
        assert!(!valid_id(r"..\..\Windows"));
        assert!(Quarantine::new("q").get("../../etc/passwd").is_err());
    }
}
