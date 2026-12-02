//! The signed daily content bundle, once verified: staged, test-compiled,
//! switched in atomically, with the previous bundle kept for rollback.
//!
//! The agent verifies the manifest and every file (`khandaq-update`) before
//! calling [`stage`]; this module never sees unverified bytes. Layout under
//! `<data>\content\`:
//!
//! ```text
//! current.json          which folder is live, and the one before it
//! 41\                   one folder per sequence number
//!   bundle.json         the manifest it came from (with its signature)
//!   rules\              yara-rules-core.kqr (encoded, `updater::encode_rules`)
//!                       + manifest.json + attribution.json
//!   iocs\               sslbl.csv, feodo.csv, *.sha256 (CC0 hash lists)
//!   feeds\              cisa_kev.json, EPSS and OSV snapshots
//!   sigma\              behaviour rules (Sigma YAML, role `sigma`), each with author and licence
//! 40\                   the previous bundle
//! ```
//!
//! [`activate`] renames the staged folder into place and then replaces
//! `current.json` in one rename, so a reader sees the old bundle or the new
//! one, never half of each. [`rollback`] points `current.json` back at the
//! previous folder and remembers the withdrawn sequence, so the same bundle
//! is not applied again; a newer one is.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use khandaq_time::UtcTimestamp;
use serde::{Deserialize, Serialize};

use crate::config::{self, AvConfig};
use crate::updater::{self, CONTENT_PACK, PackManifest};

const POINTER: &str = "current.json";
const BUNDLE_FILE: &str = "bundle.json";
/// Raw rules in a bundle: Forge format (per-block licence, per-rule author).
pub const ROLE_RULES: &str = "rules";
/// Behaviour rules (Sigma YAML) under `sigma/`.
pub const ROLE_SIGMA: &str = "sigma";

pub fn content_dir() -> PathBuf {
    config::data_dir().join("content")
}

/// One file of an installed bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileInfo {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    pub sha256: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// An installed bundle, as `current.json` records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub folder: String,
    pub sequence: u64,
    pub version: String,
    pub channel: String,
    pub issued_at: UtcTimestamp,
    pub expires_at: UtcTimestamp,
    pub applied_at: UtcTimestamp,
    /// `online <url>` or `import <file name>`.
    pub origin: String,
    pub files: Vec<FileInfo>,
    /// Rules active after licence filtering, as test-compiled.
    #[serde(default)]
    pub rules: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pointer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<Entry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<Entry>,
    /// A sequence withdrawn by [`rollback`]: not applied again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withdrawn: Option<u64>,
}

/// A verified file to install: its manifest entry and bytes.
pub struct Incoming {
    pub info: FileInfo,
    pub bytes: Vec<u8>,
}

/// What [`stage`] is told about the bundle.
pub struct BundleMeta {
    pub sequence: u64,
    pub version: String,
    pub channel: String,
    pub issued_at: UtcTimestamp,
    pub expires_at: UtcTimestamp,
    pub origin: String,
    /// The manifest and its signature, kept next to the files for audits.
    pub manifest: Vec<u8>,
    pub signature: String,
}

pub fn read_pointer(root: &Path) -> Pointer {
    fs::read(root.join(POINTER)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn write_pointer(root: &Path, p: &Pointer) -> io::Result<()> {
    let tmp = root.join(format!("{POINTER}.new"));
    fs::write(&tmp, serde_json::to_vec_pretty(p).map_err(io::Error::other)?)?;
    // Rename over the old file: atomic on NTFS and POSIX file systems.
    fs::rename(tmp, root.join(POINTER))
}

/// The live bundle under [`content_dir`], if any.
pub fn active() -> Option<Entry> {
    active_in(&content_dir()).map(|(e, _)| e)
}

/// The live bundle and its folder.
pub fn active_in(root: &Path) -> Option<(Entry, PathBuf)> {
    let e = read_pointer(root).current?;
    let dir = root.join(&e.folder);
    dir.is_dir().then_some((e, dir))
}

/// Rules of the live bundle, as the engine loads them.
pub fn active_rules(root: &Path) -> Option<(PackManifest, String)> {
    let (_, dir) = active_in(root)?;
    updater::installed(&dir.join("rules"))
}

/// IOC folder of the live bundle.
pub fn active_iocs(root: &Path) -> Option<PathBuf> {
    let (_, dir) = active_in(root)?;
    Some(dir.join("iocs")).filter(|d| d.is_dir())
}

/// A file of the live bundle by role (`kev`, `epss`, `osv`), if present.
pub fn active_file(root: &Path, role: &str) -> Option<(FileInfo, PathBuf)> {
    let (e, dir) = active_in(root)?;
    e.files
        .into_iter()
        .filter(|f| f.role.as_deref() == Some(role))
        .map(|f| (dir.join(&f.path), f))
        .map(|(p, f)| (f, p))
        .find(|(_, p)| p.is_file())
}

fn safe_rel(path: &str) -> io::Result<PathBuf> {
    if !path.split('/').all(|c| !c.is_empty() && c != "." && c != ".." && !c.contains(['\\', ':'])) {
        return Err(io::Error::other(format!("unsafe path {path:?}")));
    }
    Ok(path.split('/').collect())
}

/// Writes a verified bundle into a fresh staging folder and test-compiles
/// it there. Nothing live changes. Returns the folder and the entry to
/// [`activate`].
pub fn stage(root: &Path, meta: &BundleMeta, files: Vec<Incoming>, cfg: &AvConfig) -> Result<(PathBuf, Entry), String> {
    let err = |what: &str, e: io::Error| format!("{what}: {e}");
    fs::create_dir_all(root).map_err(|e| err(&root.display().to_string(), e))?;
    let staging = root.join(format!("staging-{}", meta.sequence));
    if staging.exists() {
        fs::remove_dir_all(&staging).map_err(|e| err("old staging folder", e))?;
    }
    fs::create_dir_all(&staging).map_err(|e| err("staging folder", e))?;
    let result = (|| {
        let mut infos = Vec::new();
        let mut rules_text: Option<(String, String)> = None;
        for f in files {
            if f.info.role.as_deref() == Some(ROLE_RULES) {
                let text = String::from_utf8(f.bytes).map_err(|_| format!("{}: rules are not UTF-8", f.info.path))?;
                if rules_text.is_some() {
                    return Err("the bundle has more than one rules file".to_string());
                }
                rules_text = Some((text, f.info.sha256.clone()));
            } else {
                if f.info.role.as_deref() == Some(ROLE_SIGMA) && !f.info.path.starts_with("sigma/") {
                    return Err(format!("{}: behaviour rules belong under sigma/", f.info.path));
                }
                let rel = safe_rel(&f.info.path).map_err(|e| e.to_string())?;
                let dest = staging.join(rel);
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent).map_err(|e| err(&f.info.path, e))?;
                }
                fs::write(&dest, &f.bytes).map_err(|e| err(&f.info.path, e))?;
            }
            infos.push(f.info);
        }
        let rules = match &rules_text {
            Some((text, sha)) => {
                let count = test_compile(text, cfg)?;
                updater::install_pack(
                    &staging.join("rules"),
                    CONTENT_PACK,
                    &meta.version,
                    &format!("content {}", meta.channel),
                    sha,
                    text,
                    Some(meta.issued_at),
                )
                .map_err(|e| err("rules", e))?;
                count
            }
            None => crate::engine::Engine::compile(None).map(|e| e.rule_count()).unwrap_or(0),
        };
        check_iocs(&staging.join("iocs"))?;
        check_sigma(&staging.join("sigma"))?;
        fs::write(
            staging.join(BUNDLE_FILE),
            serde_json::to_vec_pretty(&serde_json::json!({
                "manifest": String::from_utf8_lossy(&meta.manifest),
                "signature": meta.signature,
            }))
            .map_err(|e| e.to_string())?,
        )
        .map_err(|e| err(BUNDLE_FILE, e))?;
        Ok(Entry {
            folder: meta.sequence.to_string(),
            sequence: meta.sequence,
            version: meta.version.clone(),
            channel: meta.channel.clone(),
            issued_at: meta.issued_at,
            expires_at: meta.expires_at,
            applied_at: UtcTimestamp::now(),
            origin: meta.origin.clone(),
            files: infos,
            rules,
        })
    })();
    match result {
        Ok(entry) => Ok((staging, entry)),
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            Err(e)
        }
    }
}

/// The licence-filtered rules must compile on their own and next to the own
/// rules, or the bundle is refused (the engine would otherwise quietly fall
/// back to the own rules only). Returns the number of active rules.
pub fn test_compile(text: &str, cfg: &AvConfig) -> Result<usize, String> {
    let filtered = crate::rules::filter_forge(text, cfg.allow_copyleft_rules, cfg.allow_noncommercial_rules, cfg.allow_unspecified_rules);
    let alone = updater::validate(&filtered.text).map_err(|e| format!("bundle rules do not compile: {e}"))?;
    let own = crate::engine::Engine::compile(None)?.rule_count();
    let together = crate::engine::Engine::compile(Some((&filtered.text, filtered.index)))?.rule_count();
    if together != own + alone {
        return Err(format!("bundle rules clash with the built-in rules ({together} compiled, expected {own} + {alone})"));
    }
    Ok(together)
}

/// Behaviour rules in a bundle must all load: valid Sigma the evaluator
/// supports, with an author and a permissive licence. One bad rule refuses
/// the bundle, so the agent never runs a half-loaded set. Returns the count.
pub fn check_sigma(dir: &Path) -> Result<usize, String> {
    if !dir.is_dir() {
        return Ok(0);
    }
    let mut set = crate::behaviour::ruleset::RuleSet::default();
    for platform in ["windows", "linux", "macos"] {
        set.add_dir(dir, "bundle check", platform);
    }
    if let Some(p) = set.problems.first() {
        return Err(format!("sigma: {p} ({} problem(s))", set.problems.len()));
    }
    if let Some(r) = set.all().find(|r| r.author.is_empty() || r.author == "unknown") {
        return Err(format!("sigma: `{}` names no author", r.title));
    }
    Ok(set.len())
}

/// The SSL Blacklist and Feodo lists, if the bundle has them, must parse to
/// something: an empty list from a bad export would silently drop indicators.
fn check_iocs(dir: &Path) -> Result<(), String> {
    if let Ok(t) = fs::read_to_string(dir.join("sslbl.csv"))
        && crate::ioc::parse_sslbl(&t).is_empty()
    {
        return Err("iocs/sslbl.csv holds no certificates".into());
    }
    if let Ok(t) = fs::read_to_string(dir.join("feodo.csv"))
        && crate::ioc::parse_feodo(&t).is_empty()
    {
        return Err("iocs/feodo.csv holds no addresses".into());
    }
    Ok(())
}

/// Whether every file the live bundle lists can still be read: an antivirus
/// may have quarantined one (Defender took the plain rules text written by
/// 1.0.2 and earlier). A damaged bundle is installed again, though its
/// sequence is not newer.
pub fn intact(root: &Path) -> bool {
    let Some((entry, dir)) = active_in(root) else { return false };
    entry.files.iter().all(|f| {
        if f.role.as_deref() == Some(ROLE_RULES) {
            updater::installed(&dir.join("rules")).is_some()
        } else {
            safe_rel(&f.path).is_ok_and(|rel| dir.join(rel).is_file())
        }
    })
}

/// Switches a staged bundle live: the previous one is kept, older ones go.
/// The live bundle itself is replaced only when it is no longer [`intact`].
pub fn activate(root: &Path, staging: &Path, entry: Entry) -> Result<Pointer, String> {
    let dest = root.join(&entry.folder);
    let mut ptr = read_pointer(root);
    let repair = ptr.current.as_ref().is_some_and(|c| c.folder == entry.folder);
    if repair && intact(root) {
        return Err(format!("bundle {} is already live", entry.sequence));
    }
    if dest.exists() {
        fs::remove_dir_all(&dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    }
    rename_dir(staging, &dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    // A repair keeps the rollback point the damaged copy had.
    let previous = if repair { ptr.previous.take() } else { ptr.current.take() };
    ptr = Pointer { current: Some(entry), previous, withdrawn: ptr.withdrawn };
    write_pointer(root, &ptr).map_err(|e| format!("{POINTER}: {e}"))?;
    prune(root, &ptr);
    crate::engine::reload();
    Ok(ptr)
}

/// Renames a folder just written. On Windows a scanner or the search
/// indexer may still hold one of its files for a moment, which fails the
/// rename with access denied; try again briefly before giving up.
fn rename_dir(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut tries = 0;
    loop {
        match fs::rename(from, to) {
            Err(e) if cfg!(windows) && e.kind() == std::io::ErrorKind::PermissionDenied && tries < 20 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            other => return other,
        }
    }
}

/// Goes back to the previous bundle. The withdrawn one is not applied again.
pub fn rollback(root: &Path) -> Result<Pointer, String> {
    let ptr = read_pointer(root);
    let prev = ptr.previous.clone().ok_or("there is no previous content bundle to go back to")?;
    if !root.join(&prev.folder).is_dir() {
        return Err(format!("the previous bundle's folder {} is missing", prev.folder));
    }
    let withdrawn = ptr.current.as_ref().map(|c| c.sequence);
    let next = Pointer { current: Some(prev), previous: None, withdrawn };
    write_pointer(root, &next).map_err(|e| format!("{POINTER}: {e}"))?;
    prune(root, &next);
    crate::engine::reload();
    Ok(next)
}

/// Removes bundle and staging folders that are neither current nor previous.
fn prune(root: &Path, ptr: &Pointer) {
    let keep: Vec<&str> = [&ptr.current, &ptr.previous].into_iter().flatten().map(|e| e.folder.as_str()).collect();
    let Ok(rd) = fs::read_dir(root) else { return };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let is_bundle = name.chars().all(|c| c.is_ascii_digit()) || name.starts_with("staging-");
        if is_bundle && e.path().is_dir() && !keep.contains(&name.as_str()) {
            let _ = fs::remove_dir_all(e.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULES: &str = "/*\n * YARA Rule Set\n * Repository Name: Al-Khandaq content\n * Repository: https://akhundbaba.af/al-khandaq\n *\n * LICENSE\n *\n * MIT License\n */\nrule KQ_CONTENT_TEST\n{\n\tmeta:\n\t\tauthor = \"Al-Khandaq\"\n\tstrings:\n\t\t$a = \"kq-content-marker\"\n\tcondition:\n\t\t$a\n}\n";

    fn meta(seq: u64) -> BundleMeta {
        BundleMeta {
            sequence: seq,
            version: format!("2026.11.{seq}"),
            channel: "stable".into(),
            issued_at: UtcTimestamp::now(),
            expires_at: UtcTimestamp::now() + khandaq_time::TimeDelta::days(7),
            origin: "test".into(),
            manifest: b"{}".to_vec(),
            signature: "KQM1.x".into(),
        }
    }

    fn file(path: &str, role: &str, bytes: &[u8]) -> Incoming {
        Incoming {
            info: FileInfo {
                path: path.into(),
                role: Some(role.into()),
                sha256: "00".repeat(32),
                size: bytes.len() as u64,
                license: Some("CC0-1.0".into()),
                source: None,
            },
            bytes: bytes.to_vec(),
        }
    }

    fn files(rules: &str) -> Vec<Incoming> {
        vec![
            file("rules/forge.yar", ROLE_RULES, rules.as_bytes()),
            file("iocs/feodo.csv", "ioc", b"# first_seen_utc,dst_ip,dst_port,c2_status,last_online,malware\n\"2026-01-01 00:00:00\",\"192.0.2.7\",\"443\",\"online\",\"2026-01-02\",\"Emotet\"\n"),
            file("feeds/cisa_kev.json", "kev", b"{\"vulnerabilities\":[]}"),
        ]
    }

    #[test]
    fn sigma_rules_are_checked_before_staging() {
        let root = tempfile::tempdir().unwrap();
        let good = "title: T\nauthor: A\nlicense: DRL-1.1\nlogsource: {category: process_creation}\ndetection: {sel: {Image: x}, condition: sel}\n";
        let mut f = files(RULES);
        f.push(file("sigma/t.yml", ROLE_SIGMA, good.as_bytes()));
        let (staging, _) = stage(root.path(), &meta(7), f, &AvConfig::default()).unwrap();
        assert!(staging.join("sigma/t.yml").is_file());
        let unlicensed = good.replace("license: DRL-1.1\n", "");
        let mut f = files(RULES);
        f.push(file("sigma/u.yml", ROLE_SIGMA, unlicensed.as_bytes()));
        assert!(stage(root.path(), &meta(8), f, &AvConfig::default()).unwrap_err().contains("no licence"));
        let mut f = files(RULES);
        f.push(file("rules/x.yml", ROLE_SIGMA, good.as_bytes()));
        assert!(stage(root.path(), &meta(9), f, &AvConfig::default()).unwrap_err().contains("under sigma/"));
    }

    /// Defender quarantined a live bundle's rules file; the same bundle must
    /// install again (keeping the rollback point), and an intact one must not.
    #[test]
    fn a_damaged_live_bundle_is_repaired_by_the_same_sequence() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let cfg = AvConfig::default();
        for seq in [1, 2] {
            let (staged, entry) = stage(root, &meta(seq), files(RULES), &cfg).unwrap();
            activate(root, &staged, entry).unwrap();
        }
        assert!(intact(root));
        let (staged, entry) = stage(root, &meta(2), files(RULES), &cfg).unwrap();
        assert!(activate(root, &staged, entry).unwrap_err().contains("already live"));

        let rules = root.join("2").join("rules");
        for e in fs::read_dir(&rules).unwrap() {
            let p = e.unwrap().path();
            if p.file_name().unwrap().to_string_lossy().starts_with("yara-rules-core") {
                fs::remove_file(p).unwrap(); // what a quarantine leaves
            }
        }
        assert!(!intact(root));
        assert!(active_rules(root).is_none());
        let (staged, entry) = stage(root, &meta(2), files(RULES), &cfg).unwrap();
        let ptr = activate(root, &staged, entry).unwrap();
        assert!(intact(root));
        assert_eq!(ptr.current.as_ref().unwrap().sequence, 2);
        assert_eq!(ptr.previous.as_ref().unwrap().sequence, 1, "the rollback point survives the repair");
        assert!(active_rules(root).unwrap().1.contains("KQ_CONTENT_TEST"));

        fs::remove_file(root.join("2").join("feeds/cisa_kev.json")).unwrap();
        assert!(!intact(root), "any listed file counts");
    }

    #[test]
    fn stage_activate_and_roll_back() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let cfg = AvConfig::default();
        assert!(active_in(root).is_none());

        let (staged, entry) = stage(root, &meta(1), files(RULES), &cfg).unwrap();
        assert!(active_in(root).is_none(), "staging changes nothing live");
        assert!(entry.rules > 1);
        activate(root, &staged, entry).unwrap();
        let (live, dir) = active_in(root).unwrap();
        assert_eq!(live.sequence, 1);
        assert!(dir.join("feeds/cisa_kev.json").is_file());
        let (pack, text) = active_rules(root).unwrap();
        assert!(pack.from_content() && text.contains("KQ_CONTENT_TEST"));
        assert_eq!(pack.tag, "2026.11.1");
        assert!(active_iocs(root).unwrap().join("feodo.csv").is_file());
        assert_eq!(active_file(root, "kev").unwrap().0.path, "feeds/cisa_kev.json");

        let second = RULES.replace("KQ_CONTENT_TEST", "KQ_CONTENT_TEST2");
        let (staged, entry) = stage(root, &meta(2), files(&second), &cfg).unwrap();
        let ptr = activate(root, &staged, entry).unwrap();
        assert_eq!(ptr.previous.as_ref().unwrap().sequence, 1);
        assert!(active_rules(root).unwrap().1.contains("KQ_CONTENT_TEST2"));

        // A third bundle prunes the first.
        let (staged, entry) = stage(root, &meta(3), files(RULES), &cfg).unwrap();
        activate(root, &staged, entry).unwrap();
        assert!(!root.join("1").exists());
        assert!(root.join("2").is_dir() && root.join("3").is_dir());

        let back = rollback(root).unwrap();
        assert_eq!(back.current.unwrap().sequence, 2);
        assert_eq!(back.withdrawn, Some(3));
        assert!(!root.join("3").exists());
        assert!(active_rules(root).unwrap().1.contains("KQ_CONTENT_TEST2"));
        assert!(rollback(root).is_err(), "only one step back");
    }

    #[test]
    fn rules_that_do_not_compile_or_clash_are_refused_and_nothing_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let cfg = AvConfig::default();
        let (staged, entry) = stage(root, &meta(1), files(RULES), &cfg).unwrap();
        activate(root, &staged, entry).unwrap();

        let broken = RULES.replace("condition:\n\t\t$a", "condition:\n\t\t$a and");
        assert!(stage(root, &meta(2), files(&broken), &cfg).unwrap_err().contains("do not compile"));
        assert!(!root.join("staging-2").exists(), "a failed stage leaves nothing behind");
        assert_eq!(active_in(root).unwrap().0.sequence, 1);

        let empty_feodo = vec![file("rules/forge.yar", ROLE_RULES, RULES.as_bytes()), file("iocs/feodo.csv", "ioc", b"# nothing\n")];
        assert!(stage(root, &meta(2), empty_feodo, &cfg).unwrap_err().contains("feodo"));

        let unsafe_path = vec![file("../evil.txt", "osv", b"x")];
        assert!(stage(root, &meta(2), unsafe_path, &cfg).is_err());
        assert!(!root.parent().unwrap().join("evil.txt").exists());
    }

    #[test]
    fn copyleft_rules_are_filtered_before_the_test_compile() {
        let gpl = RULES.replace("MIT License", "GNU General Public License v3.0").replace("KQ_CONTENT_TEST", "KQ_GPL_RULE");
        let cfg = AvConfig::default();
        let own = crate::engine::Engine::compile(None).unwrap().rule_count();
        if !cfg.allow_copyleft_rules {
            assert_eq!(test_compile(&gpl, &cfg).unwrap(), own, "GPL block filtered out by default");
        }
        assert_eq!(test_compile(RULES, &cfg).unwrap(), own + 1);
    }
}
