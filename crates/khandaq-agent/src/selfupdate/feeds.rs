//! The content channel: the daily signed bundle of YARA rules (our own plus
//! the licence-filtered YARA Forge set, with per-rule licence and author),
//! CC0 IOC lists, and KEV/EPSS/OSV snapshots.
//!
//! Online: `<base>/content/<channel>/manifest.json` and `timestamp.json`
//! (each with `.sig`), each file at `<base>/content/<channel>/<path>`.
//! Offline: a `.kqbundle` through `khandaq feeds import`. Both go through
//! the same checks: the content and timestamp keys
//! ([`khandaq_update::verify`] with `Kind::Content`; an import does not
//! require the timestamp to be current), the rollout hold, then
//! every file's size and SHA-256, then [`khandaq_av::content`] stages,
//! test-compiles and switches the bundle in atomically. A bundle older than
//! or equal to the live one is skipped; one withdrawn by a rollback is not
//! applied again.
//!
//! A file with an `encoded` copy (the rules; `packaging/UPDATES.md`,
//! "Encoded rules on disk") is taken encoded where it is there: bundles and
//! mirrors hold only that, so no plain rule text sits on their disk. The
//! encoded bytes are checked against their signed hash, then decoded in
//! memory, then checked against the file's own signed hash. All three
//! sources hand the same bytes to the store.

use std::path::Path;

use khandaq_av::content::{self as store, BundleMeta, FileInfo, Incoming};
use khandaq_core::selfupdate::ContentStatus;
use khandaq_core::{Severity, Status};
use khandaq_time::UtcTimestamp;
use khandaq_update::bundle::{Bundle, Entry};
use khandaq_update::{Accepted, Artifact, Freshness, Kind, Version};

use super::fetch::Source;
use super::{Service, TIMEOUT, VERSION, audit, content_status, event, fetch_signed, lock, verify_channel};
use crate::agent::Shared;

/// The files a bundle may carry, by role. Anything else is refused.
const ROLES: &[&str] = &["rules", "ioc", "kev", "epss", "osv", "loldrivers", "attribution", "notice"];

fn channel_dir(channel: &str) -> String {
    format!("content/{channel}")
}

/// Checks the content channel and applies a newer bundle.
pub fn check(svc: &Service, shared: &Shared) -> Result<(), String> {
    let s = svc.setup()?;
    let now = UtcTimestamp::now();
    let result = (|| -> Result<Option<String>, String> {
        if !s.content_keys.usable() {
            return Err("this copy of Al-Khandaq was built without automatic content updates".to_string());
        }
        let _busy = lock(&svc.busy);
        let src = Source::new(s.cfg.base(), TIMEOUT);
        let dir = channel_dir(&s.cfg.channel);
        let files = fetch_signed(&src, &dir, &mut false)?;
        let accepted = verify_channel(s, Kind::Content, &files, Freshness::Required, now)?;
        apply(svc, shared, accepted, (&files.0, &files.1), &format!("online {}", src.describe(&dir)), |a| fetch_file(&src, &dir, a))
    })();
    svc.update(|v| {
        v.content_last_check = Some(now);
        match &result {
            Ok(hold) => {
                v.content_last_error = None;
                v.content_hold = hold.clone();
            }
            Err(e) => v.content_last_error = Some(e.clone()),
        }
    });
    if let Err(e) = &result {
        tracing::warn!(error = %e, "content check failed");
    }
    result.map(|_| ())
}

/// `khandaq feeds import <bundle>`.
pub fn import(svc: &Service, shared: &Shared, path: &Path, by: &str) -> Result<ContentStatus, String> {
    let s = svc.setup()?;
    if !s.content_keys.usable() {
        return Err("this copy of Al-Khandaq was built without automatic content updates".into());
    }
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let _busy = lock(&svc.busy);
    let result = (|| -> Result<(String, Option<String>), String> {
        let mut bundle = Bundle::open(path).map_err(|e| e.to_string())?;
        let files = (bundle.manifest.clone(), bundle.signature.clone(), bundle.timestamp.clone(), bundle.timestamp_signature.clone());
        let accepted = verify_channel(s, Kind::Content, &files, Freshness::Offline, UtcTimestamp::now())?;
        let (manifest, sig) = (files.0, files.1);
        let version = accepted.manifest.version.clone();
        let hold = apply(svc, shared, accepted, (&manifest, &sig), &format!("import {name}"), |a| bundle_file(&mut bundle, a))?;
        Ok((version, hold))
    })();
    match result {
        Ok((_, Some(hold))) => Err(hold),
        Ok((version, None)) => {
            tracing::info!(%version, file = %name, by, "content bundle imported");
            Ok(svc.status().content)
        }
        Err(e) => {
            audit(shared, "agent.content.import", &format!("Import content bundle {name}"), &name, false, &e, by);
            Err(e)
        }
    }
}

/// One file of the content channel at `dir` (server, mirror or folder),
/// checked: its encoded copy when the manifest names one, else the plain
/// file (an older mirror, or a mirror whose encoded copy fails).
fn fetch_file(src: &Source, dir: &str, a: &Artifact) -> Result<Vec<u8>, String> {
    let get = |x: &Artifact| -> Result<Vec<u8>, String> {
        let bytes = src.get(&format!("{dir}/{}", x.path), x.size)?;
        khandaq_update::verify_bytes(x, &bytes).map_err(|e| format!("{}: {e}", x.path))?;
        Ok(bytes)
    };
    if let Some(e) = a.encoded_known() {
        match get(&e).and_then(|enc| decoded(a, &enc)) {
            Ok(bytes) => return Ok(bytes),
            Err(err) => match get(a) {
                Ok(bytes) => {
                    tracing::info!(path = %a.path, "encoded copy not usable ({err}); took the plain file");
                    return Ok(bytes);
                }
                Err(plain) => return Err(format!("{err}; {plain}")),
            },
        }
    }
    get(a)
}

/// One file of an offline bundle, checked (encoded copy first, as online).
fn bundle_file<R: std::io::Read + std::io::Seek>(bundle: &mut Bundle<R>, a: &Artifact) -> Result<Vec<u8>, String> {
    match bundle.read_entry(a).map_err(|e| format!("{}: {e}", a.path))? {
        Entry::Plain(bytes) => Ok(bytes),
        Entry::Encoded(enc) => decoded(a, &enc),
    }
}

/// `encoded` (already checked against the signed `encoded` entry) decoded
/// in memory, and checked against `a`'s own signed size and SHA-256.
fn decoded(a: &Artifact, encoded: &[u8]) -> Result<Vec<u8>, String> {
    let bytes = khandaq_av::updater::decode_rules(encoded).map_err(|e| format!("{}: {e}", a.path))?.into_bytes();
    khandaq_update::verify_bytes(a, &bytes).map_err(|e| format!("{} (decoded): {e}", a.path))?;
    Ok(bytes)
}

/// Back to the previous bundle (an administrator).
pub fn rollback(svc: &Service, shared: &Shared, by: &str) -> Result<ContentStatus, String> {
    let _busy = lock(&svc.busy);
    let root = store::content_dir();
    let before = store::read_pointer(&root).current.map(|c| c.version).unwrap_or_default();
    match store::rollback(&root) {
        Ok(p) => {
            let to = p.current.map(|c| c.version).unwrap_or_default();
            let detail = format!("withdrew {before}, back to {to}");
            audit(shared, "agent.content.rollback", "Roll back antivirus content", &to, true, &detail, by);
            event(shared, "agent.content", Severity::Low, Status::Warn, format!("Antivirus content rolled back to {to}"), &detail, false);
            Ok(svc.status().content)
        }
        Err(e) => {
            audit(shared, "agent.content.rollback", "Roll back antivirus content", &before, false, &e, by);
            Err(e)
        }
    }
}

/// Applies a verified manifest whose files `fetch` returns (checked).
/// `Ok(Some(why))`: nothing applied, and why (already live, rollout hold).
fn apply(
    svc: &Service,
    shared: &Shared,
    accepted: Accepted,
    (raw_manifest, raw_sig): (&[u8], &str),
    origin: &str,
    mut fetch: impl FnMut(&Artifact) -> Result<Vec<u8>, String>,
) -> Result<Option<String>, String> {
    let s = svc.setup()?;
    let m = accepted.manifest;
    let root = store::content_dir();
    let ptr = store::read_pointer(&root);
    // The same bundle again only to repair it (a file of it was quarantined).
    if let Some(c) = &ptr.current
        && (c.sequence > m.sequence || (c.sequence == m.sequence && store::intact(&root)))
    {
        return Ok((c.sequence > m.sequence).then(|| format!("a newer bundle ({}) is already live", c.version)));
    }
    if ptr.withdrawn == Some(m.sequence) {
        return Ok(Some(format!("bundle {} was rolled back; waiting for a newer one", m.version)));
    }
    let running = Version::parse(VERSION).map_err(|e| e.to_string())?;
    if let Some(hold) = khandaq_update::content_hold(&m, &running, s.install_id.as_deref()).map_err(|e| e.to_string())? {
        return Ok(Some(hold));
    }
    let mut files = Vec::new();
    for a in &m.artifacts {
        let role = a.role.as_deref().unwrap_or_default();
        if !ROLES.contains(&role) {
            return Err(format!("{}: unknown role {role:?}", a.path));
        }
        let bytes = fetch(a)?;
        files.push(Incoming {
            info: FileInfo {
                path: a.path.clone(),
                role: a.role.clone(),
                sha256: a.sha256.clone(),
                size: a.size,
                license: a.license.clone(),
                source: a.source.clone(),
            },
            bytes,
        });
    }
    let kev = files.iter().find(|f| f.info.role.as_deref() == Some("kev")).map(|f| String::from_utf8_lossy(&f.bytes).into_owned());
    // Vulnerability data for sw.vuln.apps and sw.drivers.vulnerable.
    let vuln_data: Vec<(String, String)> = files
        .iter()
        .filter_map(|f| {
            let role = f.info.role.as_deref()?;
            matches!(role, "osv" | "epss" | "loldrivers").then(|| (role.to_string(), String::from_utf8_lossy(&f.bytes).into_owned()))
        })
        .collect();
    let meta = BundleMeta {
        sequence: m.sequence,
        version: m.version.clone(),
        channel: m.channel.clone(),
        issued_at: m.issued_at,
        expires_at: m.expires_at,
        origin: origin.into(),
        manifest: raw_manifest.to_vec(),
        signature: raw_sig.to_string(),
    };
    let summary = format!("Apply antivirus content {}", m.version);
    let applied = store::stage(&root, &meta, files, &khandaq_av::config::AvConfig::load())
        .and_then(|(staged, entry)| store::activate(&root, &staged, entry));
    let ptr = match applied {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(version = %m.version, error = %e, "content bundle refused");
            audit(shared, "agent.content.apply", &summary, &m.version, false, &e, "agent");
            event(
                shared,
                "agent.content",
                Severity::Medium,
                Status::Warn,
                format!("Antivirus content {} was refused", m.version),
                &e,
                false,
            );
            return Err(e);
        }
    };
    // KEV feeds sw.vuln.kev through the shared feed cache.
    let mut notes = Vec::new();
    if let Some(body) = kev {
        match khandaq_software::kev::install_snapshot(&body) {
            Ok(p) => notes.push(format!("KEV snapshot in {}", p.display())),
            Err(e) => notes.push(format!("KEV snapshot not used: {e}")),
        }
    }
    for (role, body) in &vuln_data {
        match khandaq_software::vulns::install_snapshot(role, body) {
            Ok(p) => notes.push(format!("{role} data in {}", p.display())),
            Err(e) => notes.push(format!("{role} data not used: {e}")),
        }
    }
    let live = content_status(&root, UtcTimestamp::now());
    let detail = format!(
        "sequence {} from {origin}: {} files, {} rules active{}{}",
        m.sequence,
        live.files.len(),
        live.rules,
        ptr.previous.as_ref().map_or(String::new(), |p| format!(", previous {} kept", p.version)),
        if notes.is_empty() { String::new() } else { format!("; {}", notes.join("; ")) }
    );
    tracing::info!(version = %m.version, %detail, "content bundle applied");
    audit(shared, "agent.content.apply", &summary, &m.version, true, &detail, "agent");
    event(shared, "agent.content", Severity::Low, Status::Pass, format!("Antivirus content updated to {}", m.version), &detail, false);
    // av.rules.status and the KEV check see the new content at the next scan.
    let _ = shared.commands.send(crate::agent::Command::Rescan(vec![
        "av.rules.status".into(),
        "sw.vuln.kev".into(),
        "sw.vuln.apps".into(),
        "sw.drivers.vulnerable".into(),
    ]));
    Ok(None)
}

#[cfg(test)]
mod tests {
    //! The three ways content arrives (online, a mirror folder, a `.kqbundle`)
    //! give the store the same bytes, and the mirror and bundle hold no
    //! plain rule text. Harmless marker rules only.
    use std::io::Cursor;

    use khandaq_av::config::AvConfig;
    use khandaq_update::{ENCODING_KQRULES1, Encoded, Signed, sha256_hex};

    use super::*;

    const RULES: &str = "/*\n * YARA Rule Set\n * Repository Name: Al-Khandaq content\n * Repository: https://akhundbaba.af/al-khandaq\n *\n * LICENSE\n *\n * MIT License\n */\nrule KQ_FEEDS_TEST\n{\n\tmeta:\n\t\tauthor = \"Al-Khandaq\"\n\tstrings:\n\t\t$a = \"kq-feeds-marker\"\n\tcondition:\n\t\t$a\n}\n";
    const KEV: &[u8] = b"{\"vulnerabilities\":[]}";
    const NONE: Signed<'static> = Signed { manifest: b"{}", signature: "KQM1.x", timestamp: b"{}", timestamp_signature: "KQT1.x" };

    fn artifact(path: &str, role: &str, bytes: &[u8]) -> Artifact {
        Artifact {
            path: path.into(),
            size: bytes.len() as u64,
            sha256: sha256_hex(bytes),
            platform: None,
            package: None,
            version: None,
            authenticode_subject: None,
            role: Some(role.into()),
            license: Some("MIT".into()),
            source: None,
            encoded: None,
        }
    }

    /// The rules artifact as the publisher signs it, and its encoded bytes.
    fn rules() -> (Artifact, Vec<u8>) {
        let enc = khandaq_av::updater::encode_rules(RULES);
        let mut a = artifact("rules/forge.yar", "rules", RULES.as_bytes());
        a.encoded = Some(Encoded {
            encoding: ENCODING_KQRULES1.into(),
            path: "rules/forge.kqr".into(),
            size: enc.len() as u64,
            sha256: sha256_hex(&enc),
        });
        (a, enc)
    }

    fn put(root: &Path, rel: &str, bytes: &[u8]) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }

    /// Every file under `root`, by relative path, sorted.
    fn tree(root: &Path) -> Vec<(String, Vec<u8>)> {
        let mut out = vec![];
        let mut stack = vec![root.to_path_buf()];
        while let Some(p) = stack.pop() {
            for e in std::fs::read_dir(&p).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    let rel =
                        p.strip_prefix(root).unwrap().components().map(|c| c.as_os_str().to_string_lossy()).collect::<Vec<_>>().join("/");
                    out.push((rel, std::fs::read(&p).unwrap()));
                }
            }
        }
        out.sort();
        out
    }

    fn with_marker(root: &Path) -> Vec<String> {
        tree(root).into_iter().filter(|(_, b)| b.windows(15).any(|w| w == b"kq-feeds-marker")).map(|(p, _)| p).collect()
    }

    fn stage(root: &Path, arts: &[Artifact], mut get: impl FnMut(&Artifact) -> Result<Vec<u8>, String>) -> Vec<(String, Vec<u8>)> {
        let files = arts
            .iter()
            .map(|a| Incoming {
                info: FileInfo {
                    path: a.path.clone(),
                    role: a.role.clone(),
                    sha256: a.sha256.clone(),
                    size: a.size,
                    license: a.license.clone(),
                    source: a.source.clone(),
                },
                bytes: get(a).unwrap(),
            })
            .collect();
        let meta = BundleMeta {
            sequence: 5,
            version: "2026.11.19.1".into(),
            channel: "stable".into(),
            issued_at: UtcTimestamp::from_ymd_and_hms(2026, 11, 19, 0, 0, 0).unwrap(),
            expires_at: UtcTimestamp::from_ymd_and_hms(2027, 5, 1, 0, 0, 0).unwrap(),
            origin: "test".into(),
            manifest: b"{}".to_vec(),
            signature: "KQM1.x".into(),
        };
        let (staged, _) = store::stage(root, &meta, files, &AvConfig::default()).unwrap();
        // Only the install time in the pack manifest may differ between runs.
        tree(&staged)
            .into_iter()
            .map(|(p, b)| {
                if p != "rules/manifest.json" {
                    return (p, b);
                }
                let mut v: serde_json::Value = serde_json::from_slice(&b).unwrap();
                v.as_object_mut().unwrap().remove("installed_at").expect("installed_at");
                (p, serde_json::to_vec(&v).unwrap())
            })
            .collect()
    }

    #[test]
    fn a_mirror_and_an_import_hold_no_plain_rules_and_end_like_online() {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        let (rules, enc) = rules();
        let arts = vec![rules.clone(), artifact("feeds/cisa_kev.json", "kev", KEV)];

        // The server: plain (for agents up to 1.0.2) and encoded.
        let server = t.join("server");
        put(&server, "content/stable/rules/forge.yar", RULES.as_bytes());
        put(&server, "content/stable/rules/forge.kqr", &enc);
        put(&server, "content/stable/feeds/cisa_kev.json", KEV);
        // A mirror (mirror.py) and a bundle (khandaq-publish bundle): encoded only.
        let mirror = t.join("mirror");
        put(&mirror, "content/stable/rules/forge.kqr", &enc);
        put(&mirror, "content/stable/feeds/cisa_kev.json", KEV);
        let bundles = t.join("bundles");
        std::fs::create_dir_all(&bundles).unwrap();
        let file = bundles.join("2026.11.19.1.kqbundle");
        khandaq_update::bundle::write(
            std::fs::File::create(&file).unwrap(),
            NONE,
            &[("rules/forge.kqr", &enc), ("feeds/cisa_kev.json", KEV)],
        )
        .unwrap();
        assert_eq!(with_marker(&mirror), Vec::<String>::new());
        assert_eq!(with_marker(&bundles), Vec::<String>::new());

        // Online, as an agent up to 1.0.2 reads it (the plain path only) and as now.
        let src = Source::new(&server.display().to_string(), TIMEOUT);
        let online_old = stage(&t.join("old"), &arts, |a| {
            let b = src.get(&format!("content/stable/{}", a.path), a.size)?;
            khandaq_update::verify_bytes(a, &b).map_err(|e| e.to_string())?;
            Ok(b)
        });
        let online = stage(&t.join("online"), &arts, |a| fetch_file(&src, "content/stable", a));
        let msrc = Source::new(&mirror.display().to_string(), TIMEOUT);
        let mirrored = stage(&t.join("mirrored"), &arts, |a| fetch_file(&msrc, "content/stable", a));
        let mut b = Bundle::open(&file).unwrap();
        let imported = stage(&t.join("imported"), &arts, |a| bundle_file(&mut b, a));
        assert!(online.iter().any(|(p, _)| p == "rules/yara-rules-core.kqr"), "{:?}", online.iter().map(|f| &f.0).collect::<Vec<_>>());
        assert_eq!(online, online_old);
        assert_eq!(mirrored, online);
        assert_eq!(imported, online);
        for root in ["online", "mirrored", "imported"] {
            assert_eq!(with_marker(&t.join(root)), Vec::<String>::new(), "{root}: the store keeps rules encoded too");
        }
    }

    #[test]
    fn encoded_copies_are_checked_before_decoding_with_the_plain_file_as_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        let (rules, enc) = rules();
        let mut bad = enc.clone();
        *bad.last_mut().unwrap() ^= 1;

        // A mirror exported before 1.0.3: only the plain file.
        put(&t.join("old"), "c/rules/forge.yar", RULES.as_bytes());
        let src = Source::new(&t.join("old").display().to_string(), TIMEOUT);
        assert_eq!(fetch_file(&src, "c", &rules).unwrap(), RULES.as_bytes());

        // A damaged encoded copy: the plain file is used if there is one ...
        put(&t.join("both"), "c/rules/forge.kqr", &bad);
        put(&t.join("both"), "c/rules/forge.yar", RULES.as_bytes());
        let src = Source::new(&t.join("both").display().to_string(), TIMEOUT);
        assert_eq!(fetch_file(&src, "c", &rules).unwrap(), RULES.as_bytes());
        // ... and otherwise nothing is.
        put(&t.join("bad"), "c/rules/forge.kqr", &bad);
        let src = Source::new(&t.join("bad").display().to_string(), TIMEOUT);
        assert!(fetch_file(&src, "c", &rules).is_err());

        // Encoded bytes matching the signed encoded hash must also decode to
        // the signed plain hash.
        let mut lying = rules.clone();
        lying.sha256 = sha256_hex(b"other");
        assert!(decoded(&lying, &enc).is_err());
        assert_eq!(decoded(&rules, &enc).unwrap(), RULES.as_bytes());

        // A bundle with a swapped encoded entry.
        let mut out = Cursor::new(Vec::new());
        khandaq_update::bundle::write(&mut out, NONE, &[("rules/forge.kqr", &bad)]).unwrap();
        let mut b = Bundle::new(Cursor::new(out.into_inner())).unwrap();
        assert!(bundle_file(&mut b, &rules).is_err());
    }
}
