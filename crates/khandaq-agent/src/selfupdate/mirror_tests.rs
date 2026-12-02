//! End to end through a local folder mirror: publish, fetch, verify
//! (manifest + timestamp, both trust ledgers), decide, download, stage
//! (size, SHA-256, publisher), hand to the upgrade helper, which re-hashes,
//! installs, health-checks and rolls back. Runs on Windows and Linux CI.
//!
//! **Simulated**: the installer and the agent's heartbeat. The packages are
//! dummy `.deb` files whose bytes name the version they "install" (a
//! package containing `broken` installs a version that never comes up);
//! [`Simulated`] plays msiexec/apt and the restarted service. Everything
//! else is the production code. No real MSI or .deb is installed, and the
//! Authenticode pin is not exercised (`.deb` packages rely on the signed
//! manifest; the pin has its own unit test).

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::time::Duration;

use khandaq_time::{TimeDelta, UtcTimestamp};
use khandaq_update::{Artifact, Decision, Freshness, Keys, Kind, Manifest, Rollout, SigningKey, Timestamp, Version, sig};

use super::install::{self, Digest, Heartbeat, Machine, Plan};
use super::*;

struct Mirror {
    root: PathBuf,
    k: SigningKey,
    t: SigningKey,
    sequence: u64,
    ts_sequence: u64,
}

fn package(version: &str, broken: bool) -> Vec<u8> {
    format!("khandaq {version}{}", if broken { " broken" } else { "" }).into_bytes()
}

impl Mirror {
    fn new(root: PathBuf) -> Self {
        Self { root, k: SigningKey::generate().unwrap().0, t: SigningKey::generate().unwrap().0, sequence: 0, ts_sequence: 0 }
    }

    fn keys(&self) -> Keys {
        Keys { targets: vec![self.k.public()], timestamp: vec![self.t.public()], recovery: vec![] }
    }

    /// What `khandaq-publish release` + `timestamp` write. `previous`: the
    /// N-1 package listed for rollback.
    fn publish(&mut self, version: &str, broken: bool, previous: Option<&str>, rollout: Rollout) -> (Vec<u8>, String, Vec<u8>, String) {
        let ch = self.root.join("stable");
        let mut artifacts = Vec::new();
        for (v, own) in std::iter::once((version, true)).chain(previous.map(|p| (p, false))) {
            let body = package(v, own && broken);
            let rel = format!("{v}/khandaq_{v}_amd64.deb");
            std::fs::create_dir_all(ch.join(v)).unwrap();
            std::fs::write(ch.join(v).join(format!("khandaq_{v}_amd64.deb")), &body).unwrap();
            artifacts.push(Artifact {
                path: rel,
                size: body.len() as u64,
                sha256: khandaq_update::sha256_hex(&body),
                platform: Some(khandaq_update::platform()),
                package: Some("deb".into()),
                version: (!own).then(|| v.to_string()),
                authenticode_subject: None,
                role: None,
                license: None,
                source: None,
                encoded: None,
            });
        }
        self.sequence += 1;
        self.ts_sequence += 1;
        let now = UtcTimestamp::now();
        let m = Manifest {
            schema: khandaq_update::SCHEMA,
            kind: Kind::Release,
            channel: "stable".into(),
            sequence: self.sequence,
            issued_at: now - TimeDelta::minutes(5),
            expires_at: now + TimeDelta::days(180),
            version: version.into(),
            min_version: None,
            security: true,
            rollout,
            notes: None,
            notes_url: None,
            artifacts,
        };
        let bytes = m.to_bytes();
        let msig = sig::signature_file(&[&self.k], Kind::Release, &bytes, &[]);
        let ts = Timestamp::new(
            Kind::Release,
            "stable",
            self.ts_sequence,
            (now - TimeDelta::minutes(5), now + TimeDelta::days(7)),
            &bytes,
            m.sequence,
        )
        .to_bytes();
        let tsig = sig::timestamp_signature_file(&[&self.t], Kind::Release, &ts, &[]);
        std::fs::write(ch.join("manifest.json"), &bytes).unwrap();
        std::fs::write(ch.join("manifest.json.sig"), &msig).unwrap();
        std::fs::write(ch.join("timestamp.json"), &ts).unwrap();
        std::fs::write(ch.join("timestamp.json.sig"), &tsig).unwrap();
        (bytes, msig, ts, tsig)
    }
}

fn setup(mirror: &Mirror, data: &Path, ledger: trust::Ledger) -> Setup {
    let cfg = UpdateConfig { mirror: Some(mirror.root.display().to_string()), ..UpdateConfig::default() };
    Setup {
        cfg,
        paths: Paths::new(data.to_path_buf()),
        release_keys: mirror.keys(),
        content_keys: Keys::default(),
        mode: "notify".into(),
        ledger,
        package: Some("deb".into()),
        install_id: Some("mirror-test".into()),
    }
}

/// The installer and the service: installing a package makes its version
/// heartbeat, unless the package is broken.
struct Simulated {
    clock: Cell<UtcTimestamp>,
    running: RefCell<Option<String>>,
    log: RefCell<Vec<String>>,
}

impl Simulated {
    fn running(v: &str) -> Self {
        Self { clock: Cell::new(UtcTimestamp::now()), running: RefCell::new(Some(v.into())), log: RefCell::new(Vec::new()) }
    }
}

impl Machine for Simulated {
    fn install(&self, kind: &str, package: &Path, _log: &Path) -> Result<(), String> {
        let text = String::from_utf8(std::fs::read(package).map_err(|e| e.to_string())?).unwrap();
        self.log.borrow_mut().push(format!("install {kind} {text}"));
        let version = text.trim_start_matches("khandaq ").split(' ').next().unwrap().to_string();
        *self.running.borrow_mut() = (!text.ends_with("broken")).then_some(version);
        Ok(())
    }
    fn remove(&self, _: &str, _: &Path, _: &Path) -> Result<(), String> {
        Ok(())
    }
    fn heartbeat(&self) -> Option<Heartbeat> {
        self.running.borrow().clone().map(|version| Heartbeat { version, pid: 1, at: self.clock.get() })
    }
    fn now(&self) -> UtcTimestamp {
        self.clock.get()
    }
    fn sleep(&self, d: Duration) {
        self.clock.set(self.clock.get() + TimeDelta::from_std(d).unwrap());
    }
}

/// One online check: fetch, verify, decide (as `check_release`).
fn check(s: &Setup, running: &str) -> Result<Decision, String> {
    let src = fetch::Source::new(s.cfg.base(), Duration::from_secs(5));
    let files = fetch_signed(&src, &s.cfg.channel, &mut false)?;
    let a = verify_channel(s, Kind::Release, &files, Freshness::Required, UtcTimestamp::now())?;
    khandaq_update::decide_release(
        &a.manifest,
        &Version::parse(running).unwrap(),
        &khandaq_update::platform(),
        "deb",
        s.install_id.as_deref(),
    )
    .map_err(|e| e.to_string())
}

/// What `start_install` hands the helper.
fn plan(s: &Setup, from: &str, st: &Staged) -> Plan {
    let state = s.paths.state_dir();
    Plan {
        run_id: "mirror".into(),
        from: from.into(),
        to: st.version.clone(),
        kind: "deb".into(),
        package: st.package.clone(),
        package_digest: st.package_digest.clone(),
        rollback: st.rollback.clone(),
        rollback_digest: st.rollback_digest.clone(),
        heartbeat: state.join(install::HEARTBEAT),
        result: state.join(install::RESULT),
        log_dir: s.paths.logs(),
        keep_dir: s.paths.cache().join("update").join("installed"),
        health_timeout_secs: 120,
        simulate: false,
    }
}

fn offer_of(d: Decision, version: &str) -> Offer {
    match d {
        Decision::Available { artifact, rollback } => Offer { version: version.into(), artifact, rollback },
        d => panic!("expected an update, got {d:?}"),
    }
}

#[test]
fn folder_mirror_upgrade_then_rollback_to_n_minus_1() {
    let root = std::env::temp_dir().join(format!("kq-mirror-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let mut mirror = Mirror::new(root.join("mirror"));
    let ledger = trust::Ledger::Memory(Default::default());
    let s = setup(&mirror, &root.join("data"), ledger.clone());

    // 1.0.0 -> 1.1.0, with 1.0.0 listed as N-1: a healthy upgrade.
    mirror.publish("1.1.0", false, Some("1.0.0"), Rollout::default());
    let offer = offer_of(check(&s, "1.0.0").unwrap(), "1.1.0");
    assert!(offer.rollback.is_some());
    let staged = stage_online(&s, &offer).unwrap();
    assert_eq!(staged.signer, "signed manifest");
    let machine = Simulated::running("1.0.0");
    let r = install::run(&plan(&s, "1.0.0", &staged), &machine);
    assert!(r.ok && !r.rolled_back, "{r:?}");
    assert_eq!(machine.heartbeat().unwrap().version, "1.1.0");
    let kept = s.paths.cache().join("update").join("installed").join("khandaq_1.1.0_amd64.deb");
    assert!(kept.is_file(), "1.1.0 is kept as the next N-1");

    // 1.1.0 -> 1.2.0, which never comes up; the manifest lists no N-1, so the
    // kept 1.1.0 package is the rollback target (hashed when staged).
    mirror.publish("1.2.0", true, None, Rollout::default());
    let offer = offer_of(check(&s, "1.1.0").unwrap(), "1.2.0");
    assert!(offer.rollback.is_none());
    let staged = stage_online(&s, &offer).unwrap();
    assert_eq!(staged.rollback.as_deref(), Some(kept.as_path()));
    let r = install::run(&plan(&s, "1.1.0", &staged), &machine);
    assert!(!r.ok && r.rolled_back, "{r:?}");
    assert_eq!(machine.heartbeat().unwrap().version, "1.1.0", "back on N-1");
    let log = machine.log.borrow().clone();
    assert_eq!(log, ["install deb khandaq 1.1.0", "install deb khandaq 1.2.0 broken", "install deb khandaq 1.1.0"]);

    // The mirror goes back to the 1.1.0 files (a replay): refused, and a
    // reinstall (data folder gone) does not forget it: the system ledger remembers.
    let old = mirror.root.join("stable");
    let replay = root.join("replay");
    copy_dir(&old, &replay);
    mirror.publish("1.3.0", false, None, Rollout { percent: 100, halt: true });
    assert_eq!(check(&s, "1.1.0").unwrap(), Decision::Halted, "the kill switch holds it everywhere");
    std::fs::remove_dir_all(s.paths.state_dir()).unwrap();
    let mut stale = setup(&mirror, &root.join("data"), ledger.clone());
    stale.cfg.mirror = Some(root.join("replay-root").display().to_string());
    copy_dir(&replay, &root.join("replay-root").join("stable"));
    let e = check(&stale, "1.1.0").unwrap_err();
    assert!(e.contains("older") || e.contains("replay"), "{e}");

    // An expired timestamp (the mirror stopped refreshing): refused online.
    let ch = mirror.root.join("stable");
    let bytes = std::fs::read(ch.join("manifest.json")).unwrap();
    let m: Manifest = serde_json::from_slice(&bytes).unwrap();
    let past = UtcTimestamp::now() - TimeDelta::days(9);
    let ts = Timestamp::new(Kind::Release, "stable", 100, (past, past + TimeDelta::days(7)), &bytes, m.sequence).to_bytes();
    std::fs::write(ch.join("timestamp.json"), &ts).unwrap();
    std::fs::write(ch.join("timestamp.json.sig"), sig::timestamp_signature_file(&[&mirror.t], Kind::Release, &ts, &[])).unwrap();
    assert!(check(&s, "1.1.0").unwrap_err().contains("expired"));

    // The same release carried in as a .kqrelease (rollout 0 %, timestamp old): imported.
    let mut m2 = mirror.publish("1.4.0", false, Some("1.0.0"), Rollout { percent: 0, halt: false });
    let ch = mirror.root.join("stable");
    let man: Manifest = serde_json::from_slice(&m2.0).unwrap();
    let ts = Timestamp::new(Kind::Release, "stable", 1000, (past, past + TimeDelta::days(7)), &m2.0, man.sequence).to_bytes();
    m2.3 = sig::timestamp_signature_file(&[&mirror.t], Kind::Release, &ts, &[]);
    m2.2 = ts;
    let files: Vec<(String, Vec<u8>)> =
        man.artifacts.iter().map(|a| (a.path.clone(), std::fs::read(ch.join(a.path.split('/').collect::<PathBuf>())).unwrap())).collect();
    let entries: Vec<(&str, &[u8])> = files.iter().map(|(p, b)| (p.as_str(), b.as_slice())).collect();
    let bundle_path = root.join("AlKhandaq-1.4.0.kqrelease");
    let signed = khandaq_update::Signed { manifest: &m2.0, signature: &m2.1, timestamp: &m2.2, timestamp_signature: &m2.3 };
    khandaq_update::bundle::write(std::fs::File::create(&bundle_path).unwrap(), signed, &entries).unwrap();
    let (offer, staged, m) = import_stage(&s, &bundle_path, UtcTimestamp::now()).unwrap();
    assert_eq!((m.version.as_str(), offer.version.as_str()), ("1.4.0", "1.4.0"));
    assert!(staged.package.is_file() && staged.rollback.is_some());
    assert_eq!(staged.package_digest, Digest { size: offer.artifact.size, sha256: offer.artifact.sha256.clone() });
    // Imported again: the sequence is now known; a tampered bundle is refused.
    let mut evil = files.clone();
    evil[0].1 = package("1.4.0", true);
    let evil_entries: Vec<(&str, &[u8])> = evil.iter().map(|(p, b)| (p.as_str(), b.as_slice())).collect();
    let evil_path = root.join("evil.kqrelease");
    khandaq_update::bundle::write(std::fs::File::create(&evil_path).unwrap(), signed, &evil_entries).unwrap();
    std::fs::remove_dir_all(s.paths.cache().join("update").join("1.4.0")).unwrap();
    assert!(import_stage(&s, &evil_path, UtcTimestamp::now()).unwrap_err().contains("mismatch"));

    let _ = std::fs::remove_dir_all(&root);
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            copy_dir(&p, &to.join(e.file_name()));
        } else {
            std::fs::copy(&p, to.join(e.file_name())).unwrap();
        }
    }
}

#[test]
fn staleness_needs_online_and_fourteen_days() {
    let now = UtcTimestamp::now();
    let saved = |reached: Option<i64>, valid: Option<i64>, watch: i64| Saved {
        last_reached: reached.map(|d| now - TimeDelta::days(d)),
        last_valid_release: valid.map(|d| now - TimeDelta::days(d)),
        watch_since: Some(now - TimeDelta::days(watch)),
        ..Saved::default()
    };
    assert_eq!(stale_since(true, &saved(Some(0), Some(15), 30), now), Some(now - TimeDelta::days(15)));
    assert_eq!(stale_since(true, &saved(Some(0), Some(13), 30), now), None, "13 days is fine");
    assert_eq!(stale_since(true, &saved(Some(3), Some(20), 30), now), None, "offline: no finding");
    assert_eq!(stale_since(true, &saved(None, None, 30), now), None, "never reached");
    assert_eq!(stale_since(true, &saved(Some(0), None, 20), now), Some(now - TimeDelta::days(20)), "never valid since watching began");
    assert_eq!(stale_since(false, &saved(Some(0), Some(30), 30), now), None, "self-update off");
    let meta = StalenessCheck::new().meta().clone();
    // Off or still starting: one not-applicable finding, never none (which reads as "couldn't check").
    let off = staleness_finding(&meta, &Staleness::Off("this copy of Al-Khandaq was built without automatic updates".into()), now);
    assert_eq!(off.status, Status::NotApplicable);
    assert!(off.evidence["reason"].contains("built without"));
    assert_eq!(staleness_finding(&meta, &Staleness::Starting, now).status, Status::NotApplicable);
    assert_eq!(staleness_finding(&meta, &Staleness::On(None), now).status, Status::Pass);
    let f = staleness_finding(&meta, &Staleness::On(Some(now - TimeDelta::days(16))), now);
    assert_eq!((f.status, f.check_id.as_str()), (Status::Warn, STALE_FINDING));
    assert!(f.summary.contains("16 days"));
}

#[test]
fn windows_packages_need_the_pinned_certificate() {
    let pin = "ab".repeat(32);
    let ours = || Some(WindowsSigner { subject: "Akhund Baba".into(), thumbprint: pin.clone(), trusted_root: true });
    let theirs = || Some(WindowsSigner { subject: "Akhund Baba".into(), thumbprint: "cd".repeat(32), trusted_root: true });
    let pins = vec![pin.clone()];
    assert_eq!(windows_publisher(ours(), &pins, None, false, true).unwrap(), "Akhund Baba");
    // Same name, another certificate: refused (the CN no longer decides).
    assert!(windows_publisher(theirs(), &pins, Some("Akhund Baba"), false, true).unwrap_err().contains("not the pinned"));
    assert!(windows_publisher(ours(), &pins, Some("Someone Else"), false, true).is_err(), "the CN is an extra check");
    // Release builds with an empty list refuse everything; debug builds skip the pin.
    assert!(windows_publisher(ours(), &[], None, false, true).unwrap_err().contains("pins no publisher"));
    assert!(windows_publisher(theirs(), &[], None, false, false).unwrap().contains("not pinned"));
    assert!(windows_publisher(None, &pins, None, false, true).is_err());
    assert!(windows_publisher(None, &[], None, true, false).unwrap().starts_with("unsigned"));
}

#[test]
fn self_signed_windows_packages_pass_only_when_pinned() {
    let pin = "ab".repeat(32);
    let pins = vec![pin.clone()];
    let self_signed = |thumbprint: String| Some(WindowsSigner { subject: "Akhund Baba".into(), thumbprint, trusted_root: false });
    assert_eq!(windows_publisher(self_signed(pin.clone()), &pins, Some("Akhund Baba"), false, true).unwrap(), "Akhund Baba");
    assert!(windows_publisher(self_signed(pin.clone()), &pins, Some("Someone Else"), false, true).is_err());
    assert!(windows_publisher(self_signed("cd".repeat(32)), &pins, None, false, true).unwrap_err().contains("not the pinned"));
    // Development builds skip the pin for CA-issued certificates, never for self-signed ones.
    let e = windows_publisher(self_signed(pin.clone()), &[], None, true, false).unwrap_err();
    assert!(e.contains("untrusted certificate") && e.contains("not pinned"), "{e}");
}

#[test]
fn security_releases_install_tonight_at_home() {
    let c = UpdateConfig::default();
    assert_eq!(c.effective_mode(false), "security");
    assert_eq!(c.effective_mode(true), "notify");
}
