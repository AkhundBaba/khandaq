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
    /// Publish the Linux app package (`deb-desktop`) next to each agent package.
    app: bool,
}

fn package(version: &str, broken: bool) -> Vec<u8> {
    format!("khandaq {version}{}", if broken { " broken" } else { "" }).into_bytes()
}

impl Mirror {
    fn new(root: PathBuf) -> Self {
        Self { root, k: SigningKey::generate().unwrap().0, t: SigningKey::generate().unwrap().0, sequence: 0, ts_sequence: 0, app: false }
    }

    fn keys(&self) -> Keys {
        Keys { targets: vec![self.k.public()], timestamp: vec![self.t.public()], recovery: vec![] }
    }

    /// What `khandaq-publish release` + `timestamp` write. `previous`: the
    /// N-1 package listed for rollback.
    fn publish(&mut self, version: &str, broken: bool, previous: Option<&str>, rollout: Rollout) -> (Vec<u8>, String, Vec<u8>, String) {
        let ch = self.root.join("stable");
        let mut artifacts = Vec::new();
        let kinds: &[(&str, &str)] = if self.app { &[("khandaq", "deb"), ("khandaq-desktop", APP_KIND)] } else { &[("khandaq", "deb")] };
        for ((v, own), (name, kind)) in
            std::iter::once((version, true)).chain(previous.map(|p| (p, false))).flat_map(|vo| kinds.iter().map(move |k| (vo, *k)))
        {
            let body = if kind == "deb" { package(v, own && broken) } else { format!("{name} {v}").into_bytes() };
            let rel = format!("{v}/{name}_{v}_amd64.deb");
            std::fs::create_dir_all(ch.join(v)).unwrap();
            std::fs::write(ch.join(v).join(format!("{name}_{v}_amd64.deb")), &body).unwrap();
            artifacts.push(Artifact {
                path: rel,
                size: body.len() as u64,
                sha256: khandaq_update::sha256_hex(&body),
                platform: Some(khandaq_update::platform()),
                package: Some(kind.to_string()),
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
        dpkg: Dpkg { info: data.join("dpkg-info"), history: data.join("apt-history.log") },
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
    fn install(&self, kind: &str, packages: &[&Path], _log: &Path) -> Result<(), String> {
        let texts: Vec<String> = packages
            .iter()
            .map(|p| String::from_utf8(std::fs::read(p).map_err(|e| e.to_string())?).map_err(|e| e.to_string()))
            .collect::<Result<_, _>>()?;
        self.log.borrow_mut().push(format!("install {kind} {}", texts.join(" + ")));
        let text = &texts[0];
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
        companion: st.app.clone(),
        companion_digest: st.app_digest.clone(),
        rollback_companion: st.app_rollback.clone(),
        rollback_companion_digest: st.app_rollback_digest.clone(),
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
        Decision::Available { artifact, rollback } => Offer { version: version.into(), artifact, rollback, app: None, app_rollback: None },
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

/// `check` plus what the app needs (as `check_release`).
fn check_app(s: &Setup, running: &str) -> (Decision, AppPick) {
    let src = fetch::Source::new(s.cfg.base(), Duration::from_secs(5));
    let files = fetch_signed(&src, &s.cfg.channel, &mut false).unwrap();
    let a = verify_channel(s, Kind::Release, &files, Freshness::Required, UtcTimestamp::now()).unwrap();
    let running = Version::parse(running).unwrap();
    let d = khandaq_update::decide_release(&a.manifest, &running, &khandaq_update::platform(), "deb", s.install_id.as_deref()).unwrap();
    let app = pick_app(app_state(s), &a.manifest, &running, &d);
    (d, app)
}

fn offer_with_app(d: Decision, app: AppPick, version: &str) -> Offer {
    let AppPick::With { artifact, rollback } = app else { panic!("expected the app's packages, got {app:?}") };
    Offer { app: Some(artifact), app_rollback: rollback, ..offer_of(d, version) }
}

#[test]
fn the_linux_app_moves_with_the_agent() {
    let root = std::env::temp_dir().join(format!("kq-mirror-app-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let mut mirror = Mirror::new(root.join("mirror"));
    let s = setup(&mirror, &root.join("data"), trust::Ledger::Memory(Default::default()));
    std::fs::create_dir_all(&s.dpkg.info).unwrap();
    let list = s.dpkg.info.join("khandaq-desktop.list");

    // Agent only: the app's packages are not needed, even when published.
    mirror.app = true;
    mirror.publish("1.1.0", false, Some("1.0.0"), Rollout::default());
    assert_eq!(app_state(&s), App::No);
    assert_eq!(check_app(&s, "1.0.0").1, AppPick::None);

    // With the app installed, a release without its package is not installed.
    std::fs::write(&list, "/usr/bin/khandaq-app\n").unwrap();
    assert_eq!(app_state(&s), App::Installed);
    mirror.app = false;
    mirror.publish("1.1.0", false, Some("1.0.0"), Rollout::default());
    assert_eq!(check_app(&s, "1.0.0").1, AppPick::Missing);
    assert!(app_missing("1.1.0").contains("apt would remove the app"));

    // With it: both staged, installed in one transaction, both kept.
    mirror.app = true;
    mirror.publish("1.1.0", false, Some("1.0.0"), Rollout::default());
    let (d, app) = check_app(&s, "1.0.0");
    let offer = offer_with_app(d, app, "1.1.0");
    assert!(offer.app_rollback.is_some());
    let staged = stage_online(&s, &offer).unwrap();
    assert!(staged.app.as_ref().is_some_and(|p| p.ends_with("khandaq-desktop_1.1.0_amd64.deb")));
    assert!(staged.app_rollback.as_ref().is_some_and(|p| p.ends_with("khandaq-desktop_1.0.0_amd64.deb")));
    let machine = Simulated::running("1.0.0");
    let r = install::run(&plan(&s, "1.0.0", &staged), &machine);
    assert!(r.ok, "{r:?}");
    let kept = s.paths.cache().join("update").join("installed");
    assert!(kept.join(install::KEPT_COMPANION).join("khandaq-desktop_1.1.0_amd64.deb").is_file());
    assert!(has_kept_package(&s.paths));

    // 1.2.0 never comes up and lists no N-1: both kept 1.1.0 packages go back.
    mirror.publish("1.2.0", true, None, Rollout::default());
    let (d, app) = check_app(&s, "1.1.0");
    let staged = stage_online(&s, &offer_with_app(d, app, "1.2.0")).unwrap();
    assert_eq!(staged.rollback.as_deref(), Some(kept.join("khandaq_1.1.0_amd64.deb").as_path()));
    assert_eq!(staged.app_rollback.as_deref(), Some(kept.join(install::KEPT_COMPANION).join("khandaq-desktop_1.1.0_amd64.deb").as_path()));
    let r = install::run(&plan(&s, "1.1.0", &staged), &machine);
    assert!(!r.ok && r.rolled_back, "{r:?}");
    assert_eq!(
        *machine.log.borrow(),
        [
            "install deb khandaq 1.1.0 + khandaq-desktop 1.1.0",
            "install deb khandaq 1.2.0 broken + khandaq-desktop 1.2.0",
            "install deb khandaq 1.1.0 + khandaq-desktop 1.1.0"
        ]
    );
    // A kept app package of another version than the agent's N-1 is not used.
    assert!(!same_deb_version(Path::new("/k/khandaq-desktop_1.0.0_amd64.deb"), Some(Path::new("/k/khandaq_1.1.0_amd64.deb"))));
    assert!(!same_deb_version(Path::new("/k/khandaq-desktop_1.0.0_amd64.deb"), None));
    let _ = std::fs::remove_dir_all(&root);
}

/// What an agent before 1.0.4 leaves in `/var/log/apt/history.log` after
/// upgrading itself to `to` (taken from a real 1.0.2 -> 1.0.3 run).
fn old_updater_history(update_dir: &Path, to: &str) -> String {
    let deb = deb_version(to);
    format!(
        "Start-Date: 2026-12-03  11:29:40\nCommandline: apt-get install -y ./khandaq_1.0.2-1_amd64.deb ./khandaq-desktop_1.0.2-1_amd64.deb\n\
         Install: khandaq:amd64 (1.0.2-1), khandaq-desktop:amd64 (1.0.2-1), libwebkit2gtk-4.1-0:amd64 (2.50.1-0ubuntu0.24.04.1, automatic)\n\
         End-Date: 2026-12-03  11:29:47\n\n\
         Start-Date: 2026-12-03  11:30:39\n\
         Commandline: /usr/bin/apt-get install -y --allow-downgrades -o DPkg::Lock::Timeout=600 {}/{to}/khandaq_{deb}_amd64.deb\n\
         Upgrade: khandaq:amd64 (1.0.2-1, {deb})\nRemove: khandaq-desktop:amd64 (1.0.2-1)\nEnd-Date: 2026-12-03  11:30:41\n",
        update_dir.display()
    )
}

#[test]
fn an_app_removed_by_an_older_updater_is_found() {
    let dir = Path::new("/var/cache/khandaq/update");
    let h = old_updater_history(dir, "1.0.4");
    assert!(removed_by_self_update(&h, "1.0.4", dir));
    assert!(!removed_by_self_update(&h, "1.0.5", dir), "an upgrade to another version");
    assert!(!removed_by_self_update(&h, "1.0.4", Path::new("/elsewhere")), "not the self-update folder");
    assert!(!removed_by_self_update(&h.replace("--allow-downgrades ", ""), "1.0.4", dir), "not the updater's command");
    // Removed by hand afterwards, or installed and removed again: left alone.
    let by_hand = "Start-Date: x\nCommandline: apt remove khandaq-desktop\nRemove: khandaq-desktop:amd64 (1.0.4-1)\nEnd-Date: x\n";
    assert!(!removed_by_self_update(&format!("{h}\n{by_hand}"), "1.0.4", dir));
    // Other transactions after it do not matter.
    let other = "Start-Date: y\nCommandline: apt-get install curl\nUpgrade: curl:amd64 (1, 2)\nEnd-Date: y\n";
    assert!(removed_by_self_update(&format!("{h}\n{other}"), "1.0.4", dir));
    assert!(!removed_by_self_update(
        &old_updater_history(dir, "1.0.4").replace("Remove: khandaq-desktop:amd64 (1.0.2-1)\n", ""),
        "1.0.4",
        dir
    ));
    assert!(!removed_by_self_update("", "1.0.4", dir));
    // Pre-releases: Debian versions use ~.
    assert_eq!(deb_version("1.1.0-rc.1"), "1.1.0~rc.1-1");
    assert!(removed_by_self_update(&old_updater_history(dir, "1.1.0-rc.1"), "1.1.0-rc.1", dir));
}

#[test]
fn an_app_removed_by_an_older_updater_goes_back() {
    let root = std::env::temp_dir().join(format!("kq-mirror-restore-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let mut mirror = Mirror::new(root.join("mirror"));
    let s = setup(&mirror, &root.join("data"), trust::Ledger::Memory(Default::default()));
    std::fs::create_dir_all(&s.dpkg.info).unwrap();
    std::fs::write(&s.dpkg.history, old_updater_history(&s.paths.cache().join("update"), VERSION)).unwrap();
    assert_eq!(app_state(&s), App::Removed);
    // The channel serves the running version: put the app back.
    mirror.app = true;
    mirror.publish(VERSION, false, None, Rollout::default());
    let (d, app) = check_app(&s, VERSION);
    assert_eq!(d, Decision::UpToDate);
    let AppPick::Restore { agent, app } = app else { panic!("expected a restore, got {app:?}") };
    let offer = Offer { version: VERSION.into(), artifact: agent, rollback: None, app: Some(app), app_rollback: None };
    let staged = stage_online(&s, &offer).unwrap();
    let machine = Simulated::running(VERSION);
    let r = install::run(&plan(&s, VERSION, &staged), &machine);
    assert!(r.ok, "{r:?}");
    assert_eq!(*machine.log.borrow(), [format!("install deb khandaq {VERSION} + khandaq-desktop {VERSION}")]);
    // Without the app's package in the channel there is nothing to restore with.
    mirror.app = false;
    mirror.publish(VERSION, false, None, Rollout::default());
    assert_eq!(check_app(&s, VERSION).1, AppPick::None);
    // Once it is installed again, it is simply installed.
    std::fs::write(s.dpkg.info.join("khandaq-desktop.list"), "").unwrap();
    assert_eq!(app_state(&s), App::Installed);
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
