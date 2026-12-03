//! Manifest, timestamp and rotation verification. Every key here is
//! generated at run time.

use std::io::Cursor;

use super::*;
use crate::sig::{Rotation, rotation_line, signature_file, timestamp_signature_file};

fn now() -> UtcTimestamp {
    UtcTimestamp::from_ymd_and_hms(2026, 11, 4, 12, 0, 0).unwrap()
}

fn key() -> SigningKey {
    SigningKey::generate().unwrap().0
}

fn artifact(path: &str, body: &[u8]) -> Artifact {
    Artifact {
        path: path.into(),
        size: body.len() as u64,
        sha256: sha256_hex(body),
        platform: Some("windows-x86_64".into()),
        package: Some("msi".into()),
        version: None,
        authenticode_subject: None,
        role: None,
        license: None,
        source: None,
        encoded: None,
    }
}

fn release(version: &str, sequence: u64) -> Manifest {
    Manifest {
        schema: SCHEMA,
        kind: Kind::Release,
        channel: "stable".into(),
        sequence,
        issued_at: now() - TimeDelta::hours(1),
        expires_at: now() + TimeDelta::days(180),
        version: version.into(),
        min_version: Some("1.0.0".into()),
        security: false,
        rollout: Rollout::default(),
        notes: Some("Fixes".into()),
        notes_url: None,
        artifacts: vec![artifact(&format!("{version}/AlKhandaq-{version}-x64.msi"), version.as_bytes())],
    }
}

fn signed(k: &SigningKey, m: &Manifest) -> (Vec<u8>, String) {
    let bytes = m.to_bytes();
    let sig = signature_file(&[k], m.kind, &bytes, &[]);
    (bytes, sig)
}

fn expect(kind: Kind) -> Expect<'static> {
    Expect::online(kind, "stable", now())
}

fn targets(pinned: &[PublicKey]) -> Keys {
    Keys { targets: pinned.to_vec(), ..Keys::default() }
}

/// The manifest half only (most rules live there).
fn check(k: &SigningKey, pinned: &[PublicKey], store: &TrustStore, m: &Manifest) -> Result<Accepted, Error> {
    let (bytes, sig) = signed(k, m);
    verify_targets(&bytes, &sig, &targets(pinned), store, expect(m.kind))
}

/// A whole channel: manifest key `k`, timestamp key `t`.
struct Channel {
    manifest: Vec<u8>,
    signature: String,
    timestamp: Vec<u8>,
    timestamp_signature: String,
}

impl Channel {
    fn new(k: &SigningKey, t: &SigningKey, m: &Manifest, ts_sequence: u64) -> Self {
        let (manifest, signature) = signed(k, m);
        let ts = Timestamp::new(
            m.kind,
            &m.channel,
            ts_sequence,
            (now() - TimeDelta::hours(2), now() + TimeDelta::days(7)),
            &manifest,
            m.sequence,
        );
        Self::with_timestamp(t, manifest, signature, &ts)
    }

    fn with_timestamp(t: &SigningKey, manifest: Vec<u8>, signature: String, ts: &Timestamp) -> Self {
        let timestamp = ts.to_bytes();
        let timestamp_signature = timestamp_signature_file(&[t], ts.for_kind, &timestamp, &[]);
        Self { manifest, signature, timestamp, timestamp_signature }
    }

    fn signed(&self) -> Signed<'_> {
        Signed {
            manifest: &self.manifest,
            signature: &self.signature,
            timestamp: &self.timestamp,
            timestamp_signature: &self.timestamp_signature,
        }
    }
}

fn keys(k: &SigningKey, t: &SigningKey) -> Keys {
    Keys { targets: vec![k.public()], timestamp: vec![t.public()], recovery: vec![] }
}

#[test]
fn a_signed_manifest_and_timestamp_verify_and_are_recorded() {
    let (k, t) = (key(), key());
    let ch = Channel::new(&k, &t, &release("1.1.0", 7), 100);
    let a = verify(ch.signed(), &keys(&k, &t), &TrustStore::default(), expect(Kind::Release)).unwrap();
    assert_eq!(a.key_id, k.public().id());
    assert_eq!(a.timestamp_key_id, t.public().id());
    assert_eq!(a.manifest.version, "1.1.0");
    assert_eq!(a.fresh_until, Some(now() + TimeDelta::days(7)));
    let st = a.store.channel(Kind::Release, "stable").unwrap();
    assert_eq!((st.sequence, st.timestamp_sequence), (7, 100));
    assert_eq!(st.highest_version.as_deref(), Some("1.1.0"));
    assert_eq!(st.manifest_sha256, a.manifest_sha256);
    assert_eq!(st.accepted_at, Some(now()));
    // The same files again are fine (a re-check), and change nothing.
    let again = verify(ch.signed(), &keys(&k, &t), &a.store, expect(Kind::Release)).unwrap();
    assert_eq!(again.store, a.store);
}

#[test]
fn both_halves_are_required() {
    let (k, t) = (key(), key());
    let ch = Channel::new(&k, &t, &release("1.1.0", 7), 100);
    // No timestamp key pinned: nothing verifies (an inert build).
    let no_ts = Keys { targets: vec![k.public()], ..Keys::default() };
    assert!(matches!(verify(ch.signed(), &no_ts, &TrustStore::default(), expect(Kind::Release)), Err(Error::Timestamp(_))));
    // The timestamp key cannot sign a manifest, nor the manifest key a timestamp.
    let swapped = Keys { targets: vec![t.public()], timestamp: vec![k.public()], recovery: vec![] };
    assert!(verify(ch.signed(), &swapped, &TrustStore::default(), expect(Kind::Release)).is_err());
    let manifest_signed_by_t = Channel::new(&t, &t, &release("1.1.0", 7), 100);
    assert_eq!(
        verify(manifest_signed_by_t.signed(), &keys(&k, &t), &TrustStore::default(), expect(Kind::Release)).unwrap_err(),
        Error::BadSignature
    );
    // A KQM1 line in a timestamp file is unknown there.
    let mut bad = Channel::new(&k, &t, &release("1.1.0", 7), 100);
    bad.timestamp_signature = sig::signature_file(&[&t], Kind::Release, &bad.timestamp, &[]);
    assert!(matches!(verify(bad.signed(), &keys(&k, &t), &TrustStore::default(), expect(Kind::Release)), Err(Error::SignatureFormat(_))));
}

#[test]
fn the_timestamp_must_be_current_and_name_this_manifest() {
    let (k, t) = (key(), key());
    let m = release("1.1.0", 7);
    let (bytes, sig) = signed(&k, &m);
    let ts = |seq, issued: UtcTimestamp, expires: UtcTimestamp, manifest: &[u8], mseq| {
        Channel::with_timestamp(
            &t,
            bytes.clone(),
            sig.clone(),
            &Timestamp::new(Kind::Release, "stable", seq, (issued, expires), manifest, mseq),
        )
    };
    let ks = keys(&k, &t);
    let v = |ch: &Channel, store: &TrustStore, e: Expect<'_>| verify(ch.signed(), &ks, store, e);
    let empty = TrustStore::default();
    // Expired (exclusive), and offline imports ignore only that.
    let expired = ts(1, now() - TimeDelta::days(8), now(), &bytes, 7);
    assert!(matches!(v(&expired, &empty, expect(Kind::Release)), Err(Error::Timestamp(e)) if e.contains("expired")));
    let offline = Expect { freshness: Freshness::Offline, ..expect(Kind::Release) };
    assert!(v(&expired, &empty, offline).is_ok(), "an administrator's offline bundle may be old");
    // Too long-lived, or issued in the future.
    let long = ts(1, now() - TimeDelta::days(1), now() + TimeDelta::days(8), &bytes, 7);
    assert!(matches!(v(&long, &empty, expect(Kind::Release)), Err(Error::Timestamp(e)) if e.contains("more than 8")));
    assert!(matches!(v(&long, &empty, offline), Err(Error::Timestamp(_))), "the 8-day bound holds offline too");
    let future = ts(1, now() + TimeDelta::hours(25), now() + TimeDelta::days(3), &bytes, 7);
    assert!(matches!(v(&future, &empty, expect(Kind::Release)), Err(Error::Timestamp(e)) if e.contains("future")));
    // Names another manifest: other bytes, or the right bytes with another sequence.
    let other = release("1.1.0", 8).to_bytes();
    let mixed = ts(1, now() - TimeDelta::hours(1), now() + TimeDelta::days(7), &other, 8);
    assert_eq!(v(&mixed, &empty, expect(Kind::Release)).unwrap_err(), Error::TimestampMismatch);
    let wrong_seq = ts(1, now() - TimeDelta::hours(1), now() + TimeDelta::days(7), &bytes, 6);
    assert_eq!(v(&wrong_seq, &empty, expect(Kind::Release)).unwrap_err(), Error::TimestampMismatch);
    // Kind and channel are checked, and the kind is in the signed message.
    let content_ts = Timestamp::new(Kind::Content, "stable", 1, (now(), now() + TimeDelta::days(7)), &bytes, 7);
    let c = Channel::with_timestamp(&t, bytes.clone(), sig.clone(), &content_ts);
    assert!(matches!(v(&c, &empty, expect(Kind::Release)), Err(Error::Timestamp(e)) if e.contains("no trusted")));
    let mut beta_ts = Timestamp::new(Kind::Release, "beta", 1, (now(), now() + TimeDelta::days(7)), &bytes, 7);
    let b = Channel::with_timestamp(&t, bytes.clone(), sig.clone(), &beta_ts);
    assert!(matches!(v(&b, &empty, expect(Kind::Release)), Err(Error::Timestamp(e)) if e.contains("channel")));
    beta_ts.schema = 2;
    let b = Channel::with_timestamp(&t, bytes.clone(), sig.clone(), &beta_ts);
    assert!(matches!(v(&b, &empty, expect(Kind::Release)), Err(Error::Timestamp(_))));
}

#[test]
fn timestamps_never_go_back() {
    let (k, t) = (key(), key());
    let ks = keys(&k, &t);
    let m = release("1.1.0", 7);
    let store = verify(Channel::new(&k, &t, &m, 100).signed(), &ks, &TrustStore::default(), expect(Kind::Release)).unwrap().store;
    // A replayed older timestamp (for the same manifest) is refused.
    assert!(matches!(
        verify(Channel::new(&k, &t, &m, 99).signed(), &ks, &store, expect(Kind::Release)),
        Err(Error::Timestamp(e)) if e.contains("replay")
    ));
    // The same number with other bytes too.
    let (bytes, sig) = signed(&k, &m);
    let other = Timestamp::new(Kind::Release, "stable", 100, (now() - TimeDelta::hours(3), now() + TimeDelta::days(6)), &bytes, 7);
    assert!(matches!(
        verify(Channel::with_timestamp(&t, bytes, sig, &other).signed(), &ks, &store, expect(Kind::Release)),
        Err(Error::Timestamp(e)) if e.contains("different")
    ));
    // Tomorrow's timestamp for the same manifest is the normal case.
    let next = verify(Channel::new(&k, &t, &m, 101).signed(), &ks, &store, expect(Kind::Release)).unwrap();
    assert_eq!(next.store.channel(Kind::Release, "stable").unwrap().timestamp_sequence, 101);
    // A stolen timestamp key cannot bring back an older manifest: its sequence is checked too.
    let old = release("1.1.0", 6);
    assert!(matches!(
        verify(Channel::new(&k, &t, &old, 500).signed(), &ks, &next.store, expect(Kind::Release)),
        Err(Error::Rollback { seen: 7, got: 6 })
    ));
}

#[test]
fn any_change_to_the_signed_bytes_is_refused() {
    let k = key();
    let pk = targets(&[k.public()]);
    let (bytes, sig) = signed(&k, &release("1.1.0", 7));
    let text = String::from_utf8(bytes.clone()).unwrap();
    for tampered in [
        text.replace("1.1.0", "1.1.1"),
        text.replace("\"sequence\": 7", "\"sequence\": 8"),
        text.replace("\"percent\": 100", "\"percent\": 99"),
        text.replace("2027-05-03", "2027-06-03"),
        text.replace("\"schema\": 2,", "\"schema\": 2,\n  \"security\": true,"),
        format!("{text} "),
    ] {
        assert_ne!(tampered.as_bytes(), bytes.as_slice());
        assert_eq!(
            verify_targets(tampered.as_bytes(), &sig, &pk, &TrustStore::default(), expect(Kind::Release)).unwrap_err(),
            Error::BadSignature
        );
    }
    // A flipped bit in the signature itself.
    let line = sig.lines().find(|l| l.starts_with("KQM1.")).unwrap();
    let mut chars: Vec<char> = line.chars().collect();
    let i = chars.len() - 3;
    chars[i] = if chars[i] == 'A' { 'B' } else { 'A' };
    let bad: String = chars.into_iter().collect();
    assert!(verify_targets(&bytes, &bad, &pk, &TrustStore::default(), expect(Kind::Release)).is_err());
    assert!(matches!(
        verify_targets(&bytes, "KQM1.!!!", &pk, &TrustStore::default(), expect(Kind::Release)),
        Err(Error::SignatureFormat(_))
    ));
    assert!(matches!(
        verify_targets(&bytes, "# only a comment\n", &pk, &TrustStore::default(), expect(Kind::Release)),
        Err(Error::SignatureFormat(_))
    ));
    assert!(matches!(
        verify_targets(&bytes, &sig.replace("KQM1", "KQT1"), &pk, &TrustStore::default(), expect(Kind::Release)),
        Err(Error::SignatureFormat(_))
    ));
}

#[test]
fn wrong_key_and_wrong_kind_are_refused() {
    let k = key();
    let other = key();
    let m = release("1.1.0", 1);
    assert_eq!(check(&other, &[k.public()], &TrustStore::default(), &m).unwrap_err(), Error::BadSignature);
    assert_eq!(check(&k, &[], &TrustStore::default(), &m).unwrap_err(), Error::BadSignature, "no pinned key: nothing verifies");

    // A content signature over the same bytes does not pass as a release one.
    let bytes = m.to_bytes();
    let content_sig = signature_file(&[&k], Kind::Content, &bytes, &[]);
    let pk = targets(&[k.public()]);
    assert_eq!(verify_targets(&bytes, &content_sig, &pk, &TrustStore::default(), expect(Kind::Release)).unwrap_err(), Error::BadSignature);

    // A correctly signed content manifest offered on the release channel.
    let mut c = m.clone();
    c.kind = Kind::Content;
    let bytes = c.to_bytes();
    let sig = signature_file(&[&k], Kind::Release, &bytes, &[]);
    assert_eq!(
        verify_targets(&bytes, &sig, &pk, &TrustStore::default(), expect(Kind::Release)).unwrap_err(),
        Error::WrongKind { expected: Kind::Release, got: Kind::Content }
    );

    // A licence signature is not a manifest signature either.
    let lic = khandaq_licence::Licence {
        id: "a".into(),
        licensee: "x".into(),
        issued: now(),
        expires: now() + TimeDelta::days(1),
        features: vec![],
        machine: None,
        valid_days: None,
    };
    let licence_sig = k.sign(&lic);
    let sig_part = licence_sig.rsplit('.').next().unwrap();
    assert_eq!(
        verify_targets(&bytes, &format!("KQM1.{sig_part}"), &pk, &TrustStore::default(), expect(Kind::Content)).unwrap_err(),
        Error::BadSignature
    );
}

#[test]
fn channel_and_schema_must_match() {
    let k = key();
    let mut m = release("1.1.0", 1);
    m.channel = "beta".into();
    assert!(matches!(check(&k, &[k.public()], &TrustStore::default(), &m), Err(Error::WrongChannel { .. })));
    let mut m = release("1.1.0", 1);
    m.schema = 1;
    assert_eq!(check(&k, &[k.public()], &TrustStore::default(), &m).unwrap_err(), Error::UnknownSchema(1), "schema 1 had no timestamp");
}

#[test]
fn expired_future_and_overlong_manifests_are_refused() {
    let k = key();
    let pk = [k.public()];
    let mut m = release("1.1.0", 1);
    m.expires_at = now();
    assert!(matches!(check(&k, &pk, &TrustStore::default(), &m), Err(Error::Expired(_))), "expiry is exclusive");
    m.expires_at = now() - TimeDelta::seconds(1);
    assert!(matches!(check(&k, &pk, &TrustStore::default(), &m), Err(Error::Expired(_))));

    let mut m = release("1.1.0", 1);
    m.issued_at = now() + TimeDelta::hours(25);
    m.expires_at = now() + TimeDelta::days(10);
    assert!(matches!(check(&k, &pk, &TrustStore::default(), &m), Err(Error::NotYetValid(_))));
    m.issued_at = now() + TimeDelta::hours(23);
    assert!(check(&k, &pk, &TrustStore::default(), &m).is_ok(), "clock skew within a day is tolerated");

    let mut m = release("1.1.0", 1);
    m.issued_at = now() - TimeDelta::days(1);
    m.expires_at = now() + TimeDelta::days(364);
    assert!(check(&k, &pk, &TrustStore::default(), &m).is_ok(), "a year is fine: freshness comes from the timestamp");
    m.expires_at = now() + TimeDelta::days(365);
    assert_eq!(check(&k, &pk, &TrustStore::default(), &m).unwrap_err(), Error::ValidTooLong);
}

#[test]
fn lower_or_reused_sequence_numbers_are_refused() {
    let k = key();
    let pk = [k.public()];
    let store = check(&k, &pk, &TrustStore::default(), &release("1.2.0", 10)).unwrap().store;
    assert_eq!(check(&k, &pk, &store, &release("1.2.0", 9)).unwrap_err(), Error::Rollback { seen: 10, got: 9 });
    let mut same_number = release("1.2.0", 10);
    same_number.notes = Some("different".into());
    assert_eq!(check(&k, &pk, &store, &same_number).unwrap_err(), Error::SequenceReused(10));
    assert!(check(&k, &pk, &store, &release("1.2.0", 11)).is_ok(), "re-signed with a new number");
    // Sequences are per kind and channel.
    let mut beta = release("1.0.5", 1);
    beta.channel = "beta".into();
    let (bytes, sig) = signed(&k, &beta);
    assert!(verify_targets(&bytes, &sig, &targets(&pk), &store, Expect::online(Kind::Release, "beta", now())).is_ok());
}

#[test]
fn versions_never_go_down() {
    let k = key();
    let pk = [k.public()];
    let store = check(&k, &pk, &TrustStore::default(), &release("1.2.0", 10)).unwrap().store;
    // A newer sequence that names an older version (a re-signed old release).
    assert_eq!(check(&k, &pk, &store, &release("1.1.0", 11)).unwrap_err(), Error::Downgrade { from: "1.2.0".into(), to: "1.1.0".into() });

    let m = release("1.1.0", 1);
    let running = Version::parse("1.2.0").unwrap();
    assert!(matches!(decide_release(&m, &running, "windows-x86_64", "msi", Some("id")), Err(Error::Downgrade { .. })));
    assert!(matches!(decide_release_offline(&m, &running, "windows-x86_64", "msi"), Err(Error::Downgrade { .. })));
    let running = Version::parse("1.1.0").unwrap();
    assert_eq!(decide_release(&m, &running, "windows-x86_64", "msi", Some("id")).unwrap(), Decision::UpToDate);
    // A pre-release is older than its release.
    let running = Version::parse("1.1.0-rc.1").unwrap();
    assert!(matches!(decide_release(&m, &running, "windows-x86_64", "msi", Some("id")).unwrap(), Decision::Available { .. }));
    assert!(matches!(check(&k, &pk, &TrustStore::default(), &release("not-semver", 1)), Err(Error::Manifest(_))));
}

#[test]
fn min_version_halt_and_platform() {
    let running = Version::parse("1.0.0").unwrap();
    let mut m = release("1.1.0", 1);
    m.min_version = Some("1.0.5".into());
    assert_eq!(
        decide_release(&m, &running, "windows-x86_64", "msi", Some("id")).unwrap(),
        Decision::TooOld { min_version: "1.0.5".into() }
    );
    assert_eq!(decide_release_offline(&m, &running, "windows-x86_64", "msi").unwrap(), Decision::TooOld { min_version: "1.0.5".into() });
    m.min_version = None;
    m.rollout.halt = true;
    assert_eq!(decide_release(&m, &running, "windows-x86_64", "msi", Some("id")).unwrap(), Decision::Halted);
    assert_eq!(decide_release_offline(&m, &running, "windows-x86_64", "msi").unwrap(), Decision::Halted, "a halt stops imports too");
    m.rollout = Rollout { percent: 100, halt: true };
    assert!(!in_rollout(&m.rollout, Some("id"), "stable"), "halt wins over 100 %");
    m.rollout.halt = false;
    assert_eq!(decide_release(&m, &running, "linux-x86_64", "deb", Some("id")).unwrap_err(), Error::NoArtifact);
    assert_eq!(decide_release(&m, &running, "windows-x86_64", "exe", Some("id")).unwrap_err(), Error::NoArtifact);
}

#[test]
fn rollout_percent_and_halt_follow_resigned_manifests() {
    // What `khandaq-publish resign --rollout/--halt/--resume` does, seen by one machine.
    let k = key();
    let pk = [k.public()];
    let running = Version::parse("1.0.0").unwrap();
    let id = (0..).map(|i| format!("machine-{i}")).find(|id| cohort(Some(id), "stable") == 30).unwrap();
    let mut store = TrustStore::default();
    let mut seq = 1;
    let mut step = |percent: u8, halt: bool| {
        let mut m = release("1.1.0", seq);
        m.rollout = Rollout { percent, halt };
        seq += 1;
        let a = check(&k, &pk, &store, &m).unwrap();
        store = a.store;
        decide_release(&a.manifest, &running, "windows-x86_64", "msi", Some(&id)).unwrap()
    };
    assert_eq!(step(10, false), Decision::NotInCohort { cohort: 30, percent: 10 });
    assert!(matches!(step(31, false), Decision::Available { .. }), "cohort 30 is in at 31 %");
    assert_eq!(step(31, true), Decision::Halted);
    assert!(matches!(step(50, false), Decision::Available { .. }), "resumed");
    assert_eq!(step(0, false), Decision::NotInCohort { cohort: 30, percent: 0 }, "pulled back to 0 %");
    // An import ignores the cohort, not the halt.
    let mut m = release("1.1.0", 1);
    m.rollout.percent = 0;
    assert!(matches!(decide_release_offline(&m, &running, "windows-x86_64", "msi").unwrap(), Decision::Available { .. }));
}

#[test]
fn the_previous_package_is_offered_for_rollback() {
    let running = Version::parse("1.0.0").unwrap();
    let mut m = release("1.1.0", 1);
    let mut old = artifact("1.0.0/AlKhandaq-1.0.0-x64.msi", b"old");
    old.version = Some("1.0.0".into());
    m.artifacts.push(old.clone());
    match decide_release(&m, &running, "windows-x86_64", "msi", Some("id")).unwrap() {
        Decision::Available { artifact, rollback } => {
            assert_eq!(artifact.path, "1.1.0/AlKhandaq-1.1.0-x64.msi");
            assert_eq!(rollback, Some(old));
        }
        d => panic!("{d:?}"),
    }
    // Without it there is simply no rollback package.
    let m = release("1.1.0", 1);
    assert!(matches!(
        decide_release(&m, &running, "windows-x86_64", "msi", Some("id")).unwrap(),
        Decision::Available { rollback: None, .. }
    ));
}

#[test]
fn mac_variants_select_their_own_upgrade_and_rollback() {
    let running = Version::parse("1.0.0").unwrap();
    let mut manifest = release("1.1.0", 1);
    manifest.artifacts.clear();
    for kind in ["pkg", "pkg-agent"] {
        for version in ["1.1.0", "1.0.0"] {
            let mut entry = artifact(&format!("{version}/{kind}.pkg"), kind.as_bytes());
            entry.platform = Some("macos-universal".into());
            entry.package = Some(kind.into());
            entry.version = (version == "1.0.0").then(|| version.into());
            manifest.artifacts.push(entry);
        }
    }
    for kind in ["pkg", "pkg-agent"] {
        for decision in [
            decide_release(&manifest, &running, "macos-universal", kind, Some("mac-test")),
            decide_release_offline(&manifest, &running, "macos-universal", kind),
        ] {
            let Decision::Available { artifact, rollback: Some(rollback) } = decision.unwrap() else {
                panic!("missing Mac upgrade or rollback for {kind}");
            };
            assert_eq!(artifact.path, format!("1.1.0/{kind}.pkg"));
            assert_eq!(rollback.path, format!("1.0.0/{kind}.pkg"));
        }
    }
    manifest.artifacts.retain(|entry| entry.package.as_deref() == Some("pkg"));
    assert_eq!(decide_release_offline(&manifest, &running, "macos-universal", "pkg-agent").unwrap_err(), Error::NoArtifact);
}

#[test]
fn the_linux_app_package_is_its_own_kind() {
    let running = Version::parse("1.0.0").unwrap();
    let mut manifest = release("1.1.0", 1);
    manifest.artifacts.clear();
    for (name, kind) in [("khandaq", "deb"), ("khandaq-desktop", "deb-desktop")] {
        for version in ["1.1.0", "1.0.0"] {
            let mut entry = artifact(&format!("{version}/{name}_{version}-1_amd64.deb"), format!("{name} {version}").as_bytes());
            entry.platform = Some("linux-x86_64".into());
            entry.package = Some(kind.into());
            entry.version = (version == "1.0.0").then(|| version.into());
            manifest.artifacts.push(entry);
        }
    }
    // Agents before 1.0.4 ask for `deb` and never see the app package.
    let Decision::Available { artifact, rollback: Some(rollback) } =
        decide_release(&manifest, &running, "linux-x86_64", "deb", Some("id")).unwrap()
    else {
        panic!("no agent package");
    };
    assert_eq!((artifact.path.as_str(), rollback.path.as_str()), ("1.1.0/khandaq_1.1.0-1_amd64.deb", "1.0.0/khandaq_1.0.0-1_amd64.deb"));
    let (app, app_rollback) = select_package(&manifest, &running, "linux-x86_64", "deb-desktop").unwrap();
    assert_eq!(app.path, "1.1.0/khandaq-desktop_1.1.0-1_amd64.deb");
    assert_eq!(app_rollback.unwrap().path, "1.0.0/khandaq-desktop_1.0.0-1_amd64.deb");
    // The running version's own packages (a manifest of the running version).
    let (agent, _) = select_package(&manifest, &Version::parse("1.1.0").unwrap(), "linux-x86_64", "deb").unwrap();
    assert_eq!(agent.path, "1.1.0/khandaq_1.1.0-1_amd64.deb");
    manifest.artifacts.retain(|entry| entry.package.as_deref() == Some("deb"));
    assert_eq!(select_package(&manifest, &running, "linux-x86_64", "deb-desktop").unwrap_err(), Error::NoArtifact);
}

#[test]
fn cohorts_are_stable_uniform_and_follow_the_percentage() {
    // Stable and in range.
    assert_eq!(cohort(Some("abc"), "stable"), cohort(Some("abc"), "stable"));
    assert_eq!(cohort(Some(" abc "), "stable"), cohort(Some("abc"), "stable"));
    assert_eq!(cohort(None, "stable"), 99);
    assert_eq!(cohort(Some(""), "stable"), 99);
    // Uniform enough: 10 000 ids, every bucket gets 100 ± 45.
    let mut buckets = [0u32; 100];
    for i in 0..10_000 {
        let c = cohort(Some(&format!("{i:032x}")), "stable");
        assert!(c < 100);
        buckets[c as usize] += 1;
    }
    assert!(buckets.iter().all(|&n| (55..=145).contains(&n)), "{buckets:?}");
    // The share taking a rollout matches its percentage.
    for percent in [0u8, 1, 10, 50, 100] {
        let r = Rollout { percent, halt: false };
        let n = (0..10_000).filter(|i| in_rollout(&r, Some(&format!("{i:032x}")), "stable")).count();
        let want = percent as usize * 100;
        assert!(n.abs_diff(want) <= 300, "{percent} %: {n}");
    }
    // Raising the percentage only adds machines: nobody in at 10 % is out at 50 %.
    let (ten, fifty) = (Rollout { percent: 10, halt: false }, Rollout { percent: 50, halt: false });
    for i in 0..2000 {
        let id = format!("{i}");
        if in_rollout(&ten, Some(&id), "stable") {
            assert!(in_rollout(&fifty, Some(&id), "stable"));
        }
    }
    // Cohorts differ per channel (beta testers are not always stable's first wave).
    let differ = (0..200).filter(|i| cohort(Some(&format!("{i}")), "stable") != cohort(Some(&format!("{i}")), "beta")).count();
    assert!(differ > 150, "{differ}");
    // A machine outside the cohort is told so; at 0 % nobody updates.
    let mut m = release("1.1.0", 1);
    m.rollout.percent = 0;
    let running = Version::parse("1.0.0").unwrap();
    assert!(matches!(decide_release(&m, &running, "windows-x86_64", "msi", Some("id")).unwrap(), Decision::NotInCohort { percent: 0, .. }));
    // Unknown install id: only at 100 %.
    m.rollout.percent = 99;
    assert!(matches!(decide_release(&m, &running, "windows-x86_64", "msi", None).unwrap(), Decision::NotInCohort { cohort: 99, .. }));
    m.rollout.percent = 100;
    assert!(matches!(decide_release(&m, &running, "windows-x86_64", "msi", None).unwrap(), Decision::Available { .. }));
    let mut bad = release("1.1.0", 1);
    bad.rollout.percent = 101;
    let k = key();
    assert!(matches!(check(&k, &[k.public()], &TrustStore::default(), &bad), Err(Error::Manifest(_))));
}

fn stmt(role: Role, sequence: u64, add: &[&SigningKey], retire: &[&SigningKey], reset: bool) -> Rotation {
    Rotation {
        schema: sig::ROTATION_SCHEMA,
        role,
        sequence,
        issued_at: now() - TimeDelta::hours(1),
        expires_at: now() + TimeDelta::days(180),
        add: add.iter().map(|k| k.public().to_base64()).collect(),
        retire: retire.iter().map(|k| k.public().id()).collect(),
        reset,
    }
}

/// `signer` signs manifest `m` with `rotations` in its signature file.
fn rotated(signer: &SigningKey, m: &Manifest, rotations: &[String], ks: &Keys, store: &TrustStore) -> Result<Accepted, Error> {
    let bytes = m.to_bytes();
    let sig = signature_file(&[signer], Kind::Release, &bytes, rotations);
    verify_targets(&bytes, &sig, ks, store, expect(Kind::Release))
}

#[test]
fn a_rotated_in_key_is_learned_but_cannot_retire_the_root() {
    let (root, new, recovery) = (key(), key(), key());
    let ks = Keys { targets: vec![root.public()], timestamp: vec![], recovery: vec![recovery.public()] };
    let m = release("1.1.0", 1);
    let empty = TrustStore::default();

    // The new key alone is not trusted.
    assert_eq!(rotated(&new, &m, &[], &ks, &empty).unwrap_err(), Error::BadSignature);
    // The root vouches for it: learned, and remembered.
    let add = rotation_line(&[&root], &stmt(Role::Release, 1, &[&new], &[], false));
    let a = rotated(&new, &m, std::slice::from_ref(&add), &ks, &empty).unwrap();
    assert_eq!(a.key_id, new.public().id());
    let st = &a.store.keys[&Role::Release];
    assert_eq!((st.learned.clone(), st.sequence), (vec![new.public().to_base64()], 1));
    assert!(rotated(&new, &release("1.2.0", 2), &[], &ks, &a.store).is_ok(), "later manifests need no statement");
    // The statement stays in signature files for months: applied once, then skipped.
    assert!(rotated(&new, &release("1.2.0", 2), &[add], &ks, &a.store).is_ok());

    // The rotated-in key (a thief's, say) tries to retire the root: refused.
    let coup = rotation_line(&[&new], &stmt(Role::Release, 2, &[], &[&root], false));
    assert!(matches!(rotated(&new, &release("1.2.0", 2), &[coup], &ks, &a.store), Err(Error::BadRotation(e)) if e.contains("recovery")));
    // Even with the root's own signature: one pinned key is not two.
    let coup = rotation_line(&[&new, &root], &stmt(Role::Release, 2, &[], &[&root], false));
    assert!(matches!(rotated(&new, &release("1.2.0", 2), &[coup], &ks, &a.store), Err(Error::BadRotation(_))));
    // A reset needs the recovery key too.
    let reset = rotation_line(&[&root], &stmt(Role::Release, 2, &[], &[], true));
    assert!(matches!(rotated(&root, &release("1.2.0", 2), &[reset], &ks, &a.store), Err(Error::BadRotation(_))));

    // The recovery key retires the root (a planned rotation's second half).
    let retire = rotation_line(&[&recovery], &stmt(Role::Release, 2, &[], &[&root], false));
    let b = rotated(&new, &release("1.2.0", 2), &[retire], &ks, &a.store).unwrap();
    assert!(b.store.keys[&Role::Release].retired.contains(&root.public().id()));
    assert_eq!(rotated(&root, &release("1.3.0", 3), &[], &ks, &b.store).unwrap_err(), Error::BadSignature, "the retired root is out");
    // A retired key cannot come back, not even through the recovery key.
    let back = rotation_line(&[&recovery], &stmt(Role::Release, 3, &[&root], &[], false));
    assert!(matches!(rotated(&new, &release("1.3.0", 3), &[back], &ks, &b.store), Err(Error::BadRotation(e)) if e.contains("retired")));
    // Retiring the last trusted key is refused.
    let last = rotation_line(&[&recovery], &stmt(Role::Release, 3, &[], &[&new], false));
    assert!(matches!(rotated(&new, &release("1.3.0", 3), &[last], &ks, &b.store), Err(Error::BadRotation(e)) if e.contains("no trusted")));
}

#[test]
fn two_pinned_keys_may_retire_and_recovery_resets_a_stolen_key_out() {
    let (a, b, thief, fresh, recovery) = (key(), key(), key(), key(), key());
    let ks = Keys { targets: vec![a.public(), b.public()], timestamp: vec![], recovery: vec![recovery.public()] };
    let empty = TrustStore::default();
    // 2-of-N: both pinned keys retire b.
    let r = rotation_line(&[&a, &b], &stmt(Role::Release, 1, &[], &[&b], false));
    let s = rotated(&a, &release("1.1.0", 1), &[r], &ks, &empty).unwrap().store;
    assert!(s.keys[&Role::Release].retired.contains(&b.public().id()));
    // The same key twice is still one signer.
    let r = rotation_line(&[&a, &a], &stmt(Role::Release, 1, &[], &[&b], false));
    assert!(rotated(&a, &release("1.1.0", 1), &[r], &ks, &empty).is_err());

    // a is stolen; the thief rotates in a key of their own.
    let theirs = rotation_line(&[&a], &stmt(Role::Release, 1, &[&thief], &[], false));
    let s = rotated(&thief, &release("1.1.0", 1), &[theirs], &ks, &empty).unwrap().store;
    // The owner, with the recovery key: retire the stolen key, reset the role, add a fresh key.
    let fix = rotation_line(&[&recovery], &stmt(Role::Release, 2, &[&fresh], &[&a], true));
    let s = rotated(&fresh, &release("1.2.0", 2), &[fix], &ks, &s).unwrap().store;
    let st = &s.keys[&Role::Release];
    assert_eq!(st.learned, vec![fresh.public().to_base64()]);
    assert!(st.retired.contains(&thief.public().id()) && st.retired.contains(&a.public().id()));
    assert_eq!(rotated(&thief, &release("1.3.0", 3), &[], &ks, &s).unwrap_err(), Error::BadSignature);
    // The recovery key itself never signs manifests, and is never added to a role.
    assert_eq!(rotated(&recovery, &release("1.3.0", 3), &[], &ks, &s).unwrap_err(), Error::BadSignature);
    let sneak = rotation_line(&[&fresh], &stmt(Role::Release, 3, &[&recovery], &[], false));
    assert!(matches!(rotated(&fresh, &release("1.3.0", 3), &[sneak], &ks, &s), Err(Error::BadRotation(_))));
}

#[test]
fn rotation_statements_are_checked() {
    let (old, new, stranger) = (key(), key(), key());
    let ks = Keys { targets: vec![old.public()], ..Keys::default() };
    let empty = TrustStore::default();
    let m = release("1.1.0", 1);
    // Signed by an untrusted key.
    let r = rotation_line(&[&stranger], &stmt(Role::Release, 1, &[&new], &[], false));
    assert!(matches!(rotated(&new, &m, &[r], &ks, &empty), Err(Error::BadRotation(_))));
    // A content or timestamp statement does not change release keys.
    for role in [Role::Content, Role::Timestamp] {
        let r = rotation_line(&[&old], &stmt(role, 1, &[&new], &[], false));
        assert!(matches!(rotated(&new, &m, &[r], &ks, &empty), Err(Error::BadRotation(_))), "{role}");
    }
    // A tampered statement (another new key, same signature) fails.
    let r = rotation_line(&[&old], &stmt(Role::Release, 1, &[&new], &[], false));
    let (head, sig) = r.rsplit_once('.').unwrap();
    let payload = base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, head.trim_start_matches("KQK2.")).unwrap();
    let swapped = String::from_utf8(payload).unwrap().replace(&new.public().to_base64(), &stranger.public().to_base64());
    let forged = format!("KQK2.{}.{sig}", base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, swapped));
    assert!(matches!(rotated(&stranger, &m, &[forged], &ks, &empty), Err(Error::BadRotation(_))));
    // Expired, or not yet valid: skipped, so the new key is not trusted.
    let mut late = stmt(Role::Release, 1, &[&new], &[], false);
    late.expires_at = now();
    assert_eq!(rotated(&new, &m, &[rotation_line(&[&old], &late)], &ks, &empty).unwrap_err(), Error::BadSignature);
    let mut early = stmt(Role::Release, 1, &[&new], &[], false);
    early.issued_at = now() + TimeDelta::days(2);
    assert_eq!(rotated(&new, &m, &[rotation_line(&[&old], &early)], &ks, &empty).unwrap_err(), Error::BadSignature);
    // Overlong validity, an empty statement, an unknown schema: refused.
    let mut long = stmt(Role::Release, 1, &[&new], &[], false);
    long.expires_at = long.issued_at + TimeDelta::days(401);
    assert!(matches!(rotated(&new, &m, &[rotation_line(&[&old], &long)], &ks, &empty), Err(Error::BadRotation(_))));
    assert!(matches!(
        rotated(&old, &m, &[rotation_line(&[&old], &stmt(Role::Release, 1, &[], &[], false))], &ks, &empty),
        Err(Error::BadRotation(_))
    ));
    let mut v2 = stmt(Role::Release, 1, &[&new], &[], false);
    v2.schema = 2;
    assert!(matches!(rotated(&new, &m, &[rotation_line(&[&old], &v2)], &ks, &empty), Err(Error::BadRotation(_))));
    // Chains work in order: old -> new -> newer; sequences must grow.
    let newer = key();
    let r1 = rotation_line(&[&old], &stmt(Role::Release, 1, &[&new], &[], false));
    let r2 = rotation_line(&[&new], &stmt(Role::Release, 2, &[&newer], &[], false));
    let a = rotated(&newer, &m, &[r1.clone(), r2.clone()], &ks, &empty).unwrap();
    assert_eq!((a.store.keys[&Role::Release].learned.len(), a.store.keys[&Role::Release].sequence), (2, 2));
    assert!(rotated(&newer, &m, &[r2, r1.clone()], &ks, &empty).is_err(), "out of order, the signer is not trusted yet");
    let replayed = rotation_line(&[&old], &stmt(Role::Release, 1, &[&stranger], &[], false));
    assert_eq!(
        rotated(&stranger, &m, &[replayed], &ks, &a.store).unwrap_err(),
        Error::BadSignature,
        "a sequence already passed is skipped"
    );
}

#[test]
fn timestamp_keys_rotate_in_the_timestamp_file() {
    let (k, t, t2, recovery) = (key(), key(), key(), key());
    let ks = Keys { targets: vec![k.public()], timestamp: vec![t.public()], recovery: vec![recovery.public()] };
    let m = release("1.1.0", 1);
    let (bytes, sig) = signed(&k, &m);
    let ts = Timestamp::new(Kind::Release, "stable", 1, (now(), now() + TimeDelta::days(7)), &bytes, 1).to_bytes();
    // The CI key was leaked: recovery retires it and brings in t2.
    let r = rotation_line(&[&recovery], &stmt(Role::Timestamp, 1, &[&t2], &[&t], false));
    let ts_sig = timestamp_signature_file(&[&t2], Kind::Release, &ts, &[r]);
    let files = Signed { manifest: &bytes, signature: &sig, timestamp: &ts, timestamp_signature: &ts_sig };
    let a = verify(files, &ks, &TrustStore::default(), expect(Kind::Release)).unwrap();
    assert_eq!(a.timestamp_key_id, t2.public().id());
    assert!(a.store.keys[&Role::Timestamp].retired.contains(&t.public().id()));
    // A timestamp statement in the manifest file is refused.
    let r = rotation_line(&[&t], &stmt(Role::Timestamp, 1, &[&t2], &[], false));
    let sig2 = signature_file(&[&k], Kind::Release, &bytes, &[r]);
    let files = Signed { manifest: &bytes, signature: &sig2, timestamp: &ts, timestamp_signature: &ts_sig };
    assert!(matches!(verify(files, &ks, &TrustStore::default(), expect(Kind::Release)), Err(Error::BadRotation(_))));
}

#[test]
fn artifacts_are_validated_and_checked() {
    let k = key();
    let pk = [k.public()];
    for bad in ["../x.msi", "/abs.msi", "a\\b.msi", "C:/x.msi", "a//b", "./a", "a/../b", ""] {
        let mut m = release("1.1.0", 1);
        m.artifacts[0].path = bad.into();
        assert!(matches!(check(&k, &pk, &TrustStore::default(), &m), Err(Error::BadArtifact(_))), "{bad:?}");
    }
    let mut m = release("1.1.0", 1);
    m.artifacts[0].sha256 = m.artifacts[0].sha256.to_uppercase();
    assert!(matches!(check(&k, &pk, &TrustStore::default(), &m), Err(Error::BadArtifact(_))));
    let mut m = release("1.1.0", 1);
    m.artifacts[0].size = 0;
    assert!(matches!(check(&k, &pk, &TrustStore::default(), &m), Err(Error::BadArtifact(_))));
    let mut m = release("1.1.0", 1);
    m.artifacts.push(m.artifacts[0].clone());
    assert!(matches!(check(&k, &pk, &TrustStore::default(), &m), Err(Error::BadArtifact(_))));

    let a = artifact("x.bin", b"hello");
    assert!(verify_bytes(&a, b"hello").is_ok());
    assert_eq!(verify_bytes(&a, b"hell").unwrap_err(), Error::SizeMismatch { expected: 5, got: 4 });
    assert!(matches!(verify_bytes(&a, b"jello"), Err(Error::HashMismatch { .. })));
    let dir = std::env::temp_dir().join(format!("kq-update-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("x.bin");
    std::fs::write(&p, b"hello").unwrap();
    assert!(verify_file(&a, &p).is_ok());
    std::fs::write(&p, b"jello").unwrap();
    assert!(matches!(verify_file(&a, &p), Err(Error::HashMismatch { .. })));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn oversized_inputs_are_refused_before_parsing() {
    let k = key();
    let pk = targets(&[k.public()]);
    let big = vec![b' '; MAX_MANIFEST + 1];
    assert_eq!(
        verify_targets(&big, "KQM1.AA", &pk, &TrustStore::default(), expect(Kind::Release)).unwrap_err(),
        Error::TooLarge("manifest")
    );
    let sig = "#".repeat(MAX_SIGNATURE + 1);
    assert_eq!(
        verify_targets(b"{}", &sig, &pk, &TrustStore::default(), expect(Kind::Release)).unwrap_err(),
        Error::TooLarge("signature file")
    );
    let ts = vec![b' '; MAX_TIMESTAMP + 1];
    let files = Signed { manifest: b"{}", signature: "KQM1.AA", timestamp: &ts, timestamp_signature: "KQT1.AA" };
    assert_eq!(verify(files, &pk, &TrustStore::default(), expect(Kind::Release)).unwrap_err(), Error::TooLarge("timestamp"));
}

#[test]
fn content_holds() {
    let running = Version::parse("1.0.0").unwrap();
    let mut m = release("2026.11.4", 1);
    m.kind = Kind::Content;
    m.min_version = None;
    assert_eq!(content_hold(&m, &running, Some("id")).unwrap(), None);
    m.min_version = Some("1.1.0".into());
    assert!(content_hold(&m, &running, Some("id")).unwrap().unwrap().contains("1.1.0"));
    m.min_version = None;
    m.rollout.halt = true;
    assert!(content_hold(&m, &running, Some("id")).unwrap().is_some());
    m.rollout = Rollout { percent: 0, halt: false };
    assert!(content_hold(&m, &running, Some("id")).unwrap().is_some());
}

#[test]
fn offline_bundles_round_trip_and_check_every_file() {
    let (k, t) = (key(), key());
    let rules = b"rule a { condition: false }".to_vec();
    let kev = b"{\"vulnerabilities\":[]}".to_vec();
    let mut m = release("2026.11.4", 3);
    m.kind = Kind::Content;
    m.min_version = None;
    m.artifacts = vec![artifact("rules/forge.yar", &rules), artifact("feeds/cisa_kev.json", &kev)];
    let ch = Channel::new(&k, &t, &m, 9);
    let mut out = Cursor::new(Vec::new());
    bundle::write(&mut out, ch.signed(), &[("rules/forge.yar", &rules), ("feeds/cisa_kev.json", &kev), ("extra.txt", b"ignored")]).unwrap();

    let mut b = bundle::Bundle::new(Cursor::new(out.get_ref().clone())).unwrap();
    let offline = Expect { freshness: Freshness::Offline, ..expect(Kind::Content) };
    let a = verify(b.signed(), &keys(&k, &t), &TrustStore::default(), offline).unwrap();
    for art in &a.manifest.artifacts {
        assert!(b.has(art));
        assert!(!b.read(art).unwrap().is_empty());
    }
    let dir = std::env::temp_dir().join(format!("kq-bundle-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    b.extract(&a.manifest.artifacts[0], &dir.join("forge.yar")).unwrap();
    assert_eq!(std::fs::read(dir.join("forge.yar")).unwrap(), rules);

    // A bundle whose file was swapped (manifest intact) is caught per file.
    let mut out2 = Cursor::new(Vec::new());
    bundle::write(&mut out2, ch.signed(), &[("rules/forge.yar", b"rule evil { condition: true }"), ("feeds/cisa_kev.json", &kev)]).unwrap();
    let mut b2 = bundle::Bundle::new(Cursor::new(out2.into_inner())).unwrap();
    assert!(b2.read(&a.manifest.artifacts[0]).is_err());
    assert!(b2.extract(&a.manifest.artifacts[0], &dir.join("evil.yar")).is_err());
    assert!(b2.read(&a.manifest.artifacts[1]).is_ok());
    let _ = std::fs::remove_dir_all(dir);

    // Missing the timestamp: not a bundle.
    let mut out3 = Cursor::new(Vec::new());
    {
        let mut z = zip::ZipWriter::new(&mut out3);
        for (name, bytes) in [(bundle::MANIFEST, &ch.manifest[..]), (bundle::SIGNATURE, ch.signature.as_bytes())] {
            z.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
            std::io::Write::write_all(&mut z, bytes).unwrap();
        }
        z.finish().unwrap();
    }
    assert!(bundle::Bundle::new(Cursor::new(out3.into_inner())).is_err());
}

#[test]
fn trust_store_round_trips_as_json() {
    let (k, t) = (key(), key());
    let a = verify(Channel::new(&k, &t, &release("1.1.0", 4), 5).signed(), &keys(&k, &t), &TrustStore::default(), expect(Kind::Release))
        .unwrap();
    let text = serde_json::to_string(&a.store).unwrap();
    let back: TrustStore = serde_json::from_str(&text).unwrap();
    assert_eq!(back, a.store);
    assert!(text.contains("release/stable") && text.contains("timestamp_sequence"));
}

#[test]
fn the_two_ledgers_merge_to_the_stricter_state() {
    let (k, t) = (key(), key());
    let ks = keys(&k, &t);
    let old =
        verify(Channel::new(&k, &t, &release("1.1.0", 4), 5).signed(), &ks, &TrustStore::default(), expect(Kind::Release)).unwrap().store;
    let mut new = verify(Channel::new(&k, &t, &release("1.2.0", 9), 12).signed(), &ks, &old, expect(Kind::Release)).unwrap().store;
    new.keys.entry(Role::Release).or_default().retired.insert("deadbeef".into());
    let mut other = old.clone();
    other.keys.entry(Role::Content).or_default().learned.push("learned-elsewhere".into());
    other.keys.entry(Role::Content).or_default().sequence = 3;

    // Reinstalled: the data folder copy is old (or gone), the system ledger is not.
    for merged in [TrustStore::merged(Some(other.clone()), Some(new.clone())), TrustStore::merged(Some(new.clone()), Some(other.clone()))] {
        let ch = merged.channel(Kind::Release, "stable").unwrap();
        assert_eq!((ch.sequence, ch.timestamp_sequence, ch.highest_version.as_deref()), (9, 12, Some("1.2.0")));
        assert_eq!(ch.manifest_sha256, new.channel(Kind::Release, "stable").unwrap().manifest_sha256);
        assert!(merged.keys[&Role::Release].retired.contains("deadbeef"));
        assert_eq!(merged.keys[&Role::Content].learned, vec!["learned-elsewhere".to_string()]);
        assert_eq!(merged.keys[&Role::Content].sequence, 3);
        // And the old manifest is refused again.
        assert!(matches!(
            verify(Channel::new(&k, &t, &release("1.1.0", 4), 13).signed(), &ks, &merged, expect(Kind::Release)),
            Err(Error::Rollback { .. })
        ));
    }
    assert_eq!(TrustStore::merged(None, Some(new.clone())), new);
    assert_eq!(TrustStore::merged(None, None), TrustStore::default());
}

/// A content manifest whose rules carry an `encoded` copy, and that copy's bytes.
fn encoded_content(plain: &[u8], encoded: &[u8]) -> Manifest {
    let mut m = release("2026.11.19", 3);
    m.kind = Kind::Content;
    m.min_version = None;
    let mut rules = artifact("rules/forge.yar", plain);
    rules.role = Some("rules".into());
    rules.encoded = Some(Encoded {
        encoding: ENCODING_KQRULES1.into(),
        path: "rules/forge.kqr".into(),
        size: encoded.len() as u64,
        sha256: sha256_hex(encoded),
    });
    m.artifacts = vec![rules];
    m
}

/// Bundles carry only the encoded copy; the bundle hands it back checked
/// against the signed `encoded` hash, still encoded. A bundle without it
/// (built before 1.0.3) still gives the plain file.
#[test]
fn bundles_carry_the_encoded_copy_checked_but_not_decoded() {
    let (k, t) = (key(), key());
    let (plain, encoded) = (b"rule a { strings: $a = \"kq-marker-0042x\" condition: $a }".to_vec(), b"KQRULES1 not really".to_vec());
    let m = encoded_content(&plain, &encoded);
    let ch = Channel::new(&k, &t, &m, 9);
    let offline = Expect { freshness: Freshness::Offline, ..expect(Kind::Content) };

    let mut out = Cursor::new(Vec::new());
    bundle::write(&mut out, ch.signed(), &[("rules/forge.kqr", &encoded)]).unwrap();
    let mut b = bundle::Bundle::new(Cursor::new(out.into_inner())).unwrap();
    let a = verify(b.signed(), &keys(&k, &t), &TrustStore::default(), offline).unwrap();
    let rules = &a.manifest.artifacts[0];
    assert!(b.has(rules));
    assert_eq!(b.read_entry(rules).unwrap(), bundle::Entry::Encoded(encoded.clone()));

    // A swapped encoded file is refused before anyone decodes it.
    let mut out = Cursor::new(Vec::new());
    bundle::write(&mut out, ch.signed(), &[("rules/forge.kqr", b"KQRULES1 swapped!!!")]).unwrap();
    let mut b = bundle::Bundle::new(Cursor::new(out.into_inner())).unwrap();
    assert!(b.read_entry(rules).is_err());

    // Only the plain file (a legacy bundle, or one built before 1.0.3).
    let mut out = Cursor::new(Vec::new());
    bundle::write(&mut out, ch.signed(), &[("rules/forge.yar", &plain)]).unwrap();
    let mut b = bundle::Bundle::new(Cursor::new(out.into_inner())).unwrap();
    assert_eq!(b.read_entry(rules).unwrap(), bundle::Entry::Plain(plain.clone()));

    // An encoding this version does not know is ignored: the plain path is used.
    let mut m2 = m.clone();
    m2.artifacts[0].encoded.as_mut().unwrap().encoding = "kqrules9".into();
    assert!(m2.artifacts[0].encoded_known().is_none());
    let ch2 = Channel::new(&k, &t, &m2, 10);
    let mut out = Cursor::new(Vec::new());
    bundle::write(&mut out, ch2.signed(), &[("rules/forge.kqr", &encoded)]).unwrap();
    let mut b = bundle::Bundle::new(Cursor::new(out.into_inner())).unwrap();
    assert!(!b.has(&m2.artifacts[0]));
    assert!(b.read_entry(&m2.artifacts[0]).is_err());
}

/// The `encoded` entry names a file: the same path rules as an artifact.
#[test]
fn encoded_entries_are_validated_like_artifacts() {
    let (k, t) = (key(), key());
    let ks = keys(&k, &t);
    let base = encoded_content(b"rule a { condition: false }", b"KQRULES1 x");
    assert!(verify(Channel::new(&k, &t, &base, 9).signed(), &ks, &TrustStore::default(), expect(Kind::Content)).is_ok());
    let bad: [fn(&mut Encoded); 5] = [
        |e| e.path = "../forge.kqr".into(),
        |e| e.path = "rules/forge.yar".into(), // the plain path again
        |e| e.sha256 = "ABC".into(),
        |e| e.size = 0,
        |e| e.encoding = "future".into(), // unknown, but its path is still checked
    ];
    for (i, f) in bad.into_iter().enumerate() {
        let mut m = base.clone();
        let e = m.artifacts[0].encoded.as_mut().unwrap();
        f(e);
        if i == 4 {
            e.path = "/abs".into();
        }
        let r = verify(Channel::new(&k, &t, &m, 9).signed(), &ks, &TrustStore::default(), expect(Kind::Content));
        assert!(matches!(r, Err(Error::BadArtifact(_))), "case {i}: {r:?}");
    }
}

/// What agents up to 1.0.2 parse: their `Artifact` had no `encoded` field
/// and no `deny_unknown_fields`, so a new manifest gives them the same plain
/// path, size and hash as before, and nothing else changes.
#[test]
fn agents_up_to_1_0_2_see_the_plain_rules_artifact() {
    #[derive(serde::Deserialize)]
    struct OldArtifact {
        path: String,
        size: u64,
        sha256: String,
        role: Option<String>,
    }
    #[derive(serde::Deserialize)]
    struct OldManifest {
        schema: u32,
        artifacts: Vec<OldArtifact>,
    }
    let plain = b"rule a { condition: false }";
    let m = encoded_content(plain, b"KQRULES1 x");
    let bytes = m.to_bytes();
    assert!(String::from_utf8_lossy(&bytes).contains("\"encoded\""));
    let old: OldManifest = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(old.schema, 2, "no schema bump: old agents refuse unknown schemas");
    let a = &old.artifacts[0];
    assert_eq!(
        (a.path.as_str(), a.size, a.sha256.as_str(), a.role.as_deref()),
        ("rules/forge.yar", plain.len() as u64, sha256_hex(plain).as_str(), Some("rules"))
    );
    // And a manifest without the field still parses here (content published before).
    let mut legacy = m.clone();
    legacy.artifacts[0].encoded = None;
    let back: Manifest = serde_json::from_slice(&legacy.to_bytes()).unwrap();
    assert!(back.artifacts[0].encoded.is_none());
}
