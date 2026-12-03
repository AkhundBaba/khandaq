//! Signed update manifests: the format both update channels share, and every
//! check an agent makes before it trusts one. No network and no installing
//! here: the caller fetches bytes and acts on the result. The formats are
//! specified in `packaging/UPDATES.md`.
//!
//! Two channels, two kinds of manifest, four key roles ([`Role`]):
//!
//! - **release** manifests: a new Al-Khandaq version (MSI, Inno EXE, .deb,
//!   .rpm, .pkg), signed by the offline release-update key.
//! - **content** manifests: the daily bundle (YARA rules, IOC lists,
//!   KEV/EPSS/OSV snapshots), signed by the content key.
//! - **timestamp**: a small file ([`Timestamp`]) that an online key signs
//!   every day, valid for about a week, naming the current manifest of one
//!   kind and channel. Clients need both, so the offline key signs only
//!   when something changes, and a mirror cannot freeze an agent on an old
//!   manifest for longer than the timestamp lives.
//! - **recovery**: signs key-rotation statements only ([`sig`]).
//!
//! A manifest ([`Manifest`]) names everything that matters: kind, channel,
//! version, a strictly increasing sequence number, issue and expiry times,
//! the minimum agent version, a staged-rollout percentage with a halt flag,
//! the security flag, and each artifact's path, size and SHA-256. The
//! signature covers the manifest's exact bytes, so none of that can be
//! changed or replayed apart (CVE-2026-95625 was an updater that signed
//! only the binary and let the version be swapped). [`verify`] refuses:
//!
//! - a signature by any key not trusted for that role ([`sig`], [`keys`]);
//! - a timestamp that is expired, too long-lived, older than one already
//!   seen, or that names another manifest;
//! - another kind or channel, an unknown schema;
//! - an expired manifest, one issued in the future, one valid for too long;
//! - a sequence number below the highest seen, or the same number reused
//!   for different bytes (rollback and freeze attacks);
//! - a release version below the highest one seen.
//!
//! [`decide_release`] adds: never below the running version (no downgrade),
//! the minimum version, the halt flag and the cohort ([`cohort`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Read;
use std::path::Path;

use khandaq_time::{TimeDelta, UtcTimestamp};
use serde::{Deserialize, Serialize};

pub mod bundle;
pub mod keys;
pub mod sig;

pub use khandaq_licence::{PublicKey, SigningKey};
pub use semver::Version;

/// Manifest schema this agent understands (2: with the timestamp role).
pub const SCHEMA: u32 = 2;
/// Timestamp schema this agent understands.
pub const TIMESTAMP_SCHEMA: u32 = 1;
/// Largest manifest, timestamp and signature file accepted.
pub const MAX_MANIFEST: usize = 256 * 1024;
pub const MAX_TIMESTAMP: usize = 16 * 1024;
pub const MAX_SIGNATURE: usize = 16 * 1024;
/// Largest single artifact (an MSI is ~20 MB, a rule pack a few MB).
pub const MAX_ARTIFACT: u64 = 1024 * 1024 * 1024;
/// At most this many artifacts per manifest.
pub const MAX_ARTIFACTS: usize = 64;
/// Longest a manifest may be valid. Freshness comes from the timestamp, so
/// the offline key does not have to re-sign often.
pub const MAX_VALIDITY: TimeDelta = TimeDelta::days(365);
/// Longest a timestamp may be valid: bounds how long a mirror can freeze an
/// agent on an old, validly signed manifest. CI signs for 7 days, daily.
pub const MAX_TIMESTAMP_VALIDITY: TimeDelta = TimeDelta::days(8);
/// Clock skew tolerated for `issued_at`.
pub const CLOCK_SKEW: TimeDelta = TimeDelta::hours(24);

/// Which channel a manifest belongs to. Also part of the signed message, so
/// a content signature can never pass for a release one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Release,
    Content,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Release => "release",
            Kind::Content => "content",
        }
    }

    /// The key role that signs this kind's manifests.
    pub fn role(self) -> Role {
        match self {
            Kind::Release => Role::Release,
            Kind::Content => Role::Content,
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A key role whose keys rotation statements can change. Recovery keys are
/// pinned only and are not a role here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Release,
    Content,
    Timestamp,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Release => "release",
            Role::Content => "content",
            Role::Timestamp => "timestamp",
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The public keys an agent trusts for one kind: the manifest signers, the
/// timestamp signers and the recovery keys (rotation statements only).
#[derive(Debug, Clone, Default)]
pub struct Keys {
    pub targets: Vec<PublicKey>,
    pub timestamp: Vec<PublicKey>,
    pub recovery: Vec<PublicKey>,
}

impl Keys {
    /// The keys compiled into this build for `kind`.
    pub fn pinned(kind: Kind) -> Self {
        Self { targets: keys::pinned(kind.role()), timestamp: keys::pinned(Role::Timestamp), recovery: keys::recovery() }
    }

    /// Self-update or the content channel can work at all.
    pub fn usable(&self) -> bool {
        !self.targets.is_empty() && !self.timestamp.is_empty()
    }
}

/// Staged rollout: only `percent` of installations (by [`cohort`]) take this
/// manifest; `halt` stops it everywhere (the kill switch).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rollout {
    #[serde(default = "full")]
    pub percent: u8,
    #[serde(default)]
    pub halt: bool,
}

fn full() -> u8 {
    100
}

impl Default for Rollout {
    fn default() -> Self {
        Self { percent: 100, halt: false }
    }
}

/// One file a manifest points at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    /// Relative to the channel URL (or the bundle root): `1.1.0/AlKhandaq-1.1.0-x64.msi`.
    pub path: String,
    pub size: u64,
    /// Lower-case hex.
    pub sha256: String,
    /// Releases: `windows-x86_64`, `linux-x86_64`, `linux-aarch64`, `macos-universal`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// Releases: `msi`, `exe`, `deb`, `rpm`, `pkg` (Mac desktop), `pkg-agent` (Mac agent-only),
    /// `deb-desktop` (the Linux app, installed with `deb` where it is installed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    /// Releases: the version this package installs when it is not the
    /// manifest's (the previous release, kept for rollback).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Windows packages: the Authenticode signer's subject CN the agent requires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticode_subject: Option<String>,
    /// Content: what the file is (`rules`, `attribution`, `ioc`, `kev`, `epss`, `osv`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Content: the licence the file's data is under (SPDX), and where it came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Content: the same file stored encoded, for offline bundles, mirrors
    /// and signing machines (antivirus products quarantine plain rule
    /// text). Agents up to 1.0.2 ignore it and read `path`; later ones
    /// prefer it. `packaging/UPDATES.md`, "Encoded rules on disk".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoded: Option<Encoded>,
}

/// The encoding [`Encoded::encoding`] names that agents decode
/// (`khandaq_av::updater::decode_rules`).
pub const ENCODING_KQRULES1: &str = "kqrules1";

/// An artifact's encoded copy: decoded, it is the artifact's own bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Encoded {
    /// [`ENCODING_KQRULES1`]; an unknown one is ignored (the plain path is used).
    pub encoding: String,
    pub path: String,
    pub size: u64,
    /// Lower-case hex, of the encoded bytes.
    pub sha256: String,
}

impl Encoded {
    /// Whether this agent can decode it.
    pub fn known(&self) -> bool {
        self.encoding == ENCODING_KQRULES1
    }

    /// The encoded file as an artifact entry, to check it with
    /// [`verify_bytes`] / [`verify_file`] before it is decoded.
    pub fn as_artifact(&self) -> Artifact {
        Artifact {
            path: self.path.clone(),
            size: self.size,
            sha256: self.sha256.clone(),
            platform: None,
            package: None,
            version: None,
            authenticode_subject: None,
            role: None,
            license: None,
            source: None,
            encoded: None,
        }
    }
}

impl Artifact {
    /// The encoded copy, when it is one this agent can decode.
    pub fn encoded_known(&self) -> Option<Artifact> {
        self.encoded.as_ref().filter(|e| e.known()).map(Encoded::as_artifact)
    }
}

/// The signed document. Unknown fields are ignored (newer publishers may add
/// optional ones); anything that changes meaning bumps `schema`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub schema: u32,
    pub kind: Kind,
    pub channel: String,
    /// Strictly increasing per kind and channel; re-signing without a new
    /// release (to move `expires_at`) still takes a new number.
    pub sequence: u64,
    pub issued_at: UtcTimestamp,
    pub expires_at: UtcTimestamp,
    /// Releases: semver of the agent. Content: a label such as `2026.11.04.1`.
    pub version: String,
    /// The oldest running agent that may take this manifest directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
    /// Releases: this version fixes a security problem (home installations
    /// install it automatically in the maintenance window).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub security: bool,
    #[serde(default)]
    pub rollout: Rollout,
    /// Short release notes shown in the update card.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes_url: Option<String>,
    pub artifacts: Vec<Artifact>,
}

impl Manifest {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = serde_json::to_vec_pretty(self).expect("a manifest serializes");
        v.push(b'\n');
        v
    }
}

/// The manifest a timestamp vouches for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestRef {
    pub sequence: u64,
    pub size: u64,
    /// Lower-case hex SHA-256 of the exact `manifest.json` bytes.
    pub sha256: String,
}

impl ManifestRef {
    pub fn of(manifest: &[u8], sequence: u64) -> Self {
        Self { sequence, size: manifest.len() as u64, sha256: sha256_hex(manifest) }
    }
}

/// `timestamp.json`: the online key's daily "this manifest is current".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timestamp {
    pub schema: u32,
    /// Always `"timestamp"`.
    pub role: Role,
    /// The kind of manifest it names.
    #[serde(rename = "for")]
    pub for_kind: Kind,
    pub channel: String,
    /// Strictly increasing per kind and channel.
    pub sequence: u64,
    pub issued_at: UtcTimestamp,
    pub expires_at: UtcTimestamp,
    pub manifest: ManifestRef,
}

impl Timestamp {
    /// A timestamp for `manifest` (its exact bytes and sequence).
    pub fn new(
        kind: Kind,
        channel: &str,
        sequence: u64,
        (issued_at, expires_at): (UtcTimestamp, UtcTimestamp),
        manifest: &[u8],
        manifest_sequence: u64,
    ) -> Self {
        Self {
            schema: TIMESTAMP_SCHEMA,
            role: Role::Timestamp,
            for_kind: kind,
            channel: channel.into(),
            sequence,
            issued_at,
            expires_at,
            manifest: ManifestRef::of(manifest, manifest_sequence),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = serde_json::to_vec_pretty(self).expect("a timestamp serializes");
        v.push(b'\n');
        v
    }
}

/// The four files of one channel, as fetched.
#[derive(Debug, Clone, Copy)]
pub struct Signed<'a> {
    pub manifest: &'a [u8],
    pub signature: &'a str,
    pub timestamp: &'a [u8],
    pub timestamp_signature: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    TooLarge(&'static str),
    /// The signature file is not in the expected form.
    SignatureFormat(String),
    /// No trusted key signed it.
    BadSignature,
    /// A key-rotation statement did not verify or names another kind.
    BadRotation(String),
    Manifest(String),
    UnknownSchema(u32),
    WrongKind {
        expected: Kind,
        got: Kind,
    },
    WrongChannel {
        expected: String,
        got: String,
    },
    Expired(UtcTimestamp),
    NotYetValid(UtcTimestamp),
    ValidTooLong,
    Rollback {
        seen: u64,
        got: u64,
    },
    SequenceReused(u64),
    Downgrade {
        from: String,
        to: String,
    },
    BadArtifact(String),
    NoArtifact,
    SizeMismatch {
        expected: u64,
        got: u64,
    },
    HashMismatch {
        expected: String,
        got: String,
    },
    /// The timestamp is malformed, expired or replayed.
    Timestamp(String),
    /// The timestamp names another manifest than the one fetched.
    TimestampMismatch,
    Io(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::TooLarge(what) => write!(f, "{what} is too large"),
            Error::SignatureFormat(e) => write!(f, "signature file: {e}"),
            Error::BadSignature => f.write_str("no trusted key signed this manifest"),
            Error::BadRotation(e) => write!(f, "key rotation refused: {e}"),
            Error::Manifest(e) => write!(f, "manifest: {e}"),
            Error::UnknownSchema(s) => write!(f, "manifest schema {s} is newer than this agent understands"),
            Error::WrongKind { expected, got } => write!(f, "expected a {expected} manifest, got {got}"),
            Error::WrongChannel { expected, got } => write!(f, "manifest is for channel {got:?}, not {expected:?}"),
            Error::Expired(at) => write!(f, "manifest expired at {}", at.to_rfc3339()),
            Error::NotYetValid(at) => write!(f, "manifest is issued in the future ({})", at.to_rfc3339()),
            Error::ValidTooLong => write!(f, "manifest is valid for more than {} days", MAX_VALIDITY.num_days()),
            Error::Rollback { seen, got } => write!(f, "manifest sequence {got} is older than {seen}, already seen (rollback refused)"),
            Error::SequenceReused(n) => write!(f, "manifest sequence {n} was seen before with different contents"),
            Error::Downgrade { from, to } => write!(f, "refusing to go from {from} down to {to}"),
            Error::BadArtifact(e) => write!(f, "artifact: {e}"),
            Error::NoArtifact => f.write_str("the manifest has no package for this platform"),
            Error::SizeMismatch { expected, got } => write!(f, "size mismatch: expected {expected} bytes, got {got}"),
            Error::HashMismatch { expected, got } => write!(f, "SHA-256 mismatch: expected {expected}, got {got}"),
            Error::Timestamp(e) => write!(f, "timestamp: {e}"),
            Error::TimestampMismatch => f.write_str("the timestamp names another manifest (a mirror may be serving an old or mixed copy)"),
            Error::Io(e) => f.write_str(e),
        }
    }
}

impl std::error::Error for Error {}

/// What an agent remembers per kind and channel, persisted between checks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelState {
    /// Highest manifest sequence accepted.
    pub sequence: u64,
    /// SHA-256 of the manifest accepted at that sequence.
    pub manifest_sha256: String,
    /// Releases: highest version ever accepted (never goes down).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highest_version: Option<String>,
    /// When a manifest (with its timestamp) last verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_at: Option<UtcTimestamp>,
    /// Highest timestamp sequence accepted, and that timestamp's SHA-256.
    #[serde(default)]
    pub timestamp_sequence: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub timestamp_sha256: String,
}

impl ChannelState {
    /// The newer of two copies (the data folder one and the system ledger one).
    fn merge(&mut self, other: &ChannelState) {
        let newer_time = other.accepted_at > self.accepted_at;
        if other.sequence > self.sequence || (other.sequence == self.sequence && newer_time && !other.manifest_sha256.is_empty()) {
            self.sequence = other.sequence;
            self.manifest_sha256 = other.manifest_sha256.clone();
        }
        if other.timestamp_sequence > self.timestamp_sequence
            || (other.timestamp_sequence == self.timestamp_sequence && newer_time && !other.timestamp_sha256.is_empty())
        {
            self.timestamp_sequence = other.timestamp_sequence;
            self.timestamp_sha256 = other.timestamp_sha256.clone();
        }
        let version = |v: &Option<String>| v.as_deref().and_then(|v| Version::parse(v).ok());
        if version(&other.highest_version) > version(&self.highest_version) {
            self.highest_version = other.highest_version.clone();
        }
        self.accepted_at = self.accepted_at.max(other.accepted_at);
    }
}

/// Keys learned through rotation statements, per role.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyState {
    /// Standard base64 public keys introduced by a rotation.
    #[serde(default)]
    pub learned: Vec<String>,
    /// Key ids no longer trusted.
    #[serde(default)]
    pub retired: BTreeSet<String>,
    /// The last rotation statement applied for this role.
    #[serde(default)]
    pub sequence: u64,
}

/// Everything [`verify`] needs to remember, as one JSON file. Agents keep
/// two copies (data folder and a system ledger) and [`TrustStore::merge`]
/// them, so a reinstall cannot reset it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustStore {
    #[serde(default)]
    pub keys: BTreeMap<Role, KeyState>,
    /// Keyed `"<kind>/<channel>"`.
    #[serde(default)]
    pub channels: BTreeMap<String, ChannelState>,
}

impl TrustStore {
    pub fn channel(&self, kind: Kind, channel: &str) -> Option<&ChannelState> {
        self.channels.get(&channel_key(kind, channel))
    }

    /// Lays `other` over this store, keeping the stricter of both: higher
    /// sequences and versions, every learned and every retired key.
    pub fn merge(&mut self, other: &TrustStore) {
        for (role, k) in &other.keys {
            let mine = self.keys.entry(*role).or_default();
            for l in &k.learned {
                if !mine.learned.contains(l) {
                    mine.learned.push(l.clone());
                }
            }
            mine.retired.extend(k.retired.iter().cloned());
            mine.sequence = mine.sequence.max(k.sequence);
        }
        for (name, c) in &other.channels {
            self.channels.entry(name.clone()).or_default().merge(c);
        }
    }

    /// Both copies merged; either may be missing.
    pub fn merged(a: Option<TrustStore>, b: Option<TrustStore>) -> TrustStore {
        let mut out = a.unwrap_or_default();
        if let Some(b) = b {
            out.merge(&b);
        }
        out
    }
}

fn channel_key(kind: Kind, channel: &str) -> String {
    format!("{kind}/{channel}")
}

/// How strictly the timestamp expiry is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Freshness {
    /// Online checks: the timestamp must be current.
    #[default]
    Required,
    /// Offline bundles an administrator imports: the timestamp signature
    /// and its link to the manifest are checked, its expiry is not.
    Offline,
}

/// What the caller expects to verify.
#[derive(Debug, Clone, Copy)]
pub struct Expect<'a> {
    pub kind: Kind,
    pub channel: &'a str,
    pub now: UtcTimestamp,
    pub freshness: Freshness,
}

impl<'a> Expect<'a> {
    pub fn online(kind: Kind, channel: &'a str, now: UtcTimestamp) -> Self {
        Self { kind, channel, now, freshness: Freshness::Required }
    }
}

/// A manifest that passed [`verify`].
#[derive(Debug, Clone)]
pub struct Accepted {
    pub manifest: Manifest,
    /// The key that signed the manifest, and the timestamp (empty for
    /// [`verify_targets`]).
    pub key_id: String,
    pub timestamp_key_id: String,
    pub manifest_sha256: String,
    /// When the timestamp expires (`None` for [`verify_targets`]).
    pub fresh_until: Option<UtcTimestamp>,
    /// The trust store with this manifest recorded (and any rotated keys
    /// learned). Persist it: until it is saved, a replay is not detected.
    pub store: TrustStore,
}

fn size_limits(manifest: &[u8], signature: &str) -> Result<(), Error> {
    if manifest.len() > MAX_MANIFEST {
        return Err(Error::TooLarge("manifest"));
    }
    if signature.len() > MAX_SIGNATURE {
        return Err(Error::TooLarge("signature file"));
    }
    Ok(())
}

/// Checks a manifest and its timestamp against what this agent trusts and
/// has seen: the timestamp first (signature, expiry, sequence), then the
/// manifest (signature, content), then that the timestamp names exactly
/// this manifest. See the module docs for the list.
pub fn verify(files: Signed<'_>, keys: &Keys, store: &TrustStore, expect: Expect<'_>) -> Result<Accepted, Error> {
    size_limits(files.manifest, files.signature)?;
    if files.timestamp.len() > MAX_TIMESTAMP {
        return Err(Error::TooLarge("timestamp"));
    }
    if files.timestamp_signature.len() > MAX_SIGNATURE {
        return Err(Error::TooLarge("timestamp signature file"));
    }
    let mut store = store.clone();

    // Timestamp.
    let envelope = sig::Envelope::parse(files.timestamp_signature, sig::TIMESTAMP_PREFIX)?;
    let mut ring = sig::KeyRing::new(Role::Timestamp, &keys.timestamp, &keys.recovery, store.keys.get(&Role::Timestamp));
    ring.apply_rotations(&envelope.rotations, expect.now)?;
    let ts_key = ring
        .signer(&sig::timestamp_message(expect.kind, files.timestamp), &envelope.signatures)
        .ok_or_else(|| Error::Timestamp("no trusted timestamp key signed it".into()))?;
    let ts: Timestamp = serde_json::from_slice(files.timestamp).map_err(|e| Error::Timestamp(e.to_string()))?;
    if ts.schema != TIMESTAMP_SCHEMA || ts.role != Role::Timestamp {
        return Err(Error::Timestamp(format!("unknown schema {} or role {}", ts.schema, ts.role)));
    }
    if ts.for_kind != expect.kind {
        return Err(Error::Timestamp(format!("it is for {} manifests", ts.for_kind)));
    }
    if ts.channel != expect.channel {
        return Err(Error::Timestamp(format!("it is for channel {:?}", ts.channel)));
    }
    if ts.issued_at > expect.now + CLOCK_SKEW {
        return Err(Error::Timestamp(format!("issued in the future ({})", ts.issued_at.to_rfc3339())));
    }
    if ts.expires_at - ts.issued_at > MAX_TIMESTAMP_VALIDITY || ts.expires_at <= ts.issued_at {
        return Err(Error::Timestamp(format!("valid for more than {} days", MAX_TIMESTAMP_VALIDITY.num_days())));
    }
    if expect.freshness == Freshness::Required && expect.now >= ts.expires_at {
        return Err(Error::Timestamp(format!(
            "expired at {} (the update server has not refreshed it; a mirror may be serving an old copy)",
            ts.expires_at.to_rfc3339()
        )));
    }
    let ts_sha = sha256_hex(files.timestamp);
    let prev = store.channel(expect.kind, expect.channel).cloned().unwrap_or_default();
    if ts.sequence < prev.timestamp_sequence {
        return Err(Error::Timestamp(format!(
            "sequence {} is older than {}, already seen (replay refused)",
            ts.sequence, prev.timestamp_sequence
        )));
    }
    if ts.sequence == prev.timestamp_sequence && !prev.timestamp_sha256.is_empty() && prev.timestamp_sha256 != ts_sha {
        return Err(Error::Timestamp(format!("sequence {} was seen before with different contents", ts.sequence)));
    }
    store.keys.insert(Role::Timestamp, ring.into_state());

    // Manifest.
    let mut accepted = verify_targets(files.manifest, files.signature, keys, &store, expect)?;
    if ts.manifest != ManifestRef::of(files.manifest, accepted.manifest.sequence) {
        return Err(Error::TimestampMismatch);
    }
    let ch = accepted.store.channels.entry(channel_key(expect.kind, expect.channel)).or_default();
    ch.timestamp_sequence = ts.sequence;
    ch.timestamp_sha256 = ts_sha;
    accepted.timestamp_key_id = ts_key;
    accepted.fresh_until = Some(ts.expires_at);
    Ok(accepted)
}

/// The manifest half of [`verify`], without a timestamp. Agents never use
/// it alone; the publishing tool checks what it just signed with it.
pub fn verify_targets(manifest: &[u8], signature: &str, keys: &Keys, store: &TrustStore, expect: Expect<'_>) -> Result<Accepted, Error> {
    size_limits(manifest, signature)?;
    let envelope = sig::Envelope::parse(signature, sig::MANIFEST_PREFIX)?;
    let mut store = store.clone();
    let role = expect.kind.role();
    let mut ring = sig::KeyRing::new(role, &keys.targets, &keys.recovery, store.keys.get(&role));
    ring.apply_rotations(&envelope.rotations, expect.now)?;
    let key_id = ring.signer(&sig::manifest_message(expect.kind, manifest), &envelope.signatures).ok_or(Error::BadSignature)?;

    // Only now is the content trusted enough to parse.
    let m: Manifest = serde_json::from_slice(manifest).map_err(|e| Error::Manifest(e.to_string()))?;
    if m.schema != SCHEMA {
        return Err(Error::UnknownSchema(m.schema));
    }
    if m.kind != expect.kind {
        return Err(Error::WrongKind { expected: expect.kind, got: m.kind });
    }
    if m.channel != expect.channel {
        return Err(Error::WrongChannel { expected: expect.channel.into(), got: m.channel.clone() });
    }
    if expect.now >= m.expires_at {
        return Err(Error::Expired(m.expires_at));
    }
    if m.issued_at > expect.now + CLOCK_SKEW {
        return Err(Error::NotYetValid(m.issued_at));
    }
    if m.expires_at - m.issued_at > MAX_VALIDITY {
        return Err(Error::ValidTooLong);
    }
    let sha = sha256_hex(manifest);
    let prev = store.channel(expect.kind, expect.channel).cloned().unwrap_or_default();
    if m.sequence < prev.sequence {
        return Err(Error::Rollback { seen: prev.sequence, got: m.sequence });
    }
    if m.sequence == prev.sequence && !prev.manifest_sha256.is_empty() && prev.manifest_sha256 != sha {
        return Err(Error::SequenceReused(m.sequence));
    }
    let mut highest = prev.highest_version.clone();
    if m.kind == Kind::Release {
        let v = parse_version(&m.version)?;
        if let Some(h) = prev.highest_version.as_deref().and_then(|h| Version::parse(h).ok())
            && v < h
        {
            return Err(Error::Downgrade { from: h.to_string(), to: v.to_string() });
        }
        if highest.as_deref().is_none_or(|h| Version::parse(h).is_ok_and(|h| v > h)) {
            highest = Some(v.to_string());
        }
    }
    if let Some(min) = &m.min_version {
        parse_version(min)?;
    }
    if m.rollout.percent > 100 {
        return Err(Error::Manifest("rollout.percent is above 100".into()));
    }
    validate_artifacts(&m)?;

    store.keys.insert(role, ring.into_state());
    store.channels.insert(
        channel_key(expect.kind, expect.channel),
        ChannelState {
            sequence: m.sequence,
            manifest_sha256: sha.clone(),
            highest_version: highest,
            accepted_at: Some(expect.now),
            timestamp_sequence: prev.timestamp_sequence,
            timestamp_sha256: prev.timestamp_sha256,
        },
    );
    Ok(Accepted { manifest: m, key_id, timestamp_key_id: String::new(), manifest_sha256: sha, fresh_until: None, store })
}

pub fn parse_version(s: &str) -> Result<Version, Error> {
    Version::parse(s.trim()).map_err(|e| Error::Manifest(format!("version {s:?}: {e}")))
}

/// A relative path with plain components only: no `..`, no root, no
/// backslashes or drive letters, no empty parts.
pub fn safe_path(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 200
        && p.split('/').all(|c| {
            !c.is_empty() && c != "." && c != ".." && c.chars().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '+'))
        })
}

fn validate_artifacts(m: &Manifest) -> Result<(), Error> {
    if m.artifacts.len() > MAX_ARTIFACTS {
        return Err(Error::BadArtifact("too many artifacts".into()));
    }
    let mut seen = BTreeSet::new();
    let file = |seen: &mut BTreeSet<String>, path: &str, sha256: &str, size: u64| -> Result<(), Error> {
        if !safe_path(path) {
            return Err(Error::BadArtifact(format!("unsafe path {path:?}")));
        }
        if !seen.insert(path.to_string()) {
            return Err(Error::BadArtifact(format!("{path} listed twice")));
        }
        if sha256.len() != 64 || !sha256.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) {
            return Err(Error::BadArtifact(format!("{path}: sha256 must be 64 lower-case hex digits")));
        }
        if size == 0 || size > MAX_ARTIFACT {
            return Err(Error::BadArtifact(format!("{path}: size {size} out of range")));
        }
        Ok(())
    };
    for a in &m.artifacts {
        file(&mut seen, &a.path, &a.sha256, a.size)?;
        // Checked even when its encoding is unknown: it names a file too.
        if let Some(e) = &a.encoded {
            file(&mut seen, &e.path, &e.sha256, e.size)?;
        }
        if let Some(v) = &a.version {
            parse_version(v)?;
        }
    }
    Ok(())
}

/// Which hundredth of the installed base `install_id` falls in, 0..=99, for
/// `channel`. Stable for an installation, uniform across installations, and
/// independent of the version, so the same early machines go first each time.
/// An unknown id is put last (99): it only updates at 100 %.
pub fn cohort(install_id: Option<&str>, channel: &str) -> u8 {
    let Some(id) = install_id.map(str::trim).filter(|s| !s.is_empty()) else { return 99 };
    let digest = ring::digest::digest(&ring::digest::SHA256, &[b"khandaq-cohort-v1\0", id.as_bytes(), b"\0", channel.as_bytes()].concat());
    let n = u64::from_be_bytes(digest.as_ref()[..8].try_into().expect("8 bytes"));
    (n % 100) as u8
}

/// Is this installation in `rollout`?
pub fn in_rollout(rollout: &Rollout, install_id: Option<&str>, channel: &str) -> bool {
    !rollout.halt && cohort(install_id, channel) < rollout.percent.min(100)
}

/// What a verified release manifest means for this agent.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // made once per check, never stored in bulk
pub enum Decision {
    UpToDate,
    /// `rollback`: the package of the running version, if the manifest lists it.
    Available {
        artifact: Artifact,
        rollback: Option<Artifact>,
    },
    /// Rollout halted by the publisher.
    Halted,
    NotInCohort {
        cohort: u8,
        percent: u8,
    },
    /// The running version is below `min_version`: a manual upgrade is needed.
    TooOld {
        min_version: String,
    },
}

/// Turns a verified release manifest into a decision. Refuses anything
/// below the running version.
pub fn decide_release(m: &Manifest, running: &Version, platform: &str, package: &str, install_id: Option<&str>) -> Result<Decision, Error> {
    let target = parse_version(&m.version)?;
    if target < *running {
        return Err(Error::Downgrade { from: running.to_string(), to: target.to_string() });
    }
    if target == *running {
        return Ok(Decision::UpToDate);
    }
    if let Some(min) = &m.min_version
        && *running < parse_version(min)?
    {
        return Ok(Decision::TooOld { min_version: min.clone() });
    }
    if m.rollout.halt {
        return Ok(Decision::Halted);
    }
    let c = cohort(install_id, &m.channel);
    if c >= m.rollout.percent {
        return Ok(Decision::NotInCohort { cohort: c, percent: m.rollout.percent });
    }
    select_release(m, running, platform, package)
}

/// [`decide_release`] without the cohort: for an offline bundle an
/// administrator chose to install. Still refuses a downgrade, and honours
/// `min_version` and a halt.
pub fn decide_release_offline(m: &Manifest, running: &Version, platform: &str, package: &str) -> Result<Decision, Error> {
    let target = parse_version(&m.version)?;
    if target < *running {
        return Err(Error::Downgrade { from: running.to_string(), to: target.to_string() });
    }
    if target == *running {
        return Ok(Decision::UpToDate);
    }
    if let Some(min) = &m.min_version
        && *running < parse_version(min)?
    {
        return Ok(Decision::TooOld { min_version: min.clone() });
    }
    if m.rollout.halt {
        return Ok(Decision::Halted);
    }
    select_release(m, running, platform, package)
}

/// The package for this platform, and the running version's for rollback.
fn select_release(m: &Manifest, running: &Version, platform: &str, package: &str) -> Result<Decision, Error> {
    let (artifact, rollback) = select_package(m, running, platform, package)?;
    Ok(Decision::Available { artifact, rollback })
}

/// The `package` artifact of the manifest's version for `platform`, and the
/// running version's for rollback. For a package installed together with the
/// one [`decide_release`] picked, from the same verified manifest (Linux:
/// `deb-desktop`, the app, which needs the agent package of the same version).
/// Agents that do not ask for a kind never see it.
pub fn select_package(m: &Manifest, running: &Version, platform: &str, package: &str) -> Result<(Artifact, Option<Artifact>), Error> {
    let target = parse_version(&m.version)?;
    let fits = |a: &&Artifact| a.platform.as_deref() == Some(platform) && a.package.as_deref() == Some(package);
    let artifact = m
        .artifacts
        .iter()
        .filter(fits)
        .find(|a| a.version.as_deref().is_none_or(|v| Version::parse(v).is_ok_and(|v| v == target)))
        .cloned()
        .ok_or(Error::NoArtifact)?;
    let rollback = m
        .artifacts
        .iter()
        .filter(fits)
        .find(|a| a.version.as_deref().and_then(|v| Version::parse(v).ok()).is_some_and(|v| v == *running))
        .cloned();
    Ok((artifact, rollback))
}

/// For a verified content manifest: may this agent apply it now?
/// `Ok(None)`: yes. `Ok(Some(why))`: not now (halted, cohort, too old).
pub fn content_hold(m: &Manifest, running: &Version, install_id: Option<&str>) -> Result<Option<String>, Error> {
    if let Some(min) = &m.min_version
        && *running < parse_version(min)?
    {
        return Ok(Some(format!("needs Al-Khandaq {min} or newer")));
    }
    if m.rollout.halt {
        return Ok(Some("rollout halted by the publisher".into()));
    }
    let c = cohort(install_id, &m.channel);
    if c >= m.rollout.percent {
        return Ok(Some(format!("staged rollout at {} %, this machine is in cohort {c}", m.rollout.percent)));
    }
    Ok(None)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Checks downloaded bytes against their artifact entry.
pub fn verify_bytes(a: &Artifact, bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() as u64 != a.size {
        return Err(Error::SizeMismatch { expected: a.size, got: bytes.len() as u64 });
    }
    let got = sha256_hex(bytes);
    if got != a.sha256 {
        return Err(Error::HashMismatch { expected: a.sha256.clone(), got });
    }
    Ok(())
}

/// A file's size and lower-case hex SHA-256, streaming.
pub fn sha256_file(path: &Path) -> Result<(u64, String), Error> {
    let io = |e: std::io::Error| Error::Io(format!("{}: {e}", path.display()));
    let mut f = std::fs::File::open(path).map_err(io)?;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = vec![0u8; 64 * 1024];
    let mut len = 0u64;
    loop {
        let n = f.read(&mut buf).map_err(io)?;
        if n == 0 {
            break;
        }
        len += n as u64;
        ctx.update(&buf[..n]);
    }
    Ok((len, hex(ctx.finish().as_ref())))
}

/// Checks a file against an expected size and SHA-256.
pub fn verify_digest(path: &Path, size: u64, sha256: &str) -> Result<(), Error> {
    let len = std::fs::metadata(path).map_err(|e| Error::Io(format!("{}: {e}", path.display())))?.len();
    if len != size {
        return Err(Error::SizeMismatch { expected: size, got: len });
    }
    let (len, got) = sha256_file(path)?;
    if len != size {
        return Err(Error::SizeMismatch { expected: size, got: len });
    }
    if got != sha256 {
        return Err(Error::HashMismatch { expected: sha256.to_string(), got });
    }
    Ok(())
}

/// Checks a downloaded file against its artifact entry, streaming.
pub fn verify_file(a: &Artifact, path: &Path) -> Result<(), Error> {
    verify_digest(path, a.size, &a.sha256)
}

/// `windows-x86_64`, `linux-x86_64`, `linux-aarch64`, or `macos-universal`
/// (the macOS package holds Apple silicon and Intel binaries).
pub fn platform() -> String {
    if cfg!(target_os = "macos") {
        return "macos-universal".into();
    }
    let os = if cfg!(windows) { "windows" } else { std::env::consts::OS };
    format!("{os}-{}", std::env::consts::ARCH)
}

#[cfg(test)]
mod tests;
