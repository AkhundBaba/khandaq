//! Signature files (`manifest.json.sig`, `timestamp.json.sig`) and key
//! rotation. The formats are specified in `packaging/UPDATES.md`.
//!
//! ```text
//! # comment
//! KQK2.<base64url(rotation JSON)>.<base64url(sig)>[.<base64url(sig)>…]   (zero or more)
//! KQM1.<base64url(signature over the manifest)>                          (manifests, one or more)
//! KQT1.<base64url(signature over the timestamp)>                         (timestamps, one or more)
//! ```
//!
//! A manifest signature is Ed25519 over
//! `khandaq-update-manifest-v1\0<kind>\0<manifest bytes>`, a timestamp
//! signature over `khandaq-update-timestamp-v1\0<kind>\0<timestamp bytes>`:
//! the exact bytes, and the kind, so a content signature never passes for a
//! release one even if keys were mixed up. Keys are the `khandaq-licence`
//! format (`keygen` writes `KQS1` files).
//!
//! **Rotation.** A `KQK2` line is a [`Rotation`] statement: add keys to a
//! role, retire keys, or (recovery key only) reset the role to its pinned
//! keys. It has a per-role sequence and an expiry. Adding needs one trusted
//! signature; retiring or resetting needs the pinned recovery key or two
//! distinct pinned keys of the role, so a key that was only rotated in can
//! never lock the pinned (root) keys out. See [`KeyRing::apply_rotations`].

use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use khandaq_licence::{PublicKey, SigningKey};
use khandaq_time::{TimeDelta, UtcTimestamp};
use serde::{Deserialize, Serialize};

use crate::{CLOCK_SKEW, Error, KeyState, Kind, Role};

pub const MANIFEST_PREFIX: &str = "KQM1";
pub const TIMESTAMP_PREFIX: &str = "KQT1";
pub const ROTATION_PREFIX: &str = "KQK2";
const MANIFEST_DOMAIN: &[u8] = b"khandaq-update-manifest-v1\0";
const TIMESTAMP_DOMAIN: &[u8] = b"khandaq-update-timestamp-v1\0";
const ROTATION_DOMAIN: &[u8] = b"khandaq-update-key-rotation-v2\0";
/// At most this many rotation statements in one signature file.
const MAX_ROTATIONS: usize = 8;
/// At most this many signatures on one rotation statement.
const MAX_ROTATION_SIGNATURES: usize = 4;
/// Longest a rotation statement may be valid.
pub const MAX_ROTATION_VALIDITY: TimeDelta = TimeDelta::days(400);
/// Rotation payload schema.
pub const ROTATION_SCHEMA: u32 = 1;

/// A key-rotation statement (the `KQK2` payload).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rotation {
    pub schema: u32,
    pub role: Role,
    /// Strictly increasing per role; statements at or below the last
    /// applied one are skipped.
    pub sequence: u64,
    pub issued_at: UtcTimestamp,
    pub expires_at: UtcTimestamp,
    /// Standard base64 Ed25519 public keys to trust for `role`.
    #[serde(default)]
    pub add: Vec<String>,
    /// Key ids to stop trusting for `role`.
    #[serde(default)]
    pub retire: Vec<String>,
    /// Forget every learned key of `role` not in `add` (recovery only).
    #[serde(default)]
    pub reset: bool,
}

/// One `KQK2` line, decoded but not yet verified.
#[derive(Debug, Clone)]
pub struct SignedRotation {
    pub payload: Vec<u8>,
    pub signatures: Vec<Vec<u8>>,
}

/// A parsed signature file.
#[derive(Debug, Clone, Default)]
pub struct Envelope {
    pub rotations: Vec<SignedRotation>,
    pub signatures: Vec<Vec<u8>>,
}

fn b64(part: &str, what: &str) -> Result<Vec<u8>, Error> {
    URL_SAFE_NO_PAD.decode(part.trim()).map_err(|_| Error::SignatureFormat(format!("the {what} is damaged")))
}

impl Envelope {
    /// Parses a signature file whose signature lines start with `prefix`
    /// ([`MANIFEST_PREFIX`] or [`TIMESTAMP_PREFIX`]).
    pub fn parse(text: &str, prefix: &str) -> Result<Self, Error> {
        let mut env = Envelope::default();
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            if let Some(rest) = line.strip_prefix(prefix).and_then(|r| r.strip_prefix('.')) {
                env.signatures.push(b64(rest, "signature")?);
            } else if let Some(rest) = line.strip_prefix(ROTATION_PREFIX).and_then(|r| r.strip_prefix('.')) {
                let mut parts = rest.split('.');
                let payload = b64(parts.next().unwrap_or_default(), "rotation statement")?;
                let signatures = parts.map(|p| b64(p, "rotation signature")).collect::<Result<Vec<_>, _>>()?;
                if signatures.is_empty() {
                    return Err(Error::SignatureFormat("a rotation line has no signature".into()));
                }
                if signatures.len() > MAX_ROTATION_SIGNATURES {
                    return Err(Error::SignatureFormat("a rotation line has too many signatures".into()));
                }
                env.rotations.push(SignedRotation { payload, signatures });
            } else {
                return Err(Error::SignatureFormat(format!("unknown line (expected {prefix} or {ROTATION_PREFIX})")));
            }
        }
        if env.signatures.is_empty() {
            return Err(Error::SignatureFormat(format!("no {prefix} signature line")));
        }
        if env.rotations.len() > MAX_ROTATIONS {
            return Err(Error::SignatureFormat("too many rotation statements".into()));
        }
        Ok(env)
    }
}

pub(crate) fn manifest_message(kind: Kind, manifest: &[u8]) -> Vec<u8> {
    [MANIFEST_DOMAIN, kind.as_str().as_bytes(), b"\0", manifest].concat()
}

pub(crate) fn timestamp_message(kind: Kind, timestamp: &[u8]) -> Vec<u8> {
    [TIMESTAMP_DOMAIN, kind.as_str().as_bytes(), b"\0", timestamp].concat()
}

fn rotation_message(payload: &[u8]) -> Vec<u8> {
    [ROTATION_DOMAIN, payload].concat()
}

/// The keys trusted for one role while one file is checked.
#[derive(Debug, Clone)]
pub struct KeyRing {
    role: Role,
    pinned: Vec<PublicKey>,
    recovery: Vec<PublicKey>,
    keys: Vec<PublicKey>,
    learned: Vec<String>,
    retired: BTreeSet<String>,
    sequence: u64,
}

impl KeyRing {
    /// Pinned keys plus what earlier rotations taught, minus retired ones.
    /// `recovery`: the pinned recovery keys (sign rotations only).
    pub fn new(role: Role, pinned: &[PublicKey], recovery: &[PublicKey], state: Option<&KeyState>) -> Self {
        let state = state.cloned().unwrap_or_default();
        let mut keys: Vec<PublicKey> = pinned.to_vec();
        for k in &state.learned {
            if let Some(k) = PublicKey::from_base64(k, false)
                && !keys.contains(&k)
            {
                keys.push(k);
            }
        }
        Self {
            role,
            pinned: pinned.to_vec(),
            recovery: recovery.to_vec(),
            keys,
            learned: state.learned,
            retired: state.retired,
            sequence: state.sequence,
        }
    }

    pub fn trusted(&self) -> impl Iterator<Item = &PublicKey> {
        self.keys.iter().filter(|k| !self.retired.contains(&k.id()))
    }

    /// Applies the statements in order (see `packaging/UPDATES.md`, "Key
    /// rotation statements"). Old and expired ones are skipped; one that
    /// is not properly signed, or breaks a rule, fails the whole file.
    pub fn apply_rotations(&mut self, rotations: &[SignedRotation], now: UtcTimestamp) -> Result<(), Error> {
        for r in rotations {
            let msg = rotation_message(&r.payload);
            // Who signed it: distinct trusted keys of the role, and recovery keys.
            let mut by_role: BTreeSet<String> = BTreeSet::new();
            let mut by_recovery = false;
            for s in &r.signatures {
                if let Some(k) = self.trusted().find(|k| k.verify_raw(&msg, s)) {
                    by_role.insert(k.id());
                } else if self.recovery.iter().any(|k| k.verify_raw(&msg, s)) {
                    by_recovery = true;
                }
            }
            if by_role.is_empty() && !by_recovery {
                return Err(Error::BadRotation("not signed by a trusted key".into()));
            }
            let stmt: Rotation = serde_json::from_slice(&r.payload).map_err(|e| Error::BadRotation(e.to_string()))?;
            if stmt.schema != ROTATION_SCHEMA {
                return Err(Error::BadRotation(format!("unknown statement schema {}", stmt.schema)));
            }
            if stmt.role != self.role {
                return Err(Error::BadRotation(format!("statement is for {} keys, this file is {}", stmt.role, self.role)));
            }
            if stmt.expires_at - stmt.issued_at > MAX_ROTATION_VALIDITY || stmt.expires_at <= stmt.issued_at {
                return Err(Error::BadRotation(format!("statement {} has a bad validity period", stmt.sequence)));
            }
            // Applied before, superseded, expired or not yet valid: skipped.
            if stmt.sequence <= self.sequence || now >= stmt.expires_at || stmt.issued_at > now + CLOCK_SKEW {
                continue;
            }
            if stmt.add.is_empty() && stmt.retire.is_empty() && !stmt.reset {
                return Err(Error::BadRotation(format!("statement {} changes nothing", stmt.sequence)));
            }
            let pinned_signers = by_role.iter().filter(|id| self.pinned.iter().any(|k| &k.id() == *id)).count();
            if (stmt.reset || !stmt.retire.is_empty()) && !by_recovery && pinned_signers < 2 {
                return Err(Error::BadRotation(format!(
                    "statement {} retires keys: it needs the recovery key or two pinned {} keys",
                    stmt.sequence, self.role
                )));
            }
            let mut add = Vec::new();
            for text in &stmt.add {
                let k = PublicKey::from_base64(text, false)
                    .ok_or_else(|| Error::BadRotation(format!("{text:?} is not an Ed25519 public key")))?;
                if self.recovery.contains(&k) {
                    return Err(Error::BadRotation("a recovery key cannot be added to a role".into()));
                }
                if self.retired.contains(&k.id()) || stmt.retire.contains(&k.id()) {
                    return Err(Error::BadRotation(format!("key {} was retired", k.id())));
                }
                add.push(k);
            }
            // Work on a copy: a refused statement changes nothing.
            let mut next = self.clone();
            if stmt.reset {
                let keep: Vec<String> = add.iter().map(PublicKey::to_base64).collect();
                for l in &next.learned {
                    if !keep.contains(l)
                        && let Some(k) = PublicKey::from_base64(l, false)
                        && !next.pinned.contains(&k)
                    {
                        next.retired.insert(k.id());
                    }
                }
                next.learned.retain(|l| keep.contains(l));
            }
            next.retired.extend(stmt.retire.iter().cloned());
            for k in add {
                if !next.keys.contains(&k) {
                    next.keys.push(k.clone());
                }
                let text = k.to_base64();
                if !next.learned.contains(&text) {
                    next.learned.push(text);
                }
            }
            if next.trusted().next().is_none() {
                return Err(Error::BadRotation(format!("statement {} would leave no trusted {} key", stmt.sequence, self.role)));
            }
            next.sequence = stmt.sequence;
            *self = next;
        }
        Ok(())
    }

    /// The id of the trusted key that signed `message`, if any.
    pub fn signer(&self, message: &[u8], signatures: &[Vec<u8>]) -> Option<String> {
        signatures.iter().find_map(|s| self.trusted().find(|k| k.verify_raw(message, s))).map(PublicKey::id)
    }

    pub fn into_state(self) -> KeyState {
        KeyState { learned: self.learned, retired: self.retired, sequence: self.sequence }
    }
}

/// A `KQM1` line for `manifest`.
pub fn manifest_line(key: &SigningKey, kind: Kind, manifest: &[u8]) -> String {
    format!("{MANIFEST_PREFIX}.{}", URL_SAFE_NO_PAD.encode(key.sign_raw(&manifest_message(kind, manifest))))
}

/// A `KQT1` line for `timestamp`.
pub fn timestamp_line(key: &SigningKey, kind: Kind, timestamp: &[u8]) -> String {
    format!("{TIMESTAMP_PREFIX}.{}", URL_SAFE_NO_PAD.encode(key.sign_raw(&timestamp_message(kind, timestamp))))
}

/// A `KQK2` line: `stmt` signed by every key in `signers` (role keys and/or
/// recovery keys).
pub fn rotation_line(signers: &[&SigningKey], stmt: &Rotation) -> String {
    let payload = serde_json::to_vec(stmt).expect("a rotation serializes");
    let msg = rotation_message(&payload);
    let mut line = format!("{ROTATION_PREFIX}.{}", URL_SAFE_NO_PAD.encode(&payload));
    for k in signers {
        line.push('.');
        line.push_str(&URL_SAFE_NO_PAD.encode(k.sign_raw(&msg)));
    }
    line
}

fn file(header: &str, rotations: &[String], lines: impl Iterator<Item = String>) -> String {
    let mut out = format!("{header}\n");
    for r in rotations {
        out.push_str(r.trim());
        out.push('\n');
    }
    for l in lines {
        out.push_str(&l);
        out.push('\n');
    }
    out
}

fn ids(signers: &[&SigningKey]) -> String {
    signers.iter().map(|k| k.public().id()).collect::<Vec<_>>().join(", ")
}

/// The whole `manifest.json.sig`: a comment, the rotation lines, then one
/// manifest line per key in `signers` (sign with old and new while rotating).
pub fn signature_file(signers: &[&SigningKey], kind: Kind, manifest: &[u8], rotations: &[String]) -> String {
    let header = format!("# Al-Khandaq update signature (Ed25519), {kind} manifest, key {}", ids(signers));
    file(&header, rotations, signers.iter().map(|k| manifest_line(k, kind, manifest)))
}

/// The whole `timestamp.json.sig`.
pub fn timestamp_signature_file(signers: &[&SigningKey], kind: Kind, timestamp: &[u8], rotations: &[String]) -> String {
    let header = format!("# Al-Khandaq update timestamp (Ed25519), {kind}, key {}", ids(signers));
    file(&header, rotations, signers.iter().map(|k| timestamp_line(k, kind, timestamp)))
}
