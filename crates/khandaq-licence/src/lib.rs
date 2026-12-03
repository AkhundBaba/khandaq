//! Al-Khandaq licences: what a licence says, how it is signed and how the
//! agent checks it.
//!
//! A licence is a JSON [`Licence`] signed with Ed25519 by Akhund Baba's
//! licence key, which is kept offline. The agent embeds the public halves
//! ([`keys`]) and accepts a licence only if one of them verifies its
//! signature, so nobody can make or change a licence without the private key.
//! Checking is entirely local: nothing phones home, so air-gapped machines
//! work and a server outage can never switch protection off.
//!
//! The text form, a "licence key", is one line that is safe to paste or to
//! pass on a command line:
//!
//! ```text
//! KQL1.<base64url(payload JSON)>.<base64url(signature)>
//! ```
//!
//! The signature covers [`DOMAIN`] followed by the payload bytes exactly as
//! encoded. The agent verifies before it parses, and a signature made for
//! anything else (an update manifest, say) can never pass as a licence. A
//! `.lic` file holds the same text; lines starting with `#` and all
//! whitespace are ignored, so mail clients that wrap lines do no harm.
//!
//! The endpoint is GPL-3.0-only for personal and commercial use. Scanning, fixes, hardening
//! profiles and rollback need no organisation key. A key only unlocks the
//! organisation features named in [`feature`] (fleet, signed compliance
//! reports, central policy, the offline mirror tool).
//!
//! A licence either runs on fixed dates (`issued` to `expires`) or, with
//! `valid_days`, starts at its first install ("activation") and runs that many
//! days, never past `expires`. The agent records each activation where an
//! uninstall does not reach, so reinstalling does not restart the period.
//!
//! What a licence cannot do: stop someone who patches the check out of the
//! agent binary. It keeps casual copies from using the organisation features,
//! makes every copy carry its licensee's name, and lets a leaked key run out
//! on its own.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use khandaq_time::{TimeDelta, UtcTimestamp};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

pub mod files;
pub mod keys;

/// First field of a licence key; bump with any change to the format.
pub const PREFIX: &str = "KQL1";
/// First field of a signing key file's key line.
const SECRET_PREFIX: &str = "KQS1";
/// Signed in front of the payload (domain separation).
pub const DOMAIN: &[u8] = b"al-khandaq licence v1\n";
/// Longest licence text accepted, comments included.
pub const MAX_TEXT: usize = 8 * 1024;
/// How long organisation features keep working after `expires`, with warnings.
pub const GRACE: TimeDelta = TimeDelta::days(7);

/// Feature names a licence can grant. Unknown names are ignored.
///
/// Everything a single computer does (scans, fixes, hardening profiles,
/// rollback, antivirus) is free and is not a feature: it needs no licence.
pub mod feature {
    /// Enrolling in a fleet server and being managed from it.
    pub const ORG_FLEET: &str = "org.fleet";
    /// Signed compliance reports an auditor can verify offline.
    pub const ORG_REPORTS: &str = "org.reports";
    /// Central hardening policy pushed to many machines.
    pub const ORG_POLICY: &str = "org.policy";
    /// Tooling that builds an offline update mirror.
    pub const ORG_MIRROR: &str = "org.mirror";
    /// Every organisation feature.
    pub const ORG: [&str; 4] = [ORG_FLEET, ORG_REPORTS, ORG_POLICY, ORG_MIRROR];

    /// Keys issued before 2026-11-12 carry this instead of `org.*` names. It
    /// used to unlock fixes, which are free now; it was the whole product
    /// then, so it grants every organisation feature ([`ORG`]) today. New
    /// keys do not carry it.
    pub const LEGACY_FIX: &str = "fix";
}

/// The signed content of a licence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Licence {
    /// 32 hex digits, random; quote it when a licence is revoked or renewed.
    pub id: String,
    /// Organisation or person the licence is for. Shown in the app.
    pub licensee: String,
    pub issued: UtcTimestamp,
    pub expires: UtcTimestamp,
    /// See [`feature`].
    #[serde(default)]
    pub features: Vec<String>,
    /// [`machine_code`] of the one machine this licence is for; `None` for any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    /// Starts at first install and runs this many days (never past `expires`,
    /// which is then also the last day it can be installed). `None`: fixed dates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_days: Option<u32>,
}

/// Where a licence stands at one moment on one machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    Valid,
    /// Past `expires` but within [`GRACE`].
    Grace,
    Expired,
    /// `issued` is in the future: the clock is wrong or the licence is.
    NotYetValid,
    OtherMachine,
}

impl Standing {
    /// Does the licence's grant apply now?
    pub fn usable(self) -> bool {
        matches!(self, Standing::Valid | Standing::Grace)
    }
}

/// Clock skew tolerated between the issuer and the machine.
const ISSUE_SKEW: TimeDelta = TimeDelta::days(1);

impl Licence {
    /// When the licence ends on a machine that activated it at `activated`.
    /// A start-at-install licence not activated yet ends at `expires` (its
    /// last install day) until it is.
    pub fn expires_at(&self, activated: Option<UtcTimestamp>) -> UtcTimestamp {
        match (self.valid_days, activated) {
            (Some(days), Some(at)) => (at + TimeDelta::days(i64::from(days))).min(self.expires),
            _ => self.expires,
        }
    }

    pub fn grace_until(&self, activated: Option<UtcTimestamp>) -> UtcTimestamp {
        self.expires_at(activated) + GRACE
    }

    pub fn starts_at_install(&self) -> bool {
        self.valid_days.is_some()
    }

    /// `machine`: this machine's [`machine_code`], `None` if it is unknown.
    /// `activated`: when this machine first installed it (start-at-install licences).
    pub fn standing(&self, now: UtcTimestamp, machine: Option<&str>, activated: Option<UtcTimestamp>) -> Standing {
        if let Some(bound) = &self.machine
            && machine.is_none_or(|m| !same_machine(bound, m))
        {
            return Standing::OtherMachine;
        }
        let expires = self.expires_at(activated);
        if now + ISSUE_SKEW < self.issued {
            Standing::NotYetValid
        } else if now <= expires {
            Standing::Valid
        } else if self.starts_at_install() && activated.is_none() {
            // Never installed before its last install day: no grace to give.
            Standing::Expired
        } else if now <= expires + GRACE {
            Standing::Grace
        } else {
            Standing::Expired
        }
    }

    /// A time-limited trial: its period starts at the first install, so the
    /// agent remembers that install where a reinstall does not reach.
    pub fn is_trial(&self) -> bool {
        self.starts_at_install()
    }

    /// Whether the licence carries `feature` (see [`Licence::granted`]).
    /// Says nothing about dates: see [`Licence::standing`].
    pub fn grants(&self, feature: &str) -> bool {
        self.granted().contains(&feature)
    }

    /// The organisation features this licence carries, in [`feature::ORG`]
    /// order: the `org.*` names it lists, or all of them for a key from
    /// before feature flags ([`feature::LEGACY_FIX`]). Unknown names and a
    /// licence with no features grant nothing.
    pub fn granted(&self) -> Vec<&'static str> {
        let legacy = self.features.iter().any(|f| f == feature::LEGACY_FIX);
        feature::ORG.into_iter().filter(|org| legacy || self.features.iter().any(|f| f == org)).collect()
    }
}

/// A licence whose signature checked out, and which key signed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub licence: Licence,
    pub key: KeyInfo,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    /// [`PublicKey::id`].
    pub id: String,
    /// Signed by the development key, which release builds do not trust.
    pub development: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Not a licence key at all; the text says what is wrong.
    Format(&'static str),
    /// Well formed, but no trusted key signed it (or it was changed).
    Signature,
    /// Signed, but the content is not a licence this version understands.
    Payload(String),
    /// Signing key file problems (issuing tool only).
    Key(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Format(m) => write!(f, "not a licence key: {m}"),
            Error::Signature => write!(f, "the licence was not issued by Akhund Baba, or it was changed"),
            Error::Payload(m) => write!(f, "the licence cannot be read by this version: {m}"),
            Error::Key(m) => write!(f, "signing key: {m}"),
        }
    }
}

impl std::error::Error for Error {}

/// An Ed25519 public key the agent may trust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    bytes: [u8; 32],
    development: bool,
}

impl PublicKey {
    /// Standard base64 of the 32 key bytes, as in `keys/*.pub`.
    pub fn from_base64(text: &str, development: bool) -> Option<Self> {
        let bytes = STANDARD.decode(text.trim()).ok()?.try_into().ok()?;
        Some(Self { bytes, development })
    }

    pub fn to_base64(&self) -> String {
        STANDARD.encode(self.bytes)
    }

    /// First 8 hex digits of the key's SHA-256: names the key in logs.
    pub fn id(&self) -> String {
        hex(&ring::digest::digest(&ring::digest::SHA256, &self.bytes).as_ref()[..4])
    }

    pub fn is_development(&self) -> bool {
        self.development
    }

    fn info(&self) -> KeyInfo {
        KeyInfo { id: self.id(), development: self.development }
    }

    /// Checks a raw Ed25519 signature over `message`. For other signed
    /// formats (release files, update manifests) that bring their own
    /// domain string; licences use [`verify`].
    pub fn verify_raw(&self, message: &[u8], signature: &[u8]) -> bool {
        UnparsedPublicKey::new(&ED25519, &self.bytes).verify(message, signature).is_ok()
    }
}

/// The licence key in `text`: comment lines (`#`) and whitespace removed.
pub fn normalize(text: &str) -> String {
    text.lines().filter(|l| !l.trim_start().starts_with('#')).flat_map(|l| l.split_whitespace()).collect()
}

/// Splits `text` into payload bytes and signature without verifying anything.
fn split(text: &str) -> Result<(Vec<u8>, Vec<u8>), Error> {
    if text.len() > MAX_TEXT {
        return Err(Error::Format("too long"));
    }
    let key = normalize(text);
    let mut parts = key.split('.');
    let (Some(prefix), Some(payload), Some(sig), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(Error::Format("expected three parts separated by dots"));
    };
    if prefix != PREFIX {
        return Err(Error::Format("unknown prefix (expected KQL1)"));
    }
    let payload = URL_SAFE_NO_PAD.decode(payload).map_err(|_| Error::Format("the licence part is damaged"))?;
    let sig = URL_SAFE_NO_PAD.decode(sig).map_err(|_| Error::Format("the signature part is damaged"))?;
    Ok((payload, sig))
}

fn signed_message(payload: &[u8]) -> Vec<u8> {
    [DOMAIN, payload].concat()
}

/// Checks `text` against `keys` and returns the licence. Says nothing about
/// dates or the machine: see [`Licence::standing`].
pub fn verify(text: &str, keys: &[PublicKey]) -> Result<Verified, Error> {
    let (payload, sig) = split(text)?;
    let message = signed_message(&payload);
    let key = keys.iter().find(|k| UnparsedPublicKey::new(&ED25519, &k.bytes).verify(&message, &sig).is_ok()).ok_or(Error::Signature)?;
    let licence: Licence = serde_json::from_slice(&payload).map_err(|e| Error::Payload(e.to_string()))?;
    if licence.licensee.trim().is_empty() || licence.expires < licence.issued || licence.valid_days == Some(0) {
        return Err(Error::Payload("empty licensee, expiry before issue or zero days".into()));
    }
    Ok(Verified { licence, key: key.info() })
}

/// [`verify`] against the keys this build trusts ([`keys::trusted`]).
pub fn verify_trusted(text: &str) -> Result<Verified, Error> {
    verify(text, &keys::trusted())
}

/// The licence in `text` WITHOUT checking its signature, for showing what an
/// administrator is about to install. Never base a decision on it.
pub fn peek(text: &str) -> Result<Licence, Error> {
    let (payload, _) = split(text)?;
    serde_json::from_slice(&payload).map_err(|e| Error::Payload(e.to_string()))
}

/// A private licence key. Lives on the issuer's offline machine only.
pub struct SigningKey {
    pair: Ed25519KeyPair,
}

impl SigningKey {
    /// A new random key and the text of its key file.
    pub fn generate() -> Result<(Self, String), Error> {
        let mut seed = [0u8; 32];
        SystemRandom::new().fill(&mut seed).map_err(|_| Error::Key("the system random source failed"))?;
        let key = Self::from_seed(&seed)?;
        let text = format!(
            "# Al-Khandaq licence signing key. SECRET: anyone with this file can issue licences.\n\
             # Keep it offline, with a backup in a safe. Public key: {}\n\
             {SECRET_PREFIX}.{}\n",
            key.public().to_base64(),
            URL_SAFE_NO_PAD.encode(seed)
        );
        Ok((key, text))
    }

    fn from_seed(seed: &[u8]) -> Result<Self, Error> {
        Ed25519KeyPair::from_seed_unchecked(seed).map(|pair| Self { pair }).map_err(|_| Error::Key("not an Ed25519 seed"))
    }

    /// Reads a key file written by [`SigningKey::generate`].
    pub fn from_file_text(text: &str) -> Result<Self, Error> {
        let line = normalize(text);
        let seed = line
            .strip_prefix(SECRET_PREFIX)
            .and_then(|s| s.strip_prefix('.'))
            .ok_or(Error::Key("not a signing key file (expected a KQS1 line)"))?;
        let seed = URL_SAFE_NO_PAD.decode(seed).map_err(|_| Error::Key("the key line is damaged"))?;
        Self::from_seed(&seed)
    }

    pub fn public(&self) -> PublicKey {
        let bytes = self.pair.public_key().as_ref().try_into().expect("Ed25519 public keys are 32 bytes");
        PublicKey { bytes, development: false }
    }

    /// A raw Ed25519 signature over `message`. Callers put their own domain
    /// string in front, so the signature cannot pass for a licence.
    pub fn sign_raw(&self, message: &[u8]) -> Vec<u8> {
        self.pair.sign(message).as_ref().to_vec()
    }

    /// The licence key for `licence`.
    pub fn sign(&self, licence: &Licence) -> String {
        let payload = serde_json::to_vec(licence).expect("a licence serializes");
        let sig = self.pair.sign(&signed_message(&payload));
        format!("{PREFIX}.{}.{}", URL_SAFE_NO_PAD.encode(&payload), URL_SAFE_NO_PAD.encode(sig.as_ref()))
    }
}

/// A process-local test signer, generated on first use and never read from disk.
/// Its public half is trusted only in tests and builds with `dev-key` enabled.
#[cfg(any(test, feature = "dev-key"))]
pub fn development_signer() -> SigningKey {
    static SEED: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    let seed = SEED.get_or_init(|| {
        let mut seed = [0u8; 32];
        SystemRandom::new().fill(&mut seed).expect("generate a process-local test signing seed");
        seed
    });
    SigningKey::from_seed(seed).expect("a generated Ed25519 seed is valid")
}

/// 32 random hex digits for [`Licence::id`].
pub fn new_id() -> Result<String, Error> {
    let mut id = [0u8; 16];
    SystemRandom::new().fill(&mut id).map_err(|_| Error::Key("the system random source failed"))?;
    Ok(hex(&id))
}

/// This machine's code from its OS machine id (`MachineGuid` on Windows,
/// `/etc/machine-id` on Linux): the first 80 bits of a SHA-256, so the raw id
/// never appears in a licence. Shown as `XXXXX-XXXXX-XXXXX-XXXXX`.
pub fn machine_code(raw_machine_id: &str) -> String {
    let input = [b"al-khandaq machine v1\n".as_slice(), raw_machine_id.trim().to_ascii_lowercase().as_bytes()].concat();
    let digest = ring::digest::digest(&ring::digest::SHA256, &input);
    group(&hex(&digest.as_ref()[..10]).to_ascii_uppercase())
}

/// `code` in the `XXXXX-XXXXX-...` form, or `None` if it is not a machine code.
pub fn normalize_machine_code(code: &str) -> Option<String> {
    let bare: String = code.chars().filter(|c| !matches!(c, '-' | ' ')).collect::<String>().to_ascii_uppercase();
    (bare.len() == 20 && bare.bytes().all(|b| b.is_ascii_hexdigit())).then(|| group(&bare))
}

fn same_machine(a: &str, b: &str) -> bool {
    matches!((normalize_machine_code(a), normalize_machine_code(b)), (Some(x), Some(y)) if x == y)
}

fn group(s: &str) -> String {
    s.as_bytes().chunks(5).map(|c| std::str::from_utf8(c).expect("hex is ASCII")).collect::<Vec<_>>().join("-")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn licence(days: i64) -> Licence {
        let now = UtcTimestamp::now();
        Licence {
            id: new_id().unwrap(),
            licensee: "Ministry of Example".into(),
            issued: now,
            expires: now + TimeDelta::days(days),
            features: vec![feature::ORG_FLEET.into(), feature::ORG_REPORTS.into()],
            machine: None,
            valid_days: None,
        }
    }

    #[test]
    fn signed_licences_verify_and_round_trip() {
        let (key, file) = SigningKey::generate().unwrap();
        let public = key.public();
        let l = licence(30);
        let text = key.sign(&l);
        assert!(text.starts_with("KQL1.") && !text.contains(char::is_whitespace));
        let v = verify(&text, std::slice::from_ref(&public)).unwrap();
        assert_eq!(v.licence, l);
        assert_eq!(v.key.id, public.id());
        // The key file reads back as the same key.
        let again = SigningKey::from_file_text(&file).unwrap();
        assert_eq!(again.public(), public);
        assert!(file.contains(&public.to_base64()));
    }

    #[test]
    fn wrapped_and_commented_text_still_verifies() {
        let (key, _) = SigningKey::generate().unwrap();
        let text = key.sign(&licence(30));
        let (a, b) = text.split_at(40);
        let file = format!("# Al-Khandaq licence for Ministry of Example\r\n{a}\r\n  {b}\n\n");
        assert!(verify(&file, &[key.public()]).is_ok());
    }

    #[test]
    fn changed_or_foreign_licences_are_refused() {
        let (key, _) = SigningKey::generate().unwrap();
        let (other, _) = SigningKey::generate().unwrap();
        let text = key.sign(&licence(30));
        assert_eq!(verify(&text, &[other.public()]), Err(Error::Signature));
        assert_eq!(verify(&text, &[]), Err(Error::Signature));

        // Another payload under the original signature.
        let mut longer = licence(3650);
        longer.id = "0".repeat(32);
        let forged_payload = key.sign(&longer).split('.').nth(1).unwrap().to_owned();
        let parts: Vec<&str> = text.split('.').collect();
        let forged = format!("{}.{}.{}", parts[0], forged_payload, parts[2]);
        assert_eq!(verify(&forged, &[key.public()]), Err(Error::Signature));

        // A signature over the bare payload (no domain prefix) is not a licence signature.
        let payload = URL_SAFE_NO_PAD.decode(parts[1]).unwrap();
        let bare = key.pair.sign(&payload);
        let undomained = format!("{}.{}.{}", PREFIX, parts[1], URL_SAFE_NO_PAD.encode(bare.as_ref()));
        assert_eq!(verify(&undomained, &[key.public()]), Err(Error::Signature));
    }

    #[test]
    fn malformed_text_is_a_format_error() {
        for bad in ["", "hello", "KQL1.abc", "KQL2.a.b", "KQL1.a.b.c", "KQL1.!!.??"] {
            assert!(matches!(verify(bad, &[]), Err(Error::Format(_))), "{bad:?}");
        }
        assert!(matches!(verify(&"A".repeat(MAX_TEXT + 1), &[]), Err(Error::Format(_))));
    }

    #[test]
    fn unknown_fields_are_refused_rather_than_ignored() {
        let (key, _) = SigningKey::generate().unwrap();
        let mut json = serde_json::to_value(licence(30)).unwrap();
        json["max_version"] = "2.0".into();
        let payload = serde_json::to_vec(&json).unwrap();
        let sig = key.pair.sign(&signed_message(&payload));
        let text = format!("{PREFIX}.{}.{}", URL_SAFE_NO_PAD.encode(&payload), URL_SAFE_NO_PAD.encode(sig.as_ref()));
        assert!(matches!(verify(&text, &[key.public()]), Err(Error::Payload(_))));
    }

    #[test]
    fn standing_follows_dates_and_grace() {
        let l = licence(30);
        let at = |d: i64| l.issued + TimeDelta::days(d);
        assert_eq!(l.standing(at(0), None, None), Standing::Valid);
        assert_eq!(l.standing(at(30), None, None), Standing::Valid);
        assert_eq!(l.standing(at(31), None, None), Standing::Grace);
        assert_eq!(l.standing(at(37), None, None), Standing::Grace);
        assert_eq!(l.standing(at(38), None, None), Standing::Expired);
        assert_eq!(l.standing(at(-2), None, None), Standing::NotYetValid);
        assert_eq!(l.standing(l.issued - TimeDelta::hours(2), None, None), Standing::Valid, "small skew is tolerated");
        assert!(Standing::Grace.usable() && !Standing::Expired.usable());
    }

    #[test]
    fn start_at_install_runs_from_activation_and_never_past_expires() {
        // Installable for a year, then 30 days from install.
        let mut l = licence(365 + 30);
        l.valid_days = Some(30);
        let at = |d: i64| l.issued + TimeDelta::days(d);
        assert_eq!(l.standing(at(200), None, None), Standing::Valid, "unused keys wait");
        let activated = Some(at(200));
        assert_eq!(l.expires_at(activated), at(230));
        assert_eq!(l.standing(at(229), None, activated), Standing::Valid);
        assert_eq!(l.standing(at(233), None, activated), Standing::Grace);
        assert_eq!(l.standing(at(240), None, activated), Standing::Expired);
        // Activated late: capped at expires.
        assert_eq!(l.expires_at(Some(at(390))), l.expires);
        // Never installed in time: expired, no grace.
        assert_eq!(l.standing(at(396), None, None), Standing::Expired);
    }

    #[test]
    fn machine_binding() {
        let code = machine_code("4c4c4544-0042-4210-8048-b4c04f4d4a31");
        assert_eq!(code.len(), 23);
        assert_eq!(code, machine_code("  4C4C4544-0042-4210-8048-B4C04F4D4A31\n"), "case and spaces do not matter");
        assert_ne!(code, machine_code("another"));
        assert_eq!(normalize_machine_code(&code.to_lowercase().replace('-', "")), Some(code.clone()));
        assert_eq!(normalize_machine_code("XYZ"), None);

        let mut l = licence(30);
        l.machine = Some(code.clone());
        assert_eq!(l.standing(l.issued, Some(&code), None), Standing::Valid);
        assert_eq!(l.standing(l.issued, Some(&machine_code("another")), None), Standing::OtherMachine);
        assert_eq!(l.standing(l.issued, None, None), Standing::OtherMachine);
    }

    #[test]
    fn peek_reads_without_trusting() {
        let (key, _) = SigningKey::generate().unwrap();
        let l = licence(30);
        assert_eq!(peek(&key.sign(&l)).unwrap(), l);
    }

    #[test]
    fn development_key_matches_its_public_half() {
        let public = keys::development();
        assert_eq!(development_signer().public().to_base64(), public.to_base64());
        assert!(public.is_development());
    }

    #[test]
    fn features_are_granted_by_name() {
        let l = licence(30);
        assert_eq!(l.granted(), [feature::ORG_FLEET, feature::ORG_REPORTS]);
        assert!(l.grants(feature::ORG_FLEET) && !l.grants(feature::ORG_MIRROR));
        // Unknown names are ignored, and no features grant nothing.
        let mut other = licence(30);
        other.features = vec!["org.future".into(), "fleet".into()];
        assert!(other.granted().is_empty());
        other.features.clear();
        assert!(other.granted().is_empty() && !other.grants(feature::ORG_POLICY));
    }

    /// A key exactly as the issuing tool wrote them before feature flags
    /// (payload fields and order as then, `features: ["fix"]`): it verifies
    /// and grants every organisation feature.
    #[test]
    fn keys_from_before_feature_flags_still_work() {
        let (key, _) = SigningKey::generate().unwrap();
        let payload = br#"{"id":"00112233445566778899aabbccddeeff","licensee":"Al-Khandaq offline #001","issued":"2026-11-02T00:00:00Z","expires":"2027-12-02T00:00:00Z","features":["fix"],"valid_days":30}"#;
        let sig = key.pair.sign(&signed_message(payload));
        let text = format!("KQL1.{}.{}", URL_SAFE_NO_PAD.encode(payload), URL_SAFE_NO_PAD.encode(sig.as_ref()));
        let l = verify(&text, &[key.public()]).unwrap().licence;
        assert_eq!(l.granted(), feature::ORG);
        assert!(l.is_trial(), "start-at-install keys are trials");
        assert_eq!(l.standing(l.issued, None, None), Standing::Valid);
        // Without a features field at all: valid, grants nothing.
        let bare = br#"{"id":"00112233445566778899aabbccddeeff","licensee":"Old","issued":"2026-11-02T00:00:00Z","expires":"2027-12-02T00:00:00Z"}"#;
        let sig = key.pair.sign(&signed_message(bare));
        let text = format!("KQL1.{}.{}", URL_SAFE_NO_PAD.encode(bare), URL_SAFE_NO_PAD.encode(sig.as_ref()));
        let l = verify(&text, &[key.public()]).unwrap().licence;
        assert!(l.granted().is_empty() && !l.is_trial());
    }
}
