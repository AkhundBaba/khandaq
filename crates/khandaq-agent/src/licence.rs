//! Licence enforcement (format and signatures: `khandaq-licence`).
//!
//! Al-Khandaq is free for personal and home use. With no licence at all the
//! agent scans, monitors, reports and runs every single-machine action, fix,
//! hardening profile and rollback. Nothing in this module can refuse a fix;
//! what a fix still needs is an administrator's approval (`acl`), which has
//! nothing to do with licences.
//!
//! A licence ("organisation key") only unlocks organisation features, by
//! name (`khandaq_licence::feature`): `org.fleet`, `org.reports`,
//! `org.policy` and `org.mirror`. Code that enters one of them asks
//! [`Licensing::has_feature`] or [`Licensing::require_feature`], which answers
//! [`NEEDS_LICENCE`] without a usable key that grants it. Keys issued before
//! feature flags (`features: ["fix"]`) grant all four.
//!
//! The licence comes from one of two places:
//! - `state/licence.key` in the data folder, written by `install_licence`
//!   (the app's licence settings, `khandaq licence install`);
//! - `[licence] key = "KQL1..."` in agent.toml, written by the installers
//!   (`LICENCE_KEY=` on the MSI command line) or by hand.
//!
//! When both verify, the one that is usable now and runs longest wins.
//!
//! The ledger ([`LedgerData`]) exists for time-limited trial keys only: keys
//! whose period starts at their first install (`valid_days`). It is what
//! stops reinstalling for a fresh trial: the latest time the agent has seen,
//! and when each trial key was first installed. It is kept twice, merged on
//! read (latest clock, earliest activation):
//! - `state/licence-ledger.json` in the data folder, which an uninstall that
//!   deletes data removes;
//! - a system copy that no uninstall touches: the `Ledger` value of
//!   `HKLM\SOFTWARE\Akhund Baba\Al-Khandaq Licence` on Windows,
//!   `/var/lib/khandaq-licence/ledger.json` on Linux (not part of the package,
//!   so `apt purge` leaves it).
//!
//! So a trial key installed again, after any reinstall, keeps its first
//! install date and runs out on the same day. While a trial key is loaded, a
//! clock more than [`CLOCK_TOLERANCE`] behind the recorded time is
//! `clock_back` and the organisation features wait, so turning the clock back
//! does not revive an expired trial either; it clears itself once the clock
//! is right. Nothing lowers the mark: an administrator who set the clock far
//! ahead by mistake must delete both copies (docs/licensing.md).
//!
//! The ledger never touches a computer without a trial key: with no key, or
//! with a fixed-date key, nothing is recorded, the clock is not compared and
//! the state is never `clock_back`. And whatever the ledger says, fixes run.
//!
//! The licence and ledger files are read by path: a licence is only trusted
//! after its signature checks out, and a planted ledger can only make the
//! agent stricter about a trial (later clock, earlier activations) once merged.

use std::collections::BTreeMap;
use std::io;
use std::sync::Mutex;

use khandaq_core::ipc::{LicenceState, LicenceStatus};
use khandaq_licence::{PublicKey, Standing, Verified};
use khandaq_time::{TimeDelta, UtcTimestamp};
use serde::{Deserialize, Serialize};

use crate::paths::Paths;

pub use khandaq_core::ipc::NEEDS_LICENCE;

/// In the `state` folder.
const LICENCE_FILE: &str = "licence.key";
const LEDGER_FILE: &str = "licence-ledger.json";
/// How far the clock may go back (time zone and NTP fixes, a dead CMOS battery
/// before the first sync) before it counts as turned back.
pub const CLOCK_TOLERANCE: TimeDelta = TimeDelta::days(2);
/// The clock mark is written at most this often.
const CLOCK_STEP: TimeDelta = TimeDelta::hours(1);
type Loaded = Option<Result<Verified, String>>;

/// What the agent remembers about licences on this machine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerData {
    /// Latest time seen.
    #[serde(default)]
    pub clock: Option<UtcTimestamp>,
    /// Trial licence id -> its first install.
    #[serde(default)]
    pub activations: BTreeMap<String, UtcTimestamp>,
}

impl LedgerData {
    /// Keeps the later clock and the earlier activation of each licence.
    fn merge(&mut self, other: LedgerData) {
        self.clock = self.clock.max(other.clock);
        for (id, at) in other.activations {
            self.activations.entry(id).and_modify(|a| *a = (*a).min(at)).or_insert(at);
        }
    }
}

/// Where the system copy of the ledger lives.
pub enum Ledger {
    /// Registry (Windows) or `/var/lib/khandaq-licence` (Linux and macOS).
    System,
    /// Shared between agents in one test, standing in for the registry.
    #[cfg(test)]
    Memory(std::sync::Arc<Mutex<LedgerData>>),
}

impl Ledger {
    fn read(&self) -> Option<LedgerData> {
        match self {
            Ledger::System => system::read(),
            #[cfg(test)]
            Ledger::Memory(m) => Some(lock(m).clone()),
        }
    }

    fn write(&self, data: &LedgerData) -> io::Result<()> {
        match self {
            Ledger::System => system::write(&serde_json::to_string(data).map_err(io::Error::other)?),
            #[cfg(test)]
            Ledger::Memory(m) => {
                *lock(m) = data.clone();
                Ok(())
            }
        }
    }
}

pub struct Licensing {
    /// `None`: nothing is read from or written to the data folder (tests).
    paths: Option<Paths>,
    ledger: Ledger,
    keys: Vec<PublicKey>,
    machine: Option<String>,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    installed: Loaded,
    configured: Loaded,
    ledger: LedgerData,
    /// Last state logged, so changes are logged once.
    logged: Option<LicenceState>,
}

impl Licensing {
    /// Reads the installed licence and both ledger copies and checks
    /// `config_key` (agent.toml).
    pub fn load(paths: &Paths, config_key: Option<&str>) -> Self {
        Self::load_with(paths, config_key, Ledger::System)
    }

    pub fn load_with(paths: &Paths, config_key: Option<&str>, ledger: Ledger) -> Self {
        let keys = khandaq_licence::keys::trusted();
        let read = |name: &str| std::fs::read_to_string(paths.state_dir().join(name)).ok();
        let installed = read(LICENCE_FILE).map(|text| khandaq_licence::verify(&text, &keys).map_err(|e| e.to_string()));
        let configured = config_key.map(|text| khandaq_licence::verify(text, &keys).map_err(|e| e.to_string()));
        let mut data = read(LEDGER_FILE).and_then(|t| serde_json::from_str::<LedgerData>(&t).ok()).unwrap_or_default();
        if let Some(system) = ledger.read() {
            data.merge(system);
        }
        if keys.iter().all(PublicKey::is_development) {
            tracing::warn!("this build trusts no release licence key; only development licences work");
        }
        Self {
            paths: Some(paths.clone()),
            ledger,
            keys,
            machine: machine_id().map(|id| khandaq_licence::machine_code(&id)),
            inner: Mutex::new(Inner { installed, configured, ledger: data, logged: None }),
        }
    }

    /// No data folder; the ledger is `ledger`, `installed` is checked against `keys`.
    #[cfg(test)]
    pub fn in_memory_with(keys: Vec<PublicKey>, machine: Option<String>, installed: Option<&str>, ledger: Ledger) -> Self {
        let installed = installed.map(|t| khandaq_licence::verify(t, &keys).map_err(|e| e.to_string()));
        let data = ledger.read().unwrap_or_default();
        Self { paths: None, ledger, keys, machine, inner: Mutex::new(Inner { installed, ledger: data, ..Inner::default() }) }
    }

    /// [`Licensing::in_memory_with`] and a ledger of its own.
    #[cfg(test)]
    pub fn in_memory(keys: Vec<PublicKey>, machine: Option<String>, installed: Option<&str>) -> Self {
        Self::in_memory_with(keys, machine, installed, Ledger::Memory(Default::default()))
    }

    /// A key with every organisation feature for a year, signed with the
    /// development key.
    #[cfg(test)]
    pub fn licensed_for_tests() -> Self {
        let key = tests::licence_key(TimeDelta::days(365), None);
        Self::in_memory(vec![khandaq_licence::keys::development()], None, Some(&key))
    }

    pub fn status(&self) -> LicenceStatus {
        self.status_at(UtcTimestamp::now())
    }

    pub fn status_at(&self, now: UtcTimestamp) -> LicenceStatus {
        let mut inner = lock(&self.inner);
        // The ledger is for trial keys only: without one loaded nothing is
        // recorded and the clock is not compared.
        let trial = inner.has_trial();
        let mut changed = false;
        let clock_back = trial && inner.clock_is_back(now);
        if trial && !clock_back {
            changed |= self.activate(&mut inner, now);
            if inner.ledger.clock.is_none_or(|mark| now >= mark + CLOCK_STEP) {
                inner.ledger.clock = Some(now);
                changed = true;
            }
        }
        let mut status = evaluate(&inner, now, self.machine.as_deref());
        if clock_back {
            let mark = inner.ledger.clock.unwrap_or(now);
            status.state = LicenceState::ClockBack;
            status.org_features.clear();
            status.problem = Some(format!(
                "the clock ({}) is earlier than a time this agent has already seen ({}); correct the date and time to use the organisation features",
                now.strftime("%Y-%m-%d %H:%M UTC"),
                mark.strftime("%Y-%m-%d %H:%M UTC")
            ));
        }
        if changed {
            self.persist(&inner.ledger);
        }
        if inner.logged != Some(status.state) {
            inner.logged = Some(status.state);
            log(&status);
        }
        status
    }

    /// Records the first install of every trial licence that is usable now
    /// and has none yet. Returns whether anything was recorded.
    fn activate(&self, inner: &mut Inner, now: UtcTimestamp) -> bool {
        let mut fresh = Vec::new();
        for v in inner.verified() {
            let l = &v.licence;
            if l.is_trial() && !inner.ledger.activations.contains_key(&l.id) && l.standing(now, self.machine.as_deref(), None).usable() {
                fresh.push((l.id.clone(), l.licensee.clone()));
            }
        }
        for (id, licensee) in &fresh {
            tracing::info!(id = %id, licensee = %licensee, "trial key activated: its period starts now");
            inner.ledger.activations.insert(id.clone(), now);
        }
        !fresh.is_empty()
    }

    /// Writes both ledger copies; a failure is logged, never fatal.
    fn persist(&self, data: &LedgerData) {
        if let Err(e) = self.ledger.write(data) {
            tracing::debug!(error = %e, "could not write the system licence ledger");
        }
        if let Some(paths) = &self.paths {
            let json = serde_json::to_vec(data).unwrap_or_default();
            if let Err(e) = paths.state().and_then(|dir| dir.write_atomic(LEDGER_FILE, &json)) {
                tracing::debug!(error = %e, "could not write the licence ledger");
            }
        }
    }

    /// Whether the organisation feature `name` (`khandaq_licence::feature`)
    /// may be used now: a usable key grants it. Never ask this about a
    /// single-machine feature: those are free.
    pub fn has_feature(&self, name: &str) -> bool {
        self.status().org_features.iter().any(|f| f == name)
    }

    /// `Err(NEEDS_LICENCE)` unless [`Licensing::has_feature`]. Call it where
    /// an organisation feature is entered.
    pub fn require_feature(&self, name: &str) -> Result<(), String> {
        if self.has_feature(name) {
            Ok(())
        } else {
            tracing::warn!(feature = name, "organisation feature refused: no usable organisation key grants it");
            Err(NEEDS_LICENCE.into())
        }
    }

    /// Checks `text` and, if it is usable on this machine now, saves it as the
    /// installed licence. `by` is the verified administrator, for the log.
    pub fn install(&self, text: &str, by: &str) -> Result<LicenceStatus, String> {
        let verified = khandaq_licence::verify(text, &self.keys).map_err(|e| e.to_string())?;
        let now = UtcTimestamp::now();
        let activated = lock(&self.inner).ledger.activations.get(&verified.licence.id).copied();
        let standing = verified.licence.standing(now, self.machine.as_deref(), activated);
        if !standing.usable() {
            let why = match activated {
                Some(at) if standing == Standing::Expired => format!(
                    "it was first installed on this computer on {} and ran out on {}; reinstalling does not restart it",
                    at.strftime("%Y-%m-%d"),
                    verified.licence.expires_at(Some(at)).strftime("%Y-%m-%d")
                ),
                _ => standing_problem(standing, &verified, activated),
            };
            return Err(format!("this licence cannot be used here: {why}"));
        }
        // Only a trial is tied to the clock mark.
        if verified.licence.is_trial() && lock(&self.inner).clock_is_back(now) {
            return Err("this computer's clock is behind a time the agent has already seen; correct the date and time first".into());
        }
        if let Some(paths) = &self.paths {
            let line = format!("{}\n", khandaq_licence::normalize(text));
            paths.state().and_then(|dir| dir.write_atomic(LICENCE_FILE, line.as_bytes())).map_err(|e| {
                tracing::error!(error = %e, "could not save the licence");
                "the agent could not save the licence".to_owned()
            })?;
        }
        let l = &verified.licence;
        tracing::info!(licensee = %l.licensee, id = %l.id, expires = %l.expires, by, "licence installed");
        lock(&self.inner).installed = Some(Ok(verified));
        Ok(self.status_at(now))
    }
}

impl Inner {
    /// The loaded licences whose signature checked out.
    fn verified(&self) -> impl Iterator<Item = &Verified> {
        [&self.installed, &self.configured].into_iter().flatten().flatten()
    }

    /// A trial key is loaded, whatever its standing.
    fn has_trial(&self) -> bool {
        self.verified().any(|v| v.licence.is_trial())
    }

    fn clock_is_back(&self, now: UtcTimestamp) -> bool {
        self.ledger.clock.is_some_and(|mark| now + CLOCK_TOLERANCE < mark)
    }
}

/// The status from the loaded licences, before the clock check.
fn evaluate(inner: &Inner, now: UtcTimestamp, machine: Option<&str>) -> LicenceStatus {
    let candidates = [("installed", &inner.installed), ("config", &inner.configured)];
    let activated = |v: &Verified| inner.ledger.activations.get(&v.licence.id).copied();
    let rank = |s: Standing| match s {
        Standing::Valid => 3,
        Standing::Grace => 2,
        Standing::Expired | Standing::NotYetValid => 1,
        Standing::OtherMachine => 0,
    };
    let best = candidates
        .iter()
        .filter_map(|(source, loaded)| match loaded {
            Some(Ok(v)) => Some((*source, v, v.licence.standing(now, machine, activated(v)))),
            _ => None,
        })
        .max_by_key(|(_, v, standing)| (rank(*standing), v.licence.expires_at(activated(v))));
    let machine_code = machine.unwrap_or_default().to_owned();
    let Some((source, verified, standing)) = best else {
        let problem = candidates.iter().find_map(|(source, loaded)| match loaded {
            Some(Err(e)) => Some(format!("{source} licence: {e}")),
            _ => None,
        });
        return LicenceStatus {
            state: if problem.is_some() { LicenceState::Invalid } else { LicenceState::Missing },
            fixes_allowed: true,
            org_features: Vec::new(),
            licensee: None,
            licence_id: None,
            issued: None,
            expires: None,
            grace_until: None,
            activated_at: None,
            features: Vec::new(),
            machine_bound: false,
            machine_code,
            development_key: false,
            source: None,
            // No key is the normal, free state: nothing is wrong.
            problem,
        };
    };
    let l = &verified.licence;
    let at = activated(verified);
    let state = match standing {
        Standing::Valid => LicenceState::Valid,
        Standing::Grace => LicenceState::Grace,
        Standing::Expired => LicenceState::Expired,
        Standing::NotYetValid => LicenceState::NotYetValid,
        Standing::OtherMachine => LicenceState::OtherMachine,
    };
    let org_features: Vec<String> = if standing.usable() { l.granted().into_iter().map(str::to_owned).collect() } else { Vec::new() };
    let problem = match standing {
        Standing::Valid if org_features.is_empty() => Some("this key does not include any organisation feature".to_owned()),
        Standing::Valid => None,
        s => Some(standing_problem(s, verified, at)),
    };
    LicenceStatus {
        state,
        fixes_allowed: true,
        org_features,
        licensee: Some(l.licensee.clone()),
        licence_id: Some(l.id.clone()),
        issued: Some(l.issued),
        expires: Some(l.expires_at(at)),
        grace_until: Some(l.grace_until(at)),
        activated_at: at,
        features: l.features.clone(),
        machine_bound: l.machine.is_some(),
        machine_code,
        development_key: verified.key.development,
        source: Some(source.to_owned()),
        problem,
    }
}

fn standing_problem(standing: Standing, v: &Verified, activated: Option<UtcTimestamp>) -> String {
    let l = &v.licence;
    match standing {
        Standing::Valid => "none".into(),
        Standing::Grace => format!(
            "the licence expired on {}; organisation features stop after {}",
            l.expires_at(activated).strftime("%Y-%m-%d"),
            l.grace_until(activated).strftime("%Y-%m-%d")
        ),
        Standing::Expired if l.starts_at_install() && activated.is_none() => {
            format!("the licence had to be installed by {}", l.expires.strftime("%Y-%m-%d"))
        }
        Standing::Expired => format!("the licence expired on {}", l.expires_at(activated).strftime("%Y-%m-%d")),
        Standing::NotYetValid => format!("the licence is valid from {}; check the clock", l.issued.strftime("%Y-%m-%d")),
        Standing::OtherMachine => {
            format!("the licence is for machine {}, not this one", l.machine.as_deref().unwrap_or("?"))
        }
    }
}

fn log(s: &LicenceStatus) {
    let licensee = s.licensee.as_deref().unwrap_or("-");
    let problem = s.problem.as_deref().unwrap_or("");
    let features = s.org_features.join(",");
    match s.state {
        LicenceState::Missing => tracing::info!("no organisation key: free personal use, every single-machine feature and fix is on"),
        LicenceState::Valid => {
            tracing::info!(licensee, expires = ?s.expires, features, development = s.development_key, "organisation key valid")
        }
        state => tracing::warn!(?state, licensee, features, "organisation key: {problem} (scans and fixes are not affected)"),
    }
}

/// The system copy of the ledger.
#[cfg(windows)]
mod system {
    use std::io;

    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, KEY_WRITE};

    use super::LedgerData;

    /// Not under `...\Al-Khandaq`, and no installer component writes it, so
    /// no uninstall or upgrade removes it.
    const KEY: &str = r"SOFTWARE\Akhund Baba\Al-Khandaq Licence";
    const VALUE: &str = "Ledger";

    pub fn read() -> Option<LedgerData> {
        let key = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(KEY, KEY_READ | KEY_WOW64_64KEY).ok()?;
        serde_json::from_str(&key.get_value::<String, _>(VALUE).ok()?).ok()
    }

    pub fn write(json: &str) -> io::Result<()> {
        let (key, _) = RegKey::predef(HKEY_LOCAL_MACHINE).create_subkey_with_flags(KEY, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY)?;
        key.set_value(VALUE, &json)
    }
}

#[cfg(not(windows))]
mod system {
    use std::io::{self, Write};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::path::Path;

    use super::LedgerData;

    /// Outside `/var/lib/khandaq`, which `apt purge` deletes.
    const DIR: &str = "/var/lib/khandaq-licence";
    const FILE: &str = "/var/lib/khandaq-licence/ledger.json";

    pub fn read() -> Option<LedgerData> {
        serde_json::from_str(&std::fs::read_to_string(FILE).ok()?).ok()
    }

    pub fn write(json: &str) -> io::Result<()> {
        if !Path::new(DIR).is_dir() {
            std::fs::DirBuilder::new().mode(0o700).create(DIR)?;
        }
        let tmp = format!("{FILE}.tmp");
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(json.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, FILE)
    }
}

/// The OS machine id behind [`khandaq_licence::machine_code`].
#[cfg(windows)]
fn machine_id() -> Option<String> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};
    let key =
        RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(r"SOFTWARE\Microsoft\Cryptography", KEY_READ | KEY_WOW64_64KEY).ok()?;
    key.get_value::<String, _>("MachineGuid").ok().filter(|s| !s.trim().is_empty())
}

/// The hardware UUID from `ioreg -rd1 -c IOPlatformExpertDevice`:
/// `"IOPlatformUUID" = "..."`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_platform_uuid(ioreg: &str) -> Option<String> {
    let line = ioreg.lines().find(|l| l.contains("\"IOPlatformUUID\""))?;
    let (_, value) = line.split_once('=')?;
    Some(value.trim().trim_matches('"').to_owned()).filter(|s| !s.is_empty())
}

#[cfg(target_os = "macos")]
fn machine_id() -> Option<String> {
    let out = std::process::Command::new("/usr/sbin/ioreg").args(["-rd1", "-c", "IOPlatformExpertDevice"]).output().ok()?;
    parse_platform_uuid(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(not(any(windows, target_os = "macos")))]
fn machine_id() -> Option<String> {
    ["/etc/machine-id", "/var/lib/dbus/machine-id"]
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use std::sync::Arc;

    use khandaq_licence::{Licence, SigningKey, development_signer, feature};

    /// Every organisation feature, on fixed dates.
    pub fn licence(valid_for: TimeDelta, machine: Option<String>) -> Licence {
        let now = UtcTimestamp::now();
        let expires = now + valid_for;
        Licence {
            id: khandaq_licence::new_id().unwrap(),
            licensee: "Test Org".into(),
            issued: expires.min(now) - TimeDelta::days(1),
            expires,
            features: feature::ORG.iter().map(|f| (*f).to_owned()).collect(),
            machine,
            valid_days: None,
        }
    }

    /// A development-signed licence key valid for `valid_for` from now.
    pub fn licence_key(valid_for: TimeDelta, machine: Option<String>) -> String {
        development_signer().sign(&licence(valid_for, machine))
    }

    /// A key that grants only `features`.
    fn key_with(features: &[&str]) -> String {
        let mut l = licence(TimeDelta::days(30), None);
        l.features = features.iter().map(|f| (*f).to_owned()).collect();
        development_signer().sign(&l)
    }

    /// A trial key: `days` from first install, installable for a year.
    fn trial_key(days: u32) -> String {
        let mut l = licence(TimeDelta::days(365 + i64::from(days)), None);
        l.valid_days = Some(days);
        development_signer().sign(&l)
    }

    fn dev() -> Vec<PublicKey> {
        vec![khandaq_licence::keys::development()]
    }

    fn org(s: &LicenceStatus) -> Vec<&str> {
        s.org_features.iter().map(String::as_str).collect()
    }

    /// The free model: no key is not a problem and takes nothing away from a
    /// single computer. Only the organisation features are closed.
    #[test]
    fn without_a_key_everything_personal_works_and_only_org_features_are_closed() {
        let l = Licensing::in_memory(dev(), None, None);
        let s = l.status();
        assert_eq!((s.state, s.fixes_allowed, s.problem.as_deref()), (LicenceState::Missing, true, None));
        assert!(s.org_features.is_empty());
        for f in feature::ORG {
            assert!(!l.has_feature(f), "{f} must need a key");
            assert_eq!(l.require_feature(f), Err(NEEDS_LICENCE.into()));
        }
    }

    #[test]
    fn a_key_opens_exactly_the_features_it_carries() {
        let l = Licensing::in_memory(dev(), None, Some(&key_with(&[feature::ORG_REPORTS, feature::ORG_MIRROR])));
        let s = l.status();
        assert_eq!((s.state, s.fixes_allowed), (LicenceState::Valid, true));
        assert_eq!(org(&s), [feature::ORG_REPORTS, feature::ORG_MIRROR]);
        assert_eq!(l.require_feature(feature::ORG_REPORTS), Ok(()));
        assert_eq!(l.require_feature(feature::ORG_MIRROR), Ok(()));
        assert_eq!(l.require_feature(feature::ORG_FLEET), Err(NEEDS_LICENCE.into()));
        assert_eq!(l.require_feature(feature::ORG_POLICY), Err(NEEDS_LICENCE.into()));
        // Not a feature at all: nothing grants a name the agent does not know.
        assert!(!l.has_feature("fix") && !l.has_feature("org.future"));
    }

    /// Keys issued before feature flags carry `fix`: all four features.
    #[test]
    fn a_key_from_before_feature_flags_grants_every_org_feature() {
        let l = Licensing::in_memory(dev(), None, Some(&key_with(&[feature::LEGACY_FIX])));
        let s = l.status();
        assert_eq!(s.state, LicenceState::Valid);
        assert_eq!(s.features, ["fix"], "the key's own names are reported unchanged");
        assert_eq!(org(&s), feature::ORG);
        assert!(feature::ORG.iter().all(|f| l.has_feature(f)));
    }

    #[test]
    fn valid_grace_and_expired() {
        let valid = Licensing::in_memory(dev(), None, Some(&licence_key(TimeDelta::days(30), None)));
        let s = valid.status();
        assert_eq!((s.state, s.development_key), (LicenceState::Valid, true));
        assert_eq!(s.licensee.as_deref(), Some("Test Org"));
        assert!(valid.has_feature(feature::ORG_FLEET));

        let grace = Licensing::in_memory(dev(), None, Some(&licence_key(TimeDelta::days(-3), None)));
        assert_eq!((grace.status().state, grace.has_feature(feature::ORG_FLEET)), (LicenceState::Grace, true));

        let expired = Licensing::in_memory(dev(), None, Some(&licence_key(TimeDelta::days(-30), None)));
        let s = expired.status();
        assert_eq!((s.state, expired.has_feature(feature::ORG_FLEET)), (LicenceState::Expired, false));
        assert!(s.fixes_allowed, "an expired organisation key never turns fixes off");
    }

    #[test]
    fn foreign_and_damaged_licences_are_invalid_and_fixes_stay_on() {
        let (other, _) = SigningKey::generate().unwrap();
        let foreign = other.sign(&licence(TimeDelta::days(30), None));
        let l = Licensing::in_memory(dev(), None, Some(&foreign));
        let s = l.status();
        assert_eq!((s.state, s.fixes_allowed), (LicenceState::Invalid, true));
        assert!(s.org_features.is_empty());
        assert!(s.problem.unwrap().contains("not issued by Akhund Baba"));
        let damaged = Licensing::in_memory(dev(), None, Some("KQL1.x.y")).status();
        assert_eq!((damaged.state, damaged.fixes_allowed), (LicenceState::Invalid, true));
    }

    #[test]
    fn a_key_without_features_grants_nothing() {
        let l = Licensing::in_memory(dev(), None, Some(&key_with(&[])));
        let s = l.status();
        assert_eq!((s.state, s.fixes_allowed), (LicenceState::Valid, true));
        assert!(s.org_features.is_empty());
        assert!(s.problem.unwrap().contains("organisation feature"));
    }

    #[test]
    fn machine_bound_licences_only_work_on_their_machine() {
        let here = khandaq_licence::machine_code("this-machine");
        let key = licence_key(TimeDelta::days(30), Some(here.clone()));
        assert!(Licensing::in_memory(dev(), Some(here.clone()), Some(&key)).has_feature(feature::ORG_FLEET));
        let elsewhere = Licensing::in_memory(dev(), Some(khandaq_licence::machine_code("other")), Some(&key));
        let s = elsewhere.status();
        assert_eq!((s.state, s.machine_bound, s.fixes_allowed), (LicenceState::OtherMachine, true, true));
        assert!(s.org_features.is_empty());
    }

    #[test]
    fn the_longer_usable_licence_wins() {
        let mut l = Licensing::in_memory(dev(), None, Some(&licence_key(TimeDelta::days(-30), None)));
        l.inner.get_mut().unwrap().configured =
            Some(khandaq_licence::verify(&licence_key(TimeDelta::days(10), None), &dev()).map_err(|e| e.to_string()));
        let s = l.status();
        assert_eq!((s.state, s.source.as_deref()), (LicenceState::Valid, Some("config")));
    }

    /// With a trial key, a clock turned back holds the organisation features
    /// (and only those) until it is right again.
    #[test]
    fn turning_the_clock_back_holds_a_trials_org_features_until_it_is_right() {
        let l = Licensing::in_memory(dev(), None, Some(&trial_key(30)));
        let now = UtcTimestamp::now();
        assert_eq!(org(&l.status_at(now)), feature::ORG);
        let back = l.status_at(now - TimeDelta::days(5));
        assert_eq!((back.state, back.fixes_allowed), (LicenceState::ClockBack, true));
        assert!(back.org_features.is_empty());
        assert!(!l.status_at(now - TimeDelta::hours(30)).org_features.is_empty(), "within the tolerance");
        assert!(!l.status_at(now + TimeDelta::minutes(1)).org_features.is_empty(), "fine again once the clock is right");
    }

    /// The ledger is for trial keys only. Without a key, even a ledger left
    /// by an earlier trial (a clock mark far ahead) changes nothing, nothing
    /// is written, and the clock can move freely.
    #[test]
    fn the_ledger_does_not_apply_without_a_key() {
        let now = UtcTimestamp::now();
        let left_behind = LedgerData {
            clock: Some(now + TimeDelta::days(400)),
            activations: BTreeMap::from([("an-old-trial".into(), now - TimeDelta::days(90))]),
        };
        let registry = Arc::new(Mutex::new(left_behind.clone()));
        let l = Licensing::in_memory_with(dev(), None, None, Ledger::Memory(registry.clone()));
        for at in [now, now - TimeDelta::days(3650), now + TimeDelta::days(3650)] {
            let s = l.status_at(at);
            assert_eq!((s.state, s.fixes_allowed, s.problem), (LicenceState::Missing, true, None), "at {at}");
        }
        assert_eq!(*lock(&registry), left_behind, "keyless use never writes the ledger");

        // And a fresh machine without a key gets no ledger at all.
        let fresh = Arc::new(Mutex::new(LedgerData::default()));
        Licensing::in_memory_with(dev(), None, None, Ledger::Memory(fresh.clone())).status();
        assert_eq!(*lock(&fresh), LedgerData::default());
    }

    /// A fixed-date key is not a trial: no activation, no clock mark, and a
    /// clock mark left by a trial does not hold it.
    #[test]
    fn the_ledger_does_not_apply_to_fixed_date_keys() {
        let now = UtcTimestamp::now();
        let registry = Arc::new(Mutex::new(LedgerData { clock: Some(now + TimeDelta::days(20)), ..LedgerData::default() }));
        let l = Licensing::in_memory_with(dev(), None, None, Ledger::Memory(registry.clone()));
        let s = l.install(&licence_key(TimeDelta::days(30), None), "PC\\amr").unwrap();
        assert_eq!((s.state, s.activated_at), (LicenceState::Valid, None));
        assert_eq!(org(&s), feature::ORG);
        assert!(lock(&registry).activations.is_empty());
        assert_eq!(lock(&registry).clock, Some(now + TimeDelta::days(20)), "not updated either");
    }

    #[test]
    fn install_accepts_only_usable_licences() {
        let l = Licensing::in_memory(dev(), None, None);
        assert!(l.install("not a licence", "PC\\amr").is_err());
        let expired = l.install(&licence_key(TimeDelta::days(-30), None), "PC\\amr").unwrap_err();
        assert!(expired.contains("expired"), "{expired}");
        let other = l.install(&licence_key(TimeDelta::days(30), Some(khandaq_licence::machine_code("x"))), "PC\\amr");
        assert!(other.unwrap_err().contains("not this one"));
        assert_eq!(l.status().state, LicenceState::Missing, "a refused key leaves the free state as it was");

        let s = l.install(&format!("# a comment\n{}\n", licence_key(TimeDelta::days(30), None)), "PC\\amr").unwrap();
        assert_eq!((s.state, s.source.as_deref()), (LicenceState::Valid, Some("installed")));
        assert_eq!(org(&s), feature::ORG);
    }

    #[test]
    fn trial_keys_run_from_their_first_install() {
        let l = Licensing::in_memory(dev(), None, None);
        let s = l.install(&trial_key(30), "PC\\amr").unwrap();
        let at = s.activated_at.expect("activated on install");
        assert_eq!(s.expires, Some(at + TimeDelta::days(30)));
        assert_eq!(org(&s), feature::ORG);
        assert_eq!(l.status_at(at + TimeDelta::days(29)).state, LicenceState::Valid);
        assert_eq!(l.status_at(at + TimeDelta::days(33)).state, LicenceState::Grace);
        let over = l.status_at(at + TimeDelta::days(40));
        assert_eq!((over.state, over.fixes_allowed), (LicenceState::Expired, true));
        assert!(over.org_features.is_empty());
    }

    /// The cheat: uninstall with "delete data", reinstall, install the same
    /// trial key. The system ledger survives, so the key keeps its first
    /// install date. The computer itself is never held: fixes stay on.
    #[test]
    fn reinstalling_does_not_restart_a_trial() {
        let registry = Arc::new(Mutex::new(LedgerData::default()));
        let key = trial_key(30);
        let first = Licensing::in_memory_with(dev(), None, None, Ledger::Memory(registry.clone()));
        let activated = first.install(&key, "PC\\amr").unwrap().activated_at.unwrap();

        // Pretend the first install happened 40 days ago (period and grace over).
        let id = khandaq_licence::peek(&key).unwrap().id;
        lock(&registry).activations.insert(id, activated - TimeDelta::days(40));
        lock(&registry).clock = Some(UtcTimestamp::now());

        // Fresh data folder (nothing installed), same machine.
        let reinstalled = Licensing::in_memory_with(dev(), None, None, Ledger::Memory(registry.clone()));
        let refused = reinstalled.install(&key, "PC\\amr").unwrap_err();
        assert!(refused.contains("reinstalling does not restart it"), "{refused}");
        let s = reinstalled.status();
        assert_eq!((s.state, s.fixes_allowed), (LicenceState::Missing, true));
        assert!(!reinstalled.has_feature(feature::ORG_FLEET));

        // Through agent.toml instead of an install: same answer.
        let mut via_config = Licensing::in_memory_with(dev(), None, None, Ledger::Memory(registry));
        via_config.inner.get_mut().unwrap().configured = Some(khandaq_licence::verify(&key, &dev()).map_err(|e| e.to_string()));
        let s = via_config.status();
        assert_eq!((s.state, s.fixes_allowed), (LicenceState::Expired, true));
        assert!(s.org_features.is_empty());
    }

    /// The other cheat: after a reinstall, turn the clock back to when the trial was valid.
    #[test]
    fn the_clock_mark_survives_a_reinstall_and_a_trial_install_does_not_reset_it() {
        let registry = Arc::new(Mutex::new(LedgerData::default()));
        let now = UtcTimestamp::now();
        let key = trial_key(30);
        Licensing::in_memory_with(dev(), None, Some(&key), Ledger::Memory(registry.clone())).status_at(now);
        assert!(lock(&registry).clock.is_some(), "a loaded trial key keeps the clock mark");

        // The mark is ahead of the clock now, as after turning the clock back.
        lock(&registry).clock = Some(now + TimeDelta::days(20));
        let reinstalled = Licensing::in_memory_with(dev(), None, None, Ledger::Memory(registry));
        assert_eq!(reinstalled.status_at(now).state, LicenceState::Missing, "no key: the mark holds nothing");
        // The trial cannot be installed while the clock is behind the mark...
        let refused = reinstalled.install(&key, "PC\\amr").unwrap_err();
        assert!(refused.contains("clock"), "{refused}");
        // ...and, loaded through agent.toml, it reports the clock instead of running.
        let mut via_config = reinstalled;
        via_config.inner.get_mut().unwrap().configured = Some(khandaq_licence::verify(&key, &dev()).map_err(|e| e.to_string()));
        let s = via_config.status_at(now);
        assert_eq!((s.state, s.fixes_allowed), (LicenceState::ClockBack, true));
        assert!(s.org_features.is_empty());
    }

    #[test]
    fn platform_uuid_is_read_from_ioreg() {
        let out = "+-o J316sAP  <class IOPlatformExpertDevice>\n    {\n      \"IOPlatformSerialNumber\" = \"X\"\n      \"IOPlatformUUID\" = \"1A2B3C4D-0000-1111-2222-333344445555\"\n    }\n";
        assert_eq!(parse_platform_uuid(out).as_deref(), Some("1A2B3C4D-0000-1111-2222-333344445555"));
        assert_eq!(parse_platform_uuid("nothing here"), None);
    }

    #[test]
    fn ledgers_merge_to_the_stricter_value() {
        let t = UtcTimestamp::now();
        let mut a = LedgerData { clock: Some(t), activations: BTreeMap::from([("x".into(), t)]) };
        a.merge(LedgerData {
            clock: Some(t + TimeDelta::days(1)),
            activations: BTreeMap::from([("x".into(), t - TimeDelta::days(3)), ("y".into(), t)]),
        });
        assert_eq!(a.clock, Some(t + TimeDelta::days(1)));
        assert_eq!(a.activations["x"], t - TimeDelta::days(3));
        assert_eq!(a.activations.len(), 2);
    }

    #[test]
    fn files_are_read_back_from_the_data_folder() {
        let dir = std::env::temp_dir().join(format!("kq-licence-{}", khandaq_licence::new_id().unwrap()));
        let paths = Paths::new(&dir);
        paths.create().unwrap();
        let registry = || Ledger::Memory(Default::default());
        // Keyless: no ledger file appears in the data folder.
        Licensing::load_with(&paths, None, registry()).status();
        assert!(!paths.state_dir().join(LEDGER_FILE).exists(), "keyless use writes no ledger");
        let first = Licensing::load_with(&paths, None, registry());
        let key = trial_key(30);
        first.install(&key, "PC\\amr").unwrap();
        // A different (empty) system ledger: the data folder copy alone remembers.
        let again = Licensing::load_with(&paths, None, registry());
        let s = again.status();
        assert_eq!(s.state, LicenceState::Valid);
        assert!(s.activated_at.is_some());
        assert!(lock(&again.inner).ledger.clock.is_some());
        drop((first, again, paths));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
