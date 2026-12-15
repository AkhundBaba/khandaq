//! Organisation policy ("Managed by your organisation").
//!
//! An IT department sets policy through Group Policy or Intune on Windows
//! (`HKLM\SOFTWARE\Policies\Akhund Baba\Al-Khandaq`, see the ADMX template in
//! `packaging/windows/admx`), with files in `/etc/khandaq/policy.d/*.toml`
//! on Linux and macOS (read in name order; a later file wins key by key), and
//! on macOS with a configuration profile from an MDM (payload type
//! `org.alkhandaq.agent`, which macOS writes to
//! `/Library/Managed Preferences/org.alkhandaq.agent.plist`; see
//! `packaging/macos/org.alkhandaq.agent.mobileconfig`). On a Mac both apply,
//! the profile winning key by key over the files, as the MDM is the
//! organisation's own channel. Policy is laid over everything else:
//!
//! 1. policy (this module) wins,
//! 2. then `agent.toml`,
//! 3. then what people chose in the app (update settings, antivirus
//!    settings, notification preferences),
//! 4. then the built-in defaults.
//!
//! Only the keys a policy sets are locked; everything else stays editable.
//! The app shows locked controls as "Managed by your organisation" and the
//! agent refuses to act against them whatever a client sends.
//!
//! Both sources share one layout: a registry subkey is a TOML table and a
//! value is a key, all lower case (`updates\security` = `[updates] security`).
//! A registry key whose values are named `1`, `2`, ... is a list (that is how
//! an ADMX `list` element stores it), `REG_MULTI_SZ` is a list too, and a
//! `REG_DWORD` 0/1 is a boolean where the key expects one.
//!
//! A section that cannot be read is skipped and named in
//! [`ManagedPolicy::problems`]; the rest of the policy still applies.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::de::{DeserializeOwned, Deserializer};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::notify_prefs::{Level, NotifyPrefs};
use crate::updates::{Mode, UpdateSettings, Window};

/// Under `HKEY_LOCAL_MACHINE`.
pub const REGISTRY_KEY: &str = r"SOFTWARE\Policies\Akhund Baba\Al-Khandaq";
/// Linux and macOS policy folder.
pub const POLICY_DIR: &str = "/etc/khandaq/policy.d";
/// macOS: where macOS puts the settings of an installed configuration profile.
pub const MANAGED_PREFERENCES: &str = "/Library/Managed Preferences/org.alkhandaq.agent.plist";
/// Debug builds only: read policy files from this folder instead (tests,
/// development on Windows without Group Policy).
pub const DIR_ENV: &str = "KHANDAQ_POLICY_DIR";

/// Every setting an organisation can manage. `None` (or empty) is "not managed".
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ManagedPolicy {
    pub checks: ChecksPolicy,
    pub updates: UpdatesPolicy,
    pub av: AvPolicy,
    pub notifications: NotificationsPolicy,
    pub network: NetworkPolicy,
    pub webhook: WebhookPolicy,
    pub syslog: SyslogPolicy,
    pub event_log: EventLogPolicy,
    pub retention: RetentionPolicy,
    pub self_update: SelfUpdatePolicy,
    pub ai: AiPolicy,
    /// Where the policy came from (registry key, file paths). Empty: no policy.
    #[serde(skip_deserializing)]
    pub sources: Vec<String>,
    /// Sections or files that were skipped, and why.
    #[serde(skip_deserializing)]
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ChecksPolicy {
    /// Check id prefixes that never run (`os.smb1`, `sw.vuln`, `net.`).
    pub disabled: Vec<String>,
    /// Minutes between runs, by check id prefix; the longest prefix wins.
    #[serde(deserialize_with = "lenient_map")]
    pub intervals: BTreeMap<String, u64>,
}

impl ChecksPolicy {
    pub fn is_disabled(&self, check_id: &str) -> bool {
        self.disabled.iter().any(|p| !p.is_empty() && check_id.starts_with(p.as_str()))
    }

    /// The managed interval for `check_id`, if any (at least one minute).
    pub fn interval(&self, check_id: &str) -> Option<Duration> {
        self.intervals
            .iter()
            .filter(|(p, _)| check_id.starts_with(p.as_str()))
            .max_by_key(|(p, _)| p.len())
            .map(|(_, &m)| Duration::from_secs(m.clamp(1, 60 * 24 * 31) * 60))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpdatesPolicy {
    /// Security updates install on their own (`automatic`) or wait (`ask`).
    pub security: Option<Mode>,
    pub other: Option<Mode>,
    /// Maintenance window for automatic installs.
    pub window: Option<Window>,
    #[serde(deserialize_with = "lenient_opt")]
    pub defer_days: Option<u32>,
    /// Restart `automatic` or `ask`.
    pub restart_mode: Option<Mode>,
    /// Restart anyway this many days after an update asked for it.
    #[serde(deserialize_with = "lenient_opt")]
    pub restart_deadline_days: Option<u32>,
    /// Never restart inside these hours.
    pub restart_never_between: Option<Window>,
}

impl UpdatesPolicy {
    /// Lays the managed values over `s`. Out-of-range values are clamped to
    /// what [`UpdateSettings::validate`] accepts.
    pub fn apply(&self, s: &mut UpdateSettings) {
        if let Some(m) = self.security {
            s.security = m;
        }
        if let Some(m) = self.other {
            s.other = m;
        }
        if let Some(w) = self.window.as_ref().filter(|w| w.is_valid()) {
            s.window = Some(w.clone());
        }
        if let Some(d) = self.defer_days {
            s.defer_days = d.min(crate::updates::MAX_DEFER_DAYS);
        }
        if let Some(m) = self.restart_mode {
            s.restart.mode = m;
        }
        if let Some(d) = self.restart_deadline_days {
            s.restart.deadline_days = (d > 0).then(|| d.min(crate::updates::MAX_DEADLINE_DAYS));
        }
        if let Some(w) = self.restart_never_between.as_ref().filter(|w| w.is_valid()) {
            s.restart.never_between = Some(w.clone());
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AvPolicy {
    #[serde(deserialize_with = "lenient_opt")]
    pub quarantine_malicious: Option<bool>,
    #[serde(deserialize_with = "lenient_opt")]
    pub quarantine_suspicious: Option<bool>,
    #[serde(deserialize_with = "lenient_opt")]
    pub kill_processes: Option<bool>,
    #[serde(deserialize_with = "lenient_opt")]
    pub schedule_enabled: Option<bool>,
    #[serde(deserialize_with = "lenient_opt")]
    pub schedule_every_days: Option<u32>,
    /// 0 Sunday .. 6 Saturday.
    #[serde(deserialize_with = "lenient_opt")]
    pub schedule_weekday: Option<u8>,
    #[serde(deserialize_with = "lenient_opt")]
    pub schedule_hour: Option<u8>,
    /// Behaviour protection (event rules, ransomware heuristics, canaries).
    #[serde(deserialize_with = "lenient_opt")]
    pub behaviour_enabled: Option<bool>,
    /// Days of learning mode (0..30): heuristic verdicts alert only.
    #[serde(deserialize_with = "lenient_opt")]
    pub behaviour_learning_days: Option<u32>,
    #[serde(deserialize_with = "lenient_opt")]
    pub behaviour_canaries: Option<bool>,
    #[serde(deserialize_with = "lenient_opt")]
    pub behaviour_stop_ransomware: Option<bool>,
    #[serde(deserialize_with = "lenient_opt")]
    pub behaviour_stop_on_rules: Option<bool>,
    #[serde(deserialize_with = "lenient_opt")]
    pub behaviour_memory_scan: Option<bool>,
    #[serde(deserialize_with = "lenient_opt")]
    pub behaviour_network_iocs: Option<bool>,
    #[serde(deserialize_with = "lenient_opt")]
    pub behaviour_block_c2: Option<bool>,
    /// Programs (paths or file names) the ransomware heuristics never flag; added to the local list.
    pub behaviour_allow_programs: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotificationsPolicy {
    pub level: Option<Level>,
}

impl NotificationsPolicy {
    pub fn apply(&self, prefs: &mut NotifyPrefs) {
        if let Some(level) = self.level {
            prefs.level = level;
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkPolicy {
    pub proxy: Option<String>,
    pub no_proxy: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WebhookPolicy {
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "redacted")]
    pub authorization: Option<String>,
    /// HMAC-SHA256 key for the `X-Khandaq-Signature` header.
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "redacted")]
    pub secret: Option<String>,
    #[serde(deserialize_with = "lenient_opt")]
    pub allow_http: Option<bool>,
    #[serde(deserialize_with = "lenient_opt")]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SyslogPolicy {
    /// `host:port` of the collector.
    pub server: Option<String>,
    /// `udp`, `tcp` or `tls`.
    pub transport: Option<String>,
    #[serde(deserialize_with = "lenient_opt")]
    pub facility: Option<u8>,
    /// TLS only: also accept this certificate (SHA-256 of the DER, hex).
    pub fingerprint: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EventLogPolicy {
    #[serde(deserialize_with = "lenient_opt")]
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionPolicy {
    #[serde(deserialize_with = "lenient_opt")]
    pub history_days: Option<u32>,
    #[serde(deserialize_with = "lenient_opt")]
    pub event_days: Option<u32>,
    #[serde(deserialize_with = "lenient_opt")]
    pub audit_days: Option<u32>,
    #[serde(deserialize_with = "lenient_opt")]
    pub log_days: Option<u32>,
    #[serde(deserialize_with = "lenient_opt")]
    pub db_max_mb: Option<u32>,
}

/// `self_update.enabled`: whether the agent may update itself and its content.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SelfUpdatePolicy {
    #[serde(deserialize_with = "lenient_opt")]
    pub enabled: Option<bool>,
}

/// `[ai]`: the AI tools and MCP servers the organisation approved.
/// `sw.ai.approved` reports anything else; nothing is blocked.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AiPolicy {
    /// Catalogue ids or names (`claude-code`, `Codex`). Empty: tools are not checked.
    pub approved_tools: Vec<String>,
    /// MCP server names as the configs call them. Empty: servers are not checked.
    pub approved_mcp_servers: Vec<String>,
    /// Severity of an unapproved item; Medium when unset.
    pub unapproved_severity: Option<crate::finding::Severity>,
}

impl AiPolicy {
    /// Whether `names` (an id, a display name) match an approved entry, case ignored.
    pub fn approves(list: &[String], names: &[&str]) -> bool {
        list.iter().any(|a| names.iter().any(|n| a.trim().eq_ignore_ascii_case(n.trim())))
    }
}

fn redacted<S: serde::Serializer>(_: &Option<String>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str("***")
}

/// Registry and TOML give numbers and booleans in several shapes: 1, "1",
/// true, "true". This accepts all of them for the type the key expects.
fn coerce(v: Value) -> Value {
    match v {
        Value::String(s) => {
            let t = s.trim();
            if let Ok(n) = t.parse::<u64>() {
                Value::from(n)
            } else if t.eq_ignore_ascii_case("true") {
                Value::Bool(true)
            } else if t.eq_ignore_ascii_case("false") {
                Value::Bool(false)
            } else {
                Value::String(s)
            }
        }
        other => other,
    }
}

trait Lenient: DeserializeOwned {
    fn from_lenient(v: Value) -> Result<Self, String>;
}

impl Lenient for bool {
    fn from_lenient(v: Value) -> Result<Self, String> {
        match coerce(v) {
            Value::Bool(b) => Ok(b),
            Value::Number(n) if n.as_u64() == Some(0) => Ok(false),
            Value::Number(n) if n.as_u64() == Some(1) => Ok(true),
            other => Err(format!("expected true/false or 0/1, got {other}")),
        }
    }
}

macro_rules! lenient_int {
    ($($t:ty),*) => {$(
        impl Lenient for $t {
            fn from_lenient(v: Value) -> Result<Self, String> {
                match coerce(v) {
                    Value::Number(n) => n.as_u64().and_then(|n| <$t>::try_from(n).ok()).ok_or_else(|| format!("{n} is out of range")),
                    other => Err(format!("expected a whole number, got {other}")),
                }
            }
        }
    )*};
}
lenient_int!(u8, u32, u64);

fn lenient_opt<'de, D: Deserializer<'de>, T: Lenient>(d: D) -> Result<Option<T>, D::Error> {
    match Value::deserialize(d)? {
        Value::Null => Ok(None),
        v => T::from_lenient(v).map(Some).map_err(serde::de::Error::custom),
    }
}

fn lenient_map<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<String, u64>, D::Error> {
    let map = Map::deserialize(d)?;
    map.into_iter()
        .map(|(k, v)| match u64::from_lenient(v) {
            Ok(n) => Ok((k, n)),
            Err(e) => Err(serde::de::Error::custom(format!("{k}: {e}"))),
        })
        .collect()
}

impl ManagedPolicy {
    /// No key is managed.
    pub fn is_empty(&self) -> bool {
        self.locked().is_empty()
    }

    /// Builds a policy from one merged tree, section by section: a section
    /// that does not parse is skipped and named in `problems`.
    pub fn from_tree(tree: &Value) -> Self {
        let mut policy = ManagedPolicy::default();
        let Some(map) = tree.as_object() else {
            if !tree.is_null() {
                policy.problems.push("the policy is not a table".into());
            }
            return policy;
        };
        fn section<T: DeserializeOwned + Default>(map: &Map<String, Value>, name: &str, problems: &mut Vec<String>) -> T {
            match map.get(name) {
                None => T::default(),
                Some(v) => serde_json::from_value(v.clone()).unwrap_or_else(|e| {
                    problems.push(format!("[{name}] ignored: {e}"));
                    T::default()
                }),
            }
        }
        let p = &mut policy.problems;
        policy.checks = section(map, "checks", p);
        policy.updates = section(map, "updates", p);
        policy.av = section(map, "av", p);
        policy.notifications = section(map, "notifications", p);
        policy.network = section(map, "network", p);
        policy.webhook = section(map, "webhook", p);
        policy.syslog = section(map, "syslog", p);
        policy.event_log = section(map, "event_log", p);
        policy.retention = section(map, "retention", p);
        policy.self_update = section(map, "self_update", p);
        policy.ai = section(map, "ai", p);
        // An empty ADMX list row or `""` in TOML would otherwise count as an entry.
        policy.ai.approved_tools.retain(|s| !s.trim().is_empty());
        policy.ai.approved_mcp_servers.retain(|s| !s.trim().is_empty());
        const KNOWN: &[&str] =
            &["checks", "updates", "av", "notifications", "network", "webhook", "syslog", "event_log", "retention", "self_update", "ai"];
        for k in map.keys().filter(|k| !KNOWN.contains(&k.as_str())) {
            p.push(format!("unknown policy section [{k}] ignored"));
        }
        policy
    }

    /// Dotted names of every managed key, e.g. `updates.security`,
    /// `av.quarantine_malicious`. Lists and maps count as one key.
    pub fn locked(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let Ok(Value::Object(map)) = serde_json::to_value(self) else { return out };
        for (section, v) in map {
            if section == "sources" || section == "problems" {
                continue;
            }
            if let Value::Object(fields) = v {
                for (k, v) in fields {
                    let set = match &v {
                        Value::Null => false,
                        Value::Array(a) => !a.is_empty(),
                        Value::Object(o) => !o.is_empty(),
                        _ => true,
                    };
                    if set {
                        out.insert(format!("{section}.{k}"));
                    }
                }
            }
        }
        out
    }

    /// What the UI needs: where the policy came from and which keys it locks.
    pub fn summary(&self) -> Option<ManagedSummary> {
        let locked = self.locked();
        (!locked.is_empty() || !self.problems.is_empty()).then(|| ManagedSummary {
            sources: self.sources.clone(),
            locked: locked.into_iter().collect(),
            problems: self.problems.clone(),
        })
    }

    /// Reads the policy of this machine now (registry on Windows, policy
    /// folder on Linux). Never fails: problems end up in `problems`.
    pub fn load() -> Self {
        #[cfg(debug_assertions)]
        if let Some(dir) = std::env::var_os(DIR_ENV) {
            return Self::load_dir(Path::new(&dir));
        }
        #[cfg(windows)]
        {
            Self::load_registry()
        }
        #[cfg(target_os = "macos")]
        {
            Self::load_layers(Path::new(POLICY_DIR), read_managed_preferences(Path::new(MANAGED_PREFERENCES)))
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            Self::load_dir(Path::new(POLICY_DIR))
        }
    }

    /// macOS: the policy files, then the configuration profile's settings
    /// over them (`profile`: its source name and its contents as JSON, or why
    /// it could not be read; `None` when no profile is installed).
    pub fn load_layers(dir: &Path, profile: Option<(String, Result<Value, String>)>) -> Self {
        let (mut tree, mut sources, mut problems) = dir_tree(dir);
        match profile {
            Some((name, Ok(v))) => {
                // Profile payloads carry Payload* bookkeeping keys at the top.
                let v = match lower_keys(v) {
                    Value::Object(m) => Value::Object(m.into_iter().filter(|(k, _)| !k.starts_with("payload")).collect()),
                    other => other,
                };
                merge(&mut tree, v);
                sources.push(name);
            }
            Some((name, Err(e))) => problems.push(format!("{name} ignored: {e}")),
            None => {}
        }
        let mut policy = Self::from_tree(&tree);
        policy.sources = sources;
        problems.append(&mut policy.problems);
        policy.problems = problems;
        policy
    }

    /// `*.toml` in `dir`, in name order, merged key by key (later wins).
    pub fn load_dir(dir: &Path) -> Self {
        let (tree, sources, mut problems) = dir_tree(dir);
        if sources.is_empty() && problems.is_empty() {
            return Self::default();
        }
        let mut policy = Self::from_tree(&tree);
        policy.sources = sources;
        problems.append(&mut policy.problems);
        policy.problems = problems;
        policy
    }

    #[cfg(windows)]
    pub fn load_registry() -> Self {
        use winreg::RegKey;
        use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
        let key = match RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(REGISTRY_KEY, KEY_READ) {
            Ok(k) => k,
            Err(_) => return Self::default(),
        };
        let tree = registry_tree(&key, 0);
        let mut policy = Self::from_tree(&tree);
        if !policy.locked().is_empty() || !policy.problems.is_empty() {
            policy.sources.push(format!(r"HKLM\{REGISTRY_KEY}"));
        }
        policy
    }
}

/// The merged tree of `*.toml` in `dir`, the files read and the problems.
fn dir_tree(dir: &Path) -> (Value, Vec<String>, Vec<String>) {
    let mut tree = Value::Object(Map::new());
    let (mut sources, mut problems) = (Vec::new(), Vec::new());
    let mut files: Vec<_> = match std::fs::read_dir(dir) {
        Ok(rd) => {
            rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("toml"))).collect()
        }
        Err(_) => return (tree, sources, problems),
    };
    files.sort();
    for f in files {
        match std::fs::read_to_string(&f).map_err(|e| e.to_string()).and_then(|t| toml::from_str::<Value>(&t).map_err(|e| e.to_string())) {
            Ok(v) => {
                merge(&mut tree, lower_keys(v));
                sources.push(f.display().to_string());
            }
            Err(e) => problems.push(format!("{} ignored: {e}", f.display())),
        }
    }
    (tree, sources, problems)
}

/// macOS: the configuration profile's settings as JSON (`plutil -convert
/// json`; profile settings are dictionaries, arrays, strings, numbers and
/// booleans, which JSON holds), or `None` when none is installed.
#[cfg(target_os = "macos")]
fn read_managed_preferences(path: &Path) -> Option<(String, Result<Value, String>)> {
    if !path.is_file() {
        return None;
    }
    let name = path.display().to_string();
    let out = std::process::Command::new("/usr/bin/plutil").args(["-convert", "json", "-o", "-", "--"]).arg(path).output();
    let parsed = match out {
        Ok(o) if o.status.success() => serde_json::from_slice::<Value>(&o.stdout).map_err(|e| e.to_string()),
        Ok(o) => Err(String::from_utf8_lossy(&o.stderr).trim().to_string()),
        Err(e) => Err(e.to_string()),
    };
    Some((name, parsed))
}

/// Wire form for clients (`StatusData::managed`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedSummary {
    pub sources: Vec<String>,
    /// Dotted keys the organisation sets; the app locks these controls.
    pub locked: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
}

impl ManagedSummary {
    pub fn is_locked(&self, key: &str) -> bool {
        self.locked.iter().any(|k| k == key)
    }
}

fn lower_keys(v: Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(m.into_iter().map(|(k, v)| (k.to_ascii_lowercase(), lower_keys(v))).collect()),
        other => other,
    }
}

/// Deep merge: tables merge key by key, anything else in `over` replaces.
pub fn merge(base: &mut Value, over: Value) {
    match (base, over) {
        (Value::Object(b), Value::Object(o)) => {
            for (k, v) in o {
                match b.get_mut(&k) {
                    Some(existing) => merge(existing, v),
                    None => {
                        b.insert(k, v);
                    }
                }
            }
        }
        (b, o) => *b = o,
    }
}

/// One registry value as policy data.
#[derive(Debug, Clone, PartialEq)]
pub enum RegData {
    Dword(u64),
    Text(String),
    Multi(Vec<String>),
}

/// Builds the tree for one key from its values and subkeys (all names
/// lower-cased). Values named `1`, `2`, ... with no subkeys form a list.
pub fn key_tree(values: Vec<(String, RegData)>, subkeys: Vec<(String, Value)>) -> Value {
    // ADMX `list` without explicit values stores items as `1`, `2`, ... or
    // (no valuePrefix) as name = data; both are lists.
    let name_is_data = |n: &str, d: &RegData| matches!(d, RegData::Text(t) if t.eq_ignore_ascii_case(n));
    if subkeys.is_empty() && !values.is_empty() && values.iter().all(|(n, d)| !n.is_empty() && name_is_data(n, d)) {
        let mut items: Vec<Value> = values.into_iter().map(|(_, d)| reg_value(d)).collect();
        items.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
        return Value::Array(items);
    }
    if subkeys.is_empty() && !values.is_empty() && values.iter().all(|(n, _)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())) {
        let mut items: Vec<(u64, Value)> = values.into_iter().map(|(n, d)| (n.parse().unwrap_or(u64::MAX), reg_value(d))).collect();
        items.sort_by_key(|(n, _)| *n);
        return Value::Array(items.into_iter().map(|(_, v)| v).collect());
    }
    let mut map = Map::new();
    for (name, data) in values {
        if name.is_empty() {
            continue; // the key's (Default) value
        }
        map.insert(name.to_ascii_lowercase(), reg_value(data));
    }
    for (name, tree) in subkeys {
        map.insert(name.to_ascii_lowercase(), tree);
    }
    Value::Object(map)
}

fn reg_value(d: RegData) -> Value {
    match d {
        RegData::Dword(n) => Value::from(n),
        RegData::Text(s) => Value::String(s),
        RegData::Multi(v) => Value::Array(v.into_iter().filter(|s| !s.is_empty()).map(Value::String).collect()),
    }
}

#[cfg(windows)]
fn registry_tree(key: &winreg::RegKey, depth: u32) -> Value {
    use winreg::enums::{KEY_READ, RegType};
    let mut values = Vec::new();
    for (name, v) in key.enum_values().filter_map(Result::ok) {
        let data = match v.vtype {
            RegType::REG_DWORD => u32::from_reg_value(&v).ok().map(|n| RegData::Dword(n.into())),
            RegType::REG_QWORD => u64::from_reg_value(&v).ok().map(RegData::Dword),
            RegType::REG_SZ | RegType::REG_EXPAND_SZ => String::from_reg_value(&v).ok().map(RegData::Text),
            RegType::REG_MULTI_SZ => Vec::<String>::from_reg_value(&v).ok().map(RegData::Multi),
            _ => None,
        };
        if let Some(d) = data {
            values.push((name, d));
        }
    }
    let mut subkeys = Vec::new();
    if depth < 4 {
        for name in key.enum_keys().filter_map(Result::ok) {
            if let Ok(sub) = key.open_subkey_with_flags(&name, KEY_READ) {
                subkeys.push((name, registry_tree(&sub, depth + 1)));
            }
        }
    }
    use winreg::types::FromRegValue;
    key_tree(values, subkeys)
}

/// How long [`current`] keeps a policy before reading it again. Group
/// Policy refreshes about every 90 minutes; this follows within minutes.
pub const REFRESH: Duration = Duration::from_secs(5 * 60);

static CURRENT: Mutex<Option<(Instant, Arc<ManagedPolicy>)>> = Mutex::new(None);

/// This machine's policy, read at most every [`REFRESH`].
pub fn current() -> Arc<ManagedPolicy> {
    let mut slot = CURRENT.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, p)) = slot.as_ref()
        && at.elapsed() < REFRESH
    {
        return p.clone();
    }
    let p = Arc::new(ManagedPolicy::load());
    *slot = Some((Instant::now(), p.clone()));
    p
}

/// Forgets the cached policy so the next [`current`] reads it again.
pub fn refresh() {
    *CURRENT.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn policy(v: Value) -> ManagedPolicy {
        ManagedPolicy::from_tree(&v)
    }

    #[test]
    fn empty_policy_locks_nothing() {
        let p = policy(json!({}));
        assert!(p.is_empty() && p.summary().is_none());
        assert_eq!(policy(Value::Null), ManagedPolicy::default());
    }

    #[test]
    fn registry_shapes_are_accepted() {
        // What Group Policy writes: DWORD booleans, numeric strings from a list
        // with explicit values, a list key with values 1, 2, ...
        let disabled =
            key_tree(vec![("2".into(), RegData::Text("net.wifi".into())), ("1".into(), RegData::Text("os.smb1".into()))], vec![]);
        let intervals = key_tree(vec![("sw.vuln".into(), RegData::Text("720".into())), ("os.".into(), RegData::Dword(60))], vec![]);
        let checks = key_tree(vec![], vec![("disabled".into(), disabled), ("Intervals".into(), intervals)]);
        let av = key_tree(vec![("Quarantine_Suspicious".into(), RegData::Dword(1)), ("schedule_hour".into(), RegData::Dword(3))], vec![]);
        let su = key_tree(vec![("enabled".into(), RegData::Dword(0))], vec![]);
        let notif = key_tree(vec![("level".into(), RegData::Text("critical".into()))], vec![]);
        let root = key_tree(
            vec![("".into(), RegData::Text("ignored".into()))],
            vec![("checks".into(), checks), ("AV".into(), av), ("self_update".into(), su), ("notifications".into(), notif)],
        );
        let p = ManagedPolicy::from_tree(&root);
        assert!(p.problems.is_empty(), "{:?}", p.problems);
        assert_eq!(p.checks.disabled, ["os.smb1", "net.wifi"], "list values in numeric order");
        assert!(p.checks.is_disabled("os.smb1.enabled") && !p.checks.is_disabled("os.uac"));
        assert_eq!(p.checks.interval("sw.vuln.kev"), Some(Duration::from_secs(720 * 60)));
        assert_eq!(p.checks.interval("os.uac"), Some(Duration::from_secs(3600)));
        assert_eq!(p.checks.interval("hw.tpm"), None);
        assert_eq!(p.av.quarantine_suspicious, Some(true));
        assert_eq!(p.av.schedule_hour, Some(3));
        assert_eq!(p.self_update.enabled, Some(false));
        assert_eq!(p.notifications.level, Some(Level::Critical));
        let locked = p.locked();
        assert!(
            locked.contains("av.quarantine_suspicious") && locked.contains("self_update.enabled") && locked.contains("checks.disabled")
        );
        assert!(!locked.contains("av.kill_processes"));
        assert_eq!(key_tree(vec![("x".into(), RegData::Multi(vec!["a".into(), "".into(), "b".into()]))], vec![]), json!({"x": ["a", "b"]}));
        let named =
            key_tree(vec![("sw.vuln".into(), RegData::Text("sw.vuln".into())), ("hw.".into(), RegData::Text("hw.".into()))], vec![]);
        assert_eq!(named, json!(["hw.", "sw.vuln"]), "name = data lists too");
    }

    #[test]
    fn a_bad_section_is_skipped_and_named() {
        let p = policy(json!({
            "updates": {"security": "sometimes"},
            "av": {"quarantine_malicious": 1},
            "bogus": {"x": 1},
            "retention": {"history_days": "x"}
        }));
        assert_eq!(p.updates, UpdatesPolicy::default());
        assert_eq!(p.av.quarantine_malicious, Some(true));
        assert_eq!(p.retention, RetentionPolicy::default());
        assert_eq!(p.problems.len(), 3, "{:?}", p.problems);
        assert!(p.problems.iter().any(|e| e.contains("[updates]")));
        assert!(p.problems.iter().any(|e| e.contains("bogus")));
        assert!(policy(json!({"av": {"quarantine_malicious": 2}})).problems[0].contains("0/1"));
        assert!(policy(json!({"checks": {"typo": []}})).problems[0].contains("typo"));
    }

    #[test]
    fn policy_wins_over_local_update_settings() {
        let mut local = UpdateSettings { defer_days: 3, ..UpdateSettings::default() };
        local.restart.deadline_days = Some(7);
        local.pinned.insert("winget:Git.Git".into());
        let p = policy(json!({"updates": {
            "security": "automatic",
            "window": {"start": "01:00", "end": "05:00"},
            "restart_deadline_days": 99,
            "restart_never_between": {"start": "bad", "end": "07:00"}
        }}));
        p.updates.apply(&mut local);
        assert_eq!(local.security, Mode::Automatic, "managed");
        assert_eq!(local.other, Mode::Ask, "not managed: the local choice stays");
        assert_eq!(local.defer_days, 3);
        assert_eq!(local.window, Some(Window { start: "01:00".into(), end: "05:00".into() }));
        assert_eq!(local.restart.deadline_days, Some(crate::updates::MAX_DEADLINE_DAYS), "clamped to what validate accepts");
        assert_eq!(local.restart.never_between, None, "an unreadable window is not applied");
        assert!(local.pinned.contains("winget:Git.Git"));
        assert!(local.validate().is_ok());
        let off = policy(json!({"updates": {"restart_deadline_days": 0}}));
        off.updates.apply(&mut local);
        assert_eq!(local.restart.deadline_days, None, "0 turns the deadline off");
    }

    #[test]
    fn policy_wins_over_notification_preferences() {
        let mut prefs = NotifyPrefs { level: Level::All, ..NotifyPrefs::default() };
        policy(json!({})).notifications.apply(&mut prefs);
        assert_eq!(prefs.level, Level::All);
        policy(json!({"notifications": {"level": "critical"}})).notifications.apply(&mut prefs);
        assert_eq!(prefs.level, Level::Critical);
    }

    #[test]
    fn later_files_win_key_by_key() {
        let dir = std::env::temp_dir().join(format!("khandaq-policy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("10-base.toml"),
            "[updates]\nsecurity = \"automatic\"\ndefer_days = 5\n[Webhook]\nurl = \"https://siem.example/hook\"\n",
        )
        .unwrap();
        std::fs::write(dir.join("20-site.toml"), "[updates]\ndefer_days = 10\n[webhook]\nsecret = \"s3cret\"\n").unwrap();
        std::fs::write(dir.join("30-broken.toml"), "[updates\n").unwrap();
        std::fs::write(dir.join("README"), "not toml").unwrap();
        let p = ManagedPolicy::load_dir(&dir);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(p.updates.security, Some(Mode::Automatic));
        assert_eq!(p.updates.defer_days, Some(10), "20-site.toml overrides 10-base.toml");
        assert_eq!(p.webhook.url.as_deref(), Some("https://siem.example/hook"), "section names are case-insensitive");
        assert_eq!(p.webhook.secret.as_deref(), Some("s3cret"));
        assert_eq!(p.sources.len(), 2);
        assert!(p.problems.len() == 1 && p.problems[0].contains("30-broken.toml"), "{:?}", p.problems);
        let shown = serde_json::to_string(&p).unwrap();
        assert!(!shown.contains("s3cret"), "secrets are never serialised: {shown}");
        assert!(ManagedPolicy::load_dir(Path::new("/definitely/not/here")).is_empty());
    }

    /// macOS: an MDM profile wins key by key over the policy files, and its
    /// Payload* bookkeeping keys are not settings.
    #[test]
    fn configuration_profile_wins_over_policy_files() {
        let dir = std::env::temp_dir().join(format!("khandaq-policy-mac-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("10-base.toml"),
            "[updates]
security = \"ask\"
defer_days = 5
",
        )
        .unwrap();
        let profile = serde_json::json!({
            "PayloadIdentifier": "org.alkhandaq.agent.example",
            "PayloadType": "org.alkhandaq.agent",
            "PayloadUUID": "8E7A4C1B-1C0D-4B67-9C5E-7F0A3D2B1E9F",
            "PayloadVersion": 1,
            "Updates": { "Security": "automatic" },
            "av": { "quarantine_suspicious": true }
        });
        let p = ManagedPolicy::load_layers(&dir, Some(("/Library/Managed Preferences/org.alkhandaq.agent.plist".into(), Ok(profile))));
        assert!(p.problems.is_empty(), "{:?}", p.problems);
        assert_eq!(p.updates.security, Some(Mode::Automatic), "the profile wins");
        assert_eq!(p.updates.defer_days, Some(5), "keys the profile leaves alone come from the files");
        assert_eq!(p.av.quarantine_suspicious, Some(true));
        assert_eq!(p.sources.len(), 2);
        let broken = ManagedPolicy::load_layers(&dir, Some(("profile".into(), Err("bad plist".into()))));
        assert_eq!(broken.updates.security, Some(Mode::Ask));
        assert!(broken.problems.iter().any(|e| e.contains("profile ignored")));
        let none = ManagedPolicy::load_layers(Path::new("/definitely/not/here"), None);
        assert!(none.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ai_allowlist_reads_from_registry_and_files() {
        let tools = key_tree(vec![("1".into(), RegData::Text("claude-code".into())), ("2".into(), RegData::Text("Codex".into()))], vec![]);
        let ai = key_tree(vec![("Unapproved_Severity".into(), RegData::Text("high".into()))], vec![("approved_tools".into(), tools)]);
        let p = ManagedPolicy::from_tree(&key_tree(vec![], vec![("AI".into(), ai)]));
        assert!(p.problems.is_empty(), "{:?}", p.problems);
        assert_eq!(p.ai.approved_tools, ["claude-code", "Codex"]);
        assert_eq!(p.ai.unapproved_severity, Some(crate::finding::Severity::High));
        assert!(p.locked().contains("ai.approved_tools") && !p.locked().contains("ai.approved_mcp_servers"));
        assert!(AiPolicy::approves(&p.ai.approved_tools, &["codex", "OpenAI Codex"]));
        assert!(!AiPolicy::approves(&p.ai.approved_tools, &["aider", "Aider"]));
        let bad = policy(json!({"ai": {"approved_tools": ["x"], "unapproved_severity": "fatal"}}));
        assert!(bad.ai.approved_tools.is_empty() && bad.problems.iter().any(|e| e.contains("[ai]")));
        let blanks = policy(json!({"ai": {"approved_tools": ["", "  "], "approved_mcp_servers": ["github", " "]}}));
        assert!(blanks.ai.approved_tools.is_empty(), "blank entries do not turn the check on");
        assert_eq!(blanks.ai.approved_mcp_servers, ["github"]);
    }
}
