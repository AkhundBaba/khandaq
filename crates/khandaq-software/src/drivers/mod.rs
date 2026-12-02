//! `sw.drivers.vulnerable`: loaded and installed kernel drivers that the
//! LOLDrivers project lists as vulnerable or malicious ("bring your own
//! vulnerable driver", used to kill security software and gain kernel access).
//!
//! Drivers come from the loaded-module list (`EnumDeviceDrivers`) and from
//! every kernel / file-system driver service in the registry. Each file is
//! matched by SHA-256 and by Authenticode hash (a definite match: fail); a
//! file with the same name and the same non-Microsoft signer as a listed
//! driver but another hash is a warning (likely another build of it).
//! Read-only: nothing is stopped or removed. Each finding carries the real
//! state (start type, loaded now, driver package `oemNN.inf`, whether the
//! Microsoft blocklist and memory integrity are on) so the remedy can name
//! only the steps still needed; the actions live in the agent.

pub mod data;
pub mod pe;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Status};

use crate::cache;
use data::{Entry, Index};

/// Driver files larger than this are not hashed (no real driver comes close).
const MAX_FILE: u64 = 64 * 1024 * 1024;

/// One driver on this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Driver {
    pub path: PathBuf,
    /// Its service (registry key) name, when registered.
    pub service: Option<String>,
    /// Service start type: 0 boot, 1 system, 2 automatic, 3 on demand, 4 disabled.
    pub start: Option<u32>,
    /// In the kernel's loaded-module list now.
    pub loaded: bool,
    /// The driver package in the driver store that holds the file, when it is
    /// there (`oem276.inf`), and who published it.
    pub package: Option<Package>,
}

/// A driver-store package.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Package {
    /// Published name, `oemNN.inf`: what `pnputil /delete-driver` takes.
    pub inf: String,
    pub provider: Option<String>,
    /// Where the installer put the package from (a folder of the installing program).
    pub installed_from: Option<String>,
}

/// What stops a listed driver from loading on this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Mitigations {
    /// The Microsoft vulnerable driver blocklist is on (`None`: could not tell).
    pub blocklist: Option<bool>,
    /// Memory integrity (HVCI) is running.
    pub memory_integrity: Option<bool>,
}

impl Mitigations {
    pub fn both(&self) -> bool {
        self.blocklist == Some(true) && self.memory_integrity == Some(true)
    }
}

fn on_off(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "on",
        Some(false) => "off",
        None => "unknown",
    }
}

/// Where a listed driver stands now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Can load or is loaded, nothing disabled it.
    Active,
    /// Its service is disabled but it is still loaded: a restart unloads it.
    RestartNeeded,
    /// Its service is disabled and it is not loaded: it cannot be used.
    Inert,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Active => "active",
            Phase::RestartNeeded => "restart_needed",
            Phase::Inert => "inert",
        }
    }
}

impl Driver {
    pub fn file_name(&self) -> String {
        self.path.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default()
    }

    pub fn phase(&self) -> Phase {
        match (self.start, self.loaded) {
            (Some(4), true) => Phase::RestartNeeded,
            (Some(4), false) => Phase::Inert,
            _ => Phase::Active,
        }
    }

    fn start_name(&self) -> &'static str {
        match self.start {
            Some(0) => "boot",
            Some(1) => "system",
            Some(2) => "automatic",
            Some(3) => "on demand",
            Some(4) => "disabled",
            _ => "not registered",
        }
    }

    fn state(&self) -> &'static str {
        match (self.loaded, self.start) {
            (true, _) => "loaded",
            (false, Some(0..=2)) => "installed, loads at start-up",
            (false, Some(4)) => "installed, disabled",
            _ => "installed, loads on demand",
        }
    }
}

/// Hashes of one driver file.
#[derive(Debug, Clone, Default)]
pub struct Hashes {
    pub sha256: String,
    pub authentihash: Option<String>,
}

/// How a driver matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum How {
    Sha256,
    Authentihash,
    /// Same file name and signer, different hash.
    NameAndSigner(String),
}

#[derive(Debug, Clone)]
pub struct Match<'a> {
    pub driver: &'a Driver,
    pub entry: &'a Entry,
    pub how: How,
    pub sha256: String,
}

/// Matches hashed drivers against the index. `signer` is asked only for
/// drivers whose file name a listed driver has.
pub fn assess<'a>(drivers: &'a [(Driver, Hashes)], index: &'a Index, signer: &dyn Fn(&Path) -> Option<String>) -> Vec<Match<'a>> {
    let mut out = Vec::new();
    for (d, h) in drivers {
        let by_hash = index.entries.iter().find_map(|e| {
            if e.sha256.contains(&h.sha256) {
                Some((e, How::Sha256))
            } else if h.authentihash.as_ref().is_some_and(|a| e.authentihash.contains(a)) {
                Some((e, How::Authentihash))
            } else {
                None
            }
        });
        if let Some((entry, how)) = by_hash {
            out.push(Match { driver: d, entry, how, sha256: h.sha256.clone() });
            continue;
        }
        let name = d.file_name();
        let candidates: Vec<&Entry> = index.entries.iter().filter(|e| !e.signers.is_empty() && e.names.contains(&name)).collect();
        if candidates.is_empty() {
            continue;
        }
        let Some(local) = signer(&d.path) else { continue };
        if let Some(entry) = candidates.into_iter().find(|e| e.signers.iter().any(|s| s.eq_ignore_ascii_case(&local))) {
            out.push(Match { driver: d, entry, how: How::NameAndSigner(local), sha256: h.sha256.clone() });
        }
    }
    out
}

pub(crate) struct VulnerableDrivers {
    meta: CheckMeta,
}

impl VulnerableDrivers {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "sw.drivers.vulnerable",
                title: "Vulnerable drivers",
                domain: Domain::Software,
                targets: khandaq_core::Targets::WINDOWS,
                severity: Severity::High,
                description: "Matches loaded and installed kernel drivers by hash and signer against the LOLDrivers list of vulnerable and malicious drivers.",
                requires_admin: false,
                interval: Duration::from_secs(24 * 60 * 60),
            },
        }
    }

    pub fn finding(&self, m: &Match, mit: &Mitigations) -> Finding {
        let file = m.driver.path.display().to_string();
        let kind = if m.entry.malicious() { "malicious" } else { "vulnerable" };
        let exact = !matches!(m.how, How::NameAndSigner(_));
        let service = m.driver.service.clone().unwrap_or_default();
        let phase = m.driver.phase();
        // Both mitigations on stop an installed listed driver loading, unless
        // the list says it loads despite memory integrity.
        let blocked = mit.both() && !m.entry.loads_despite_hvci && !m.entry.malicious();
        let mut f = match (phase, &m.how, m.entry.malicious()) {
            (Phase::Inert, How::NameAndSigner(_), _) => self
                .meta
                .pass(format!("{file} has the name and signer of a known vulnerable driver (it may be another build of it), but its service {service} is disabled and it is not loaded, so nothing can use it"))
                .key("sum.sw.drivers.vulnerable.inert_signer", &[("file", &file), ("service", &service)]),
            (Phase::RestartNeeded, How::NameAndSigner(_), _) => self
                .meta
                .warn(format!("{file} has the name and signer of a known vulnerable driver (it may be another build of it); its service {service} is disabled, but it stays loaded until you restart"))
                .key("sum.sw.drivers.vulnerable.restart_signer", &[("file", &file), ("service", &service)]),
            (Phase::Inert, ..) => self
                .meta
                .pass(format!("{file} is a known vulnerable driver, but its service {service} is disabled and it is not loaded, so nothing can use it"))
                .key("sum.sw.drivers.vulnerable.inert", &[("file", &file), ("service", &service)]),
            (Phase::RestartNeeded, ..) => self
                .meta
                .warn(format!("{file} is a known vulnerable driver; its service {service} is disabled, but it stays loaded until you restart"))
                .key("sum.sw.drivers.vulnerable.restart", &[("file", &file), ("service", &service)]),
            (_, How::NameAndSigner(_), _) => self
                .meta
                .warn(format!("{file} has the name and signer of a known vulnerable driver; it may be another build of it"))
                .key("sum.sw.drivers.vulnerable.signer", &[("file", &file)]),
            (_, _, true) => self
                .meta
                .fail(format!("{file} is a known malicious driver"))
                .key("sum.sw.drivers.vulnerable.malicious", &[("file", &file)]),
            (_, _, false) if blocked && !m.driver.loaded => self
                .meta
                .warn(format!("{file} is a known vulnerable driver; the Microsoft blocklist and memory integrity are on and stop it loading"))
                .key("sum.sw.drivers.vulnerable.blocked", &[("file", &file)]),
            (_, _, false) => self
                .meta
                .fail(format!("{file} is a known vulnerable driver that attackers use to switch off security software"))
                .key("sum.sw.drivers.vulnerable.hash", &[("file", &file)]),
        };
        f.severity = match phase {
            Phase::Inert => Severity::Info,
            Phase::RestartNeeded => Severity::Low,
            Phase::Active => match (&m.how, m.entry.malicious(), m.driver.loaded) {
                (How::NameAndSigner(_), ..) => {
                    if mit.both() {
                        Severity::Low
                    } else {
                        Severity::Medium
                    }
                }
                (_, true, _) => Severity::Critical,
                (_, false, true) => Severity::High,
                (_, false, false) if blocked => Severity::Low,
                (_, false, false) => Severity::Medium,
            },
        };
        f = f
            .evidence("file", &file)
            .evidence("state", m.driver.state())
            .evidence("phase", phase.as_str())
            .evidence("loaded", m.driver.loaded)
            .evidence("start_type", m.driver.start_name())
            .evidence("blocklist", on_off(mit.blocklist))
            .evidence("memory_integrity", on_off(mit.memory_integrity))
            .evidence("exact_match", exact)
            .evidence("sha256", &m.sha256)
            .evidence("category", kind)
            .evidence("loldrivers_id", &m.entry.id)
            .evidence("loldrivers_name", &m.entry.tag)
            .evidence(
                "matched_by",
                match &m.how {
                    How::Sha256 => "file SHA-256".to_string(),
                    How::Authentihash => "Authenticode hash".to_string(),
                    How::NameAndSigner(s) => format!("file name and signer ({s})"),
                },
            )
            .evidence("loads_despite_hvci", m.entry.loads_despite_hvci)
            .reference(m.entry.url());
        if let Some(s) = &m.driver.service {
            f = f.evidence("service", s);
        }
        if let Some(p) = &m.driver.package {
            f = f.evidence("driver_package", &p.inf);
            if let Some(v) = &p.provider {
                f = f.evidence("provider", v);
            }
            if let Some(v) = &p.installed_from {
                f = f.evidence("installed_from", v);
            }
        }
        f
    }

    fn assess_all(&self, loaded: &data::Loaded, drivers: &[(Driver, Hashes)], unreadable: usize, mit: &Mitigations) -> Vec<Finding> {
        let matches = assess(drivers, &loaded.index, &signer_of);
        let n = drivers.len().to_string();
        let entries = loaded.index.entries.len().to_string();
        let mut summary = if matches.is_empty() {
            self.meta
                .pass(format!("Checked {n} drivers against {entries} LOLDrivers entries; none match"))
                .key("sum.sw.drivers.vulnerable.clean", &[("n", &n), ("entries", &entries)])
        } else {
            let found = matches.len().to_string();
            self.meta
                .pass(format!("Checked {n} drivers against {entries} LOLDrivers entries; {found} match"))
                .key("sum.sw.drivers.vulnerable.checked", &[("n", &n), ("entries", &entries), ("found", &found)])
        };
        summary.severity = Severity::Info;
        summary = summary
            .evidence("drivers", drivers.len())
            .evidence("loaded", drivers.iter().filter(|(d, _)| d.loaded).count())
            .evidence("unreadable", unreadable)
            .evidence("source", "LOLDrivers (loldrivers.io), Apache-2.0")
            .reference(data::SITE);
        if let Some(p) = &loaded.path {
            summary = summary.evidence("cache", p.display());
        }
        if loaded.stale {
            summary.status = Status::Warn;
            summary.severity = Severity::Low;
            let e = loaded.download_error.clone().unwrap_or_default();
            summary.summary = format!("{}; using a list older than a week", summary.summary);
            summary = summary.key("sum.sw.drivers.vulnerable.stale", &[("n", &n), ("entries", &entries)]).evidence("download_error", e);
        }
        let mut out = vec![summary];
        out.extend(matches.iter().map(|m| self.finding(m, mit)));
        out
    }
}

impl Check for VulnerableDrivers {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    /// The first run downloads the 36 MB dataset.
    fn timeout(&self) -> Option<Duration> {
        Some(Duration::from_secs(5 * 60))
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if !cfg!(windows) {
            return Ok(vec![self.meta.not_applicable("Windows-only check").key("sum.common.windows_only", &[])]);
        }
        let loaded = match data::load() {
            Ok(l) => l,
            Err(e) => {
                return Ok(vec![
                    self.meta
                        .error(format!("Could not get the LOLDrivers list: {e}"))
                        .key("sum.sw.drivers.vulnerable.no_data", &[("error", &e)])
                        .reference(data::SOURCE_URL),
                ]);
            }
        };
        let (drivers, unreadable) = hash_all(&live::drivers());
        Ok(self.assess_all(&loaded, &drivers, unreadable, &live::mitigations()))
    }
}

/// File identity the hash cache is keyed on: a driver file whose path,
/// size and modification time are unchanged has the same hashes.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Stamp {
    size: u64,
    /// Modification time, seconds and nanoseconds since the Unix epoch.
    mtime: (u64, u32),
}

fn stamp(meta: &std::fs::Metadata) -> Option<Stamp> {
    let d = meta.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?;
    Some(Stamp { size: meta.len(), mtime: (d.as_secs(), d.subsec_nanos()) })
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct Cached {
    stamp: Stamp,
    sha256: String,
    authentihash: Option<String>,
}

const HASH_CACHE: &str = "driver_hashes.json";
/// Hashing threads: the work is reading and SHA-256, and real-time
/// protection scans every read, so a few in parallel hide that latency.
const HASH_THREADS: usize = 4;

/// Hashes each driver file; returns the hashed ones and how many could not
/// be read. Files are hashed in parallel, and a file whose path, size and
/// modification time match the last scan reuses its hashes (the cache is
/// rewritten only when a file changed). Matching against the LOLDrivers
/// list always runs afresh on these hashes.
fn hash_all(drivers: &[Driver]) -> (Vec<(Driver, Hashes)>, usize) {
    let known: std::collections::HashMap<String, Cached> = cache::newest(HASH_CACHE)
        .and_then(|(p, _)| std::fs::read_to_string(p).ok())
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results: std::sync::Mutex<Vec<(usize, Option<Cached>, bool)>> = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..HASH_THREADS.min(drivers.len().max(1)) {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(d) = drivers.get(i) else { break };
                    let Some(stamp) =
                        std::fs::metadata(&d.path).ok().filter(|m| m.is_file() && m.len() <= MAX_FILE).and_then(|m| stamp(&m))
                    else {
                        results.lock().unwrap_or_else(|e| e.into_inner()).push((i, None, false));
                        continue;
                    };
                    let key = d.path.to_string_lossy().to_ascii_lowercase();
                    if let Some(c) = known.get(&key).filter(|c| c.stamp == stamp) {
                        results.lock().unwrap_or_else(|e| e.into_inner()).push((i, Some(c.clone()), false));
                        continue;
                    }
                    let hashed = std::fs::read(&d.path).ok().map(|bytes| Cached {
                        stamp,
                        sha256: pe::sha256(&bytes),
                        authentihash: pe::authentihash(&bytes),
                    });
                    results.lock().unwrap_or_else(|e| e.into_inner()).push((i, hashed, true));
                }
            });
        }
    });
    let mut results = results.into_inner().unwrap_or_else(|e| e.into_inner());
    results.sort_by_key(|(i, _, _)| *i);
    let mut out = Vec::new();
    let mut unreadable = 0;
    let mut fresh: std::collections::HashMap<String, Cached> = std::collections::HashMap::new();
    let mut changed = false;
    for (i, cached, computed) in results {
        let d = &drivers[i];
        match cached {
            Some(c) => {
                changed |= computed;
                fresh.insert(d.path.to_string_lossy().to_ascii_lowercase(), c.clone());
                out.push((d.clone(), Hashes { sha256: c.sha256, authentihash: c.authentihash }));
            }
            None => unreadable += 1,
        }
    }
    // Drivers that are gone drop out of the cache; it is rewritten only when something changed.
    if (changed || fresh.len() != known.len())
        && let Ok(body) = serde_json::to_string(&fresh)
    {
        cache::store(HASH_CACHE, &body);
    }
    (out, unreadable)
}

#[cfg(windows)]
fn signer_of(path: &Path) -> Option<String> {
    match khandaq_core::safe::windows::file_signature_cached(path) {
        khandaq_core::safe::windows::Signature::Signed { signer, .. } => Some(signer),
        _ => None,
    }
}

#[cfg(not(windows))]
fn signer_of(_path: &Path) -> Option<String> {
    None
}

/// Turns a driver image path as Windows writes it into a file path.
pub fn resolve(raw: &str, system_root: &Path) -> PathBuf {
    let s = raw.trim().trim_matches('"');
    let lower = s.to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix(r"\??\") {
        return PathBuf::from(rest);
    }
    if lower.starts_with(r"\systemroot\") {
        return system_root.join(&s[12..]);
    }
    if lower.starts_with(r"system32\") || lower.starts_with(r"syswow64\") {
        return system_root.join(s);
    }
    if lower.starts_with(r"\windows\") {
        return system_root.join(&s[9..]);
    }
    PathBuf::from(s)
}

/// Merges the loaded list and the registered services, one entry per file.
pub fn merge(loaded: Vec<PathBuf>, services: Vec<(String, PathBuf, u32)>) -> Vec<Driver> {
    let mut by_path: BTreeMap<String, Driver> = BTreeMap::new();
    for (name, path, start) in services {
        let key = path.to_string_lossy().to_ascii_lowercase();
        by_path.entry(key).or_insert(Driver { path, service: Some(name), start: Some(start), loaded: false, package: None });
    }
    for path in loaded {
        let key = path.to_string_lossy().to_ascii_lowercase();
        by_path.entry(key).or_insert(Driver { path, service: None, start: None, loaded: false, package: None }).loaded = true;
    }
    by_path.into_values().collect()
}

#[cfg(windows)]
mod live {
    use std::path::PathBuf;

    use windows::Win32::System::ProcessStatus::{EnumDeviceDrivers, GetDeviceDriverFileNameW};
    use winreg::RegKey;
    use winreg::enums::HKEY_LOCAL_MACHINE;

    use super::{Driver, Mitigations, Package, merge, resolve};

    fn system_root() -> PathBuf {
        std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from)
    }

    fn loaded(root: &std::path::Path) -> Vec<PathBuf> {
        let mut bases = vec![std::ptr::null_mut(); 1024];
        let mut needed = 0u32;
        // SAFETY: the buffer holds `bases.len()` pointers and its size in bytes is passed.
        let ok = unsafe { EnumDeviceDrivers(bases.as_mut_ptr(), (bases.len() * size_of::<usize>()) as u32, &mut needed) };
        if ok.is_err() {
            return Vec::new();
        }
        let count = (needed as usize / size_of::<usize>()).min(bases.len());
        let mut out = Vec::new();
        for base in &bases[..count] {
            let mut buf = [0u16; 1024];
            // SAFETY: `base` came from EnumDeviceDrivers; the buffer is writable.
            let n = unsafe { GetDeviceDriverFileNameW(*base, &mut buf) } as usize;
            if n > 0 {
                out.push(resolve(&String::from_utf16_lossy(&buf[..n]), root));
            }
        }
        out
    }

    fn services(root: &std::path::Path) -> Vec<(String, PathBuf, u32)> {
        let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(r"SYSTEM\CurrentControlSet\Services") else { return Vec::new() };
        key.enum_keys()
            .flatten()
            .filter_map(|name| {
                let svc = key.open_subkey(&name).ok()?;
                let kind: u32 = svc.get_value("Type").ok()?;
                if kind != 1 && kind != 2 {
                    return None;
                }
                let start: u32 = svc.get_value("Start").unwrap_or(3);
                let image: String = svc.get_value("ImagePath").unwrap_or_else(|_| format!(r"System32\drivers\{name}.sys"));
                Some((name, resolve(&image, root), start))
            })
            .collect()
    }

    /// Driver-store folder name to its published `oemNN.inf`, from
    /// `HKLM\SYSTEM\DriverDatabase\DriverInfFiles` (language-independent).
    fn published_names() -> std::collections::HashMap<String, String> {
        let mut out = std::collections::HashMap::new();
        let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(r"SYSTEM\DriverDatabase\DriverInfFiles") else { return out };
        for inf in key.enum_keys().flatten() {
            if !inf.to_ascii_lowercase().starts_with("oem") {
                continue;
            }
            if let Ok(sub) = key.open_subkey(&inf)
                && let Ok(pkgs) = sub.get_value::<Vec<String>, _>("")
            {
                for p in pkgs {
                    out.insert(p.to_ascii_lowercase(), inf.to_ascii_lowercase());
                }
            }
        }
        out
    }

    pub(super) fn package_of(path: &std::path::Path, names: &std::collections::HashMap<String, String>) -> Option<Package> {
        let lower = path.to_string_lossy().to_ascii_lowercase();
        const MARK: &str = r"\driverstore\filerepository\";
        let at = lower.find(MARK)? + MARK.len();
        let pkg = lower[at..].split('\\').next()?;
        let inf = names.get(pkg)?.clone();
        let db = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(format!(r"SYSTEM\DriverDatabase\DriverPackages\{pkg}")).ok();
        let text = |name: &str| db.as_ref().and_then(|k| k.get_value::<String, _>(name).ok()).filter(|v| !v.is_empty());
        Some(Package { inf, provider: text("Provider"), installed_from: text("OemPath") })
    }

    pub fn drivers() -> Vec<Driver> {
        let root = system_root();
        let names = published_names();
        let mut all = merge(loaded(&root), services(&root));
        for d in &mut all {
            d.package = package_of(&d.path, &names);
        }
        all
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct DeviceGuard {
        security_services_running: Option<Vec<u32>>,
    }

    fn reg_u32(key: &str, name: &str) -> Option<u32> {
        RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(key).ok()?.get_value(name).ok()
    }

    /// Windows 11 2022 Update, from which the blocklist is on by default.
    const DEFAULT_ON_BUILD: u32 = 22621;

    pub fn mitigations() -> Mitigations {
        let blocklist = match reg_u32(r"SYSTEM\CurrentControlSet\Control\CI\Config", "VulnerableDriverBlocklistEnable") {
            Some(v) => Some(v != 0),
            None => RegKey::predef(HKEY_LOCAL_MACHINE)
                .open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
                .ok()
                .and_then(|k| k.get_value::<String, _>("CurrentBuildNumber").ok())
                .and_then(|b| b.parse::<u32>().ok())
                .map(|b| b >= DEFAULT_ON_BUILD),
        };
        let memory_integrity = wmi::WMIConnection::with_namespace_path(r"ROOT\Microsoft\Windows\DeviceGuard")
            .ok()
            .and_then(|c| c.raw_query::<DeviceGuard>("SELECT SecurityServicesRunning FROM Win32_DeviceGuard").ok())
            .and_then(|rows| rows.into_iter().next())
            .map(|r| r.security_services_running.unwrap_or_default().contains(&2));
        Mitigations { blocklist, memory_integrity }
    }
}

#[cfg(not(windows))]
mod live {
    pub fn drivers() -> Vec<super::Driver> {
        Vec::new()
    }

    pub fn mitigations() -> super::Mitigations {
        super::Mitigations::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    fn driver(path: &str, loaded: bool) -> Driver {
        Driver { path: PathBuf::from(path), service: Some("RTCore64".into()), start: Some(3), loaded, package: None }
    }

    // Windows path semantics (backslash separators); the check is Windows-only.
    #[cfg(windows)]
    #[test]
    fn resolves_windows_image_paths() {
        let root = Path::new(r"C:\Windows");
        assert_eq!(resolve(r"\SystemRoot\System32\drivers\acpi.sys", root), Path::new(r"C:\Windows\System32\drivers\acpi.sys"));
        assert_eq!(resolve(r"System32\drivers\x.sys", root), Path::new(r"C:\Windows\System32\drivers\x.sys"));
        assert_eq!(resolve(r"\??\C:\Program Files\Vendor\v.sys", root), Path::new(r"C:\Program Files\Vendor\v.sys"));
        assert_eq!(resolve(r#""C:\Drivers\q.sys""#, root), Path::new(r"C:\Drivers\q.sys"));
    }

    #[test]
    fn merges_loaded_and_registered() {
        let all = merge(
            vec![PathBuf::from(r"C:\Windows\System32\drivers\ACPI.sys"), PathBuf::from(r"C:\x\only_loaded.sys")],
            vec![
                ("ACPI".into(), PathBuf::from(r"C:\Windows\System32\drivers\acpi.sys"), 0),
                ("Off".into(), PathBuf::from(r"C:\off.sys"), 4),
            ],
        );
        assert_eq!(all.len(), 3);
        let acpi = all.iter().find(|d| d.service.as_deref() == Some("ACPI")).unwrap();
        assert!(acpi.loaded);
        assert_eq!(all.iter().find(|d| d.service.as_deref() == Some("Off")).unwrap().state(), "installed, disabled");
    }

    #[cfg(windows)]
    #[test]
    fn matches_by_hash_and_by_name_and_signer() {
        let index = data::build(data::tests::SAMPLE).unwrap();
        let drivers = vec![
            (
                driver(r"C:\Windows\System32\drivers\RTCore64.sys", true),
                Hashes { sha256: "01aa278b07b58dc46c84bd0b1b5c8e9ee4e62ea0bf7a695862444af32e87f1fd".into(), authentihash: None },
            ),
            (
                driver(r"C:\a\renamed.sys", false),
                Hashes {
                    sha256: "00".into(),
                    authentihash: Some("bbbb278b07b58dc46c84bd0b1b5c8e9ee4e62ea0bf7a695862444af32e87f1fd".into()),
                },
            ),
            (driver(r"C:\b\rtcore64.sys", false), Hashes { sha256: "11".into(), authentihash: None }),
            (driver(r"C:\c\clean.sys", true), Hashes { sha256: "22".into(), authentihash: None }),
        ];
        let msi = |_: &Path| Some("Micro-Star International CO., LTD.".to_string());
        let m = assess(&drivers, &index, &msi);
        assert_eq!(m.len(), 3);
        assert_eq!(m[0].how, How::Sha256);
        assert_eq!(m[1].how, How::Authentihash);
        assert!(matches!(m[2].how, How::NameAndSigner(_)));
        // Another signer: no warning.
        let other = |_: &Path| Some("Somebody Else".to_string());
        assert_eq!(assess(&drivers, &index, &other).len(), 2);

        let check = VulnerableDrivers::new();
        let f = check.finding(&m[0], &Mitigations::default());
        assert_eq!(f.status, Status::Fail);
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.summary_key.as_ref().unwrap().key, "sum.sw.drivers.vulnerable.hash");
        assert_eq!(f.evidence["loads_despite_hvci"], "true");
        assert_eq!(check.finding(&m[2], &Mitigations::default()).status, Status::Warn);
        assert_eq!(check.finding(&m[1], &Mitigations::default()).severity, Severity::Medium);
    }

    #[cfg(windows)]
    #[test]
    fn finding_follows_the_real_state() {
        let index = data::build(data::tests::SAMPLE).unwrap();
        let check = VulnerableDrivers::new();
        let hash = Hashes { sha256: "01aa278b07b58dc46c84bd0b1b5c8e9ee4e62ea0bf7a695862444af32e87f1fd".into(), authentihash: None };
        let none = |_: &Path| None;
        let on = Mitigations { blocklist: Some(true), memory_integrity: Some(true) };
        let state = |start: u32, loaded: bool, mit: &Mitigations| {
            let mut d = driver(r"C:\Windows\System32\drivers\RTCore64.sys", loaded);
            d.start = Some(start);
            d.package = Some(Package { inf: "oem276.inf".into(), provider: Some("Vendor".into()), installed_from: None });
            let all = [(d, hash.clone())];
            let m = assess(&all, &index, &none);
            check.finding(&m[0], mit)
        };

        // Active: fails while it can load.
        let f = state(3, true, &Mitigations::default());
        assert_eq!((f.status, f.severity), (Status::Fail, Severity::High));
        assert_eq!(f.evidence["phase"], "active");
        assert_eq!(f.evidence["driver_package"], "oem276.inf");
        assert_eq!(f.evidence["blocklist"], "unknown");

        // Service disabled, still loaded: fixed, restart needed.
        let f = state(4, true, &on);
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Low));
        assert_eq!(f.summary_key.as_ref().unwrap().key, "sum.sw.drivers.vulnerable.restart");
        assert_eq!(f.evidence["start_type"], "disabled");
        assert_eq!(f.evidence["phase"], "restart_needed");

        // After the restart: not loaded and disabled passes.
        let f = state(4, false, &on);
        assert_eq!(f.status, Status::Pass);
        assert!(!f.is_problem());
        assert_eq!(f.summary_key.as_ref().unwrap().key, "sum.sw.drivers.vulnerable.inert");
    }

    #[cfg(windows)]
    #[test]
    fn mitigations_lower_severity_only_when_both_are_on() {
        let index = data::build(data::tests::SAMPLE).unwrap();
        let check = VulnerableDrivers::new();
        let all = [(driver(r"C:\x\rtcore64.sys", false), Hashes { sha256: "11".into(), authentihash: None })];
        let msi = |_: &Path| Some("Micro-Star International CO., LTD.".to_string());
        let m = assess(&all, &index, &msi);
        let sev = |mit: Mitigations| check.finding(&m[0], &mit).severity;
        assert_eq!(sev(Mitigations::default()), Severity::Medium);
        assert_eq!(sev(Mitigations { blocklist: Some(true), memory_integrity: Some(false) }), Severity::Medium);
        assert_eq!(sev(Mitigations { blocklist: Some(true), memory_integrity: Some(true) }), Severity::Low);
        assert_eq!(check.finding(&m[0], &Mitigations::default()).evidence["exact_match"], "false");
    }

    /// QA: `IOMap64.sys` was called "a known vulnerable driver" with
    /// exact_match=false because its service was disabled.
    #[cfg(windows)]
    #[test]
    fn a_name_and_signer_match_never_claims_to_be_the_driver() {
        let index = data::build(data::tests::SAMPLE).unwrap();
        let check = VulnerableDrivers::new();
        let msi = |_: &Path| Some("Micro-Star International CO., LTD.".to_string());
        for (start, loaded) in [(4, false), (4, true), (3, false), (3, true)] {
            let mut d = driver(r"C:\x\rtcore64.sys", loaded);
            d.start = Some(start);
            let all = [(d, Hashes { sha256: "11".into(), authentihash: None })];
            let m = assess(&all, &index, &msi);
            let f = check.finding(&m[0], &Mitigations::default());
            assert_eq!(f.evidence["exact_match"], "false");
            assert!(f.summary.contains("may be another build") && !f.summary.contains("is a known vulnerable driver"), "{}", f.summary);
        }
    }

    /// Live: `cargo test -p khandaq-software --lib live_vulnerable_drivers -- --ignored --nocapture`.
    #[test]
    #[ignore = "network and the local drivers"]
    fn live_vulnerable_drivers() {
        let findings = VulnerableDrivers::new().run(&CheckContext::detect()).unwrap();
        for f in &findings {
            println!("[{:?}/{:?}] {}", f.status, f.severity, f.summary);
            for (k, v) in &f.evidence {
                println!("    {k}: {v}");
            }
        }
        assert!(!findings.is_empty());
    }
}
