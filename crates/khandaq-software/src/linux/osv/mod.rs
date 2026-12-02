//! `sw.vuln.osv`: installed Ubuntu packages with known vulnerabilities,
//! matched against OSV records (Ubuntu's own CVE tracker data as published to
//! OSV).
//!
//! Where the records come from, in order:
//! 1. The signed content bundle's OSV snapshot ([`Snapshot`]), when it is
//!    younger than two weeks and carries every active Ubuntu ecosystem. It
//!    is matched here; nothing leaves the computer.
//! 2. OSV.dev, only when the person or administrator allowed sending the
//!    program list (`khandaq_core::privacy::connections::OSV`, the same
//!    "Send my program list" switch as NVD on Windows): every installed
//!    package name and version goes to `api.osv.dev`.
//! 3. An older snapshot that still covers this release, marked as outdated.
//! 4. Otherwise the check says it is off, because no findings would look
//!    like a clean bill.
//!
//! How matching works online (a snapshot is matched the same way, on this computer):
//! 1. dpkg binary packages are grouped by source package and source version,
//!    which is what Ubuntu's OSV records name (`pkg:deb/ubuntu/<src>?arch=source`).
//!    Kernel source packages are skipped (thousands of CVEs, and the running
//!    kernel is the OS crate's business).
//! 2. Each source package is sent to OSV `querybatch` once per active
//!    ecosystem: `Ubuntu:<VERSION_ID>:LTS`, plus `Ubuntu:Pro:<v>:LTS` when the
//!    machine uses ESM and `Ubuntu:Pro:FIPS[-updates]:<v>:LTS` when FIPS mode
//!    is on. OSV does the version matching and returns vulnerability ids.
//! 3. Full records are fetched (`/v1/vulns/<id>`, cached by `modified`) for
//!    the Ubuntu priority, upstream CVE ids and fixed versions. Ranges are
//!    re-evaluated locally with Debian version ordering to find the first
//!    fixed version above the installed one (or none: no fix released yet).
//! 4. A match from a broader ecosystem is ignored when the record also covers
//!    the package in a more specific active one (Pro/FIPS) that did not match:
//!    the ESM build has the fix.
//! 5. Severity is the Ubuntu priority, raised to High when a CVE is in CISA
//!    KEV, Critical when KEV knows ransomware use.

mod client;

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use khandaq_core::privacy::connections::OSV as OSV_DEST;
use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};
use serde::{Deserialize, Serialize};

use super::debversion;
use super::dpkg::DpkgPackage;
use crate::kev::{Catalog, KevEntry};

pub const OSV_URL: &str = "https://osv.dev";

/// One OSV record, keeping only what the check uses (unknown fields such as
/// `details` and the long `versions` lists are dropped when parsing).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Vuln {
    pub id: String,
    #[serde(default)]
    pub modified: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstream: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub severity: Vec<SeverityScore>,
    #[serde(default)]
    pub affected: Vec<Affected>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SeverityScore {
    #[serde(rename = "type")]
    pub kind: String,
    pub score: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Affected {
    pub package: AffectedPackage,
    #[serde(default)]
    pub ranges: Vec<Range>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AffectedPackage {
    pub name: String,
    pub ecosystem: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Range {
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub events: Vec<Event>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introduced: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_affected: Option<String>,
}

/// Ubuntu CVE tracker priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Priority {
    Unknown,
    Negligible,
    Low,
    Medium,
    High,
    Critical,
}

impl Priority {
    fn parse(text: &str) -> Self {
        match text.trim().to_ascii_lowercase().as_str() {
            "negligible" => Priority::Negligible,
            "low" => Priority::Low,
            "medium" => Priority::Medium,
            "high" => Priority::High,
            "critical" => Priority::Critical,
            _ => Priority::Unknown,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Priority::Unknown => "untriaged",
            Priority::Negligible => "negligible",
            Priority::Low => "low",
            Priority::Medium => "medium",
            Priority::High => "high",
            Priority::Critical => "critical",
        }
    }

    pub fn severity(self) -> Severity {
        match self {
            Priority::Negligible => Severity::Info,
            Priority::Unknown | Priority::Low => Severity::Low,
            Priority::Medium => Severity::Medium,
            Priority::High => Severity::High,
            Priority::Critical => Severity::Critical,
        }
    }
}

impl Vuln {
    pub fn priority(&self) -> Priority {
        self.severity.iter().find(|s| s.kind.eq_ignore_ascii_case("Ubuntu")).map_or(Priority::Unknown, |s| Priority::parse(&s.score))
    }

    /// CVE ids this record is about (`upstream` for Ubuntu, else `aliases`).
    pub fn cves(&self) -> Vec<String> {
        let mut out: Vec<String> = self.upstream.iter().chain(&self.aliases).filter(|a| a.starts_with("CVE-")).cloned().collect();
        if out.is_empty() && self.id.starts_with("CVE-") {
            out.push(self.id.clone());
        }
        out.sort();
        out.dedup();
        out
    }

    fn affected_for(&self, name: &str, ecosystem: &str) -> Option<&Affected> {
        self.affected.iter().find(|a| a.package.name == name && a.package.ecosystem == ecosystem)
    }
}

/// Outcome of evaluating a record's ranges for one installed version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RangeResult {
    NotAffected,
    /// Affected; the first fixed version above the installed one, if released.
    Affected {
        fixed: Option<String>,
    },
}

/// OSV range semantics over Debian versions: events sorted by version,
/// `introduced` opens, `fixed` closes (exclusive), `last_affected` closes
/// (inclusive). Only `ECOSYSTEM` ranges are evaluated.
pub fn evaluate(affected: &Affected, installed: &str) -> RangeResult {
    let mut result = RangeResult::NotAffected;
    for range in affected.ranges.iter().filter(|r| r.kind == "ECOSYSTEM") {
        let point = |e: &Event| -> String {
            e.introduced.clone().or_else(|| e.fixed.clone()).or_else(|| e.last_affected.clone()).unwrap_or_default()
        };
        let mut events: Vec<&Event> = range.events.iter().collect();
        events.sort_by(|a, b| version_or_zero(&point(a), &point(b)));
        let mut vulnerable = false;
        for e in &events {
            if let Some(v) = &e.introduced {
                if v == "0" || debversion::compare(installed, v).is_ge() {
                    vulnerable = true;
                }
            } else if let Some(v) = &e.fixed {
                if debversion::compare(installed, v).is_ge() {
                    vulnerable = false;
                }
            } else if let Some(v) = &e.last_affected
                && debversion::compare(installed, v).is_gt()
            {
                vulnerable = false;
            }
        }
        if vulnerable {
            let fixed =
                events.iter().filter_map(|e| e.fixed.as_deref()).find(|f| debversion::compare(f, installed).is_gt()).map(str::to_string);
            // Prefer a range that has a fix over one that has none.
            match (&result, &fixed) {
                (RangeResult::Affected { fixed: Some(_) }, None) => {}
                _ => result = RangeResult::Affected { fixed },
            }
        }
    }
    result
}

/// OSV's "0" means "every version"; it sorts before anything.
fn version_or_zero(a: &str, b: &str) -> std::cmp::Ordering {
    match (a == "0", b == "0") {
        (true, true) => std::cmp::Ordering::Equal,
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => debversion::compare(a, b),
    }
}

/// FIPS kernel/library stream a Pro machine uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fips {
    Fips,
    FipsUpdates,
}

/// OSV ecosystems to query, most specific first.
pub fn ecosystems(version_id: &str, lts: bool, pro: bool, fips: Option<Fips>) -> Vec<String> {
    let v = version_id.trim();
    let mut out = Vec::new();
    if lts {
        match fips {
            Some(Fips::Fips) => out.push(format!("Ubuntu:Pro:FIPS:{v}:LTS")),
            Some(Fips::FipsUpdates) => out.push(format!("Ubuntu:Pro:FIPS-updates:{v}:LTS")),
            None => {}
        }
        if pro || fips.is_some() {
            out.push(format!("Ubuntu:Pro:{v}:LTS"));
        }
        out.push(format!("Ubuntu:{v}:LTS"));
    } else {
        out.push(format!("Ubuntu:{v}"));
    }
    out
}

/// One source package as installed: what OSV is queried with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcePackage {
    pub name: String,
    pub version: String,
    pub binaries: Vec<String>,
}

const KERNEL_BINARY_PREFIXES: &[&str] = &[
    "linux-image-",
    "linux-modules-",
    "linux-headers-",
    "linux-tools-",
    "linux-cloud-tools-",
    "linux-buildinfo-",
    "linux-objects-",
    "linux-signatures-",
    "linux-generic",
    "linux-virtual",
    "linux-lowlatency",
];

fn is_kernel(source: &str, binaries: &[String]) -> bool {
    source == "linux" || (source.starts_with("linux-") && binaries.iter().any(|b| KERNEL_BINARY_PREFIXES.iter().any(|p| b.starts_with(p))))
}

/// Groups binary packages by (source, source version). Returns the source
/// packages to query and the kernel source packages that were skipped.
pub fn source_packages(pkgs: &[DpkgPackage]) -> (Vec<SourcePackage>, Vec<String>) {
    let mut grouped: BTreeMap<(&str, &str), Vec<String>> = BTreeMap::new();
    for p in pkgs {
        grouped.entry((p.source_name.as_str(), p.source_version.as_str())).or_default().push(p.name.clone());
    }
    let mut out = Vec::new();
    let mut kernel = Vec::new();
    for ((name, version), mut binaries) in grouped {
        binaries.sort();
        binaries.dedup();
        if is_kernel(name, &binaries) {
            kernel.push(format!("{name} {version}"));
            continue;
        }
        out.push(SourcePackage { name: name.to_string(), version: version.to_string(), binaries });
    }
    (out, kernel)
}

/// One vulnerability affecting one installed source package.
#[derive(Debug)]
pub struct PackageVuln<'a> {
    pub package: &'a SourcePackage,
    pub vuln: &'a Vuln,
    pub ecosystem: &'a str,
    /// First fixed version above the installed one; `None` when Ubuntu has
    /// not released a fix.
    pub fixed: Option<String>,
    pub priority: Priority,
    pub cves: Vec<String>,
    pub kev: Vec<&'a KevEntry>,
}

impl PackageVuln<'_> {
    pub fn severity(&self) -> Severity {
        let base = self.priority.severity();
        if self.kev.iter().any(|e| e.ransomware()) {
            Severity::Critical
        } else if !self.kev.is_empty() {
            base.max(Severity::High)
        } else {
            base
        }
    }
}

#[derive(Debug, Default)]
pub struct Assessment<'a> {
    pub items: Vec<PackageVuln<'a>>,
    /// Ids OSV returned whose record could not be fetched.
    pub missing_records: usize,
    /// OSV matches the local range evaluation disagreed with (ignored).
    pub not_affected_locally: usize,
}

/// Combines OSV query hits (`hits[ecosystem][package]` = ids) with the
/// fetched records and the KEV catalog.
pub fn assess<'a>(
    packages: &'a [SourcePackage],
    ecosystems: &'a [String],
    hits: &[Vec<Vec<String>>],
    records: &'a HashMap<String, Vuln>,
    kev: Option<&'a Catalog>,
) -> Assessment<'a> {
    let kev_by_cve: HashMap<&str, &KevEntry> =
        kev.map(|c| c.vulnerabilities.iter().map(|e| (e.cve_id.as_str(), e)).collect()).unwrap_or_default();
    let mut out = Assessment::default();
    for (pi, package) in packages.iter().enumerate() {
        let mut seen: Vec<&str> = Vec::new();
        for (ei, ecosystem) in ecosystems.iter().enumerate() {
            let Some(ids) = hits.get(ei).and_then(|h| h.get(pi)) else {
                continue;
            };
            for id in ids {
                if seen.contains(&id.as_str()) {
                    continue;
                }
                let Some(vuln) = records.get(id) else {
                    out.missing_records += 1;
                    continue;
                };
                // A more specific ecosystem covers this package and did not match.
                if ecosystems[..ei].iter().any(|e| vuln.affected_for(&package.name, e).is_some()) {
                    continue;
                }
                seen.push(&vuln.id);
                let fixed = match vuln.affected_for(&package.name, ecosystem) {
                    Some(affected) => match evaluate(affected, &package.version) {
                        RangeResult::NotAffected => {
                            out.not_affected_locally += 1;
                            continue;
                        }
                        RangeResult::Affected { fixed } => fixed,
                    },
                    // OSV matched under another package name; trust it, no fix known.
                    None => None,
                };
                let cves = vuln.cves();
                let kev = cves.iter().filter_map(|c| kev_by_cve.get(c.as_str()).copied()).collect();
                out.items.push(PackageVuln { package, vuln, ecosystem, fixed, priority: vuln.priority(), cves, kev });
            }
        }
    }
    out
}

/// The content bundle's OSV records for Ubuntu (role `osv`, installed as
/// [`crate::vulns::osv::FILE_NAME`] next to the Windows records).
#[derive(Debug, Default)]
pub struct Snapshot {
    pub records: HashMap<String, Vuln>,
    pub age: Duration,
}

impl Snapshot {
    /// Ubuntu records of a snapshot file (a JSON array or `{"vulns": [...]}`);
    /// records it cannot read and those for other ecosystems are skipped.
    pub fn parse(text: &str, age: Duration) -> Option<Self> {
        let list = match serde_json::from_str::<serde_json::Value>(text).ok()? {
            serde_json::Value::Array(list) => list,
            serde_json::Value::Object(mut o) => match o.remove("vulns") {
                Some(serde_json::Value::Array(list)) => list,
                _ => return None,
            },
            _ => return None,
        };
        let records: HashMap<String, Vuln> = list
            .into_iter()
            .filter_map(|v| serde_json::from_value::<Vuln>(v).ok())
            .filter(|v| v.affected.iter().any(|a| a.package.ecosystem.starts_with("Ubuntu:")))
            .map(|v| (v.id.clone(), v))
            .collect();
        (!records.is_empty()).then_some(Self { records, age })
    }

    /// The installed snapshot, if it has Ubuntu records.
    pub fn load() -> Option<Self> {
        let (path, age) = crate::cache::newest(crate::vulns::osv::FILE_NAME)?;
        Self::parse(&std::fs::read_to_string(path).ok()?, age)
    }

    /// Whether any record names a package in `ecosystem`.
    pub fn covers(&self, ecosystem: &str) -> bool {
        self.records.values().any(|v| v.affected.iter().any(|a| a.package.ecosystem == ecosystem))
    }

    fn fresh(&self) -> bool {
        self.age <= crate::vulns::osv::MAX_AGE
    }

    /// What OSV `querybatch` would answer (`hits[ecosystem][package]` = ids),
    /// worked out from the snapshot with the local range check.
    pub fn hits(&self, ecosystems: &[String], packages: &[SourcePackage]) -> Vec<Vec<Vec<String>>> {
        let mut index: HashMap<(&str, &str), Vec<&Vuln>> = HashMap::new();
        for v in self.records.values() {
            for a in &v.affected {
                index.entry((a.package.ecosystem.as_str(), a.package.name.as_str())).or_default().push(v);
            }
        }
        let matching = |eco: &str, p: &SourcePackage| -> Vec<String> {
            let mut ids: Vec<String> = index
                .get(&(eco, p.name.as_str()))
                .into_iter()
                .flatten()
                .filter(|v| v.affected_for(&p.name, eco).is_some_and(|a| evaluate(a, &p.version) != RangeResult::NotAffected))
                .map(|v| v.id.clone())
                .collect();
            ids.sort();
            ids.dedup();
            ids
        };
        ecosystems.iter().map(|eco| packages.iter().map(|p| matching(eco, p)).collect()).collect()
    }
}

/// Where a scan's records come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The content bundle's snapshot; `current`: young enough and covering
    /// every active ecosystem.
    Snapshot { current: bool },
    /// OSV.dev, allowed by the person or administrator.
    Online,
    /// Neither: the check is off.
    Off,
}

/// Picks the source: a current snapshot first (nothing is sent), then
/// OSV.dev when allowed, then an older or partial snapshot that still covers
/// this release, else off.
pub fn choose(snapshot: Option<&Snapshot>, ecosystems: &[String], online_allowed: bool) -> Source {
    let covers_all = |s: &Snapshot| !ecosystems.is_empty() && ecosystems.iter().all(|e| s.covers(e));
    let covers_base = |s: &Snapshot| ecosystems.last().is_some_and(|e| s.covers(e));
    match snapshot {
        Some(s) if s.fresh() && covers_all(s) => Source::Snapshot { current: true },
        _ if online_allowed => Source::Online,
        Some(s) if covers_base(s) => Source::Snapshot { current: false },
        _ => Source::Off,
    }
}

/// Matches and records, from whichever source.
#[derive(Debug, Default)]
pub struct Matched {
    /// `hits[ecosystem][package]`: matching ids.
    pub hits: Vec<Vec<Vec<String>>>,
    pub records: HashMap<String, Vuln>,
    pub errors: Vec<String>,
    pub queried: usize,
    pub cached: usize,
    pub downloaded: usize,
    pub cache_path: Option<std::path::PathBuf>,
}

/// Asks OSV.dev; `Err` is the finding to show instead.
pub type Online<'a> = &'a dyn Fn(&[String], &[SourcePackage]) -> Result<Matched, Box<Finding>>;

pub struct OsvVulnerabilities {
    meta: CheckMeta,
}

impl OsvVulnerabilities {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "sw.vuln.osv",
                title: "Vulnerable packages (OSV)",
                domain: Domain::Software,
                targets: Targets::LINUX,
                severity: Severity::High,
                description: "Matches installed Ubuntu packages against OSV.dev vulnerability records for this release, with CISA KEV raising severity.",
                requires_admin: false,
                interval: Duration::from_secs(6 * 60 * 60),
            },
        }
    }

    /// Findings for an assessment: one per source package with pending fixes,
    /// one per known-exploited flaw without a fix, and one roll-up of the rest.
    fn findings(&self, assessment: &Assessment) -> Vec<Finding> {
        let mut by_package: BTreeMap<(&str, &str), Vec<&PackageVuln>> = BTreeMap::new();
        for item in &assessment.items {
            by_package.entry((&item.package.name, &item.package.version)).or_default().push(item);
        }
        let mut findings = Vec::new();
        let mut unfixed_counts: BTreeMap<Priority, usize> = BTreeMap::new();
        let mut unfixed_packages: Vec<(usize, String)> = Vec::new();

        for items in by_package.values() {
            let package = items[0].package;
            let (fixable, unfixed): (Vec<&PackageVuln>, Vec<&PackageVuln>) = items.iter().partition(|i| i.fixed.is_some());

            if !fixable.is_empty() {
                findings.push(self.fixable_finding(package, &fixable));
            }
            for item in unfixed.iter().filter(|i| !i.kev.is_empty()) {
                findings.push(self.exploited_unfixed_finding(item));
            }
            let rest: Vec<&&PackageVuln> = unfixed.iter().filter(|i| i.kev.is_empty()).collect();
            for item in &rest {
                *unfixed_counts.entry(item.priority).or_default() += 1;
            }
            if !rest.is_empty() {
                unfixed_packages.push((rest.len(), package.name.clone()));
            }
        }

        let unfixed_total: usize = unfixed_counts.values().sum();
        if unfixed_total > 0 {
            let serious = unfixed_counts.iter().filter(|(p, _)| **p >= Priority::High).map(|(_, n)| n).sum::<usize>();
            let summary = format!("{unfixed_total} known vulnerabilities in {} packages have no Ubuntu fix yet", unfixed_packages.len());
            let n = unfixed_total.to_string();
            let packages = unfixed_packages.len().to_string();
            let mut f = if serious > 0 {
                let mut f = self.meta.warn(summary).key("sum.sw.vuln.osv.unfixed", &[("n", &n), ("packages", &packages)]);
                f.severity = Severity::Low;
                f.remediation("No update exists yet; Ubuntu ships fixes as they are released. Remove packages you do not need.")
            } else {
                let mut f = self.meta.pass(summary).key("sum.sw.vuln.osv.unfixed", &[("n", &n), ("packages", &packages)]);
                f.severity = Severity::Info;
                f
            };
            for (priority, n) in unfixed_counts.iter().rev() {
                f = f.evidence(format!("priority.{}", priority.as_str()), n);
            }
            unfixed_packages.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            let top: Vec<String> = unfixed_packages.iter().take(10).map(|(n, name)| format!("{name} ({n})")).collect();
            findings.push(f.evidence("packages", top.join(", ")));
        }
        findings
    }

    fn fixable_finding(&self, package: &SourcePackage, items: &[&PackageVuln]) -> Finding {
        let severity = items.iter().map(|i| i.severity()).max().unwrap_or(Severity::Low);
        let priority = items.iter().map(|i| i.priority).max().unwrap_or(Priority::Unknown);
        let fixed = items.iter().filter_map(|i| i.fixed.as_deref()).max_by(|a, b| debversion::compare(a, b)).unwrap_or("");
        let mut cves: Vec<&str> = items.iter().flat_map(|i| i.cves.iter().map(String::as_str)).collect();
        cves.sort_by(|a, b| b.cmp(a));
        cves.dedup();
        let mut kev: Vec<&KevEntry> = items.iter().flat_map(|i| i.kev.iter().copied()).collect();
        kev.sort_by(|a, b| a.cve_id.cmp(&b.cve_id));
        kev.dedup_by(|a, b| a.cve_id == b.cve_id);

        let count = items.len();
        let plural = if count == 1 { "vulnerability" } else { "vulnerabilities" };
        let mut summary =
            format!("{} {}: {count} {plural} fixed in {fixed} (highest priority: {})", package.name, package.version, priority.as_str());
        if let Some(first) = kev.first() {
            summary.push_str(&format!(", including actively exploited {}", first.cve_id));
        }
        let key = match (count == 1, !kev.is_empty()) {
            (true, false) => "sum.sw.vuln.osv.fixable.one",
            (false, false) => "sum.sw.vuln.osv.fixable.many",
            (true, true) => "sum.sw.vuln.osv.fixable.one_kev",
            (false, true) => "sum.sw.vuln.osv.fixable.many_kev",
        };
        let n = count.to_string();
        let args: &[(&str, &str)] = &[
            ("package", &package.name),
            ("version", &package.version),
            ("n", &n),
            ("fixed", fixed),
            ("priority", priority.as_str()),
            ("cve", kev.first().map_or("", |e| e.cve_id.as_str())),
        ];
        let mut f =
            if severity >= Severity::Medium { self.meta.fail(summary).key(key, args) } else { self.meta.warn(summary).key(key, args) };
        f.severity = severity;
        let binaries: Vec<&str> = package.binaries.iter().take(10).map(String::as_str).collect();
        f = f
            .evidence("source_package", &package.name)
            .evidence("installed_version", &package.version)
            .evidence("fixed_version", fixed)
            .evidence("binaries", binaries.join(" "))
            .evidence("count", count)
            .evidence("cves", cves.iter().take(10).copied().collect::<Vec<_>>().join(", "))
            .evidence("ecosystem", items[0].ecosystem)
            .remediation(format!("Install the update: sudo apt update && sudo apt install --only-upgrade {}", binaries.join(" ")));
        if !kev.is_empty() {
            f = f.evidence("kev", kev.iter().map(|e| e.cve_id.as_str()).collect::<Vec<_>>().join(", "));
            if kev.iter().any(|e| e.ransomware()) {
                f = f.evidence("ransomware_use", "known");
            }
        }
        let mut refs: Vec<&str> = kev.iter().map(|e| e.cve_id.as_str()).collect();
        refs.extend(cves.iter().copied());
        refs.dedup();
        for cve in refs.into_iter().take(3) {
            f = f.reference(format!("https://ubuntu.com/security/{cve}"));
        }
        f
    }

    fn exploited_unfixed_finding(&self, item: &PackageVuln) -> Finding {
        let cve = item.kev[0].cve_id.as_str();
        let mut f = self
            .meta
            .warn(format!("{} {}: actively exploited {cve} has no Ubuntu fix yet", item.package.name, item.package.version))
            .key("sum.sw.vuln.osv.exploited_unfixed", &[("package", &item.package.name), ("version", &item.package.version), ("cve", cve)])
            .evidence("source_package", &item.package.name)
            .evidence("installed_version", &item.package.version)
            .evidence("binaries", item.package.binaries.join(" "))
            .evidence("osv_id", &item.vuln.id)
            .evidence("priority", item.priority.as_str())
            .remediation("Watch for an update; until then remove the package or limit its exposure if you do not need it.")
            .reference(format!("https://ubuntu.com/security/{cve}"));
        f.severity = item.severity();
        f
    }
}

impl OsvVulnerabilities {
    /// No current data and no permission to ask: say so rather than look clean.
    fn lookups_off(&self, packages: usize) -> Finding {
        self.meta
            .error("This check is off: there is no current Ubuntu vulnerability data, and sending your package list to OSV.dev is not allowed. Known flaws in your packages are not being looked for.")
            .key("sum.sw.vuln.osv.off", &[])
            .evidence("reason", "online lookups not allowed and no Ubuntu data in the content bundle")
            .evidence("packages_not_checked", packages)
            .remediation("Wait for a content update with Ubuntu data, or allow sending your program list in Settings, Privacy.")
            .reference(OSV_URL)
    }

    /// Queries OSV.dev (with its caches) and downloads the records.
    fn ask_osv(&self, ecosystems: &[String], packages: &[SourcePackage]) -> Result<Matched, Box<Finding>> {
        let client = client::Client::new();
        let (hits, info) = client.query(ecosystems, packages).map_err(|e| {
            Box::new(
                self.meta
                    .error("Could not query OSV.dev for package vulnerabilities")
                    .key("sum.sw.vuln.osv.query_failed", &[])
                    .evidence("error", e)
                    .evidence("ecosystems", ecosystems.join(", "))
                    .reference(OSV_URL),
            )
        })?;
        let fetched = client.records(&hits);
        if !fetched.errors.is_empty() && fetched.records.is_empty() {
            return Err(Box::new(
                self.meta
                    .error("Could not download vulnerability records from OSV.dev")
                    .key("sum.sw.vuln.osv.records_failed", &[])
                    .evidence("error", &fetched.errors[0])
                    .reference(OSV_URL),
            ));
        }
        Ok(Matched {
            hits: hits.iter().map(|e| e.iter().map(|p| p.iter().map(|r| r.id.clone()).collect()).collect()).collect(),
            records: fetched.records,
            errors: fetched.errors,
            queried: info.queried,
            cached: info.cached,
            downloaded: fetched.downloaded,
            cache_path: info.cache_path,
        })
    }
}

/// Live state that picks the ecosystems: ESM in use, FIPS mode.
#[cfg(target_os = "linux")]
pub(crate) fn pro_state(pkgs: &[DpkgPackage]) -> (bool, Option<Fips>) {
    use std::path::Path;

    let sources = Path::new("/etc/apt/sources.list.d");
    let has_source = |stem: &str| ["list", "sources"].iter().any(|ext| sources.join(format!("{stem}.{ext}")).exists());
    let pro = pkgs.iter().any(|p| p.version.contains("+esm")) || has_source("ubuntu-esm-infra") || has_source("ubuntu-esm-apps");
    let fips_on = std::fs::read_to_string("/proc/sys/crypto/fips_enabled").is_ok_and(|s| s.trim() == "1");
    let fips = fips_on.then(|| if has_source("ubuntu-fips-updates") { Fips::FipsUpdates } else { Fips::Fips });
    (pro, fips)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn pro_state(_pkgs: &[DpkgPackage]) -> (bool, Option<Fips>) {
    (false, None)
}

impl Default for OsvVulnerabilities {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for OsvVulnerabilities {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if !cfg!(target_os = "linux") {
            return Ok(vec![self.meta.not_applicable("Linux-only check").key("sum.common.linux_only", &[])]);
        }
        let platform = &ctx.platform;
        if platform.distro.as_deref() != Some("ubuntu") || platform.version.is_empty() {
            return Ok(vec![
                self.meta
                    .not_applicable(format!("OSV matching supports Ubuntu only (this is {})", platform.name))
                    .key("sum.sw.vuln.osv.not_ubuntu", &[("name", &platform.name)]),
            ]);
        }
        let pkgs = match super::dpkg::read() {
            Ok(p) => p,
            Err(e) => {
                return Ok(vec![
                    self.meta.error("Could not read the dpkg database").key("sum.sw.vuln.osv.no_dpkg", &[]).evidence("error", e),
                ]);
            }
        };
        let (pro, fips) = pro_state(&pkgs);
        let lts = platform.name.contains("LTS");
        let ecosystems = ecosystems(&platform.version, lts, pro, fips);
        Ok(self.scan(&pkgs, &ecosystems))
    }
}

impl OsvVulnerabilities {
    /// Matches `pkgs` in `ecosystems` against the content bundle's snapshot
    /// or, when allowed, OSV.dev, and returns the findings. Separate from
    /// [`Check::run`] so it can be driven with a given package list.
    pub fn scan(&self, pkgs: &[DpkgPackage], ecosystems: &[String]) -> Vec<Finding> {
        let ask = |e: &[String], p: &[SourcePackage]| self.ask_osv(e, p);
        let online: Option<Online> = khandaq_core::privacy::allowed(&OSV_DEST).then_some(&ask);
        let kev = crate::kev::feed::load();
        self.scan_with(pkgs, ecosystems, Snapshot::load(), online, kev.as_ref().map(|(c, _)| c))
    }

    /// [`Self::scan`] with its inputs given. `online` is `None` when the
    /// package list may not be sent.
    pub fn scan_with(
        &self,
        pkgs: &[DpkgPackage],
        ecosystems: &[String],
        snapshot: Option<Snapshot>,
        online: Option<Online>,
        kev: Result<&Catalog, &String>,
    ) -> Vec<Finding> {
        let (packages, kernel) = source_packages(pkgs);
        let source = choose(snapshot.as_ref(), ecosystems, online.is_some());
        let matched = match (source, snapshot, online) {
            (Source::Snapshot { .. }, Some(snapshot), _) => {
                Matched { hits: snapshot.hits(ecosystems, &packages), records: snapshot.records, ..Default::default() }
            }
            (Source::Online, _, Some(ask)) => match ask(ecosystems, &packages) {
                Ok(m) => m,
                Err(f) => return vec![*f],
            },
            _ => return vec![self.lookups_off(packages.len())],
        };

        let assessment = assess(&packages, ecosystems, &matched.hits, &matched.records, kev.ok());

        let fixable = assessment.items.iter().filter(|i| i.fixed.is_some()).count();
        let mut summary = self
            .meta
            .pass(format!("Checked {} source packages ({} installed) against OSV {}", packages.len(), pkgs.len(), ecosystems.join(" + ")))
            .key(
                "sum.sw.vuln.osv.checked",
                &[
                    ("packages", &packages.len().to_string()),
                    ("installed", &pkgs.len().to_string()),
                    ("ecosystems", &ecosystems.join(" + ")),
                ],
            );
        summary.severity = Severity::Info;
        summary = summary
            .evidence("ecosystems", ecosystems.join(", "))
            .evidence("source_packages", packages.len())
            .evidence("vulnerabilities", assessment.items.len())
            .evidence("with_fix_available", fixable)
            .evidence("without_fix", assessment.items.len() - fixable)
            .evidence("kernel_skipped", kernel.join(", "))
            .evidence("online_lookups", if online.is_some() { "allowed" } else { "off" })
            .reference(OSV_URL);
        if let Source::Snapshot { current } = source {
            summary = summary.evidence("source", "content bundle");
            if !current {
                summary = summary.evidence("snapshot_outdated", "yes");
                let missing: Vec<&str> = ecosystems
                    .iter()
                    .filter(|e| !matched.records.values().any(|v| v.affected.iter().any(|a| &a.package.ecosystem == *e)))
                    .map(String::as_str)
                    .collect();
                if !missing.is_empty() {
                    summary = summary.evidence("ecosystems_not_in_snapshot", missing.join(", "));
                }
            }
        } else {
            summary = summary
                .evidence("source", "OSV.dev")
                .evidence("queried_online", matched.queried)
                .evidence("from_cache", matched.cached)
                .evidence("records_downloaded", matched.downloaded);
            if let Some(path) = &matched.cache_path {
                summary = summary.evidence("cache", path.display());
            }
        }
        if assessment.missing_records > 0 {
            summary = summary
                .evidence("records_unavailable", assessment.missing_records)
                .evidence("record_error", matched.errors.first().map_or("", String::as_str));
        }
        if assessment.not_affected_locally > 0 {
            summary = summary.evidence("ignored_range_mismatch", assessment.not_affected_locally);
        }
        match kev {
            Ok(c) => summary = summary.evidence("kev_catalog", &c.catalog_version),
            Err(e) => summary = summary.evidence("kev_error", e),
        }

        let mut findings = vec![summary];
        findings.extend(self.findings(&assessment));
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    fn records() -> HashMap<String, Vuln> {
        let list: Vec<Vuln> = serde_json::from_str(include_str!("../../../tests/fixtures/osv_ubuntu_vulns.json")).unwrap();
        list.into_iter().map(|v| (v.id.clone(), v)).collect()
    }

    fn kev() -> Catalog {
        serde_json::from_str(
            r#"{"catalogVersion": "2026.10.30", "vulnerabilities": [
                {"cveID": "CVE-2025-32463", "vendorProject": "Sudo", "product": "Sudo",
                 "dateAdded": "2025-09-29", "knownRansomwareCampaignUse": "Unknown"}]}"#,
        )
        .unwrap()
    }

    fn pkg(name: &str, version: &str) -> SourcePackage {
        SourcePackage { name: name.into(), version: version.into(), binaries: vec![format!("{name}-bin")] }
    }

    #[test]
    fn ecosystem_strings() {
        assert_eq!(ecosystems("24.04", true, false, None), ["Ubuntu:24.04:LTS"]);
        assert_eq!(ecosystems("20.04", true, true, None), ["Ubuntu:Pro:20.04:LTS", "Ubuntu:20.04:LTS"]);
        assert_eq!(
            ecosystems("22.04", true, false, Some(Fips::FipsUpdates)),
            ["Ubuntu:Pro:FIPS-updates:22.04:LTS", "Ubuntu:Pro:22.04:LTS", "Ubuntu:22.04:LTS"]
        );
        assert_eq!(ecosystems("25.10", false, true, None), ["Ubuntu:25.10"]);
    }

    #[test]
    fn parses_records_and_priorities() {
        let r = records();
        let ssh = &r["UBUNTU-CVE-2024-6387"];
        assert_eq!(ssh.priority(), Priority::High);
        assert_eq!(ssh.cves(), ["CVE-2024-6387"]);
        assert_eq!(r["UBUNTU-CVE-2025-0001"].priority(), Priority::Unknown);
        // Unused fields (details, versions) are not kept.
        let round = serde_json::to_string(ssh).unwrap();
        assert!(!round.contains("details") && !round.contains("\"versions\""));
    }

    #[test]
    fn range_evaluation_uses_debian_ordering() {
        let r = records();
        let ssh = r["UBUNTU-CVE-2024-6387"].affected_for("openssh", "Ubuntu:24.04:LTS").unwrap();
        assert_eq!(evaluate(ssh, "1:9.6p1-3ubuntu13"), RangeResult::Affected { fixed: Some("1:9.6p1-3ubuntu13.3".into()) });
        assert_eq!(evaluate(ssh, "1:9.6p1-3ubuntu13.3"), RangeResult::NotAffected);
        assert_eq!(evaluate(ssh, "1:9.6p1-3ubuntu13.10"), RangeResult::NotAffected);
        // Epoch-less version sorts below anything with epoch 1.
        assert!(matches!(evaluate(ssh, "9.9p9-1"), RangeResult::Affected { .. }));

        let unfixed = r["UBUNTU-CVE-2025-0001"].affected_for("tiff", "Ubuntu:24.04:LTS").unwrap();
        assert_eq!(evaluate(unfixed, "4.5.1+git230720-4ubuntu2.2"), RangeResult::Affected { fixed: None });

        let last = Affected {
            package: AffectedPackage { name: "x".into(), ecosystem: "e".into() },
            ranges: vec![Range {
                kind: "ECOSYSTEM".into(),
                events: vec![
                    Event { introduced: Some("1.0-1".into()), fixed: None, last_affected: None },
                    Event { introduced: None, fixed: None, last_affected: Some("1.2-1".into()) },
                ],
            }],
        };
        assert_eq!(evaluate(&last, "0.9-1"), RangeResult::NotAffected);
        assert_eq!(evaluate(&last, "1.2-1"), RangeResult::Affected { fixed: None });
        assert_eq!(evaluate(&last, "1.2-2"), RangeResult::NotAffected);
    }

    #[test]
    fn groups_by_source_and_skips_kernel() {
        let pkgs = super::super::dpkg::parse_status(&format!(
            "{}\n\n{}",
            include_str!("../../../tests/fixtures/dpkg_status"),
            "Package: linux-image-6.8.0-45-generic\nStatus: install ok installed\nArchitecture: amd64\nSource: linux-signed\nVersion: 6.8.0-45.45\n\n\
             Package: linux-firmware\nStatus: install ok installed\nArchitecture: all\nVersion: 20240318.git3b128b60-0ubuntu2.3\n\n\
             Package: libssl-dev\nStatus: install ok installed\nArchitecture: amd64\nSource: openssl\nVersion: 3.0.13-0ubuntu3.4\n"
        ));
        let (sources, kernel) = source_packages(&pkgs);
        assert_eq!(kernel, ["linux-signed 6.8.0-45.45"]);
        let openssl = sources.iter().find(|s| s.name == "openssl").unwrap();
        assert_eq!(openssl.binaries, ["libssl-dev", "libssl3t64"]);
        assert!(sources.iter().any(|s| s.name == "linux-firmware"));
        assert!(sources.iter().any(|s| s.name == "openssh" && s.version == "1:9.6p1-3ubuntu13.4"));
    }

    #[test]
    fn assessment_fix_states_kev_and_pro_precedence() {
        let r = records();
        let catalog = kev();
        let packages =
            vec![pkg("openssh", "1:9.6p1-3ubuntu13"), pkg("tiff", "4.5.1+git230720-4ubuntu2.2"), pkg("sudo", "1.9.15p5-3ubuntu5")];
        let ecos = ecosystems("24.04", true, true, None);
        // hits[ecosystem][package]
        let hits = vec![
            // Pro: only sudo matched there.
            vec![vec![], vec![], vec!["UBUNTU-CVE-2025-32463".to_string()]],
            // Base: openssh, tiff, and an ESM-fixed record for openssh that
            // Pro covers (so the base hit must be ignored), plus an unknown id.
            vec![
                vec!["UBUNTU-CVE-2024-6387".to_string(), "UBUNTU-CVE-2023-9999".to_string(), "UBUNTU-CVE-0000-0000".to_string()],
                vec!["UBUNTU-CVE-2025-0001".to_string()],
                vec!["UBUNTU-CVE-2025-32463".to_string()],
            ],
        ];
        let a = assess(&packages, &ecos, &hits, &r, Some(&catalog));
        let ids: Vec<(&str, &str)> = a.items.iter().map(|i| (i.package.name.as_str(), i.vuln.id.as_str())).collect();
        assert_eq!(ids, [("openssh", "UBUNTU-CVE-2024-6387"), ("tiff", "UBUNTU-CVE-2025-0001"), ("sudo", "UBUNTU-CVE-2025-32463"),]);
        assert_eq!(a.missing_records, 1);

        let ssh = &a.items[0];
        assert_eq!(ssh.fixed.as_deref(), Some("1:9.6p1-3ubuntu13.3"));
        assert_eq!(ssh.severity(), Severity::High);
        let sudo = &a.items[2];
        assert_eq!(sudo.ecosystem, "Ubuntu:Pro:24.04:LTS");
        assert_eq!(sudo.kev.len(), 1);
        // Medium priority raised by KEV.
        assert_eq!((sudo.priority, sudo.severity()), (Priority::Medium, Severity::High));

        let findings = OsvVulnerabilities::new().findings(&a);
        let by_pkg = |name: &str| findings.iter().find(|f| f.evidence.get("source_package").is_some_and(|p| p == name));
        let ssh_f = by_pkg("openssh").unwrap();
        assert_eq!((ssh_f.status, ssh_f.severity), (Status::Fail, Severity::High));
        assert_eq!(ssh_f.evidence["fixed_version"], "1:9.6p1-3ubuntu13.3");
        assert!(ssh_f.remediation.as_deref().unwrap().contains("openssh-bin"));
        let sudo_f = by_pkg("sudo").unwrap();
        assert!(sudo_f.summary.contains("actively exploited CVE-2025-32463"), "{}", sudo_f.summary);
        assert_eq!(sudo_f.evidence["kev"], "CVE-2025-32463");
        // Unfixed, not exploited: rolled up as information.
        let rollup = findings.last().unwrap();
        assert_eq!((rollup.status, rollup.severity), (Status::Pass, Severity::Info));
        assert_eq!(rollup.evidence["packages"], "tiff (1)");
        assert_eq!(findings.len(), 3);
    }

    #[test]
    fn local_range_check_drops_stale_matches() {
        let r = records();
        let packages = vec![pkg("openssh", "1:9.6p1-3ubuntu13.5")];
        let ecos = ecosystems("24.04", true, false, None);
        let hits = vec![vec![vec!["UBUNTU-CVE-2024-6387".to_string()]]];
        let a = assess(&packages, &ecos, &hits, &r, None);
        assert!(a.items.is_empty());
        assert_eq!(a.not_affected_locally, 1);
    }

    const DAY: Duration = Duration::from_secs(86_400);

    fn snapshot(age: Duration) -> Snapshot {
        Snapshot::parse(include_str!("../../../tests/fixtures/osv_ubuntu_vulns.json"), age).unwrap()
    }

    fn installed() -> Vec<DpkgPackage> {
        super::super::dpkg::parse_status(
            "Package: openssh-server\nStatus: install ok installed\nArchitecture: amd64\nSource: openssh\nVersion: 1:9.6p1-3ubuntu13\n\n\
             Package: libtiff6\nStatus: install ok installed\nArchitecture: amd64\nSource: tiff\nVersion: 4.5.1+git230720-4ubuntu2.2\n\n\
             Package: zlib1g\nStatus: install ok installed\nArchitecture: amd64\nSource: zlib\nVersion: 1:1.3.dfsg-3.1ubuntu2\n",
        )
    }

    fn never_online() -> impl Fn(&[String], &[SourcePackage]) -> Result<Matched, Box<Finding>> {
        |_: &[String], _: &[SourcePackage]| panic!("the package list must not be sent")
    }

    #[test]
    fn snapshot_keeps_only_ubuntu_records_and_matches_locally() {
        let windows = r#"{"vulns": [{"id": "CVE-2026-1", "affected": [{"package": {"ecosystem": "CPE", "name": "7-zip:7-zip"}}]}]}"#;
        assert!(Snapshot::parse(windows, DAY).is_none(), "a Windows-only subset says nothing about Ubuntu");
        assert!(Snapshot::parse("not json", DAY).is_none());
        let mixed = format!(
            r#"{{"vulns": [{{"id": "CVE-2026-1", "affected": [{{"package": {{"ecosystem": "CPE", "name": "x:y"}}}}]}}, {}]}}"#,
            serde_json::to_string(&records()["UBUNTU-CVE-2024-6387"]).unwrap()
        );
        assert_eq!(Snapshot::parse(&mixed, DAY).unwrap().records.len(), 1);

        let s = snapshot(DAY);
        assert!(s.covers("Ubuntu:24.04:LTS") && s.covers("Ubuntu:Pro:24.04:LTS") && !s.covers("Ubuntu:26.04:LTS"));
        let ecos = ecosystems("24.04", true, false, None);
        let packages = vec![pkg("openssh", "1:9.6p1-3ubuntu13"), pkg("openssh", "1:9.6p1-3ubuntu13.4"), pkg("zlib", "1")];
        let hits = s.hits(&ecos, &packages);
        assert_eq!(hits.len(), 1);
        assert!(hits[0][0].contains(&"UBUNTU-CVE-2024-6387".to_string()), "{:?}", hits[0][0]);
        assert!(!hits[0][1].contains(&"UBUNTU-CVE-2024-6387".to_string()), "fixed version installed");
        assert!(hits[0][2].is_empty());
    }

    #[test]
    fn source_order_snapshot_then_online_then_old_snapshot() {
        let base = ecosystems("24.04", true, false, None);
        let pro = ecosystems("24.04", true, true, Some(Fips::Fips));
        let fresh = snapshot(DAY);
        let old = snapshot(30 * DAY);
        // A current snapshot wins, even when sending is allowed.
        assert_eq!(choose(Some(&fresh), &base, true), Source::Snapshot { current: true });
        assert_eq!(choose(Some(&fresh), &base, false), Source::Snapshot { current: true });
        // Old, or missing an active ecosystem (FIPS here): ask OSV.dev if allowed...
        assert_eq!(choose(Some(&old), &base, true), Source::Online);
        assert_eq!(choose(Some(&fresh), &pro, true), Source::Online);
        // ...else use it, marked outdated.
        assert_eq!(choose(Some(&old), &base, false), Source::Snapshot { current: false });
        assert_eq!(choose(Some(&fresh), &pro, false), Source::Snapshot { current: false });
        // Nothing for this release.
        let other = ecosystems("26.04", true, false, None);
        assert_eq!(choose(Some(&fresh), &other, false), Source::Off);
        assert_eq!(choose(None, &base, false), Source::Off);
        assert_eq!(choose(None, &base, true), Source::Online);
    }

    #[test]
    fn without_agreement_or_data_nothing_is_sent_and_the_check_says_off() {
        let check = OsvVulnerabilities::new();
        let ecos = ecosystems("24.04", true, false, None);
        let out = check.scan_with(&installed(), &ecos, None, None, Err(&"offline".to_string()));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].status, Status::Error);
        assert_eq!(out[0].summary_key.as_ref().unwrap().key, "sum.sw.vuln.osv.off");
        assert_eq!(out[0].evidence["packages_not_checked"], "3");
    }

    #[test]
    fn a_current_snapshot_is_used_without_asking_osv() {
        let check = OsvVulnerabilities::new();
        let ecos = ecosystems("24.04", true, false, None);
        let ask = never_online();
        let catalog = kev();
        let out = check.scan_with(&installed(), &ecos, Some(snapshot(DAY)), Some(&ask), Ok(&catalog));
        let summary = &out[0];
        assert_eq!(summary.evidence["source"], "content bundle");
        assert_eq!(summary.evidence["online_lookups"], "allowed");
        assert!(!summary.evidence.contains_key("snapshot_outdated"));
        assert!(out.iter().any(|f| f.evidence.get("source_package").is_some_and(|p| p == "openssh")), "{out:#?}");

        // Not allowed and only an old snapshot: still used, and says so.
        let out = check.scan_with(&installed(), &ecos, Some(snapshot(30 * DAY)), None, Ok(&catalog));
        assert_eq!(out[0].evidence["snapshot_outdated"], "yes");
        assert_eq!(out[0].evidence["online_lookups"], "off");
        assert!(out.iter().any(|f| f.evidence.get("source_package").is_some_and(|p| p == "openssh")));
    }

    #[test]
    fn osv_is_asked_only_when_allowed_and_needed() {
        let check = OsvVulnerabilities::new();
        let ecos = ecosystems("24.04", true, false, None);
        let asked = std::cell::Cell::new(0);
        let ask = |e: &[String], p: &[SourcePackage]| -> Result<Matched, Box<Finding>> {
            asked.set(asked.get() + 1);
            assert_eq!(e, ["Ubuntu:24.04:LTS"]);
            assert_eq!(p.len(), 3);
            Ok(Matched { hits: vec![vec![vec!["UBUNTU-CVE-2024-6387".into()], vec![], vec![]]], records: records(), ..Default::default() })
        };
        let out = check.scan_with(&installed(), &ecos, None, Some(&ask), Err(&"offline".to_string()));
        assert_eq!(asked.get(), 1);
        assert_eq!(out[0].evidence["source"], "OSV.dev");
        assert!(out.iter().any(|f| f.evidence.get("source_package").is_some_and(|p| p == "openssh")));
    }
}
