//! `sw.vuln.apps`: known vulnerabilities (CVEs) in common third-party Windows
//! programs, beyond the KEV-only `sw.vuln.kev`.
//!
//! Installed programs (the Uninstall registry, the same inventory winget sees)
//! are recognised through the curated table in [`catalog`] and their versions
//! normalised. Offline first, the data comes from, in this order:
//! 1. the signed content bundle's OSV subset ([`osv`]) when it is younger than
//!    [`MAX_AGE`] (two weeks): no network at all for the CVE list;
//! 2. otherwise, only when the person agreed to send program names and
//!    versions (the privacy registry's NVD entry, "Send my program list"),
//!    the NVD CVE API 2.0 ([`nvd`]), cached a day per product and version;
//!    programs NVD has not answered yet fall back to the old subset;
//! 3. otherwise the old subset, with a warning that it is out of date;
//! 4. with no data at all the check says it is off: no findings would look
//!    like a clean bill.
//!
//! EPSS scores ([`epss`]) come from the bundle's CSV when it is fresh; CVEs it
//! does not list are asked of api.first.org only with the same agreement; an
//! old CSV fills what is still missing. Every network lookup goes through
//! [`Inputs::online`], the one guard on the opt-in.
//!
//! Each CVE is then ranked KEV first (attackers are using it now: CISA KEV or
//! the source's own KEV date), then EPSS (the chance it is used in attacks in
//! the next 30 days), then CVSS (how bad it is). One finding per program,
//! whose summary leads with the strongest of those reasons, with the
//! `sw.package.upgrade` fix when the winget id is known.

pub mod catalog;
pub mod epss;
pub mod nvd;
pub mod osv;

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::time::Duration;

use khandaq_core::action::FixRef;
use khandaq_core::privacy::connections::{Destination, EPSS, NVD};
use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity};
use khandaq_time::UtcTimestamp;
use serde::{Deserialize, Serialize};

use crate::inventory::{InstalledApp, inventory};
use crate::version;
use catalog::Product;

pub const NVD_URL: &str = "https://nvd.nist.gov/vuln/detail/";
/// NVD requests one scan may make (each product version is one, cached a day).
const NVD_BUDGET: usize = 60;
/// EPSS probability from which a CVE counts as likely to be exploited.
const EPSS_HIGH: f32 = 0.10;
/// Vulnerability data older than this is out of date: used, with a warning,
/// only when nothing newer may be had.
pub const MAX_AGE: Duration = Duration::from_secs(14 * 24 * 60 * 60);
/// What the summary finding is about, so "data N days old" stays one problem
/// as the days go by.
const DATA_SUBJECT: &str = "vulnerability data";

/// A local data file with how old its data is.
#[derive(Debug, Clone)]
pub struct Aged<T> {
    pub data: T,
    pub age: Duration,
}

impl<T> Aged<T> {
    pub fn fresh(&self) -> bool {
        self.age <= MAX_AGE
    }
}

/// A date as FIRST (`2026-11-04T00:00:00+0000`) or RFC 3339 writes it, or a bare day.
pub(crate) fn parse_date(s: &str) -> Option<UtcTimestamp> {
    let s = s.trim();
    UtcTimestamp::parse_from_rfc3339(s)
        .or_else(|_| UtcTimestamp::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%z"))
        .ok()
        .or_else(|| UtcTimestamp::midnight(khandaq_time::Date::strptime("%Y-%m-%d", s).ok()?))
}

/// The older of a file's age and the age its own date gives.
pub(crate) fn older(file_age: Duration, made: Option<UtcTimestamp>, now: UtcTimestamp) -> Duration {
    let by_date = made.and_then(|m| (now - m).to_std().ok()).unwrap_or_default();
    file_age.max(by_date)
}

fn days(secs: u64) -> u64 {
    secs / 86_400
}

/// One CVE affecting an installed version.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Vuln {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss: Option<f32>,
    /// Date CISA added it to KEV, when the source says so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kev_added: Option<String>,
    /// First fixed version on the installed version's line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed: Option<String>,
    /// Last vulnerable version, when the source gives that instead of a fix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_affected: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

impl Vuln {
    /// Whether updating closes it: it has a fix, a last affected version or
    /// names this exact version (NVD); an OSV range with no end does not.
    fn closable(&self, source: Source) -> bool {
        self.fixed.is_some() || self.last_affected.is_some() || source == Source::Nvd
    }
}

/// Installs one data file of the content bundle into the feed cache:
/// `osv` (the OSV subset), `epss` (FIRST's CSV) or `loldrivers` (drivers.json).
pub fn install_snapshot(role: &str, body: &str) -> Result<PathBuf, String> {
    match role {
        "osv" => osv::install_snapshot(body),
        "epss" => epss::install_snapshot(body),
        "loldrivers" => crate::drivers::data::install_snapshot(body),
        other => Err(format!("no vulnerability data role {other:?}")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Bundle,
    Nvd,
}

impl Source {
    fn label(self) -> &'static str {
        match self {
            Source::Bundle => "content bundle (OSV subset)",
            Source::Nvd => "NVD CVE API 2.0",
        }
    }
}

/// A CVE with what ranks it.
#[derive(Debug, Clone)]
pub struct Ranked {
    pub vuln: Vuln,
    pub kev: bool,
    pub ransomware: bool,
    pub epss: Option<epss::Score>,
}

impl Ranked {
    /// KEV > EPSS > CVSS, highest first.
    fn key(&self) -> (bool, f32, f32) {
        (self.kev, self.epss.map_or(0.0, |s| s.epss), self.vuln.cvss.unwrap_or(0.0))
    }

    fn label(&self) -> String {
        let mut tags = Vec::new();
        if self.kev {
            tags.push("KEV".to_string());
        }
        if let Some(s) = self.epss {
            tags.push(format!("EPSS {:.1}%", s.epss * 100.0));
        }
        if let Some(c) = self.vuln.cvss {
            tags.push(format!("CVSS {c:.1}"));
        }
        if tags.is_empty() { self.vuln.id.clone() } else { format!("{} ({})", self.vuln.id, tags.join(", ")) }
    }
}

fn rank_cmp(a: &Ranked, b: &Ranked) -> std::cmp::Ordering {
    let (x, y) = (a.key(), b.key());
    y.0.cmp(&x.0).then(y.1.total_cmp(&x.1)).then(y.2.total_cmp(&x.2)).then_with(|| b.vuln.id.cmp(&a.vuln.id))
}

/// One installed program the table knows, with its CVEs.
#[derive(Debug)]
pub struct Assessed<'a> {
    pub app: &'a InstalledApp,
    pub product: &'static Product,
    /// The real installed version, normalised the way advisories name it
    /// (`6.0.16`, never the installer's `48.67.58427`).
    pub version: String,
    pub vulns: Vec<Ranked>,
    /// The registry's `DisplayVersion` when it says something else than
    /// [`Self::version`] (an MSI bundle number, python.org's `3.10.6150.0`).
    pub display_version: Option<String>,
    /// A newer version of the same product and release line is installed
    /// next to this one (runtimes install side by side): this one is old
    /// and unused, so the advice is to remove it, not to update it.
    pub newer_installed: Option<String>,
    /// Where the CVE list came from and how old it is.
    pub source: Source,
    pub data_age_secs: u64,
    /// The answer is the last good one rather than a current one: an expired
    /// NVD answer, or a subset older than [`MAX_AGE`].
    pub stale: bool,
}

impl Assessed<'_> {
    fn kev_count(&self) -> usize {
        self.vulns.iter().filter(|v| v.kev).count()
    }

    fn max_epss(&self) -> f32 {
        self.vulns.iter().filter_map(|v| v.epss).map(|s| s.epss).fold(0.0, f32::max)
    }

    fn max_cvss(&self) -> f32 {
        self.vulns.iter().filter_map(|v| v.vuln.cvss).fold(0.0, f32::max)
    }

    /// KEV > EPSS > CVSS. A critical CVSS score alone is High only while
    /// nothing says it is unlikely to be exploited: with a low EPSS score it
    /// is Medium, below what attackers are using now.
    pub fn severity(&self) -> Severity {
        let critical_unranked = self.vulns.iter().any(|v| v.vuln.cvss.unwrap_or(0.0) >= 9.0 && v.epss.is_none_or(|s| s.epss >= EPSS_HIGH));
        if self.vulns.iter().any(|v| v.ransomware) {
            Severity::Critical
        } else if self.kev_count() > 0 || self.max_epss() >= EPSS_HIGH || critical_unranked {
            Severity::High
        } else if self.max_cvss() >= 7.0 {
            Severity::Medium
        } else {
            Severity::Low
        }
    }

    /// The version to update to: the highest first-fixed version, else "after"
    /// the highest last-affected one.
    fn target(&self) -> Option<String> {
        let max = |it: &mut dyn Iterator<Item = &str>| it.max_by(|a, b| version::compare(a, b)).map(str::to_string);
        if let Some(f) = max(&mut self.vulns.iter().filter_map(|v| v.vuln.fixed.as_deref())) {
            return Some(f);
        }
        max(&mut self.vulns.iter().filter_map(|v| v.vuln.last_affected.as_deref())).map(|l| format!("newer than {l}"))
    }

    /// The CVE with the highest EPSS score.
    fn top_epss(&self) -> Option<(&str, epss::Score)> {
        self.vulns.iter().filter_map(|v| Some((v.vuln.id.as_str(), v.epss?))).max_by(|a, b| a.1.epss.total_cmp(&b.1.epss))
    }

    /// The CVE with the highest CVSS score.
    fn top_cvss(&self) -> Option<(&str, f32)> {
        self.vulns.iter().filter_map(|v| Some((v.vuln.id.as_str(), v.vuln.cvss?))).max_by(|a, b| a.1.total_cmp(&b.1))
    }

    /// Findings order: KEV count, then EPSS, then CVSS, highest first.
    fn order(a: &Self, b: &Self) -> std::cmp::Ordering {
        let k = |x: &Self| (x.kev_count(), x.max_epss(), x.max_cvss());
        let (ka, kb) = (k(a), k(b));
        kb.0.cmp(&ka.0)
            .then(kb.1.total_cmp(&ka.1))
            .then(kb.2.total_cmp(&ka.2))
            .then_with(|| a.app.name.cmp(&b.app.name))
            .then_with(|| a.version.cmp(&b.version))
    }
}

/// One recognised program: what the table calls it, the real version, and
/// the registry's own number when that is something else.
#[derive(Debug, Clone)]
pub struct Found<'a> {
    pub app: &'a InstalledApp,
    pub product: &'static Product,
    /// Normalised advisory version.
    pub version: String,
    pub update: Option<String>,
    pub display_version: Option<String>,
}

/// First two components: the release line (`6.0` of `6.0.36`).
fn line(v: &str) -> Vec<u64> {
    version::parse(v).into_iter().take(2).collect()
}

/// The recognised programs and their normalised versions, one per product
/// and version (a program registered twice is assessed once).
pub fn recognise(apps: &[InstalledApp]) -> Vec<Found<'_>> {
    let mut out: Vec<Found> = Vec::new();
    for app in apps {
        let Some(product) = catalog::find(app) else { continue };
        let Some(shown) = app.version.as_deref() else { continue };
        // Some installers register a second entry whose DisplayVersion is an
        // internal build ("Microsoft .NET Runtime - 6.0.16" at 48.67.58427):
        // when the name carries a version of another release line, the name
        // is the real version.
        let raw = match name_version(&app.name) {
            Some(nv) if line(&nv) != line(shown) => nv,
            _ => shown.to_string(),
        };
        let Some((v, update)) = catalog::normalise(product.norm, &raw) else { continue };
        if out.iter().any(|f| std::ptr::eq(f.product, product) && f.version == v && f.update == update) {
            continue;
        }
        let display_version = (shown != v).then(|| shown.to_string());
        out.push(Found { app, product, version: v, update, display_version });
    }
    out
}

/// A dotted version (two or more components) inside a display name.
fn name_version(name: &str) -> Option<String> {
    name.split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .map(|w| w.trim_matches('.'))
        .find(|w| w.split('.').filter(|p| !p.is_empty()).count() >= 2)
        .map(str::to_string)
}

/// KEV catalog CVE ids, with whether ransomware campaigns use them.
fn kev_ids() -> Result<HashMap<String, bool>, String> {
    // A stale copy is used when the download fails (see `kev::feed::load`);
    // an error here means no copy at all, which the summary says.
    crate::kev::feed::load().map(|(c, _)| c.vulnerabilities.iter().map(|e| (e.cve_id.clone(), e.ransomware())).collect())
}

/// Everything the check reads on this computer, gathered once per scan.
pub struct Inputs {
    /// The bundle's OSV subset, whatever its age.
    pub osv: Option<Aged<Vec<osv::Record>>>,
    /// The bundle's EPSS CSV, whatever its age.
    pub epss: Option<Aged<String>>,
    /// CISA KEV (the shared feed, on by default: it sends nothing about this computer).
    pub kev: Result<HashMap<String, bool>, String>,
    /// The privacy registry allows NVD lookups ("Send my program list").
    pub nvd_allowed: bool,
    /// The privacy registry allows api.first.org lookups (the same switch today).
    pub epss_allowed: bool,
}

impl Inputs {
    pub fn load() -> Self {
        use khandaq_core::privacy::allowed;
        Self { osv: osv::snapshot(), epss: epss::snapshot(), kev: kev_ids(), nvd_allowed: allowed(&NVD), epss_allowed: allowed(&EPSS) }
    }

    /// The one guard on network lookups: the client, only when the registry
    /// allows that destination.
    pub fn online<'a>(&self, client: &'a dyn Online, d: &Destination) -> Option<&'a dyn Online> {
        let ok = match d.id {
            id if id == NVD.id => self.nvd_allowed,
            id if id == EPSS.id => self.epss_allowed,
            _ => false,
        };
        ok.then_some(client)
    }
}

/// The lookups that leave this computer. [`Live`] is the real one; tests
/// pass one that records (or refuses) calls.
pub trait Online {
    /// CVEs for these CPEs from NVD (sends program names and versions).
    fn nvd(&self, cpes: &[nvd::Cpe], budget: usize) -> nvd::Fetched;
    /// EPSS scores for these CVEs from api.first.org.
    fn epss(&self, cves: &[&str]) -> epss::Lookup;
}

/// The network, through the shared HTTPS client.
pub struct Live;

impl Online for Live {
    fn nvd(&self, cpes: &[nvd::Cpe], budget: usize) -> nvd::Fetched {
        // Asked again here: nothing reaches NVD unless the registry allows it.
        if !khandaq_core::privacy::allowed(&NVD) {
            return nvd::Fetched { unchecked: cpes.iter().map(nvd::Cpe::match_string).collect(), ..Default::default() };
        }
        nvd::fetch(cpes, budget)
    }

    fn epss(&self, cves: &[&str]) -> epss::Lookup {
        epss::api_lookup(cves)
    }
}

/// One program's CVE list.
#[derive(Debug, Clone)]
struct Answer {
    source: Source,
    vulns: Vec<Vuln>,
    age_secs: u64,
    stale: bool,
}

/// EPSS scores and where they came from.
#[derive(Debug, Default)]
struct EpssUse {
    scores: HashMap<String, epss::Score>,
    sources: Vec<&'static str>,
    /// Age of the CSV, when its scores were used.
    snapshot_age_secs: Option<u64>,
}

/// A newer version of the same product and release line, installed next to `f`.
fn newer_installed(all: &[Found], f: &Found) -> Option<String> {
    all.iter()
        .filter(|o| std::ptr::eq(o.product, f.product) && line(&o.version) == line(&f.version))
        .filter(|o| version::compare(&o.version, &f.version).is_gt())
        .max_by(|a, b| version::compare(&a.version, &b.version))
        .map(|o| o.version.clone())
}

/// Adds KEV and EPSS to raw matches and sorts them, highest priority first.
pub fn rank(vulns: Vec<Vuln>, kev: &HashMap<String, bool>, scores: &HashMap<String, epss::Score>) -> Vec<Ranked> {
    let mut out: Vec<Ranked> = vulns
        .into_iter()
        .map(|v| {
            let listed = kev.get(&v.id).copied();
            Ranked {
                kev: v.kev_added.is_some() || listed.is_some(),
                ransomware: listed == Some(true),
                epss: scores.get(&v.id).copied(),
                vuln: v,
            }
        })
        .collect();
    out.sort_by(rank_cmp);
    out
}

pub(crate) struct AppVulnerabilities {
    meta: CheckMeta,
}

impl AppVulnerabilities {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "sw.vuln.apps",
                title: "Vulnerable programs",
                domain: Domain::Software,
                targets: khandaq_core::Targets::WINDOWS,
                severity: Severity::High,
                description: "Matches common third-party programs (browsers, PDF readers, archivers, runtimes, developer and remote-access tools) against known CVEs from the signed content bundle (offline), or NVD when allowed, ranked by CISA KEV, EPSS and CVSS.",
                requires_admin: false,
                interval: Duration::from_secs(12 * 60 * 60),
            },
        }
    }

    pub fn finding(&self, a: &Assessed) -> Finding {
        let label = format!("{} {}", a.product.name, a.version);
        let closable = a.vulns.iter().filter(|v| v.vuln.closable(a.source)).count();
        let kev = a.kev_count();
        let (n, m) = (closable.to_string(), kev.to_string());
        let top_epss = a.top_epss();
        let top_cvss = a.top_cvss();
        let mut f = if let Some(newer) = &a.newer_installed {
            let total = a.vulns.len().to_string();
            self.meta
                .warn(format!("{label} is an old version still installed next to {newer}: remove it ({total} known {})", khandaq_core::plural(a.vulns.len(), "CVE", "CVEs")))
                .key("sum.sw.vuln.apps.old_side_by_side", &[("product", &label), ("newer", newer), ("n", &total)])
                .remediation(format!("Uninstall {label} from Settings > Apps. {newer} of the same release is installed, so nothing is lost; updating cannot remove the old one."))
        } else if closable == 0 {
            let total = a.vulns.len().to_string();
            self.meta
                .warn(format!("{label} has {total} known vulnerabilities with no fixed version published yet"))
                .key("sum.sw.vuln.apps.unfixed", &[("product", &label), ("n", &total)])
        } else if kev > 0 {
            // The strongest reason first, in plain words: attackers use it now.
            self.meta
                .fail(format!("Update {label} now: attackers are using {m} of its flaws (the update fixes {n})"))
                .key("sum.sw.vuln.apps.update_kev", &[("product", &label), ("n", &n), ("m", &m)])
        } else if let Some((_, s)) = top_epss.filter(|(_, s)| s.epss >= EPSS_HIGH) {
            let pct = format!("{:.0}", s.epss * 100.0);
            self.meta
                .fail(format!(
                    "Update {label}: a flaw in it has a {pct}% chance of being used in attacks in the next 30 days (the update fixes {n})"
                ))
                .key("sum.sw.vuln.apps.update_likely", &[("product", &label), ("n", &n), ("pct", &pct)])
        } else if let Some((_, c)) = top_cvss.filter(|(_, c)| *c >= 9.0) {
            let cvss = format!("{c:.1}");
            self.meta
                .fail(format!("Update {label}: it has a critical flaw, rated {cvss} out of 10 (the update fixes {n})"))
                .key("sum.sw.vuln.apps.update_critical", &[("product", &label), ("n", &n), ("cvss", &cvss)])
        } else {
            self.meta
                .fail(format!("Update {label}: closes {n} {}", khandaq_core::plural(closable, "CVE", "CVEs")))
                .key("sum.sw.vuln.apps.update", &[("product", &label), ("n", &n)])
        };
        f.severity =
            if closable == 0 || a.newer_installed.is_some() { Severity::Low.max(a.severity().min(Severity::Medium)) } else { a.severity() };
        f = f
            .evidence("product", a.product.name)
            // The program and version are the item: "closes 72 CVEs" turning into
            // "closes 70" is the same problem, not a new one.
            .evidence("subject", &label)
            .evidence("program", a.app.label())
            .evidence("installed_version", &a.version)
            .evidence("advisory_version", &a.version)
            .evidence("cve_count", a.vulns.len())
            .evidence("closed_by_update", closable)
            .evidence("kev_count", kev)
            .evidence("source", a.source.label())
            .evidence("data_age_days", days(a.data_age_secs));
        // Why it ranks where it does, strongest reason first.
        if kev > 0 {
            let ids: Vec<&str> = a.vulns.iter().filter(|v| v.kev).take(5).map(|v| v.vuln.id.as_str()).collect();
            f = f.evidence("exploited_now", ids.join(", "));
        }
        if let Some((id, s)) = top_epss {
            f = f.evidence("exploit_chance_30d", format!("{:.1}% ({id})", s.epss * 100.0));
        }
        if let Some((id, c)) = top_cvss {
            f = f.evidence("worst_severity", format!("{c:.1} / 10 ({id})"));
        }
        if let Some(d) = &a.display_version {
            f = f.evidence("display_version", d);
        }
        if let Some(newer) = &a.newer_installed {
            f = f.evidence("newer_installed", newer).evidence("advice", "remove_old_version");
        }
        if a.stale {
            f = f.evidence("stale", "true").evidence("data_age_secs", a.data_age_secs);
        }
        if a.data_age_secs > MAX_AGE.as_secs() {
            f = f.evidence("data_warning", outdated_sentence(a.data_age_secs));
        }
        if let Some(t) = a.target() {
            f = f.evidence("fixed_version", t);
        }
        let epss = a.max_epss();
        if epss > 0.0 {
            f = f.evidence("max_epss_percent", format!("{:.1}", epss * 100.0));
        }
        let cvss = a.max_cvss();
        if cvss > 0.0 {
            f = f.evidence("max_cvss", format!("{cvss:.1}"));
        }
        if a.vulns.iter().any(|v| v.ransomware) {
            f = f.evidence("ransomware_use", "known");
        }
        let top: Vec<String> = a.vulns.iter().take(10).map(Ranked::label).collect();
        f = f.evidence("cves", top.join("; "));
        for v in a.vulns.iter().take(3) {
            f = f.reference(format!("{NVD_URL}{}", v.vuln.id));
        }
        if let Some(id) = a.product.winget_id(&a.version) {
            f = f.evidence("winget_id", &id);
            // Updating does not remove an old side-by-side version: no fix to offer.
            if a.newer_installed.is_none() {
                let mut fix = FixRef::new("sw.package.upgrade").arg("package", &id);
                // The fixed version keeps the upgrade on the installed release line
                // (MongoDB 8.2.13, not 9.0) when winget lists a newer major.
                if let Some(t) = a.target().filter(|t| !t.starts_with("newer than")) {
                    fix = fix.arg("version", t);
                }
                f = f.fix(fix);
            }
        }
        f
    }
}

/// The plain warning for data older than [`MAX_AGE`].
fn outdated_sentence(age_secs: u64) -> String {
    format!(
        "This vulnerability data is {} days old. Flaws published since then are not included until Al-Khandaq gets a content update.",
        days(age_secs)
    )
}

/// How to get current data, for the "off" and "out of date" results.
const GET_DATA: &str = "Connect this computer to the internet so Al-Khandaq can download its signed content update (it sends nothing about your programs), or on a network without internet import a bundle with `khandaq feeds import <file>`. You can also allow \"Send my program list\" in Settings, Privacy, so NVD is asked directly.";

impl Check for AppVulnerabilities {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    /// The first run with NVD lookups allowed and no current bundle asks NVD
    /// about each program, 6.5 s apart without an API key.
    fn timeout(&self) -> Option<Duration> {
        Some(Duration::from_secs(10 * 60))
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if !cfg!(windows) {
            return Ok(vec![self.meta.not_applicable("Windows-only check").key("sum.common.windows_only", &[])]);
        }
        let apps = inventory();
        Ok(self.assess_all(&apps, Inputs::load, &Live))
    }
}

impl AppVulnerabilities {
    /// Not a pass and not "nothing found": this computer has no vulnerability
    /// data and may not ask for it. A Low warning, not "couldn't check": the
    /// check ran and found a gap the user can close (the content update has
    /// not arrived yet, e.g. offline or the update server unreachable).
    fn lookups_off(&self, programs: &str) -> Finding {
        let mut f = self
            .meta
            .warn("This check is off: there is no local vulnerability data, and sending your program list to NVD is not allowed. Known flaws in your programs are not being looked for.")
            .key("sum.sw.vuln.apps.off", &[])
            .evidence("reason", "no content bundle with vulnerability data is installed, and online lookups are not allowed")
            .evidence("programs_not_checked", programs)
            .evidence("online_lookups", "off")
            .remediation(GET_DATA);
        f.severity = Severity::Low;
        f
    }

    /// CVE lists per program: the current subset; else NVD when allowed, the
    /// old subset standing in for programs NVD has not answered; else the old
    /// subset. `None` for a program with no data at all.
    fn answers(&self, found: &[Found], inputs: &Inputs, client: &dyn Online, errors: &mut Vec<String>) -> Vec<Option<Answer>> {
        let from_subset = |f: &Found| {
            inputs.osv.as_ref().map(|s| Answer {
                source: Source::Bundle,
                vulns: osv::matching(&s.data, &f.product.packages(), &f.version),
                age_secs: s.age.as_secs(),
                stale: !s.fresh(),
            })
        };
        if inputs.osv.as_ref().is_some_and(Aged::fresh) {
            return found.iter().map(from_subset).collect();
        }
        let Some(nvd_client) = inputs.online(client, &NVD) else {
            return found.iter().map(from_subset).collect();
        };
        let cpes: Vec<Vec<nvd::Cpe>> = found
            .iter()
            .map(|f| {
                f.product
                    .cpes
                    .iter()
                    .map(|(vendor, product)| nvd::Cpe { vendor, product, version: f.version.clone(), update: f.update.clone() })
                    .collect()
            })
            .collect();
        let flat: Vec<nvd::Cpe> = cpes.iter().flatten().cloned().collect();
        let fetched = nvd_client.nvd(&flat, NVD_BUDGET);
        errors.extend(fetched.errors.iter().map(|e| format!("NVD: {e}")));
        found
            .iter()
            .zip(&cpes)
            .map(|(f, list)| {
                let unchecked = list.is_empty() || list.iter().all(|c| fetched.unchecked.contains(&c.match_string()));
                if unchecked {
                    // Not looked up yet (rate limit, time budget, NVD down): the
                    // old subset is better than nothing.
                    return from_subset(f);
                }
                let mut all: Vec<Vuln> = Vec::new();
                let mut age: Option<u64> = None;
                for c in list {
                    let k = c.match_string();
                    if let Some(a) = fetched.stale.get(&k) {
                        age = Some(age.map_or(*a, |s| s.max(*a)));
                    }
                    for v in fetched.by_cpe.get(&k).into_iter().flatten() {
                        if !all.iter().any(|x| x.id == v.id) {
                            all.push(v.clone());
                        }
                    }
                }
                Some(Answer { source: Source::Nvd, vulns: all, age_secs: age.unwrap_or(0), stale: age.is_some() })
            })
            .collect()
    }

    /// EPSS scores: the current CSV, then api.first.org for what it lacks
    /// (only when allowed), then an old CSV for what is still missing.
    fn epss_scores(&self, ids: &[&str], inputs: &Inputs, client: &dyn Online, errors: &mut Vec<String>) -> EpssUse {
        let mut out = EpssUse::default();
        if ids.is_empty() {
            return out;
        }
        let snapshot = inputs.epss.as_ref().map(|s| (epss::parse_csv(&s.data, ids), s.fresh(), s.age.as_secs()));
        if let Some((scores, true, age)) = &snapshot {
            out.scores = scores.clone();
            out.sources.push("content bundle");
            out.snapshot_age_secs = Some(*age);
        }
        let missing: Vec<&str> = ids.iter().copied().filter(|c| !out.scores.contains_key(*c)).collect();
        if !missing.is_empty()
            && let Some(api) = inputs.online(client, &EPSS)
        {
            let found = api.epss(&missing);
            if let Some(e) = found.error {
                errors.push(format!("EPSS: {e}"));
            }
            if !found.scores.is_empty() {
                out.sources.push("api.first.org");
            }
            out.scores.extend(found.scores);
        }
        if let Some((scores, false, age)) = snapshot {
            let before = out.scores.len();
            for (k, v) in scores {
                out.scores.entry(k).or_insert(v);
            }
            if out.scores.len() > before {
                out.sources.push("content bundle (out of date)");
                out.snapshot_age_secs = Some(age);
            }
        }
        out
    }

    fn assess_all(&self, apps: &[InstalledApp], load: impl FnOnce() -> Inputs, client: &dyn Online) -> Vec<Finding> {
        let found = recognise(apps);
        let programs = found.len().to_string();
        if found.is_empty() {
            return vec![
                self.meta
                    .pass("None of the programs this check knows is installed")
                    .key("sum.sw.vuln.apps.none_known", &[])
                    .evidence("known_products", catalog::PRODUCTS.len()),
            ];
        }
        let inputs = load();
        if inputs.osv.is_none() && inputs.online(client, &NVD).is_none() {
            return vec![self.lookups_off(&programs)];
        }

        let mut errors: Vec<String> = Vec::new();
        let answers = self.answers(&found, &inputs, client, &mut errors);
        if answers.iter().all(Option::is_none) && !errors.is_empty() {
            // NVD unreachable or refusing: a Low warning that says so and is
            // retried next scan, not "couldn't check".
            let first = errors[0].trim_start_matches("NVD: ").to_string();
            let mut f = self
                .meta
                .warn(format!("Could not get vulnerability data from NVD: {first}"))
                .key("sum.sw.vuln.apps.no_data", &[("error", &first)])
                .evidence("programs", &programs)
                .evidence("programs_not_checked", &programs)
                .evidence("errors", errors.join("; "))
                .reference(nvd::API)
                .remediation(GET_DATA);
            f.severity = Severity::Low;
            return vec![f];
        }

        let mut ids: Vec<&str> = answers.iter().flatten().flat_map(|a| a.vulns.iter().map(|v| v.id.as_str())).collect();
        ids.sort_unstable();
        ids.dedup();
        let scores = self.epss_scores(&ids, &inputs, client, &mut errors);
        let kev = match &inputs.kev {
            Ok(k) => k.clone(),
            Err(e) => {
                errors.push(format!("KEV: {e}"));
                HashMap::new()
            }
        };

        let mut assessed: Vec<Assessed> = found
            .iter()
            .zip(&answers)
            .filter_map(|(f, a)| {
                let a = a.as_ref().filter(|a| !a.vulns.is_empty())?;
                Some(Assessed {
                    app: f.app,
                    product: f.product,
                    version: f.version.clone(),
                    vulns: rank(a.vulns.clone(), &kev, &scores.scores),
                    display_version: f.display_version.clone(),
                    newer_installed: newer_installed(&found, f),
                    source: a.source,
                    data_age_secs: a.age_secs,
                    stale: a.stale,
                })
            })
            .collect();
        assessed.sort_by(Assessed::order);

        let mut out = vec![self.summary(&found, &answers, &assessed, &scores, &inputs, errors)];
        out.extend(assessed.iter().map(|a| self.finding(a)));
        out
    }

    /// The scan's own line: what was checked, with what data, how old.
    fn summary(
        &self,
        found: &[Found],
        answers: &[Option<Answer>],
        assessed: &[Assessed],
        scores: &EpssUse,
        inputs: &Inputs,
        errors: Vec<String>,
    ) -> Finding {
        let programs = found.len().to_string();
        let affected = assessed.len().to_string();
        let checked = answers.iter().flatten().count();
        let oldest = answers.iter().flatten().map(|a| a.age_secs).max().unwrap_or(0);
        let outdated = oldest > MAX_AGE.as_secs();
        let total: usize = assessed.iter().map(|a| a.vulns.len()).sum();
        let mut summary = if outdated {
            // Never "no known vulnerabilities" on old data: say how old, and how to fix that.
            let d = days(oldest).to_string();
            let mut s = self
                .meta
                .warn(format!("Vulnerability data is {d} days old, so flaws published since then are not checked. By that data, {affected} of {programs} recognised programs need updates"))
                .key("sum.sw.vuln.apps.stale", &[("days", &d), ("affected", &affected), ("programs", &programs)])
                .evidence("subject", DATA_SUBJECT)
                .evidence("data_warning", outdated_sentence(oldest))
                .remediation(GET_DATA);
            s.severity = Severity::Medium;
            s
        } else if checked < found.len() {
            let c = checked.to_string();
            let mut s = self
                .meta
                .pass(format!(
                    "Checked {c} of {programs} recognised programs; {affected} need updates. The others are looked up in the next scans"
                ))
                .key("sum.sw.vuln.apps.partial", &[("checked", &c), ("programs", &programs), ("affected", &affected)]);
            s.severity = Severity::Info;
            s
        } else if assessed.is_empty() {
            let mut s = self
                .meta
                .pass(format!("No known vulnerabilities in the {programs} recognised programs"))
                .key("sum.sw.vuln.apps.clean", &[("programs", &programs)]);
            s.severity = Severity::Info;
            s
        } else {
            let mut s = self
                .meta
                .pass(format!("Checked {programs} recognised programs; {affected} need updates"))
                .key("sum.sw.vuln.apps.checked", &[("programs", &programs), ("affected", &affected)]);
            s.severity = Severity::Info;
            s
        };
        let mut sources: Vec<Source> = answers.iter().flatten().map(|a| a.source).collect();
        sources.dedup();
        sources.sort_by_key(|s| *s as u8);
        sources.dedup();
        let names: Vec<String> = found.iter().map(|f| format!("{} ({})", f.app.label(), f.version)).collect();
        summary = summary
            .evidence("source", sources.iter().map(|s| s.label()).collect::<Vec<_>>().join(" + "))
            .evidence("data_age_days", days(oldest))
            .evidence("programs", names.join("; "))
            .evidence("cve_total", total)
            .evidence("ranking", "attackers using it now (CISA KEV), then chance of attack in 30 days (EPSS), then severity (CVSS)")
            .evidence("epss_source", if scores.sources.is_empty() { "none".to_string() } else { scores.sources.join(" + ") });
        if let Some(age) = scores.snapshot_age_secs {
            summary = summary.evidence("epss_age_days", days(age));
        }
        for s in &sources {
            summary = summary.reference(match s {
                Source::Bundle => "https://osv.dev",
                Source::Nvd => "https://nvd.nist.gov",
            });
        }
        summary = summary.reference("https://www.first.org/epss/");
        let unchecked_names: Vec<String> =
            found.iter().zip(answers).filter(|(_, a)| a.is_none()).map(|(f, _)| format!("{} {}", f.product.name, f.version)).collect();
        if !unchecked_names.is_empty() {
            // Not looked up yet (NVD's rate limit or this scan's time budget): the
            // next scan continues. Their absence from the findings is not a clean bill.
            summary = summary.evidence("not_looked_up_yet", unchecked_names.join("; "));
        }
        if answers.iter().flatten().any(|a| a.stale) {
            summary = summary.evidence("stale", "true");
        }
        summary = summary.evidence("online_lookups", if inputs.nvd_allowed { "allowed" } else { "off" });
        if !errors.is_empty() {
            summary = summary.evidence("lookup_errors", errors.iter().take(5).cloned().collect::<Vec<_>>().join("; "));
        }
        summary
    }
}

/// For the docs and the expert view: how many CVE ranges each source knows.
pub fn coverage() -> BTreeMap<&'static str, usize> {
    let mut m = BTreeMap::new();
    m.insert("products", catalog::PRODUCTS.len());
    m.insert("with_winget_id", catalog::PRODUCTS.iter().filter(|p| p.winget.is_some()).count());
    m.insert("with_osv_package", catalog::PRODUCTS.iter().filter(|p| !p.osv.is_empty()).count());
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;
    use std::cell::RefCell;

    const DAY: u64 = 86_400;

    #[test]
    fn lookups_off_is_never_a_clean_result() {
        let f = AppVulnerabilities::new().lookups_off("7");
        // A gap to close, not "couldn't check".
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Low));
        assert!(f.summary.starts_with("This check is off"), "{}", f.summary);
        assert_eq!(f.evidence["programs_not_checked"], "7");
        assert!(f.remediation.as_deref().unwrap().contains("khandaq feeds import"));
    }

    fn vuln(id: &str, cvss: f32, fixed: &str, kev: bool) -> Vuln {
        Vuln {
            id: id.into(),
            cvss: Some(cvss),
            kev_added: kev.then(|| "2025-01-01".to_string()),
            fixed: Some(fixed.into()),
            last_affected: None,
            summary: None,
        }
    }

    fn assessed<'a>(app: &'a InstalledApp, version: &str, vulns: Vec<Ranked>, source: Source) -> Assessed<'a> {
        Assessed {
            app,
            product: catalog::find(app).unwrap(),
            version: version.into(),
            vulns,
            display_version: None,
            newer_installed: None,
            source,
            data_age_secs: 0,
            stale: false,
        }
    }

    #[test]
    fn ranks_kev_then_epss_then_cvss() {
        let scores: HashMap<String, epss::Score> = [
            ("CVE-B".to_string(), epss::Score { epss: 0.5, percentile: 0.99 }),
            ("CVE-C".to_string(), epss::Score { epss: 0.01, percentile: 0.5 }),
        ]
        .into();
        let kev: HashMap<String, bool> = [("CVE-A".to_string(), true)].into();
        let r = rank(
            vec![
                vuln("CVE-D", 9.8, "2", false),
                vuln("CVE-C", 10.0, "2", false),
                vuln("CVE-B", 5.0, "2", false),
                vuln("CVE-A", 4.0, "2", false),
            ],
            &kev,
            &scores,
        );
        let order: Vec<&str> = r.iter().map(|v| v.vuln.id.as_str()).collect();
        assert_eq!(order, ["CVE-A", "CVE-B", "CVE-C", "CVE-D"]);
        assert!(r[0].ransomware);
        assert_eq!(r[1].label(), "CVE-B (EPSS 50.0%, CVSS 5.0)");
    }

    #[test]
    fn finding_says_what_updating_closes() {
        let app = InstalledApp::new("7-Zip 24.08 (x64)", Some("24.08"), Some("Igor Pavlov"));
        let a = assessed(
            &app,
            "24.08",
            rank(
                vec![vuln("CVE-2025-0411", 7.0, "24.09", true), vuln("CVE-2025-53816", 5.5, "25.00", false)],
                &HashMap::new(),
                &HashMap::new(),
            ),
            Source::Nvd,
        );
        let f = AppVulnerabilities::new().finding(&a);
        assert_eq!(f.status, Status::Fail);
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.summary, "Update 7-Zip 24.08 now: attackers are using 1 of its flaws (the update fixes 2)");
        let key = f.summary_key.as_ref().unwrap();
        assert_eq!(key.key, "sum.sw.vuln.apps.update_kev");
        assert_eq!(key.args["m"], "1");
        assert_eq!(f.evidence["fixed_version"], "25.00");
        assert_eq!(f.evidence["winget_id"], "7zip.7zip");
        assert_eq!(f.evidence["exploited_now"], "CVE-2025-0411");
        assert_eq!(f.evidence["worst_severity"], "7.0 / 10 (CVE-2025-0411)");
        assert_eq!(f.evidence["data_age_days"], "0");
        assert_eq!(f.fix.as_ref().unwrap().args["package"], "7zip.7zip");
        assert!(f.evidence["cves"].starts_with("CVE-2025-0411 (KEV, CVSS 7.0)"));
        assert_eq!(f.problem_key().1, "7-Zip 24.08", "the finding id is the program and version");
    }

    #[test]
    fn summary_leads_with_the_strongest_reason() {
        let app = InstalledApp::new("Notepad++ (64-bit x64)", Some("8.6.0"), Some("Notepad++ Team"));
        let ch = AppVulnerabilities::new();
        let likely: HashMap<String, epss::Score> = [("CVE-1".to_string(), epss::Score { epss: 0.42, percentile: 0.99 })].into();
        let f =
            ch.finding(&assessed(&app, "8.6.0", rank(vec![vuln("CVE-1", 6.0, "8.6.1", false)], &HashMap::new(), &likely), Source::Bundle));
        assert_eq!(f.summary_key.as_ref().unwrap().key, "sum.sw.vuln.apps.update_likely");
        assert!(f.summary.contains("42% chance of being used in attacks in the next 30 days"), "{}", f.summary);
        assert_eq!(f.evidence["exploit_chance_30d"], "42.0% (CVE-1)");
        assert_eq!(f.severity, Severity::High);

        let f = ch.finding(&assessed(
            &app,
            "8.6.0",
            rank(vec![vuln("CVE-2", 9.8, "8.6.1", false)], &HashMap::new(), &HashMap::new()),
            Source::Bundle,
        ));
        assert_eq!(f.summary_key.as_ref().unwrap().key, "sum.sw.vuln.apps.update_critical");
        assert!(f.summary.contains("critical flaw, rated 9.8 out of 10"), "{}", f.summary);
        assert_eq!(f.severity, Severity::High, "no EPSS score: a 9.8 stays High");

        let unlikely: HashMap<String, epss::Score> = [("CVE-2".to_string(), epss::Score { epss: 0.002, percentile: 0.4 })].into();
        let f = ch.finding(&assessed(
            &app,
            "8.6.0",
            rank(vec![vuln("CVE-2", 9.8, "8.6.1", false)], &HashMap::new(), &unlikely),
            Source::Bundle,
        ));
        assert_eq!(f.severity, Severity::Medium, "a 9.8 nobody is expected to exploit ranks below KEV");

        let f = ch.finding(&assessed(
            &app,
            "8.6.0",
            rank(vec![vuln("CVE-3", 5.0, "8.6.1", false)], &HashMap::new(), &HashMap::new()),
            Source::Bundle,
        ));
        assert_eq!(f.summary_key.as_ref().unwrap().key, "sum.sw.vuln.apps.update");
    }

    #[test]
    fn unfixed_osv_ranges_are_a_warning() {
        let app = InstalledApp::new("Node.js", Some("24.18.0"), Some("Node.js Foundation"));
        let open = Vuln { id: "CVE-X".into(), cvss: Some(5.0), kev_added: None, fixed: None, last_affected: None, summary: None };
        let a = assessed(&app, "24.18.0", rank(vec![open], &HashMap::new(), &HashMap::new()), Source::Bundle);
        let f = AppVulnerabilities::new().finding(&a);
        assert_eq!(f.status, Status::Warn);
        assert_eq!(f.summary_key.unwrap().key, "sum.sw.vuln.apps.unfixed");
    }

    /// Live run against this machine's programs and data (network only if allowed):
    /// `cargo test -p khandaq-software --lib live_app_vulnerabilities -- --ignored --nocapture`.
    #[test]
    #[ignore = "network and the local inventory"]
    fn live_app_vulnerabilities() {
        let check = AppVulnerabilities::new();
        let findings = check.run(&CheckContext::detect()).unwrap();
        for f in &findings {
            println!("[{:?}/{:?}] {}", f.status, f.severity, f.summary);
            for k in [
                "source",
                "data_age_days",
                "programs",
                "fixed_version",
                "cves",
                "winget_id",
                "lookup_errors",
                "exploit_chance_30d",
                "epss_source",
            ] {
                if let Some(v) = f.evidence.get(k) {
                    println!("    {k}: {v}");
                }
            }
        }
        assert!(!findings.is_empty());
    }

    /// QA on 1.0.0: ".NET Runtime 6.0.16" was reported with the MSI display
    /// version 48.67.58427 as `installed_version` and the advice "Update", while
    /// 6.0.36 was installed next to it.
    #[test]
    fn an_old_runtime_next_to_a_newer_one_is_removed_not_updated() {
        let apps = vec![
            InstalledApp::new("Microsoft .NET Runtime - 6.0.16 (x64)", Some("48.67.58427"), Some("Microsoft Corporation")),
            InstalledApp::new("Microsoft .NET Runtime - 6.0.36 (x64)", Some("6.0.36.34214"), Some("Microsoft Corporation")),
            InstalledApp::new("Microsoft .NET Runtime - 8.0.11 (x64)", Some("64.44.28740"), Some("Microsoft Corporation")),
        ];
        let found = recognise(&apps);
        assert_eq!(found.iter().map(|f| f.version.as_str()).collect::<Vec<_>>(), ["6.0.16", "6.0.36", "8.0.11"]);
        assert_eq!(found[0].display_version.as_deref(), Some("48.67.58427"));
        assert_eq!(newer_installed(&found, &found[0]).as_deref(), Some("6.0.36"));
        assert_eq!(newer_installed(&found, &found[1]), None);
        assert_eq!(newer_installed(&found, &found[2]), None, "another release line is not a newer patch");

        let mut a = assessed(
            found[0].app,
            &found[0].version,
            rank(vec![vuln("CVE-2024-1", 8.0, "6.0.26", false)], &HashMap::new(), &HashMap::new()),
            Source::Nvd,
        );
        a.display_version = found[0].display_version.clone();
        a.newer_installed = newer_installed(&found, &found[0]);
        let f = AppVulnerabilities::new().finding(&a);
        assert_eq!(f.status, Status::Warn);
        assert_eq!(f.evidence["installed_version"], "6.0.16");
        assert_eq!(f.evidence["display_version"], "48.67.58427");
        assert_eq!(f.evidence["advice"], "remove_old_version");
        assert!(f.summary.contains("old version still installed next to 6.0.36: remove it"), "{}", f.summary);
        assert!(f.fix.is_none(), "updating cannot remove the old runtime");
        assert!(f.severity <= Severity::Medium);
    }

    #[test]
    fn duplicates_are_assessed_once() {
        let apps = vec![
            InstalledApp::new("Git", Some("2.47.1"), Some("The Git Development Community")),
            InstalledApp::new("Git", Some("2.47.1"), Some("The Git Development Community")),
            InstalledApp::new("Python 3.10.6 (64-bit)", Some("3.10.6150.0"), Some("Python Software Foundation")),
            InstalledApp::new("Something else", Some("1.0"), None),
        ];
        let r = recognise(&apps);
        assert_eq!(r.len(), 2);
        assert_eq!(r[1].version, "3.10.6");
        assert_eq!(r[1].display_version.as_deref(), Some("3.10.6150.0"));
        let net = vec![
            InstalledApp::new("Microsoft .NET Runtime - 6.0.16 (x64)", Some("6.0.16.32323"), Some("Microsoft Corporation")),
            InstalledApp::new("Microsoft .NET Runtime - 6.0.16 (x64)", Some("48.67.58427"), Some("Microsoft Corporation")),
        ];
        let r = recognise(&net);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].version, "6.0.16");
        assert_eq!(name_version("Nmap 7.95"), Some("7.95".into()));
        assert_eq!(name_version("Git"), None);
    }

    // ---- The data path, with fixture snapshots and a mocked network ----

    /// The OSV subset as the content bundle carries it: 7-Zip has a KEV-listed
    /// flaw with a low CVSS, Notepad++ a 9.8 nobody is exploiting, PuTTY one
    /// the EPSS CSV scores high.
    const OSV_FIXTURE: &str = r#"{"generated": "2026-11-10T00:00:00Z", "vulns": [
      {"id":"CVE-2025-0411","affected":[{"package":{"ecosystem":"CPE","name":"7-zip:7-zip"},
        "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"24.09"}]}]}],
        "database_specific":{"cvss":4.0,"kev":"2025-02-06"}},
      {"id":"CVE-2099-9800","affected":[{"package":{"ecosystem":"CPE","name":"notepad-plus-plus:notepad++"},
        "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"8.7"}]}]}],
        "database_specific":{"cvss":9.8}},
      {"id":"CVE-2099-0081","affected":[{"package":{"ecosystem":"CPE","name":"putty:putty"},
        "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0.82"}]}]}],
        "database_specific":{"cvss":6.5}}
    ]}"#;

    /// FIRST's CSV: Notepad++'s 9.8 is unlikely to be exploited, PuTTY's flaw likely.
    const EPSS_FIXTURE: &str = "#model_version:v2025.03.14,score_date:2026-11-10T00:00:00+0000\ncve,epss,percentile\nCVE-2099-9800,0.00100,0.30000\nCVE-2099-0081,0.45000,0.99000\n";

    fn now() -> UtcTimestamp {
        parse_date("2026-11-12T00:00:00Z").unwrap()
    }

    fn apps() -> Vec<InstalledApp> {
        vec![
            InstalledApp::new("Notepad++ (64-bit x64)", Some("8.6.0"), Some("Notepad++ Team")),
            InstalledApp::new("7-Zip 24.08 (x64)", Some("24.08"), Some("Igor Pavlov")),
            InstalledApp::new("PuTTY release 0.81 (64-bit)", Some("0.81.0.0"), Some("Simon Tatham")),
            InstalledApp::new("Git", Some("2.47.1"), Some("The Git Development Community")),
        ]
    }

    /// Inputs with the fixture files installed `file_age_days` ago.
    fn inputs(osv_days: Option<u64>, epss_days: Option<u64>, opted_in: bool) -> Inputs {
        Inputs {
            osv: osv_days.and_then(|d| osv::snapshot_from(OSV_FIXTURE, Duration::from_secs(d * DAY), now())),
            epss: epss_days.map(|d| epss::snapshot_from(EPSS_FIXTURE.to_string(), Duration::from_secs(d * DAY), now())),
            kev: Ok([("CVE-2025-0411".to_string(), false)].into()),
            nvd_allowed: opted_in,
            epss_allowed: opted_in,
        }
    }

    /// A network that records what it was asked, and fails the test when it
    /// is asked without the opt-in.
    #[derive(Default)]
    struct Mock {
        refuse: bool,
        nvd_calls: RefCell<Vec<Vec<String>>>,
        epss_calls: RefCell<Vec<Vec<String>>>,
        /// NVD's answer per CPE match string; CPEs not listed are "not looked up yet".
        nvd: BTreeMap<String, Vec<Vuln>>,
        nvd_error: Option<String>,
    }

    impl Mock {
        fn refusing() -> Self {
            Self { refuse: true, ..Default::default() }
        }
        fn calls(&self) -> usize {
            self.nvd_calls.borrow().len() + self.epss_calls.borrow().len()
        }
    }

    impl Online for Mock {
        fn nvd(&self, cpes: &[nvd::Cpe], _budget: usize) -> nvd::Fetched {
            assert!(!self.refuse, "NVD asked without the opt-in: {cpes:?}");
            self.nvd_calls.borrow_mut().push(cpes.iter().map(nvd::Cpe::match_string).collect());
            let mut out = nvd::Fetched::default();
            for c in cpes {
                let k = c.match_string();
                match self.nvd.get(&k) {
                    Some(v) => {
                        out.by_cpe.insert(k, v.clone());
                    }
                    None => out.unchecked.push(k),
                }
            }
            out.errors.extend(self.nvd_error.clone());
            out
        }

        fn epss(&self, cves: &[&str]) -> epss::Lookup {
            assert!(!self.refuse, "api.first.org asked without the opt-in: {cves:?}");
            self.epss_calls.borrow_mut().push(cves.iter().map(|c| c.to_string()).collect());
            let mut out = epss::Lookup { api_calls: 1, ..Default::default() };
            for c in cves {
                out.scores.insert(c.to_string(), epss::Score { epss: 0.02, percentile: 0.8 });
            }
            out
        }
    }

    fn run(apps: &[InstalledApp], i: Inputs, net: &Mock) -> Vec<Finding> {
        AppVulnerabilities::new().assess_all(apps, || i, net)
    }

    fn subjects(f: &[Finding]) -> Vec<&str> {
        f.iter().skip(1).map(|f| f.evidence["subject"].as_str()).collect()
    }

    #[test]
    fn fresh_snapshot_works_offline_and_ranks_kev_first() {
        let apps = apps();
        let net = Mock::refusing();
        let f = run(&apps, inputs(Some(1), Some(1), false), &net);
        assert_eq!(net.calls(), 0);
        let s = &f[0];
        assert_eq!(s.status, Status::Pass);
        assert_eq!(s.summary_key.as_ref().unwrap().key, "sum.sw.vuln.apps.checked");
        assert_eq!(s.evidence["source"], "content bundle (OSV subset)");
        assert_eq!(s.evidence["data_age_days"], "2", "the date inside the subset (10 Nov) beats the file's age (1 day)");
        assert_eq!(s.evidence["epss_source"], "content bundle");
        assert_eq!(s.evidence["online_lookups"], "off");
        assert!(!s.evidence.contains_key("stale"));
        // KEV (CVSS 4.0) > EPSS 45% > CVSS 9.8 with EPSS 0.1%; Git has nothing.
        assert_eq!(subjects(&f), ["7-Zip 24.08", "PuTTY 0.81", "Notepad++ 8.6"]);
        assert_eq!(f[1].summary_key.as_ref().unwrap().key, "sum.sw.vuln.apps.update_kev");
        assert_eq!(f[2].summary_key.as_ref().unwrap().key, "sum.sw.vuln.apps.update_likely");
        assert_eq!(f[3].summary_key.as_ref().unwrap().key, "sum.sw.vuln.apps.update_critical");
        assert!(f[1].severity > f[3].severity, "a KEV-listed CVE outranks a 9.8 CVSS: {:?} vs {:?}", f[1].severity, f[3].severity);
        assert_eq!(f[3].evidence["exploit_chance_30d"], "0.1% (CVE-2099-9800)");
        assert!(f.iter().skip(1).all(|x| x.evidence["data_age_days"] == "2" && !x.evidence.contains_key("data_warning")));
    }

    #[test]
    fn a_kev_listed_cve_outranks_a_high_cvss() {
        // Even with no EPSS data at all, KEV comes first.
        let apps = apps();
        let f = run(&apps, inputs(Some(1), None, false), &Mock::refusing());
        assert_eq!(subjects(&f)[0], "7-Zip 24.08");
        assert_eq!(f[0].evidence["epss_source"], "none");
        let npp = f.iter().find(|x| x.evidence.get("subject").is_some_and(|s| s == "Notepad++ 8.6")).unwrap();
        assert_eq!(npp.evidence["max_cvss"], "9.8");
        assert!(f[1].evidence["max_cvss"] == "4.0");
    }

    #[test]
    fn fresh_snapshot_opted_in_asks_only_for_missing_epss() {
        let apps = apps();
        let net = Mock::default();
        // The CSV lacks 7-Zip's CVE: only that one goes to api.first.org; NVD is
        // not asked because the subset is current.
        let f = run(&apps, inputs(Some(1), Some(1), true), &net);
        assert!(net.nvd_calls.borrow().is_empty());
        assert_eq!(*net.epss_calls.borrow(), [vec!["CVE-2025-0411".to_string()]]);
        assert_eq!(f[0].evidence["epss_source"], "content bundle + api.first.org");
        assert_eq!(f[0].evidence["online_lookups"], "allowed");
    }

    #[test]
    fn stale_snapshot_without_opt_in_warns_and_never_says_clean() {
        let net = Mock::refusing();
        // Only Git is installed: the old subset has nothing for it.
        let git = vec![InstalledApp::new("Git", Some("2.47.1"), Some("The Git Development Community"))];
        let f = run(&git, inputs(Some(20), Some(20), false), &net);
        assert_eq!(net.calls(), 0);
        assert_eq!(f.len(), 1);
        let s = &f[0];
        assert_eq!(s.status, Status::Warn);
        assert_eq!(s.summary_key.as_ref().unwrap().key, "sum.sw.vuln.apps.stale");
        assert!(!s.summary.contains("No known vulnerabilities"), "{}", s.summary);
        assert!(s.summary.starts_with("Vulnerability data is 20 days old"), "{}", s.summary);
        assert_eq!(s.evidence["subject"], DATA_SUBJECT, "one problem however many days old");
        assert!(s.evidence["data_warning"].contains("20 days old"));
        assert!(s.remediation.as_deref().unwrap().contains("Send my program list"));

        // With programs it knows, the old data is still used, and each finding says so.
        let apps = apps();
        let f = run(&apps, inputs(Some(20), Some(20), false), &net);
        assert_eq!(net.calls(), 0);
        assert_eq!(f[0].status, Status::Warn);
        assert_eq!(f[0].evidence["epss_source"], "content bundle (out of date)");
        assert_eq!(subjects(&f), ["7-Zip 24.08", "PuTTY 0.81", "Notepad++ 8.6"]);
        for x in &f[1..] {
            assert_eq!(x.evidence["data_age_days"], "20");
            assert_eq!(x.evidence["stale"], "true");
            assert!(x.evidence["data_warning"].contains("not included until Al-Khandaq gets a content update"));
        }
    }

    #[test]
    fn stale_snapshot_opted_in_asks_nvd_and_fills_gaps_from_it() {
        let apps = apps();
        // NVD answers Notepad++ only; 7-Zip and PuTTY fall back to the old subset.
        let npp = "cpe:2.3:a:notepad-plus-plus:notepad\\+\\+:8.6".to_string();
        let net = Mock { nvd: [(npp.clone(), vec![vuln("CVE-2099-1111", 7.5, "8.6.9", false)])].into(), ..Default::default() };
        let f = run(&apps, inputs(Some(20), None, true), &net);
        assert_eq!(net.nvd_calls.borrow().len(), 1);
        assert!(net.nvd_calls.borrow()[0].contains(&npp), "{:?}", net.nvd_calls.borrow());
        let s = &f[0];
        assert_eq!(s.evidence["source"], "content bundle (OSV subset) + NVD CVE API 2.0");
        assert_eq!(s.status, Status::Warn, "part of the data is 20 days old");
        let n = f.iter().find(|x| x.evidence.get("subject").is_some_and(|s| s == "Notepad++ 8.6")).unwrap();
        assert_eq!(n.evidence["source"], "NVD CVE API 2.0");
        assert_eq!(n.evidence["data_age_days"], "0");
        assert!(n.evidence["cves"].starts_with("CVE-2099-1111"));
        let z = f.iter().find(|x| x.evidence.get("subject").is_some_and(|s| s == "7-Zip 24.08")).unwrap();
        assert_eq!(z.evidence["source"], "content bundle (OSV subset)");
        assert_eq!(z.evidence["stale"], "true");
        // api.first.org was asked for the CVEs with no current score (no CSV here).
        assert_eq!(net.epss_calls.borrow().len(), 1);
    }

    #[test]
    fn no_data_and_no_opt_in_says_the_check_is_off() {
        let apps = apps();
        let net = Mock::refusing();
        let f = run(&apps, inputs(None, Some(1), false), &net);
        assert_eq!(net.calls(), 0);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].status, Status::Warn);
        assert_eq!(f[0].summary_key.as_ref().unwrap().key, "sum.sw.vuln.apps.off");
    }

    #[test]
    fn no_snapshot_opted_in_uses_nvd_and_reports_its_failure() {
        let apps = apps();
        let net = Mock { nvd_error: Some("timed out".into()), ..Default::default() };
        let f = run(&apps, inputs(None, None, true), &net);
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].status, f[0].severity), (Status::Warn, Severity::Low));
        assert_eq!(f[0].summary, "Could not get vulnerability data from NVD: timed out");

        // NVD answers some programs only: the rest are "not looked up yet", not clean.
        let zip = "cpe:2.3:a:7-zip:7-zip:24.08".to_string();
        let net = Mock { nvd: [(zip, vec![vuln("CVE-2025-0411", 7.0, "24.09", false)])].into(), ..Default::default() };
        let f = run(&apps, inputs(None, None, true), &net);
        assert_eq!(f[0].summary_key.as_ref().unwrap().key, "sum.sw.vuln.apps.partial");
        assert!(f[0].evidence["not_looked_up_yet"].contains("Notepad++ 8.6"));
        assert_eq!(subjects(&f), ["7-Zip 24.08"]);
        assert_eq!(f[1].summary_key.as_ref().unwrap().key, "sum.sw.vuln.apps.update_kev", "KEV from the local list");
    }

    #[test]
    fn the_guard_hands_out_the_network_only_with_the_opt_in() {
        let net = Mock::refusing();
        let off = inputs(Some(1), Some(1), false);
        assert!(off.online(&net, &NVD).is_none());
        assert!(off.online(&net, &EPSS).is_none());
        let on = inputs(Some(1), Some(1), true);
        assert!(on.online(&net, &NVD).is_some());
        assert!(on.online(&net, &EPSS).is_some());
        assert!(on.online(&net, &khandaq_core::privacy::connections::OSV).is_none(), "not this check's destination");
        // Live asks the registry again before reaching NVD.
        if !khandaq_core::privacy::allowed(&NVD) {
            let c = nvd::Cpe { vendor: "7-zip", product: "7-zip", version: "24.08".into(), update: None };
            let out = Live.nvd(&[c], 1);
            assert_eq!(out.requests, 0);
            assert_eq!(out.unchecked.len(), 1);
            assert_eq!(epss::api_lookup(&["CVE-2025-0411"]).api_calls, 0);
        }
    }

    #[test]
    fn data_age_is_the_older_of_file_and_content_dates() {
        let n = now();
        // Installed yesterday, made a month ago: old.
        let old = r#"{"generated":"2026-10-12T00:00:00Z","vulns":[{"id":"CVE-1"}]}"#;
        let s = osv::snapshot_from(old, Duration::from_secs(DAY), n).unwrap();
        assert_eq!(s.age.as_secs() / DAY, 31);
        assert!(!s.fresh());
        // No date inside (the plain array form): the file's age.
        let s = osv::snapshot_from(r#"[{"id":"CVE-1"}]"#, Duration::from_secs(3 * DAY), n).unwrap();
        assert_eq!(s.age.as_secs() / DAY, 3);
        assert!(s.fresh());
        assert!(osv::snapshot_from("[]", Duration::ZERO, n).is_none());
        let e = epss::snapshot_from(EPSS_FIXTURE.replace("2026-11-10", "2026-10-01"), Duration::ZERO, n);
        assert_eq!(e.age.as_secs() / DAY, 42);
        assert!(!e.fresh());
        assert_eq!(parse_date("2026-11-04").unwrap().to_rfc3339(), "2026-11-04T00:00:00+00:00");
    }
}
