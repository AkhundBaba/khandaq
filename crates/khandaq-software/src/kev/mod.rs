//! `sw.vuln.kev`: installed programs that appear in the CISA Known Exploited
//! Vulnerabilities catalog.
//!
//! KEV names a vendor and product but carries no affected version ranges, so
//! a KEV match alone only says "this product is actively attacked; keep it
//! updated". A finding fails only when the hand-maintained [`PRODUCTS`] table
//! knows a minimum safe version and the installed one is below it.

pub(crate) mod feed;

use std::collections::BTreeSet;
use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Status};
use khandaq_time::{Date, UtcTimestamp};
use serde::Deserialize;

use crate::inventory::{InstalledApp, inventory};
use crate::{contains_words, tokens, version};

pub use feed::{KEV_URL, install_snapshot};

/// KEV entries added this recently make a matching product a warning.
const RECENT_DAYS: i64 = 30;

/// The KEV catalog, as published by CISA.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Catalog {
    #[serde(default)]
    pub catalog_version: String,
    pub vulnerabilities: Vec<KevEntry>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KevEntry {
    #[serde(rename = "cveID")]
    pub cve_id: String,
    pub vendor_project: String,
    pub product: String,
    /// `YYYY-MM-DD`.
    pub date_added: String,
    #[serde(default)]
    pub known_ransomware_campaign_use: String,
    #[serde(default)]
    pub notes: String,
}

impl KevEntry {
    fn added(&self) -> Option<Date> {
        Date::strptime("%Y-%m-%d", &self.date_added).ok()
    }

    pub(crate) fn ransomware(&self) -> bool {
        self.known_ransomware_campaign_use.eq_ignore_ascii_case("known")
    }
}

/// A product Al-Khandaq knows how to recognise, with its KEV names and, where
/// known, the first fixed version on each maintained branch.
#[derive(Debug)]
pub struct Product {
    pub name: &'static str,
    /// Words that must all appear in the display name.
    name_words: &'static [&'static str],
    /// Words that, if present, mean it is a different program (helpers, plug-ins).
    exclude_words: &'static [&'static str],
    /// Words that must appear in the publisher, if any.
    publisher_words: &'static [&'static str],
    /// KEV `(vendorProject, product prefix)` pairs; an empty product matches any.
    kev: &'static [(&'static str, &'static str)],
    /// First fixed version per branch (see [`version::below_fixed`]); empty for none.
    pub fixed: &'static [&'static str],
    /// Why the floor is what it is: the CVE or advisory it fixes.
    pub fixed_reason: &'static str,
}

const CHROMIUM: (&str, &str) = ("google", "chromium");

/// Minimum safe versions. Floors are deliberately conservative (the first
/// release fixing a verified, actively exploited flaw), so a program below one
/// is definitely vulnerable; being above one does not prove it is current.
/// Last reviewed 2026-10-31; update when new KEV entries name these products.
pub const PRODUCTS: &[Product] = &[
    Product {
        name: "Google Chrome",
        name_words: &["google", "chrome"],
        exclude_words: &["remote", "update"],
        publisher_words: &[],
        kev: &[CHROMIUM, ("google", "chrome")],
        fixed: &["143.0.7499.109"],
        fixed_reason: "CVE-2025-14174 (ANGLE, exploited in the wild), fixed in Chrome 143.0.7499.109",
    },
    Product {
        name: "Microsoft Edge",
        name_words: &["microsoft", "edge"],
        exclude_words: &["webview2", "update"],
        publisher_words: &[],
        kev: &[CHROMIUM, ("microsoft", "edge"), ("microsoft", "internet explorer and edge")],
        fixed: &["143"],
        fixed_reason: "CVE-2025-14174 (Chromium ANGLE) is unfixed in every Edge release before 143",
    },
    Product {
        name: "Microsoft Edge WebView2",
        name_words: &["microsoft", "edge", "webview2"],
        exclude_words: &[],
        publisher_words: &[],
        kev: &[CHROMIUM],
        fixed: &["143"],
        fixed_reason: "CVE-2025-14174 (Chromium ANGLE) is unfixed in every WebView2 release before 143",
    },
    Product {
        name: "Brave",
        name_words: &["brave"],
        exclude_words: &[],
        publisher_words: &[],
        kev: &[CHROMIUM],
        fixed: &[],
        fixed_reason: "",
    },
    Product {
        name: "Mozilla Firefox",
        name_words: &["firefox"],
        exclude_words: &["maintenance"],
        publisher_words: &["mozilla"],
        kev: &[("mozilla", "firefox")],
        fixed: &["115.16.1", "128.3.1", "131.0.2"],
        fixed_reason: "CVE-2024-9680 (animation timeline use-after-free), fixed in 131.0.2 and ESR 128.3.1 / 115.16.1",
    },
    Product {
        name: "7-Zip",
        name_words: &["7", "zip"],
        exclude_words: &[],
        publisher_words: &[],
        kev: &[("7 zip", "7 zip")],
        fixed: &["24.09"],
        fixed_reason: "CVE-2025-0411 (Mark-of-the-Web bypass), fixed in 7-Zip 24.09",
    },
    Product {
        name: "WinRAR",
        name_words: &["winrar"],
        exclude_words: &[],
        publisher_words: &[],
        kev: &[("rarlab", "winrar"), ("rarlab", "unrar")],
        fixed: &["7.13"],
        fixed_reason: "CVE-2025-8088 (path traversal, used by ransomware), fixed in WinRAR 7.13",
    },
    Product {
        name: "Adobe Acrobat / Reader",
        name_words: &["adobe", "acrobat"],
        exclude_words: &["refresh", "manager"],
        publisher_words: &[],
        kev: &[("adobe", "acrobat"), ("adobe", "reader")],
        fixed: &["20.005.30524", "23.006.20320"],
        fixed_reason: "CVE-2023-26369 (APSB23-34), fixed in 23.006.20320 and Classic 2020 20.005.30524",
    },
    Product {
        name: "Zoom",
        name_words: &["zoom"],
        exclude_words: &["outlook", "plugin", "rooms"],
        publisher_words: &["zoom"],
        kev: &[("zoom", "")],
        fixed: &["5.0"],
        fixed_reason: "Clients before 5.0 lack AES-GCM encryption and are no longer supported by Zoom",
    },
    Product {
        name: "Oracle Java",
        name_words: &["java"],
        exclude_words: &["auto", "updater"],
        publisher_words: &["oracle"],
        kev: &[("oracle", "java")],
        fixed: &["8.0"],
        fixed_reason: "Every KEV-listed Java SE flaw predates Java 8; Java 6/7 never received the fixes publicly",
    },
    Product {
        name: "Notepad++",
        name_words: &["notepad"],
        exclude_words: &[],
        publisher_words: &["notepad"],
        kev: &[("notepad", "notepad")],
        fixed: &["8.8.9"],
        fixed_reason: "CVE-2025-15556 (WinGUp updater hijack), fixed in Notepad++ 8.8.9",
    },
    Product {
        name: "VLC media player",
        name_words: &["vlc"],
        exclude_words: &[],
        publisher_words: &["videolan"],
        kev: &[("videolan", "vlc")],
        fixed: &["3.0.21"],
        fixed_reason: "VideoLAN SB-VLC3021 (MMS stream heap overflow), fixed in VLC 3.0.21",
    },
];

impl Product {
    /// Whether an installed program is this product.
    pub fn matches_app(&self, app: &InstalledApp) -> bool {
        let name = tokens(&app.name);
        let publisher = tokens(app.publisher.as_deref().unwrap_or(""));
        self.name_words.iter().all(|w| name.iter().any(|t| t == w))
            && !self.exclude_words.iter().any(|w| name.iter().any(|t| t == w))
            && self.publisher_words.iter().all(|w| publisher.iter().any(|t| t == w))
    }

    fn matches_entry(&self, entry: &KevEntry) -> bool {
        let vendor = tokens(&entry.vendor_project);
        let product = tokens(&entry.product);
        self.kev.iter().any(|(v, p)| {
            let p = tokens(p);
            contains_words(&vendor, &tokens(v)) && product.starts_with(&p)
        })
    }
}

/// KEV products that name the OS or a whole vendor line rather than an
/// installable program; matching them against app names only adds noise.
fn generic_skip(product: &[String]) -> bool {
    product.is_empty()
        || matches!(product[0].as_str(), "windows" | "win32k" | "multiple" | "microsoft")
        || product.iter().map(String::len).sum::<usize>() < 3
}

/// Generic match for programs not in [`PRODUCTS`]: the KEV vendor must appear
/// in the publisher or name, and every KEV product word in the name.
fn generic_match(app: &InstalledApp, entry: &KevEntry) -> bool {
    let product = tokens(&entry.product);
    if generic_skip(&product) {
        return false;
    }
    let name = tokens(&app.name);
    let mut owner = tokens(app.publisher.as_deref().unwrap_or(""));
    owner.extend(name.iter().cloned());
    contains_words(&owner, &tokens(&entry.vendor_project)) && contains_words(&name, &product)
}

/// What the check concluded about one installed program.
#[derive(Debug)]
pub struct Assessment<'a> {
    pub app: &'a InstalledApp,
    pub product: Option<&'static Product>,
    /// Matching KEV entries, newest first.
    pub entries: Vec<&'a KevEntry>,
    /// The minimum safe version the installed one is below.
    pub below: Option<&'static str>,
    /// Some entry was added within [`RECENT_DAYS`] of `today`, after the
    /// program was installed or last updated.
    pub recent: bool,
}

/// Matches installed programs against the KEV catalog (when available) and
/// the minimum-version table. Only programs with something to say are returned.
pub fn assess<'a>(apps: &'a [InstalledApp], catalog: Option<&'a Catalog>, today: Date) -> Vec<Assessment<'a>> {
    let entries: &[KevEntry] = catalog.map_or(&[], |c| &c.vulnerabilities);
    let mut out = Vec::new();
    for app in apps {
        let product = PRODUCTS.iter().find(|p| p.matches_app(app));
        let mut matched: Vec<&KevEntry> = entries
            .iter()
            .filter(|e| match product {
                Some(p) => p.matches_entry(e),
                None => generic_match(app, e),
            })
            .collect();
        matched.sort_by(|a, b| b.date_added.cmp(&a.date_added).then_with(|| b.cve_id.cmp(&a.cve_id)));

        let below = product.zip(app.version.as_deref()).and_then(|(p, v)| version::below_fixed(v, p.fixed));
        // A new KEV entry matters only if this install predates it: a browser
        // updated since the entry was added is past it. Without a known
        // install date there is nothing to compare, so no warning; nor for
        // programs matched only by name (no version table), whose install
        // date says nothing about patches (Click-to-Run Office keeps its
        // first install date for years).
        let installed = app.install_date.as_deref().and_then(|d| Date::strptime("%Y%m%d", d.trim()).ok()).filter(|_| product.is_some());
        let recent = installed.is_some_and(|installed| {
            matched.iter().filter_map(|e| e.added()).any(|d| i64::from((today - d).get_days()) <= RECENT_DAYS && installed < d)
        });
        if below.is_some() || !matched.is_empty() {
            out.push(Assessment { app, product, entries: matched, below, recent });
        }
    }
    out
}

pub(crate) struct KnownExploited {
    meta: CheckMeta,
}

impl KnownExploited {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "sw.vuln.kev",
                title: "Known-exploited software",
                domain: Domain::Software,
                targets: khandaq_core::Targets::WINDOWS.with(khandaq_core::Targets::MACOS),
                severity: Severity::High,
                description: "Matches installed programs against the CISA Known Exploited Vulnerabilities catalog and known minimum safe versions.",
                requires_admin: false,
                interval: Duration::from_secs(6 * 60 * 60),
            },
        }
    }

    /// One finding for a group from [`group`]: a single known product, or all
    /// programs that generically match the same KEV products.
    fn finding_for(&self, group: &[&Assessment]) -> Finding {
        let a = group[0];
        let mut entries: Vec<&KevEntry> = group.iter().flat_map(|a| a.entries.iter().copied()).collect();
        entries.sort_by(|x, y| y.date_added.cmp(&x.date_added).then_with(|| y.cve_id.cmp(&x.cve_id)));
        entries.dedup_by(|x, y| x.cve_id == y.cve_id);
        let recent = group.iter().any(|a| a.recent);

        let (label, product) = if group.len() == 1 {
            (a.app.label(), a.product.map_or(a.app.name.clone(), |p| p.name.to_string()))
        } else {
            let mut kev_products: Vec<String> = entries.iter().map(|e| format!("{} {}", e.vendor_project, e.product)).collect();
            kev_products.sort();
            kev_products.dedup();
            let names = kev_products.into_iter().take(3).collect::<Vec<_>>().join(", ");
            (format!("{names} ({} installed components)", group.len()), names)
        };

        let mut finding = if let (Some(floor), Some(p)) = (a.below, a.product) {
            let severity = if entries.iter().any(|e| e.ransomware()) { Severity::Critical } else { Severity::High };
            with_severity(
                self.meta
                    .fail(format!("{label} is older than {floor}, the first version fixing actively exploited flaws"))
                    .key("sum.sw.vuln.kev.below", &[("label", &label), ("floor", floor)]),
                severity,
            )
            .evidence("minimum_version", floor)
            .evidence("why", p.fixed_reason)
            .remediation(format!("Update {product} to {floor} or later, or uninstall it if unused."))
        } else if recent {
            with_severity(
                self.meta
                    .warn(format!("{label}: new actively exploited flaws were published in the last {RECENT_DAYS} days"))
                    .key("sum.sw.vuln.kev.recent", &[("label", &label), ("days", &RECENT_DAYS.to_string())]),
                Severity::Low,
            )
            .remediation(format!("Make sure {product} is fully updated (restart it after updating)."))
        } else {
            with_severity(
                self.meta
                    .pass(format!("{label} has known-exploited CVEs in CISA KEV; keep it updated"))
                    .key("sum.sw.vuln.kev.listed", &[("label", &label)]),
                Severity::Info,
            )
        };

        if group.len() == 1 {
            finding = finding.evidence("installed_version", a.app.version.as_deref().unwrap_or("unknown"));
            if let Some(d) = &a.app.install_date {
                finding = finding.evidence("install_date", d);
            }
        } else {
            let programs: Vec<String> = group.iter().take(10).map(|a| a.app.label()).collect();
            finding = finding.evidence("programs", programs.join("; "));
        }
        if let Some(newest) = entries.first() {
            let latest: Vec<&str> = entries.iter().take(5).map(|e| e.cve_id.as_str()).collect();
            finding = finding
                .evidence("kev_count", entries.len())
                .evidence("kev_latest", latest.join(", "))
                .evidence("kev_latest_added", &newest.date_added);
            if entries.iter().any(|e| e.ransomware()) {
                finding = finding.evidence("ransomware_use", "known");
            }
            for e in entries.iter().take(3) {
                finding = finding.reference(&e.cve_id);
            }
            if let Some(url) = newest.notes.split(';').map(str::trim).find(|n| n.starts_with("https://")) {
                finding = finding.reference(url);
            }
        }
        finding
    }
}

/// KEV `(vendorProject, product)` pairs a generic match hit.
type KevProducts<'e> = BTreeSet<(&'e str, &'e str)>;

/// Groups assessments for reporting: each known product on its own, and
/// generic matches by the set of KEV products they matched, so 30 SQL Server
/// components become one finding.
fn group<'b, 'a>(assessments: &'b [Assessment<'a>]) -> Vec<Vec<&'b Assessment<'a>>> {
    let mut groups: Vec<(Option<KevProducts>, Vec<&Assessment>)> = Vec::new();
    for a in assessments {
        if a.product.is_some() {
            groups.push((None, vec![a]));
            continue;
        }
        let key: KevProducts = a.entries.iter().map(|e| (e.vendor_project.as_str(), e.product.as_str())).collect();
        match groups.iter_mut().find(|(k, _)| k.as_ref() == Some(&key)) {
            Some((_, members)) => members.push(a),
            None => groups.push((Some(key), vec![a])),
        }
    }
    groups.into_iter().map(|(_, members)| members).collect()
}

fn with_severity(mut finding: Finding, severity: Severity) -> Finding {
    finding.severity = severity;
    finding
}

impl Check for KnownExploited {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if !cfg!(any(windows, target_os = "macos")) {
            return Ok(vec![self.meta.not_applicable("Windows and macOS only").key("sum.common.windows_macos_only", &[])]);
        }
        let apps = inventory();
        let mut findings = Vec::new();

        // Without the feed the version table still runs, offline.
        let loaded = feed::load();
        let catalog = match &loaded {
            Ok((catalog, info)) => {
                let programs = apps.len().to_string();
                let entries = catalog.vulnerabilities.len().to_string();
                let mut f = with_severity(
                    self.meta
                        .pass(format!("Checked {} programs against {} KEV entries", apps.len(), catalog.vulnerabilities.len()))
                        .key("sum.sw.vuln.kev.checked", &[("programs", &programs), ("entries", &entries)]),
                    Severity::Info,
                )
                .evidence("catalog_version", &catalog.catalog_version)
                .reference(KEV_URL);
                if let Some(path) = &info.path {
                    f = f.evidence("cache", path.display());
                }
                if let Some(age) = info.cache_age {
                    f = f.evidence("cache_age_hours", age.as_secs() / 3600);
                }
                if info.stale {
                    f.status = Status::Warn;
                    f.severity = Severity::Low;
                    f.summary = format!("{}; using a stale copy of the KEV catalog", f.summary);
                    f = f.key("sum.sw.vuln.kev.checked_stale", &[("programs", &programs), ("entries", &entries)]);
                    f = f.evidence("download_error", info.download_error.as_deref().unwrap_or(""));
                }
                findings.push(f);
                Some(catalog)
            }
            Err(err) => {
                findings.push(
                    self.meta
                        .error("Could not get the CISA KEV catalog; only the minimum-version table was checked")
                        .key("sum.sw.vuln.kev.no_catalog", &[])
                        .evidence("error", err)
                        .reference(KEV_URL),
                );
                None
            }
        };

        let assessments = assess(&apps, catalog, UtcTimestamp::now().date());
        findings.extend(group(&assessments).iter().map(|g| self.finding_for(g)));
        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Catalog {
        serde_json::from_str(include_str!("../../tests/fixtures/kev_sample.json")).unwrap()
    }

    fn app(name: &str, version: &str, publisher: &str) -> InstalledApp {
        InstalledApp::new(name, Some(version), Some(publisher))
    }

    fn day(s: &str) -> Date {
        Date::strptime("%Y-%m-%d", s).unwrap()
    }

    #[test]
    fn parses_fixture() {
        let c = fixture();
        assert_eq!(c.catalog_version, "2026.10.30");
        assert_eq!(c.vulnerabilities.len(), 9);
        assert!(c.vulnerabilities.iter().any(|e| e.ransomware()));
    }

    #[test]
    fn recognises_products_and_rejects_lookalikes() {
        let find = |a: &InstalledApp| PRODUCTS.iter().find(|p| p.matches_app(a)).map(|p| p.name);
        assert_eq!(find(&app("7-Zip 24.09 (x64)", "24.09", "Igor Pavlov")), Some("7-Zip"));
        assert_eq!(find(&app("Notepad++ (64-bit x64)", "8.6", "Notepad++ Team")), Some("Notepad++"));
        assert_eq!(find(&app("Mozilla Firefox (x64 en-US)", "131.0", "Mozilla")), Some("Mozilla Firefox"));
        assert_eq!(find(&app("Mozilla Maintenance Service", "131.0", "Mozilla")), None);
        assert_eq!(find(&app("Microsoft Edge WebView2 Runtime", "141.0", "Microsoft")), Some("Microsoft Edge WebView2"));
        assert_eq!(find(&app("Java 8 Update 431 (64-bit)", "8.0.4310.11", "Oracle Corporation")), Some("Oracle Java"));
        // Not Oracle's Java, and not Zoom.
        assert_eq!(find(&app("Eclipse Temurin JDK", "21.0.5", "Eclipse Adoptium")), None);
        assert_eq!(find(&app("ZoomIt", "8.0", "Sysinternals")), None);
    }

    #[test]
    fn kev_matching_and_version_floors() {
        let catalog = fixture();
        let apps = vec![
            app("Google Chrome", "141.0.7390.123", "Google LLC"),
            app("Google Chrome", "150.0.1", "Google LLC"),
            app("7-Zip 23.01 (x64)", "23.01", "Igor Pavlov"),
            app("WinRAR 7.01 (64-bit)", "7.01.0", "win.rar GmbH"),
            app("Notepad++ (64-bit x64)", "8.9.1", "Notepad++ Team"),
            app("VLC media player", "3.0.20", "VideoLAN"),
            app("Microsoft Office Professional Plus 2016", "16.0.4266.1001", "Microsoft Corporation"),
            app("Microsoft Windows Desktop Runtime - 8.0.10 (x64)", "8.0.10", "Microsoft Corporation"),
            app("Paint.NET", "5.0", "dotPDN LLC"),
        ];
        let out = assess(&apps, Some(&catalog), day("2026-10-31"));
        let by_label = |label: &str, version: &str| out.iter().find(|a| a.app.name == label && a.app.version.as_deref() == Some(version));

        let old_chrome = by_label("Google Chrome", "141.0.7390.123").unwrap();
        assert_eq!(old_chrome.below, Some("143.0.7499.109"));
        assert_eq!(old_chrome.entries.len(), 3);
        assert_eq!(old_chrome.entries[0].cve_id, "CVE-2026-87491"); // newest first
        assert!(!old_chrome.recent); // added 2026-09-09, more than 30 days ago

        let new_chrome = by_label("Google Chrome", "150.0.1").unwrap();
        assert_eq!(new_chrome.below, None);
        assert_eq!(new_chrome.entries.len(), 3);

        assert_eq!(by_label("7-Zip 23.01 (x64)", "23.01").unwrap().below, Some("24.09"));
        let winrar = by_label("WinRAR 7.01 (64-bit)", "7.01.0").unwrap();
        assert_eq!(winrar.below, Some("7.13"));
        assert!(winrar.entries.iter().any(|e| e.ransomware()));
        assert!(!winrar.recent);
        let soon_after = assess(&apps[3..4], Some(&catalog), day("2025-08-30"));
        assert!(!soon_after[0].recent, "no install date: nothing to compare");
        let mut stale = apps[3].clone();
        stale.install_date = Some("20250701".into());
        let soon_after = assess(std::slice::from_ref(&stale), Some(&catalog), day("2025-08-30"));
        assert!(soon_after[0].recent); // CVE-2025-8088 was added 2025-08-12, after the install
        stale.install_date = Some("20250820".into());
        let updated = assess(std::slice::from_ref(&stale), Some(&catalog), day("2025-08-30"));
        assert!(!updated[0].recent, "launch audit S2: updated after the entry was added");
        // Matched by name only: no version table, so no "recent" warning whatever the date.
        let mut office = apps[6].clone();
        office.install_date = Some("20200101".into());
        let generic = assess(std::slice::from_ref(&office), Some(&catalog), day("2026-10-31"));
        assert!(generic[0].product.is_none() && !generic[0].recent);

        // Above its floor and KEV-listed: reported, but not below.
        let npp = by_label("Notepad++ (64-bit x64)", "8.9.1").unwrap();
        assert_eq!((npp.below, npp.entries.len()), (None, 1));

        // Below the table floor without any KEV entry still counts.
        let vlc = by_label("VLC media player", "3.0.20").unwrap();
        assert_eq!((vlc.below, vlc.entries.len()), (Some("3.0.21"), 0));

        // Generic match on vendor + product words.
        let office = by_label("Microsoft Office Professional Plus 2016", "16.0.4266.1001").unwrap();
        assert_eq!(office.entries[0].cve_id, "CVE-2017-11882");

        // OS-level KEV products ("Windows") never match apps by name, and
        // unrelated programs produce nothing.
        assert!(by_label("Microsoft Windows Desktop Runtime - 8.0.10 (x64)", "8.0.10").is_none());
        assert!(by_label("Paint.NET", "5.0").is_none());
    }

    #[test]
    fn works_offline_with_table_only() {
        let apps = vec![app("7-Zip 9.20", "9.20", "Igor Pavlov"), app("7-Zip 24.09 (x64)", "24.09", "Igor Pavlov")];
        let out = assess(&apps, None, day("2026-10-31"));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].below, Some("24.09"));
    }

    #[test]
    fn findings_follow_assessment() {
        let catalog = fixture();
        let apps = vec![app("WinRAR 7.01 (64-bit)", "7.01.0", "win.rar GmbH"), app("Notepad++ (64-bit x64)", "8.9.1", "Notepad++ Team")];
        let check = KnownExploited::new();
        let out = assess(&apps, Some(&catalog), day("2026-12-31"));
        let winrar = check.finding_for(&[&out[0]]);
        assert_eq!((winrar.status, winrar.severity), (Status::Fail, Severity::Critical));
        assert!(winrar.references.iter().any(|r| r == "CVE-2025-8088"));
        let npp = check.finding_for(&[&out[1]]);
        assert_eq!((npp.status, npp.severity), (Status::Pass, Severity::Info));
    }

    #[test]
    fn generic_matches_are_grouped_per_kev_product() {
        let catalog = fixture();
        let apps = vec![
            app("Microsoft Office Professional Plus 2016", "16.0.4266.1001", "Microsoft Corporation"),
            app("Microsoft Office Shared 64-bit Setup Metadata", "16.0.4266.1001", "Microsoft Corporation"),
            app("7-Zip 24.09 (x64)", "24.09", "Igor Pavlov"),
            app("7-Zip 23.01", "23.01", "Igor Pavlov"),
        ];
        let out = assess(&apps, Some(&catalog), day("2026-10-31"));
        let groups = group(&out);
        // Office components share one finding; each 7-Zip install keeps its own.
        assert_eq!(groups.iter().map(Vec::len).collect::<Vec<_>>(), [2, 1, 1]);
        let office = KnownExploited::new().finding_for(&groups[0]);
        assert!(office.summary.starts_with("Microsoft Office (2 installed components)"), "{}", office.summary);
        assert!(office.evidence["programs"].contains("Setup Metadata"));
    }
}
