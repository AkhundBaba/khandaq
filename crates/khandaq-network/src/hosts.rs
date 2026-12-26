//! `net.hosts.redirects`: hosts file entries that redirect or block important
//! domains, and a relocated hosts database path.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use khandaq_core::finding::{Watched, watch_all};
use khandaq_core::{CheckMeta, Domain, Finding, Severity, Status};

use crate::{NetCheck, WithSeverity, probe};

pub(crate) fn redirects() -> NetCheck {
    NetCheck::new(
        CheckMeta {
            id: "net.hosts.redirects",
            title: "Hosts file redirections",
            domain: Domain::Network,
            targets: khandaq_core::Targets::WINDOWS,
            severity: Severity::High,
            description: "Hosts file entries silently override DNS; malware uses them to send banking or update sites to fake servers, or to block security updates.",
            requires_admin: false,
            interval: Duration::from_secs(15 * 60),
        },
        probe!(sys::run),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostsEntry {
    pub ip: String,
    pub name: String,
}

/// Parses hosts file text into (ip, hostname) pairs, dropping comments.
pub(crate) fn parse(text: &str) -> Vec<HostsEntry> {
    text.lines()
        .filter_map(|line| {
            let line = line.split('#').next().unwrap_or("").trim();
            let mut fields = line.split_whitespace();
            let ip = fields.next()?;
            Some(fields.map(move |name| HostsEntry { ip: ip.to_string(), name: name.to_ascii_lowercase() }).collect::<Vec<_>>())
        })
        .flatten()
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Category {
    WindowsUpdate,
    SecurityVendor,
    Financial,
    Microsoft,
    Accounts,
}

impl Category {
    fn label(self) -> &'static str {
        match self {
            Category::WindowsUpdate => "Windows Update",
            Category::SecurityVendor => "security vendor",
            Category::Financial => "banking/payment",
            Category::Microsoft => "Microsoft",
            Category::Accounts => "account/sign-in",
        }
    }

    /// The last part of this category's summary keys.
    fn key_part(self) -> &'static str {
        match self {
            Category::WindowsUpdate => "windows_update",
            Category::SecurityVendor => "security_vendor",
            Category::Financial => "financial",
            Category::Microsoft => "microsoft",
            Category::Accounts => "accounts",
        }
    }
}

const WINDOWS_UPDATE: &[&str] = &[
    "windowsupdate.com",
    "windowsupdate.microsoft.com",
    "update.microsoft.com",
    "download.microsoft.com",
    "delivery.mp.microsoft.com",
    "wustat.windows.com",
    "ntservicepack.microsoft.com",
    "go.microsoft.com",
    "definitionupdates.microsoft.com",
    "wdcp.microsoft.com",
    "smartscreen.microsoft.com",
];

const SECURITY_VENDORS: &[&str] = &[
    "virustotal.com",
    "symantec.com",
    "norton.com",
    "broadcom.com",
    "mcafee.com",
    "kaspersky.com",
    "eset.com",
    "avast.com",
    "avg.com",
    "bitdefender.com",
    "bitdefender.net",
    "malwarebytes.com",
    "sophos.com",
    "trendmicro.com",
    "f-secure.com",
    "withsecure.com",
    "crowdstrike.com",
    "sentinelone.com",
    "sentinelone.net",
    "avira.com",
    "webroot.com",
    "pandasecurity.com",
    "drweb.com",
    "emsisoft.com",
    "gdatasoftware.com",
    "zonealarm.com",
    "checkpoint.com",
    "paloaltonetworks.com",
    "fortinet.com",
    "huntress.io",
];

const FINANCIAL: &[&str] = &[
    "paypal.com",
    "chase.com",
    "bankofamerica.com",
    "wellsfargo.com",
    "citi.com",
    "citibank.com",
    "hsbc.com",
    "barclays.co.uk",
    "capitalone.com",
    "americanexpress.com",
    "usbank.com",
    "santander.com",
    "stripe.com",
    "coinbase.com",
    "binance.com",
    "kraken.com",
    "revolut.com",
    "wise.com",
    "venmo.com",
    "schwab.com",
    "fidelity.com",
    "vanguard.com",
];

const MICROSOFT: &[&str] = &[
    "microsoft.com",
    "windows.com",
    "live.com",
    "microsoftonline.com",
    "office.com",
    "office365.com",
    "outlook.com",
    "msftncsi.com",
    "msftconnecttest.com",
    "bing.com",
    "msn.com",
    "skype.com",
];

const ACCOUNTS: &[&str] = &[
    "google.com",
    "gmail.com",
    "googleapis.com",
    "apple.com",
    "icloud.com",
    "amazon.com",
    "github.com",
    "facebook.com",
    "okta.com",
    "duosecurity.com",
];

fn matches(name: &str, domains: &[&str]) -> bool {
    domains.iter().any(|d| name == *d || name.ends_with(&format!(".{d}")))
}

pub(crate) fn categorize(name: &str) -> Option<Category> {
    let name = name.trim_end_matches('.');
    if matches(name, WINDOWS_UPDATE) {
        Some(Category::WindowsUpdate)
    } else if matches(name, SECURITY_VENDORS) {
        Some(Category::SecurityVendor)
    } else if matches(name, FINANCIAL) || name.split('.').any(|label| label.contains("bank")) {
        Some(Category::Financial)
    } else if matches(name, MICROSOFT) {
        Some(Category::Microsoft)
    } else if matches(name, ACCOUNTS) {
        Some(Category::Accounts)
    } else {
        None
    }
}

/// Null-route addresses: the entry blocks the name rather than redirecting it.
pub(crate) fn is_sink(ip: &str) -> bool {
    match ip.parse::<IpAddr>() {
        Ok(addr) => addr.is_unspecified() || addr.is_loopback(),
        Err(_) => false,
    }
}

fn is_default_entry(e: &HostsEntry) -> bool {
    e.name == "localhost" && is_sink(&e.ip)
}

/// The tool that writes this entry as part of a normal install: Docker
/// Desktop adds `host.docker.internal`, `gateway.docker.internal` and
/// `kubernetes.docker.internal` (launch audit S10: they were "other custom
/// entries" on every machine with Docker).
fn known_tool(e: &HostsEntry) -> Option<&'static str> {
    let name = e.name.trim_end_matches('.').to_ascii_lowercase();
    name.ends_with(".docker.internal").then_some("Docker Desktop")
}

pub(crate) fn assess(meta: &CheckMeta, entries: &[HostsEntry], relocated_to: Option<&str>) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some(path) = relocated_to {
        out.push(
            meta.fail(format!("The hosts database path has been moved to {path}"))
                .key("sum.net.hosts.redirects.database_path", &[("path", path)])
                .evidence("database_path", path)
                .remediation(r"Reset HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\DataBasePath to %SystemRoot%\System32\drivers\etc and scan for malware."),
        );
    }

    // (category, blocked) -> entries
    let mut hits: BTreeMap<(Category, bool), Vec<&HostsEntry>> = BTreeMap::new();
    let mut other = Vec::new();
    let mut known: Vec<(&str, &HostsEntry)> = Vec::new();
    for e in entries.iter().filter(|e| !is_default_entry(e)) {
        match (categorize(&e.name), known_tool(e)) {
            (Some(cat), _) => hits.entry((cat, is_sink(&e.ip))).or_default().push(e),
            (None, Some(tool)) => known.push((tool, e)),
            (None, None) => other.push(e),
        }
    }
    let categorised = !hits.is_empty();

    for ((cat, blocked), es) in hits {
        let list: Vec<String> = es.iter().map(|e| format!("{} -> {}", e.name, e.ip)).collect();
        let (status, severity, summary, key, fix) = if !blocked {
            (
                Status::Fail,
                Severity::High,
                format!(
                    "Hosts file redirects {} {} {} to another server",
                    es.len(),
                    cat.label(),
                    khandaq_core::plural(es.len(), "domain", "domains")
                ),
                format!("sum.net.hosts.redirects.redirect.{}", cat.key_part()),
                "Remove these lines from the hosts file and scan for malware; this is a common phishing/interception trick.",
            )
        } else {
            let severity = match cat {
                Category::WindowsUpdate | Category::SecurityVendor => Severity::Medium,
                Category::Financial | Category::Accounts => Severity::Low,
                // Usually privacy/anti-telemetry tweaks.
                Category::Microsoft => Severity::Info,
            };
            (
                Status::Warn,
                severity,
                format!("Hosts file blocks {} {} {}", es.len(), cat.label(), khandaq_core::plural(es.len(), "domain", "domains")),
                format!("sum.net.hosts.redirects.block.{}", cat.key_part()),
                "If you did not add these (e.g. with a privacy tool), remove them; malware blocks update and security sites.",
            )
        };
        out.push(
            meta.finding(status, summary)
                .key(key, &[("n", &es.len().to_string())])
                .with_severity(severity)
                .evidence("category", cat.label())
                .evidence("entries", list.join("; "))
                .remediation(fix),
        );
    }

    if !other.is_empty() {
        let list: Vec<String> = other.iter().map(|e| format!("{} -> {}", e.name, e.ip)).collect();
        let n = other.len().to_string();
        // "Other" only next to the categorised findings above.
        let f = if categorised {
            meta.warn(format!("Hosts file has {} other custom entries", other.len())).key("sum.net.hosts.redirects.other", &[("n", &n)])
        } else {
            meta.warn(format!("Hosts file has {}", khandaq_core::count(other.len(), "custom entry", "custom entries")))
                .key("sum.net.hosts.redirects.custom", &[("n", &n)])
        };
        out.push(
            f.with_severity(Severity::Info)
                .evidence("entries", list.join("; "))
                .remediation("Review the entries; they override DNS for these names."),
        );
    }

    if out.is_empty() {
        out.push(if known.is_empty() {
            meta.pass("Hosts file has no custom entries").key("sum.net.hosts.redirects.none", &[])
        } else {
            let mut tools: Vec<&str> = known.iter().map(|(t, _)| *t).collect();
            tools.dedup();
            meta.pass(format!("Hosts file has only entries added by {}", tools.join(", ")))
                .key("sum.net.hosts.redirects.known", &[("tools", &tools.join(", "))])
        });
    }
    if !known.is_empty() {
        let list: Vec<String> = known.iter().map(|(t, e)| format!("{} -> {} ({t})", e.name, e.ip)).collect();
        if let Some(f) = out.last_mut() {
            f.evidence.insert("known_entries".into(), list.join("; "));
        }
    }
    // Docker rewrites the address of its own names on every network.
    let address = |e: &HostsEntry| if known_tool(e).is_some() { "unknown".to_owned() } else { e.ip.clone() };
    // Only names sent elsewhere: a blocklist has thousands of blocked ones.
    let items = entries.iter().filter(|e| !is_sink(&e.ip)).map(|e| Watched::new(&e.name, &e.name).state("value", address(e)));
    watch_all(&mut out, items);
    out
}

#[cfg(windows)]
mod sys {
    use std::path::PathBuf;

    use khandaq_core::{CheckError, CheckMeta, Finding};
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};

    use super::{assess, parse};

    pub fn run(meta: &CheckMeta) -> Result<Vec<Finding>, CheckError> {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let default_dir = format!(r"{root}\System32\drivers\etc");

        // DataBasePath is REG_EXPAND_SZ; winreg returns it unexpanded.
        let configured: Option<String> = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", KEY_READ)
            .ok()
            .and_then(|k| k.get_value("DataBasePath").ok());
        let expanded = configured.as_deref().map(|p| {
            let p = p.trim_end_matches('\\');
            let lower = p.to_ascii_lowercase();
            if lower.starts_with("%systemroot%") { format!("{root}{}", &p["%SystemRoot%".len()..]) } else { p.to_string() }
        });
        let relocated = expanded.as_deref().filter(|p| !p.eq_ignore_ascii_case(&default_dir));

        let dir = relocated.unwrap_or(&default_dir);
        let path = PathBuf::from(dir).join("hosts");
        let text = match std::fs::read(&path) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            // A missing hosts file just means there are no overrides.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(CheckError::Io(e)),
        };
        Ok(assess(meta, &parse(&text), relocated))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_meta;

    const SAMPLE: &str = "# Copyright (c) 1993-2009 Microsoft Corp.\r
#\r
# 102.54.94.97     rhino.acme.com          # source server\r
127.0.0.1       localhost\r
::1             localhost\r
\r
192.168.65.254 host.docker.internal   # Added by Docker Desktop\r
185.10.10.10   www.paypal.com paypal.com\r
0.0.0.0        update.microsoft.com\r
0.0.0.0        vortex.data.microsoft.com\r
127.0.0.1      www.malwarebytes.com\r
203.0.113.9    login.mybank.example\r
";

    #[test]
    fn parsing() {
        let e = parse(SAMPLE);
        assert_eq!(e.len(), 9);
        assert_eq!(e[0], HostsEntry { ip: "127.0.0.1".into(), name: "localhost".into() });
        assert_eq!(e[3].name, "www.paypal.com");
        assert_eq!(e[4].name, "paypal.com");
        assert_eq!(e[2].name, "host.docker.internal");
    }

    #[test]
    fn categories() {
        assert_eq!(categorize("www.paypal.com"), Some(Category::Financial));
        assert_eq!(categorize("login.mybank.example"), Some(Category::Financial));
        assert_eq!(categorize("fe2.update.microsoft.com"), Some(Category::WindowsUpdate));
        assert_eq!(categorize("vortex.data.microsoft.com"), Some(Category::Microsoft));
        assert_eq!(categorize("www.malwarebytes.com"), Some(Category::SecurityVendor));
        assert_eq!(categorize("accounts.google.com."), Some(Category::Accounts));
        // Suffix match only on label boundaries.
        assert_eq!(categorize("notmicrosoft.com"), None);
        assert_eq!(categorize("host.docker.internal"), None);
    }

    #[test]
    fn sinks() {
        assert!(is_sink("0.0.0.0"));
        assert!(is_sink("127.0.0.1"));
        assert!(is_sink("::1"));
        assert!(!is_sink("185.10.10.10"));
        assert!(!is_sink("garbage"));
    }

    #[test]
    fn findings() {
        let m = test_meta(Severity::High);
        let f = assess(&m, &parse(SAMPLE), None);
        let find =
            |cat: &str, status: Status| f.iter().find(|f| f.evidence.get("category").is_some_and(|c| c == cat) && f.status == status);
        let redirect = find("banking/payment", Status::Fail).unwrap();
        assert_eq!(redirect.severity, Severity::High);
        assert!(redirect.evidence["entries"].contains("login.mybank.example -> 203.0.113.9"));
        assert_eq!(find("Windows Update", Status::Warn).unwrap().severity, Severity::Medium);
        assert_eq!(find("security vendor", Status::Warn).unwrap().severity, Severity::Medium);
        assert_eq!(find("Microsoft", Status::Warn).unwrap().severity, Severity::Info);
        // Launch audit S10: Docker Desktop's own entry is not a custom one.
        assert!(f.iter().all(|f| !f.evidence.get("entries").is_some_and(|e| e.contains("host.docker.internal"))));
        let with_custom = format!(
            "{SAMPLE}10.0.0.5 nas.home

"
        );
        let f = assess(&m, &parse(&with_custom), None);
        let other = f.iter().find(|f| f.summary.contains("other custom")).unwrap();
        assert_eq!(other.evidence["entries"], "nas.home -> 10.0.0.5");

        // Nothing categorised: the entries are "custom", not "other custom".
        let f = assess(
            &m,
            &parse(
                "127.0.0.1 localhost
10.0.0.5 nas.home
",
            ),
            None,
        );
        assert_eq!(f[0].summary, "Hosts file has 1 custom entry");
        // Only Docker's: a pass that names it.
        let docker = assess(
            &m,
            &parse(
                "127.0.0.1 localhost
192.168.65.254 host.docker.internal
192.168.65.254 gateway.docker.internal
127.0.0.1 kubernetes.docker.internal
",
            ),
            None,
        );
        assert_eq!((docker.len(), docker[0].status), (1, Status::Pass));
        assert_eq!(docker[0].summary, "Hosts file has only entries added by Docker Desktop");
        assert!(docker[0].evidence["known_entries"].contains("kubernetes.docker.internal"));

        let clean = assess(&m, &parse("127.0.0.1 localhost\n::1 localhost\n"), None);
        assert_eq!((clean.len(), clean[0].status), (1, Status::Pass));

        let moved = assess(&m, &[], Some(r"D:\evil"));
        assert_eq!(moved[0].status, Status::Fail);
    }
}
