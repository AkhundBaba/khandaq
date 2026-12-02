//! `sw.eol`: well-known end-of-life programs that no longer get security fixes.

use std::collections::BTreeSet;
use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Status};

use crate::inventory::{InstalledApp, inventory};
use crate::{tokens, version};

/// One end-of-life product family.
struct Rule {
    product: &'static str,
    /// When support ended, for the evidence.
    ended: &'static str,
    status: Status,
    severity: Severity,
    remediation: &'static str,
    /// Returns the product line it detected (e.g. "Python 2.7"), if any.
    /// With `ended: BY_LINE`, the line must be in [`LINES`] to be reported.
    detect: fn(&InstalledApp, &[String]) -> Option<String>,
}

/// `Rule::ended` for families whose dates differ per line: see [`LINES`].
const BY_LINE: &str = "per product line";

/// One release line's end of support.
struct Line {
    name: &'static str,
    /// Last day of normal support (inclusive), `YYYY-MM-DD`.
    end: &'static str,
    /// Paid extended support runs to this day: the vendor still ships fixes,
    /// so the finding says that instead of "no more fixes".
    paid_until: Option<&'static str>,
}

const fn l(name: &'static str, end: &'static str) -> Line {
    Line { name, end, paid_until: None }
}

const fn paid(name: &'static str, end: &'static str, paid_until: &'static str) -> Line {
    Line { name, end, paid_until: Some(paid_until) }
}

// Verified 2026-11-08. Lines still in support are listed too, so each one
// starts to be reported on its own date without a code change.
// - .NET: dotnet.microsoft.com/platform/support/policy/dotnet-core
// - Node.js: github.com/nodejs/Release schedule.json
// - PHP: php.net/eol.php, php.net/supported-versions.php
// - SQL Server: learn.microsoft.com/lifecycle (2014, 2016, 2019) and
//   endoflife.date/mssqlserver (the rest)
// - Visual C++: learn.microsoft.com/cpp/windows/latest-supported-vc-redist
// - Java: endoflife.date (oracle-jdk, eclipse-temurin, amazon-corretto,
//   azul-zulu, microsoft-build-of-openjdk); Oracle's roadmap page refuses
//   automated requests. Non-LTS lines differ by vendor by weeks; the row
//   holds the latest vendor date, so nothing is reported early.
const LINES: &[Line] = &[
    l(".NET Core 1.0", "2019-06-27"),
    l(".NET Core 1.1", "2019-06-27"),
    l(".NET Core 2.0", "2018-10-01"),
    l(".NET Core 2.1", "2021-08-21"),
    l(".NET Core 2.2", "2019-12-23"),
    l(".NET Core 3.0", "2020-03-03"),
    l(".NET Core 3.1", "2022-12-13"),
    l(".NET 5", "2022-05-10"),
    l(".NET 6", "2024-11-12"),
    l(".NET 7", "2024-05-14"),
    l(".NET 8", "2026-11-10"),
    l(".NET 9", "2026-11-10"),
    l(".NET 10", "2028-11-14"),
    l("Visual C++ 2005", "2016-04-12"),
    l("Visual C++ 2008", "2018-04-10"),
    l("Visual C++ 2010", "2020-07-14"),
    l("Visual C++ 2012", "2023-01-10"),
    l("Visual C++ 2013", "2024-04-09"),
    l("Visual C++ 2015", "2025-10-15"),
    l("Node.js 0.8", "2014-07-31"),
    l("Node.js 0.10", "2016-10-31"),
    l("Node.js 0.12", "2016-12-31"),
    l("Node.js 4", "2018-04-30"),
    l("Node.js 5", "2016-06-30"),
    l("Node.js 6", "2019-04-30"),
    l("Node.js 7", "2017-06-30"),
    l("Node.js 8", "2019-12-31"),
    l("Node.js 9", "2018-06-30"),
    l("Node.js 10", "2021-04-30"),
    l("Node.js 11", "2019-06-01"),
    l("Node.js 12", "2022-04-30"),
    l("Node.js 13", "2020-06-01"),
    l("Node.js 14", "2023-04-30"),
    l("Node.js 15", "2021-06-01"),
    l("Node.js 16", "2023-09-11"),
    l("Node.js 17", "2022-06-01"),
    l("Node.js 18", "2025-04-30"),
    l("Node.js 19", "2023-06-01"),
    l("Node.js 20", "2026-04-30"),
    l("Node.js 21", "2024-06-01"),
    l("Node.js 22", "2027-04-30"),
    l("Node.js 23", "2025-06-01"),
    l("Node.js 24", "2028-04-30"),
    l("Node.js 25", "2026-06-01"),
    l("Node.js 26", "2029-04-30"),
    l("PHP 5.2", "2011-01-06"),
    l("PHP 5.3", "2014-08-14"),
    l("PHP 5.4", "2015-09-03"),
    l("PHP 5.5", "2016-07-21"),
    l("PHP 5.6", "2018-12-31"),
    l("PHP 7.0", "2019-01-10"),
    l("PHP 7.1", "2019-12-01"),
    l("PHP 7.2", "2020-11-30"),
    l("PHP 7.3", "2021-12-06"),
    l("PHP 7.4", "2022-11-28"),
    l("PHP 8.0", "2023-11-26"),
    l("PHP 8.1", "2025-12-31"),
    l("PHP 8.2", "2026-12-31"),
    l("PHP 8.3", "2027-12-31"),
    l("PHP 8.4", "2028-12-31"),
    l("PHP 8.5", "2029-12-31"),
    l("SQL Server 2005", "2016-04-12"),
    l("SQL Server 2008", "2019-07-09"),
    l("SQL Server 2008 R2", "2019-07-09"),
    l("SQL Server 2012", "2022-07-12"),
    paid("SQL Server 2014", "2024-07-09", "2027-07-12"),
    paid("SQL Server 2016", "2026-07-14", "2029-07-17"),
    l("SQL Server 2017", "2027-10-12"),
    l("SQL Server 2019", "2030-01-08"),
    l("SQL Server 2022", "2033-01-11"),
    l("SQL Server 2025", "2036-01-06"),
    paid("Oracle Java 8", "2022-03-31", "2030-12-31"),
    paid("Oracle Java 11", "2023-09-30", "2032-01-31"),
    paid("Oracle Java 17", "2026-09-30", "2029-09-30"),
    paid("Oracle Java 21", "2028-09-30", "2031-09-30"),
    paid("Oracle Java 25", "2030-09-30", "2033-09-30"),
    l("Eclipse Temurin 8", "2030-12-31"),
    l("Eclipse Temurin 11", "2027-10-31"),
    l("Eclipse Temurin 17", "2027-10-31"),
    l("Eclipse Temurin 21", "2029-12-31"),
    l("Eclipse Temurin 25", "2031-09-30"),
    l("Amazon Corretto 8", "2030-12-31"),
    l("Amazon Corretto 11", "2032-01-31"),
    l("Amazon Corretto 17", "2029-10-31"),
    l("Amazon Corretto 21", "2030-10-31"),
    l("Amazon Corretto 25", "2032-10-31"),
    paid("Azul Zulu 6", "2018-12-31", "2029-12-31"),
    paid("Azul Zulu 7", "2022-07-31", "2029-12-31"),
    paid("Azul Zulu 8", "2030-12-31", "2032-12-31"),
    paid("Azul Zulu 11", "2032-01-31", "2034-01-31"),
    paid("Azul Zulu 17", "2029-09-30", "2031-09-30"),
    paid("Azul Zulu 21", "2031-09-30", "2033-09-30"),
    paid("Azul Zulu 25", "2033-09-30", "2035-09-30"),
    l("Microsoft Build of OpenJDK 11", "2027-09-30"),
    l("Microsoft Build of OpenJDK 17", "2027-09-30"),
    l("Microsoft Build of OpenJDK 21", "2028-09-30"),
    l("Microsoft Build of OpenJDK 25", "2030-09-30"),
    l("Java 9", "2018-03-31"),
    l("Java 10", "2018-09-30"),
    l("Java 12", "2019-09-30"),
    l("Java 13", "2023-03-31"),
    l("Java 14", "2020-09-30"),
    l("Java 15", "2023-03-31"),
    l("Java 16", "2021-10-19"),
    l("Java 18", "2022-10-18"),
    l("Java 19", "2023-04-19"),
    l("Java 20", "2023-10-17"),
    l("Java 22", "2024-10-15"),
    l("Java 23", "2025-04-30"),
    l("Java 24", "2025-10-31"),
    l("Java 26", "2026-10-31"),
    l("Java 27", "2027-04-30"),
];

fn line(name: &str) -> Option<&'static Line> {
    LINES.iter().find(|l| l.name == name)
}

const RULES: &[Rule] = &[
    Rule {
        product: "Adobe Flash Player",
        ended: "2020-12-31",
        status: Status::Fail,
        severity: Severity::High,
        remediation: "Uninstall Adobe Flash Player; no browser can use it any more.",
        detect: |app, name| (has(name, &["flash", "player"]) && mentions(app, "adobe")).then(|| "Adobe Flash Player".into()),
    },
    Rule {
        product: "Adobe Shockwave Player",
        ended: "2019-04-09",
        status: Status::Fail,
        severity: Severity::High,
        remediation: "Uninstall Adobe Shockwave Player.",
        detect: |_, name| has(name, &["shockwave", "player"]).then(|| "Adobe Shockwave Player".into()),
    },
    Rule {
        product: "Java 6 / Java 7",
        ended: "2015-04 (Java 7 public updates)",
        status: Status::Fail,
        severity: Severity::High,
        remediation: "Uninstall old Java runtimes; install a supported Java release only if an app needs it.",
        detect: detect_old_java,
    },
    Rule {
        product: "Python 2",
        ended: "2020-01-01",
        status: Status::Fail,
        severity: Severity::Medium,
        remediation: "Uninstall Python 2 and move scripts to a supported Python 3 release.",
        detect: |_, name| python_line(name).filter(|(major, _)| *major == 2).map(|(major, minor)| format!("Python {major}.{minor}")),
    },
    Rule {
        product: "Python 3.10 and older",
        ended: "3.10: 2026-10; 3.9: 2025-10; 3.8: 2024-10",
        status: Status::Warn,
        severity: Severity::Low,
        remediation: "Install a supported Python 3 release and uninstall the old one.",
        detect: |_, name| {
            python_line(name).filter(|(major, minor)| *major == 3 && *minor <= 10).map(|(major, minor)| format!("Python {major}.{minor}"))
        },
    },
    Rule {
        product: "Internet Explorer",
        ended: "2022-06-15",
        status: Status::Fail,
        severity: Severity::Medium,
        remediation: "Remove Internet Explorer and use Microsoft Edge (IE mode covers legacy sites).",
        detect: |_, name| has(name, &["internet", "explorer"]).then(|| "Internet Explorer".into()),
    },
    Rule {
        product: "Microsoft Office, Project and Visio (perpetual licence)",
        ended: "2007: 2017-10-10; 2010: 2020-10-13; 2013: 2023-04-11; 2016/2019: 2025-10-14; 2021: 2026-10-13",
        status: Status::Fail,
        severity: Severity::High,
        remediation: "Move to a supported Office release (Microsoft 365 Apps or Office LTSC 2024).",
        detect: detect_old_office,
    },
    Rule {
        product: "Microsoft Silverlight",
        ended: "2021-10-12",
        status: Status::Fail,
        severity: Severity::Medium,
        remediation: "Uninstall Microsoft Silverlight.",
        detect: |_, name| has(name, &["silverlight"]).then(|| "Microsoft Silverlight".into()),
    },
    Rule {
        product: "QuickTime for Windows",
        ended: "2016-01 (Apple advised uninstalling)",
        status: Status::Fail,
        severity: Severity::High,
        remediation: "Uninstall QuickTime for Windows; Apple no longer patches it.",
        detect: |_, name| has(name, &["quicktime"]).then(|| "QuickTime for Windows".into()),
    },
    Rule {
        product: ".NET and .NET Core",
        ended: BY_LINE,
        status: Status::Fail,
        severity: Severity::Medium,
        remediation: "Install a supported .NET release, then uninstall this one once no app needs it.",
        detect: detect_dotnet,
    },
    Rule {
        product: "Microsoft Visual C++ Redistributable",
        ended: BY_LINE,
        status: Status::Warn,
        severity: Severity::Low,
        remediation: "Programs often depend on this runtime, so remove it only after checking that nothing needs it, or update the program that installed it.",
        detect: detect_vcredist,
    },
    Rule {
        product: "Java (JRE/JDK)",
        ended: BY_LINE,
        status: Status::Fail,
        severity: Severity::Medium,
        remediation: "Install a supported Java LTS release, then uninstall this one once no app needs it.",
        detect: detect_java_line,
    },
    Rule {
        product: "Node.js",
        ended: BY_LINE,
        status: Status::Fail,
        severity: Severity::Medium,
        remediation: "Install a supported Node.js LTS release and uninstall this one.",
        detect: detect_node,
    },
    Rule {
        product: "PHP",
        ended: BY_LINE,
        status: Status::Fail,
        severity: Severity::Medium,
        remediation: "Move to a supported PHP release and uninstall this one.",
        detect: detect_php,
    },
    Rule {
        product: "Microsoft SQL Server",
        ended: BY_LINE,
        status: Status::Fail,
        severity: Severity::High,
        remediation: "Upgrade to a supported SQL Server release, or take this instance off the network until you can.",
        detect: detect_sql_server,
    },
];

fn has(name: &[String], words: &[&str]) -> bool {
    words.iter().all(|w| name.iter().any(|t| t == w))
}

fn mentions(app: &InstalledApp, word: &str) -> bool {
    let publisher = tokens(app.publisher.as_deref().unwrap_or(""));
    tokens(&app.name).iter().chain(publisher.iter()).any(|t| t == word)
}

/// "Python 3.9.13 (64-bit)" -> (3, 9). Only the main interpreter entry counts;
/// the per-component MSI entries ("Python 3.9.13 Core Interpreter (64-bit)")
/// are skipped so each install is reported once.
fn python_line(name: &[String]) -> Option<(u64, u64)> {
    let (first, rest) = name.split_first()?;
    if first != "python" {
        return None;
    }
    let major: u64 = rest.first()?.parse().ok()?;
    let minor: u64 = rest.get(1)?.parse().ok()?;
    let main_entry =
        rest.iter().skip(2).all(|t| t.chars().all(|c| c.is_ascii_digit()) || matches!(t.as_str(), "bit" | "x64" | "x86" | "amd64"));
    main_entry.then_some((major, minor))
}

/// Oracle/Sun Java 6 or 7 ("Java 7 Update 80", "Java(TM) 6 Update 45",
/// DisplayVersion "7.0.800" or "1.7.0_80").
fn detect_old_java(app: &InstalledApp, name: &[String]) -> Option<String> {
    if !name.iter().any(|t| t == "java") || !(mentions(app, "oracle") || mentions(app, "sun")) {
        return None;
    }
    let from_name =
        name.windows(2).find(|w| matches!(w[0].as_str(), "java" | "tm" | "se") && matches!(w[1].as_str(), "6" | "7")).map(|w| w[1].clone());
    let from_version = app.version.as_deref().map(version::parse).and_then(|v| match v.as_slice() {
        [1, minor @ (6 | 7), ..] | [minor @ (6 | 7), ..] => Some(minor.to_string()),
        _ => None,
    });
    from_name.or(from_version).map(|major| format!("Java {major}"))
}

/// Only digits and architecture words: the product itself, not a tool or
/// component named after it.
fn only_version_words(rest: &[String]) -> bool {
    rest.iter().all(|t| is_number(t) || matches!(t.as_str(), "bit" | "x64" | "x86" | "amd64"))
}

fn is_number(t: &str) -> bool {
    !t.is_empty() && t.chars().all(|c| c.is_ascii_digit())
}

fn is_year(t: &str) -> bool {
    t.len() == 4 && t.starts_with("20") && is_number(t)
}

/// "Microsoft .NET Runtime - 6.0.36 (x64)", "Microsoft Windows Desktop
/// Runtime - 7.0.20", "Microsoft ASP.NET Core 6.0.36 Shared Framework",
/// "Microsoft .NET SDK 8.0.427". Never .NET Framework, a Windows component
/// with its own lifecycle.
fn detect_dotnet(app: &InstalledApp, name: &[String]) -> Option<String> {
    const OTHER: &[&str] = &["host", "targeting", "apphost", "templates", "toolset", "workload", "manifest", "pack"];
    let aspnet = has(name, &["asp", "net", "core"]);
    let runtime = has(name, &["net", "runtime"]) || has(name, &["net", "sdk"]) || has(name, &["windows", "desktop", "runtime"]);
    if !mentions(app, "microsoft")
        || !(aspnet || runtime)
        || name.iter().any(|t| OTHER.contains(&t.as_str()))
        || (!aspnet && name.iter().any(|t| t == "framework"))
    {
        return None;
    }
    let pair = name.windows(2).find(|w| is_number(&w[0]) && is_number(&w[1]))?;
    let major: u64 = pair[0].parse().ok()?;
    let minor: u64 = pair[1].parse().ok()?;
    Some(if major >= 5 { format!(".NET {major}") } else { format!(".NET Core {major}.{minor}") })
}

/// "Microsoft Visual C++ 2010 x64 Redistributable - 10.0.40219". The
/// "2015-2022" packages are one current runtime, so a second year excludes it.
fn detect_vcredist(_: &InstalledApp, name: &[String]) -> Option<String> {
    if !has(name, &["visual", "c", "redistributable"]) {
        return None;
    }
    let years: Vec<&String> = name.iter().filter(|t| is_year(t)).collect();
    match years.as_slice() {
        [year] => Some(format!("Visual C++ {year}")),
        _ => None,
    }
}

/// Java from any vendor, by the major version (`8.0.4310.11`, `1.8.0_431`,
/// `17.0.12.0`). LTS lines are per vendor, as each sets its own dates.
fn detect_java_line(app: &InstalledApp, name: &[String]) -> Option<String> {
    let vendor = if name.iter().any(|t| t == "temurin") {
        "Eclipse Temurin"
    } else if name.iter().any(|t| t == "corretto") {
        "Amazon Corretto"
    } else if name.iter().any(|t| t == "zulu") {
        "Azul Zulu"
    } else if has(name, &["microsoft", "build", "openjdk"]) {
        "Microsoft Build of OpenJDK"
    } else if name.iter().any(|t| t == "java") && mentions(app, "oracle") && !name.iter().any(|t| matches!(t.as_str(), "auto" | "updater"))
    {
        "Oracle Java"
    } else {
        return None;
    };
    let parts = version::parse(app.version.as_deref()?);
    let major = match parts.as_slice() {
        [1, minor, ..] => *minor,
        [major, ..] => *major,
        [] => return None,
    };
    Some(if matches!(major, 6 | 7 | 8 | 11 | 17 | 21 | 25) { format!("{vendor} {major}") } else { format!("Java {major}") })
}

/// The entry named exactly "Node.js", by its version.
fn detect_node(app: &InstalledApp, name: &[String]) -> Option<String> {
    if name.get(..2)? != ["node", "js"] || !only_version_words(&name[2..]) {
        return None;
    }
    match version::parse(app.version.as_deref()?).as_slice() {
        [0, minor, ..] => Some(format!("Node.js 0.{minor}")),
        [major, ..] => Some(format!("Node.js {major}")),
        [] => None,
    }
}

/// "PHP 8.2.12", from its name, or from its version for a plain "PHP" entry.
fn detect_php(app: &InstalledApp, name: &[String]) -> Option<String> {
    let (first, rest) = name.split_first()?;
    if first != "php" || !only_version_words(rest) {
        return None;
    }
    if let [major, minor, ..] = rest
        && is_number(major)
        && is_number(minor)
    {
        return Some(format!("PHP {major}.{minor}"));
    }
    match version::parse(app.version.as_deref()?).as_slice() {
        [major, minor, ..] => Some(format!("PHP {major}.{minor}")),
        _ => None,
    }
}

/// The instance entry "Microsoft SQL Server 2014 (64-bit)"; its dozens of
/// component entries (Setup, Native Client, LocalDB, ...) are skipped.
fn detect_sql_server(_: &InstalledApp, name: &[String]) -> Option<String> {
    if name.get(..3)? != ["microsoft", "sql", "server"] {
        return None;
    }
    let (year, rest) = name[3..].split_first()?;
    if !is_year(year) {
        return None;
    }
    let (r2, rest) = match rest.split_first() {
        Some((t, tail)) if t == "r2" => (" R2", tail),
        _ => ("", rest),
    };
    only_version_words(rest).then(|| format!("SQL Server {year}{r2}"))
}

/// Perpetual Office/Visio/Project releases past end of support, by the year in
/// the name. Version numbers are not used: Microsoft 365 Apps also report 16.0.
fn detect_old_office(app: &InstalledApp, name: &[String]) -> Option<String> {
    const COMPONENT_WORDS: &[&str] = &["interop", "runtime", "redistributable", "proofing", "mui", "shared", "language", "connectivity"];
    if !mentions(app, "microsoft")
        || !name.iter().any(|t| matches!(t.as_str(), "office" | "visio" | "project"))
        || name.iter().any(|t| COMPONENT_WORDS.contains(&t.as_str()))
    {
        return None;
    }
    let year = name.iter().find(|t| matches!(t.as_str(), "2007" | "2010" | "2013" | "2016" | "2019" | "2021"))?;
    let family = if has(name, &["visio"]) {
        "Visio"
    } else if has(name, &["project"]) {
        "Project"
    } else {
        "Office"
    };
    Some(format!("Microsoft {family} {year}"))
}

/// One end-of-life program found.
struct Hit<'a> {
    rule: &'static Rule,
    line: String,
    app: &'a InstalledApp,
    /// When its support ended.
    ended: &'static str,
    /// Fixes continue only for those paying, until this day.
    paid_until: Option<&'static str>,
}

/// The date for `line` from a per-version list such as `"2010: 2020-10-13;
/// 2016/2019: 2025-10-14"`: Office 2016 gets its own date, not the whole
/// table (launch audit S10). Anything else is returned as it is.
fn ended_for(ended: &'static str, line: &str) -> &'static str {
    let words: Vec<&str> = line.split_whitespace().collect();
    ended
        .split("; ")
        .filter_map(|part| part.split_once(": "))
        .find(|(versions, _)| versions.split('/').any(|v| words.contains(&v)))
        .map_or(ended, |(_, date)| date)
}

/// End-of-life matches on `today` (`YYYY-MM-DD`), one per product line.
fn assess<'a>(apps: &'a [InstalledApp], today: &str) -> Vec<Hit<'a>> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for app in apps.iter().filter(|a| !a.system_component) {
        let name = tokens(&app.name);
        for rule in RULES {
            let Some(found) = (rule.detect)(app, &name) else { continue };
            let (ended, paid_until) = if rule.ended == BY_LINE {
                // An unknown line is newer than the table: not reported.
                let Some(entry) = line(&found) else { continue };
                if entry.end >= today {
                    continue;
                }
                (entry.end, entry.paid_until.filter(|until| *until >= today))
            } else {
                (ended_for(rule.ended, &found), None)
            };
            if seen.insert(found.clone()) {
                out.push(Hit { rule, line: found, app, ended, paid_until });
            }
        }
    }
    out
}

pub struct EndOfLife {
    meta: CheckMeta,
}

impl EndOfLife {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "sw.eol",
                title: "End-of-life software",
                domain: Domain::Software,
                targets: khandaq_core::Targets::WINDOWS.with(khandaq_core::Targets::MACOS),
                severity: Severity::High,
                description: "Flags installed programs whose vendor no longer ships security fixes.",
                requires_admin: false,
                interval: Duration::from_secs(6 * 60 * 60),
            },
        }
    }
}

impl Check for EndOfLife {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if !cfg!(any(windows, target_os = "macos")) {
            return Ok(vec![self.meta.not_applicable("Windows and macOS only").key("sum.common.windows_macos_only", &[])]);
        }
        let apps = inventory();
        let today = khandaq_time::UtcTimestamp::now().strftime("%Y-%m-%d").to_string();
        let findings: Vec<Finding> = assess(&apps, &today)
            .into_iter()
            .map(|Hit { rule, line, app, ended, paid_until }| {
                let (status, severity) = if paid_until.is_some() { (Status::Warn, Severity::Low) } else { (rule.status, rule.severity) };
                let (summary, key) = match paid_until {
                    Some(_) => (
                        format!("{line} is out of standard support; it gets security fixes only under a paid extended-support agreement"),
                        "sum.sw.eol.paid",
                    ),
                    None => (format!("{line} is end-of-life and no longer gets security fixes"), "sum.sw.eol.found"),
                };
                let mut f = self.meta.finding(status, summary).key(key, &[("product", &line)]);
                f.severity = severity;
                if let Some(until) = paid_until {
                    f = f.evidence("paid_support_until", until);
                }
                f.evidence("program", app.label())
                    .evidence("product", rule.product)
                    .evidence("support_ended", ended)
                    .remediation(rule.remediation)
            })
            .collect();
        if findings.is_empty() {
            return Ok(vec![
                self.meta
                    .pass(format!("None of {} installed programs is a known end-of-life product", apps.len()))
                    .key("sum.sw.eol.none", &[("n", &apps.len().to_string())]),
            ]);
        }
        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(name: &str, version: &str, publisher: &str) -> InstalledApp {
        InstalledApp::new(name, Some(version), Some(publisher))
    }

    const TODAY: &str = "2026-11-08";
    const MS: &str = "Microsoft Corporation";

    fn detected_on(apps: &[InstalledApp], today: &str) -> Vec<String> {
        assess(apps, today).into_iter().map(|h| h.line).collect()
    }

    /// Launch audit S10: the evidence held the whole lifecycle table.
    #[test]
    fn support_ended_is_the_lines_own_date() {
        let apps = [app("Microsoft Office Professional Plus 2016", "16.0.4266.1001", MS), app("Microsoft Visio 2010", "14.0", MS)];
        let hits = assess(&apps, TODAY);
        let ended = |line: &str| hits.iter().find(|h| h.line == line).map(|h| h.ended);
        assert_eq!(ended("Microsoft Office 2016"), Some("2025-10-14"));
        assert_eq!(ended("Microsoft Visio 2010"), Some("2020-10-13"));
        assert_eq!(ended_for("3.10: 2026-10; 3.9: 2025-10", "Python 3.9"), "2025-10");
        assert_eq!(ended_for("2021-10-12", "Microsoft Silverlight"), "2021-10-12");
    }

    fn detected(apps: &[InstalledApp]) -> Vec<String> {
        detected_on(apps, TODAY)
    }

    #[test]
    fn dotnet_lines_follow_their_dates() {
        let apps = vec![
            app("Microsoft .NET Runtime - 6.0.36 (x64)", "6.0.36.34214", MS),
            app("Microsoft Windows Desktop Runtime - 7.0.20 (x64)", "7.0.20.33720", MS),
            app("Microsoft ASP.NET Core 5.0.17 Shared Framework (x64)", "5.0.17.0", MS),
            app("Microsoft .NET Core Runtime - 3.1.32 (x64)", "3.1.32.31915", MS),
            app("Microsoft .NET SDK 8.0.427 (x64)", "8.4.2726.52306", MS),
        ];
        assert_eq!(detected(&apps), [".NET 6", ".NET 7", ".NET 5", ".NET Core 3.1"]);
        // .NET 8 ends on 2026-11-10: supported that day, reported the next.
        assert!(!detected_on(&apps, "2026-11-10").contains(&".NET 8".to_string()));
        assert!(detected_on(&apps, "2026-11-11").contains(&".NET 8".to_string()));
    }

    #[test]
    fn dotnet_framework_and_tools_are_not_runtimes() {
        let apps = vec![
            app("Microsoft .NET Framework 4.5.2", "4.5.51209", MS),
            app("Microsoft .NET Host - 6.0.36 (x64)", "6.0.36", MS),
            app("Microsoft .NET Targeting Pack - 6.0.36", "6.0.36", MS),
        ];
        assert!(detected(&apps).is_empty(), "{:?}", detected(&apps));
    }

    #[test]
    fn old_visual_cpp_is_low_and_the_current_one_is_clean() {
        let apps = vec![
            app("Microsoft Visual C++ 2005 Redistributable", "8.0.61001", MS),
            app("Microsoft Visual C++ 2008 Redistributable - x64 9.0.30729.6161", "9.0.30729.6161", MS),
            app("Microsoft Visual C++ 2010  x86 Redistributable - 10.0.40219", "10.0.40219", MS),
            app("Microsoft Visual C++ 2012 Redistributable (x64) - 11.0.61030", "11.0.61030.0", MS),
            app("Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.40.33810", "14.40.33810.0", MS),
        ];
        let hits = assess(&apps, TODAY);
        assert_eq!(
            hits.iter().map(|h| h.line.as_str()).collect::<Vec<_>>(),
            ["Visual C++ 2005", "Visual C++ 2008", "Visual C++ 2010", "Visual C++ 2012"]
        );
        assert!(hits.iter().all(|h| h.rule.severity == Severity::Low && h.rule.status == Status::Warn));
    }

    #[test]
    fn java_is_per_vendor_and_paid_support_is_said_as_such() {
        let oracle = "Oracle Corporation";
        let apps = vec![
            app("Java 8 Update 431 (64-bit)", "8.0.4310.11", oracle),
            app("Java(TM) SE Development Kit 17.0.12 (64-bit)", "17.0.12.0", oracle),
            app("Java(TM) SE Development Kit 21.0.5 (64-bit)", "21.0.5.0", oracle),
            app("Java Auto Updater", "2.8.431.11", oracle),
            app("Eclipse Temurin JDK with Hotspot 8u432-b06 (x64)", "8.0.432.6", "Eclipse Adoptium"),
            app("Amazon Corretto JDK 24", "24.0.2.12", "Amazon"),
            app("Microsoft Build of OpenJDK with Hotspot 17.0.12+7 (x64)", "17.0.12.7", MS),
        ];
        let hits = assess(&apps, TODAY);
        assert_eq!(hits.iter().map(|h| h.line.as_str()).collect::<Vec<_>>(), ["Oracle Java 8", "Oracle Java 17", "Java 24"]);
        assert_eq!(hits[0].paid_until, Some("2030-12-31"));
        assert_eq!(hits[2].paid_until, None, "a non-LTS line simply ended");
        assert_eq!(assess(&apps[..1], "2031-01-01")[0].paid_until, None, "extended support over");
    }

    #[test]
    fn node_php_and_sql_server() {
        let apps = vec![
            app("Node.js", "20.18.1", "Node.js Foundation"),
            app("Node.js", "25.1.0", "Node.js Foundation"),
            app("Node.js", "22.11.0", "Node.js Foundation"),
            app("Node.js Tools for Visual Studio", "1.0", MS),
            app("PHP 7.4.33", "7.4.33", "The PHP Group"),
            app("PHP 8.3.4", "8.3.4", "The PHP Group"),
            app("PHP Manager 2 for IIS", "2.0", "x"),
            app("Microsoft SQL Server 2012 (64-bit)", "11.3.6020.0", MS),
            app("Microsoft SQL Server 2008 R2 (64-bit)", "10.53.6000.34", MS),
            app("Microsoft SQL Server 2016 (64-bit)", "13.3.6300.2", MS),
            app("Microsoft SQL Server 2019 (64-bit)", "15.0.2000.5", MS),
            app("Microsoft SQL Server 2012 Native Client", "11.3.6020.0", MS),
            app("Microsoft SQL Server Management Studio - 19.0", "19.0", MS),
        ];
        let hits = assess(&apps, TODAY);
        assert_eq!(
            hits.iter().map(|h| h.line.as_str()).collect::<Vec<_>>(),
            ["Node.js 20", "Node.js 25", "PHP 7.4", "SQL Server 2012", "SQL Server 2008 R2", "SQL Server 2016"]
        );
        assert_eq!(hits[5].paid_until, Some("2029-07-17"));
        assert_eq!(hits[3].paid_until, None);
    }

    #[test]
    fn line_table_is_well_formed() {
        let mut names = BTreeSet::new();
        for entry in LINES {
            assert!(names.insert(entry.name), "{} twice", entry.name);
            for date in std::iter::once(entry.end).chain(entry.paid_until) {
                assert!(khandaq_time::Date::strptime("%Y-%m-%d", date).is_ok(), "{date}");
            }
            assert!(entry.paid_until.is_none_or(|p| p > entry.end), "{}", entry.name);
        }
    }

    #[test]
    fn flags_end_of_life_products() {
        let apps = vec![
            app("Adobe Flash Player 32 NPAPI", "32.0.0.465", "Adobe"),
            app("Java 7 Update 80", "7.0.800", "Oracle"),
            app("Java(TM) 6 Update 45", "6.0.450", "Oracle"),
            app("Python 2.7.18 (64-bit)", "2.7.18150", "Python Software Foundation"),
            app("Python 3.9.13 (64-bit)", "3.9.13150.0", "Python Software Foundation"),
            app("Python 3.9.13 Core Interpreter (64-bit)", "3.9.13150.0", "Python Software Foundation"),
            app("Microsoft Office Professional Plus 2013", "15.0.4569.1506", "Microsoft Corporation"),
            app("Microsoft Visio Standard 2016", "16.0.4266.1001", "Microsoft Corporation"),
            app("Microsoft Silverlight", "5.1.50918.0", "Microsoft Corporation"),
            app("QuickTime 7", "7.79.80.95", "Apple Inc."),
        ];
        assert_eq!(
            detected(&apps),
            [
                "Adobe Flash Player",
                "Java 7",
                "Java 6",
                "Python 2.7",
                "Python 3.9",
                "Microsoft Office 2013",
                "Microsoft Visio 2016",
                "Microsoft Silverlight",
                "QuickTime for Windows",
            ]
        );
    }

    #[test]
    fn ignores_supported_and_lookalike_programs() {
        let apps = vec![
            app("Python 3.12.7 (64-bit)", "3.12.7150.0", "Python Software Foundation"),
            app("Python Launcher", "3.12.7150.0", "Python Software Foundation"),
            app("Microsoft 365 Apps for enterprise - en-us", "16.0.18129.20158", "Microsoft Corporation"),
            app("Microsoft Office LTSC Professional Plus 2024 - en-us", "16.0.17932.20162", "Microsoft Corporation"),
            app("Microsoft Access database engine 2010 (English)", "14.0.7015.1000", "Microsoft Corporation"),
            app("Eclipse Temurin JRE with Hotspot 7", "7.0.1", "Eclipse Adoptium"),
        ];
        assert!(detected(&apps).is_empty(), "{:?}", detected(&apps));
    }

    #[test]
    fn hidden_components_are_skipped() {
        let mut hidden = app("Microsoft Office Professional Plus 2010", "14.0", "Microsoft Corporation");
        hidden.system_component = true;
        assert!(detected(&[hidden]).is_empty());
    }
}
