//! `os.lifecycle.support`: is this Windows release still receiving security
//! updates? Decided from the build, the edition (client / server) and the
//! `EditionID` servicing channel against the dated table below.

use khandaq_core::{Check, CheckMeta, Finding, PlatformInfo, Severity};
use khandaq_time::Date;

use crate::util::{Spec, probe, with_severity};

/// Warn this many days before end of support.
pub const WARN_DAYS: i64 = 180;

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.lifecycle.support",
            title: "Windows support lifecycle",
            severity: Severity::High,
            description: "A Windows release past its end of servicing no longer receives security updates.",
            requires_admin: false,
            interval_mins: 24 * 60,
        }
        .build(probe!(live::support)),
    ]
}

// ---------------------------------------------------------------------------
// End-of-support table. Last verified 2026-10-31 against the Microsoft
// Lifecycle pages and the Windows release-health pages cited per row.
// Dates are the last Patch Tuesday of support (the release-health
// convention; Lifecycle pages show the following morning in UTC).
// Not re-verified on 2026-10-31 (page missing or truncated), already past
// end of support either way: Windows 11 21H2/22H2, the 2015/2016 LTSB rows,
// Server semi-annual releases and Server 23H2.
// Update this table when Microsoft publishes a new release.
// ---------------------------------------------------------------------------

#[allow(non_snake_case)]
fn D(y: i32, m: u32, d: u32) -> Date {
    khandaq_time::date(y, m, d).expect("valid table date")
}

/// (year, month, day).
type Ymd = (i32, u32, u32);
/// (build, product, last day of support, reference URL).
type Row = (u32, &'static str, Ymd, &'static str);

const WIN11_INFO: &str = "https://learn.microsoft.com/windows/release-health/windows11-release-information";
const SERVER_INFO: &str = "https://learn.microsoft.com/windows/release-health/windows-server-release-info";
const WIN10_HOME_PRO: &str = "https://learn.microsoft.com/lifecycle/products/windows-10-home-and-pro";
const WIN10_ENTERPRISE: &str = "https://learn.microsoft.com/lifecycle/products/windows-10-enterprise-and-education";
const WIN10_ESU: &str = "https://learn.microsoft.com/windows/whats-new/enable-extended-security-updates";

/// Windows 11 general-availability releases:
/// (build, version, Home/Pro end, Enterprise/Education end).
const WIN11: &[(u32, &str, Ymd, Ymd)] = &[
    (22000, "21H2", (2023, 10, 10), (2024, 10, 8)),
    (22621, "22H2", (2024, 10, 8), (2025, 10, 14)),
    (22631, "23H2", (2025, 11, 11), (2026, 11, 10)),
    (26100, "24H2", (2026, 10, 13), (2027, 10, 12)),
    (26200, "25H2", (2027, 10, 12), (2028, 10, 10)),
    (26300, "26H2", (2028, 10, 10), (2029, 10, 9)),
    (28000, "26H1", (2028, 3, 14), (2029, 3, 13)),
];

/// Long-Term Servicing Channel client releases: (build, product, end, reference).
const LTSC: &[Row] = &[
    (10240, "Windows 10 Enterprise 2015 LTSB", (2025, 10, 14), "https://learn.microsoft.com/lifecycle/products/windows-10-2015-ltsb"),
    (14393, "Windows 10 Enterprise 2016 LTSB", (2026, 10, 13), "https://learn.microsoft.com/lifecycle/products/windows-10-2016-ltsb"),
    (
        17763,
        "Windows 10 Enterprise LTSC 2019",
        (2029, 1, 9),
        "https://learn.microsoft.com/lifecycle/products/windows-10-enterprise-ltsc-2019",
    ),
    (
        19044,
        "Windows 10 Enterprise LTSC 2021",
        (2027, 1, 12),
        "https://learn.microsoft.com/lifecycle/products/windows-10-enterprise-ltsc-2021",
    ),
    (
        26100,
        "Windows 11 Enterprise LTSC 2024",
        (2029, 10, 9),
        "https://learn.microsoft.com/lifecycle/products/windows-11-enterprise-ltsc-2024",
    ),
];

/// IoT Enterprise LTSC releases that are supported longer than plain Enterprise LTSC.
const IOT_LTSC: &[Row] = &[
    (
        19044,
        "Windows 10 IoT Enterprise LTSC 2021",
        (2032, 1, 13),
        "https://learn.microsoft.com/lifecycle/products/windows-10-iot-enterprise-ltsc-2021",
    ),
    (26100, "Windows 11 IoT Enterprise LTSC 2024", (2034, 10, 10), WIN11_INFO),
];

/// Windows Server: (build, product, extended end, reference).
const SERVER: &[Row] = &[
    (14393, "Windows Server 2016", (2027, 1, 12), "https://learn.microsoft.com/lifecycle/products/windows-server-2016"),
    (16299, "Windows Server, version 1709", (2019, 4, 9), SERVER_INFO),
    (17134, "Windows Server, version 1803", (2019, 11, 12), SERVER_INFO),
    (17763, "Windows Server 2019", (2029, 1, 9), "https://learn.microsoft.com/lifecycle/products/windows-server-2019"),
    (18362, "Windows Server, version 1903", (2020, 12, 8), SERVER_INFO),
    (18363, "Windows Server, version 1909", (2021, 5, 11), SERVER_INFO),
    (19041, "Windows Server, version 2004", (2021, 12, 14), SERVER_INFO),
    (19042, "Windows Server, version 20H2", (2022, 8, 9), SERVER_INFO),
    (20348, "Windows Server 2022", (2031, 10, 14), "https://learn.microsoft.com/lifecycle/products/windows-server-2022"),
    (25398, "Windows Server, version 23H2", (2025, 10, 24), SERVER_INFO),
    (26100, "Windows Server 2025", (2034, 11, 14), "https://learn.microsoft.com/lifecycle/products/windows-server-2025"),
];

/// Windows 10 22H2 (build 19045) and every earlier semi-annual release.
const WIN10_END: Ymd = (2025, 10, 14);
/// Windows 10 ESU licence years and the last day each covers.
const WIN10_ESU_YEARS: [(u8, Ymd); 3] = [(1, (2026, 10, 13)), (2, (2027, 10, 12)), (3, (2028, 10, 10))];
/// Activation IDs of the Windows 10 ESU MAK licences, year 1 to 3.
pub const WIN10_ESU_ACTIVATION_IDS: [&str; 3] =
    ["f520e45e-7413-4a34-a497-d2765967d094", "1043add5-23b1-4afb-9a0f-64343c8f3f8d", "83d49986-add3-41d7-ba33-87c7bfb5c0fb"];
/// Server 2012 / 2012 R2 (builds 9200 / 9600); older servers ended earlier.
const SERVER_2012_END: Ymd = (2023, 10, 10);
const SERVER_2012_REF: &str = "https://learn.microsoft.com/lifecycle/products/windows-server-2012-r2";
/// Windows 8.1 and older clients.
const WIN81_END: Ymd = (2023, 1, 10);

// ---------------------------------------------------------------------------

/// Servicing channel, from the `EditionID` registry value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    /// Home, Pro, Pro Education, Pro for Workstations: 24 months per Windows 11 release.
    Consumer,
    /// Enterprise, Education, IoT Enterprise: 36 months per Windows 11 release.
    Enterprise,
    /// Enterprise LTSC / LTSB (`EnterpriseS*`).
    Ltsc,
    /// IoT Enterprise LTSC (`IoTEnterpriseS*`).
    IotLtsc,
}

pub fn channel(edition_id: &str) -> Channel {
    let id = edition_id.to_ascii_lowercase();
    if id.starts_with("iotenterprises") {
        Channel::IotLtsc
    } else if id.starts_with("enterprises") {
        Channel::Ltsc
    } else if id.starts_with("enterprise") || id.starts_with("education") || id.starts_with("iotenterprise") || id == "serverrdsh" {
        Channel::Enterprise
    } else {
        Channel::Consumer
    }
}

/// When a release stops getting security updates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Support {
    pub product: String,
    pub end: Date,
    pub reference: &'static str,
    /// Windows 10 22H2 can be extended by an ESU licence.
    pub esu_eligible: bool,
}

fn support(product: impl Into<String>, end: Ymd, reference: &'static str) -> Support {
    Support { product: product.into(), end: D(end.0, end.1, end.2), reference, esu_eligible: false }
}

/// Looks the running release up in the table; `None` for builds it does not
/// know (Insider builds, releases newer than the table).
pub fn lookup(platform: &PlatformInfo, edition_id: &str) -> Option<Support> {
    let build = platform.build?;
    let find =
        |table: &[Row]| table.iter().find(|(b, ..)| *b == build).map(|&(_, product, end, reference)| support(product, end, reference));
    if platform.edition.is_server() {
        return match build {
            ..9200 => Some(support("Windows Server 2008 R2 or older", (2020, 1, 14), SERVER_2012_REF)),
            9200 => {
                Some(support("Windows Server 2012", SERVER_2012_END, "https://learn.microsoft.com/lifecycle/products/windows-server-2012"))
            }
            9600 => Some(support("Windows Server 2012 R2", SERVER_2012_END, SERVER_2012_REF)),
            _ => find(SERVER),
        };
    }
    let channel = channel(edition_id);
    if channel == Channel::IotLtsc
        && let Some(s) = find(IOT_LTSC)
    {
        return Some(s);
    }
    if matches!(channel, Channel::Ltsc | Channel::IotLtsc)
        && let Some(s) = find(LTSC)
    {
        return Some(s);
    }
    match build {
        ..10240 => Some(support("Windows 8.1 or older", WIN81_END, "https://learn.microsoft.com/lifecycle/products/windows-81")),
        10240..=19045 => {
            let reference = if channel == Channel::Consumer { WIN10_HOME_PRO } else { WIN10_ENTERPRISE };
            Some(Support { esu_eligible: true, ..support("Windows 10", WIN10_END, reference) })
        }
        _ => WIN11.iter().find(|(b, ..)| *b == build).map(|&(_, version, consumer, enterprise)| {
            let (end, label) = if channel == Channel::Consumer { (consumer, "Home/Pro") } else { (enterprise, "Enterprise/Education") };
            support(format!("Windows 11 {version} ({label})"), end, WIN11_INFO)
        }),
    }
}

/// Windows 10 Extended Security Updates licence state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Esu {
    /// The highest licensed ESU year (1 to 3).
    Licensed(u8),
    /// The licensing query worked and found no ESU licence.
    NotFound,
    /// The licensing query failed.
    Unknown,
}

fn esu_end(year: u8) -> Option<Date> {
    WIN10_ESU_YEARS.iter().find(|(y, _)| *y == year).map(|&(_, (y, m, d))| D(y, m, d))
}

pub fn evaluate(meta: &CheckMeta, platform: &PlatformInfo, edition_id: &str, esu: Esu, today: Date) -> Finding {
    let Some(s) = lookup(platform, edition_id) else {
        return meta
            .not_applicable(format!(
                "Build {} is not in the support table (Insider or newer release)",
                platform.build.map_or("?".into(), |b| b.to_string())
            ))
            .key("sum.os.lifecycle.support.unknown_build", &[("build", &platform.build.map_or("?".into(), |b| b.to_string()))])
            .evidence("edition_id", edition_id)
            .evidence("edition", format!("{:?}", platform.edition));
    };

    // `esu_id` picks the summary key variant that carries the same note.
    let (end, esu_note, esu_id) = match (s.esu_eligible, esu) {
        (true, Esu::Licensed(year)) => (esu_end(year).unwrap_or(s.end).max(s.end), format!("ESU Year {year} licence active"), ".esu"),
        (true, Esu::NotFound) => (s.end, "no ESU licence found; consumer ESU enrolment cannot be verified".to_string(), ".no_esu"),
        (true, Esu::Unknown) => (s.end, "ESU status could not be verified".to_string(), ".esu_unknown"),
        (false, _) => (s.end, String::new(), ""),
    };
    let esu_year = match esu {
        Esu::Licensed(year) => year.to_string(),
        _ => String::new(),
    };
    let days_left = i64::from((end - today).get_days());
    let suffix = if esu_note.is_empty() { String::new() } else { format!(" ({esu_note})") };
    let (end_s, days_s) = (end.to_string(), days_left.to_string());
    let args = [("product", s.product.as_str()), ("end", &end_s), ("days", &days_s), ("year", &esu_year)];

    let finding = if days_left < 0 {
        meta.fail(format!("{} reached end of support on {end} and no longer receives security updates{suffix}", s.product))
            .key(format!("sum.os.lifecycle.support.ended{esu_id}"), &args)
            .remediation(if platform.edition.is_server() {
                "Upgrade or migrate to a supported Windows Server release."
            } else {
                "Upgrade to a supported Windows release (Settings > Windows Update), or enrol in Extended Security Updates where offered."
            })
    } else if days_left <= WARN_DAYS {
        with_severity(
            meta.warn(format!("{} reaches end of support on {end}, in {days_left} days{suffix}", s.product))
                .key(format!("sum.os.lifecycle.support.ending{esu_id}"), &args),
            Severity::Medium,
        )
        .remediation("Plan the upgrade to a newer release before support ends.")
    } else {
        meta.pass(format!("{} is supported until {end}{suffix}", s.product)).key(format!("sum.os.lifecycle.support.ok{esu_id}"), &args)
    };
    let finding = finding
        .evidence("product", &s.product)
        .evidence("build", platform.build.map_or("?".into(), |b| b.to_string()))
        .evidence("edition_id", edition_id)
        .evidence("end_of_support", end)
        .evidence("days_left", days_left)
        .evidence("table_verified", "2026-10-31")
        .reference(s.reference);
    if s.esu_eligible { finding.evidence("esu", esu_note).reference(WIN10_ESU) } else { finding }
}

#[cfg(windows)]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use serde::Deserialize;

    use super::*;
    use crate::util::win;

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct License {
        #[serde(rename = "ID")]
        id: String,
        license_status: Option<u32>,
    }

    /// Licensed (`LicenseStatus` 1) Windows 10 ESU activation IDs.
    fn esu() -> Esu {
        let filter: Vec<String> = WIN10_ESU_ACTIVATION_IDS.iter().map(|id| format!("ID='{id}'")).collect();
        let wql = format!("SELECT ID, LicenseStatus FROM SoftwareLicensingProduct WHERE {}", filter.join(" OR "));
        let Ok(rows) = win::query::<License>(win::CIMV2, &wql) else {
            return Esu::Unknown;
        };
        rows.iter()
            .filter(|r| r.license_status == Some(1))
            .filter_map(|r| WIN10_ESU_ACTIVATION_IDS.iter().position(|id| id.eq_ignore_ascii_case(&r.id)))
            .map(|i| i as u8 + 1)
            .max()
            .map_or(Esu::NotFound, Esu::Licensed)
    }

    pub fn support(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let edition_id = win::string(&win::hklm(), r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "EditionID").unwrap_or_default();
        let needs_esu = lookup(&ctx.platform, &edition_id).is_some_and(|s| s.esu_eligible);
        let esu = if needs_esu { esu() } else { Esu::NotFound };
        let today = khandaq_time::Zoned::now().date();
        Ok(vec![evaluate(meta, &ctx.platform, &edition_id, esu, today)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::platform;
    use khandaq_core::{Edition, Status};

    fn meta() -> CheckMeta {
        checks()[0].meta().clone()
    }

    fn today() -> Date {
        D(2026, 10, 31)
    }

    fn eval(edition: Edition, build: u32, edition_id: &str, esu: Esu) -> Finding {
        evaluate(&meta(), &platform(edition, build), edition_id, esu, today())
    }

    #[test]
    fn table_dates_are_valid_and_builds_unique() {
        for table in [LTSC, IOT_LTSC, SERVER] {
            let mut builds: Vec<u32> = table.iter().map(|r| r.0).collect();
            builds.dedup();
            assert_eq!(builds.len(), table.len());
            for &(_, _, (y, m, d), _) in table {
                assert!(khandaq_time::date(y, m, d).is_some());
            }
        }
        for &(_, _, (a, b, c), (x, y, z)) in WIN11 {
            assert!(D(a, b, c) < D(x, y, z), "Enterprise outlives Home/Pro");
        }
    }

    #[test]
    fn channels() {
        assert_eq!(channel("Professional"), Channel::Consumer);
        assert_eq!(channel("Core"), Channel::Consumer);
        assert_eq!(channel("Enterprise"), Channel::Enterprise);
        assert_eq!(channel("EducationN"), Channel::Enterprise);
        assert_eq!(channel("EnterpriseS"), Channel::Ltsc);
        assert_eq!(channel("IoTEnterpriseS"), Channel::IotLtsc);
        assert_eq!(channel("IoTEnterprise"), Channel::Enterprise);
    }

    #[test]
    fn windows_10_needs_esu() {
        let none = eval(Edition::Workstation, 19045, "Professional", Esu::NotFound);
        assert_eq!((none.status, none.severity), (Status::Fail, Severity::High));
        assert!(none.summary.contains("no ESU licence found"));

        let unknown = eval(Edition::Workstation, 19045, "Enterprise", Esu::Unknown);
        assert_eq!(unknown.status, Status::Fail);
        assert!(unknown.summary.contains("ESU status could not be verified"));

        // Year 1 ended 2026-10-13; Year 2 covers until 2027-10-12.
        assert_eq!(eval(Edition::Workstation, 19045, "Enterprise", Esu::Licensed(1)).status, Status::Fail);
        let y2 = eval(Edition::Workstation, 19045, "Enterprise", Esu::Licensed(2));
        assert_eq!(y2.status, Status::Pass);
        assert!(y2.summary.contains("ESU Year 2"));
        assert_eq!(y2.evidence["end_of_support"], "2027-10-12");
    }

    #[test]
    fn windows_11_by_channel() {
        // 24H2 Home/Pro ended 2026-10-13; Enterprise runs to 2027-10-12.
        assert_eq!(eval(Edition::Workstation, 26100, "Professional", Esu::NotFound).status, Status::Fail);
        assert_eq!(eval(Edition::Workstation, 26100, "Enterprise", Esu::NotFound).status, Status::Pass);
        // 23H2 Enterprise ends 2026-11-10: within 180 days.
        let soon = eval(Edition::Workstation, 22631, "Enterprise", Esu::NotFound);
        assert_eq!((soon.status, soon.severity), (Status::Warn, Severity::Medium));
        assert_eq!(soon.evidence["days_left"], "10");
        assert_eq!(eval(Edition::Workstation, 26300, "Enterprise", Esu::NotFound).status, Status::Pass);
        assert_eq!(eval(Edition::Workstation, 22000, "Enterprise", Esu::NotFound).status, Status::Fail);
        // LTSC 2024 shares build 26100 but is supported to 2029.
        let ltsc = eval(Edition::Workstation, 26100, "EnterpriseS", Esu::NotFound);
        assert_eq!(ltsc.status, Status::Pass);
        assert!(ltsc.summary.contains("LTSC 2024"));
        // LTSB 2016 ended 2026-10-13; LTSC 2021 ends 2027-01-12 (Warn).
        assert_eq!(eval(Edition::Workstation, 14393, "EnterpriseS", Esu::NotFound).status, Status::Fail);
        assert_eq!(eval(Edition::Workstation, 19044, "EnterpriseS", Esu::NotFound).status, Status::Warn);
        assert_eq!(eval(Edition::Workstation, 19044, "IoTEnterpriseS", Esu::NotFound).status, Status::Pass);
        assert_eq!(eval(Edition::Workstation, 9600, "Professional", Esu::NotFound).status, Status::Fail);
    }

    #[test]
    fn servers_and_domain_controllers() {
        for edition in [Edition::Server, Edition::DomainController] {
            let at = |build| eval(edition, build, "ServerStandard", Esu::NotFound);
            let s2012 = at(9600);
            assert_eq!((s2012.status, s2012.severity), (Status::Fail, Severity::High));
            assert!(s2012.summary.contains("2012 R2"));
            assert_eq!(at(9200).status, Status::Fail);
            // Server 2016 extended support ends 2027-01-12: 73 days away.
            let s2016 = at(14393);
            assert_eq!((s2016.status, s2016.severity), (Status::Warn, Severity::Medium));
            assert!(s2016.summary.contains("Windows Server 2016"));
            assert_eq!(at(17763).status, Status::Pass);
            assert_eq!(at(20348).status, Status::Pass);
            let s2025 = at(26100);
            assert_eq!(s2025.status, Status::Pass);
            assert!(s2025.summary.contains("Server 2025"), "{}", s2025.summary);
            assert!(s2025.references[0].contains("windows-server-2025"));
            assert_eq!(at(25398).status, Status::Fail);
            assert_eq!(at(19042).status, Status::Fail);
            // ESU never applies to servers in this table.
            assert!(!at(14393).evidence.contains_key("esu"));
        }
        // Same build, different edition: 14393 is LTSB 2016 on a client but Server 2016 on a server.
        assert!(eval(Edition::Workstation, 14393, "Professional", Esu::NotFound).summary.contains("Windows 10"));
    }

    #[test]
    fn unknown_builds_are_not_guessed() {
        assert_eq!(eval(Edition::Workstation, 27000, "Professional", Esu::NotFound).status, Status::NotApplicable);
        assert_eq!(eval(Edition::Server, 29000, "ServerDatacenter", Esu::NotFound).status, Status::NotApplicable);
        let mut p = platform(Edition::Workstation, 1);
        p.build = None;
        assert_eq!(evaluate(&meta(), &p, "", Esu::NotFound, today()).status, Status::NotApplicable);
    }
}
