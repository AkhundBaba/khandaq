//! Microsoft Defender and third-party antivirus (ANTIVIRUS / DEFENDER section
//! of the audit script).

use khandaq_core::finding::Watched;
use khandaq_core::{Check, CheckMeta, Edition, Finding, Severity, Status};

use crate::util::{Spec, join_or_none, probe, with_severity};

/// Signature age the audit script flags; beyond `SIGNATURE_FAIL_DAYS` it is a failure.
pub const SIGNATURE_WARN_DAYS: u32 = 3;
pub const SIGNATURE_FAIL_DAYS: u32 = 7;
/// The audit script flags no full scan in this many days.
pub const FULL_SCAN_DAYS: u32 = 30;
pub const QUICK_SCAN_DAYS: u32 = 7;

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.defender.antivirus",
            title: "Antivirus active",
            severity: Severity::Critical,
            description: "Microsoft Defender or a registered third-party antivirus must be actively protecting the machine. Windows Server has no Security Center, so there only Defender itself can be read.",
            requires_admin: false,
            interval_mins: 15,
        }
        .build(probe!(live::antivirus)),
        Spec {
            id: "os.defender.realtime",
            title: "Defender real-time protection",
            severity: Severity::High,
            description: "Real-time protection scans files as they are opened and downloaded.",
            requires_admin: false,
            interval_mins: 15,
        }
        .build(probe!(live::realtime)),
        Spec {
            id: "os.defender.tamper",
            title: "Defender tamper protection",
            severity: Severity::Medium,
            description: "Tamper protection stops malware from switching Defender off.",
            requires_admin: false,
            interval_mins: 60,
        }
        .build(probe!(live::tamper)),
        Spec {
            id: "os.defender.signatures",
            title: "Defender signature age",
            severity: Severity::High,
            description: "Antivirus definitions older than 3 days miss recent malware.",
            requires_admin: false,
            interval_mins: 60,
        }
        .build(probe!(live::signatures)),
        Spec {
            id: "os.defender.scan",
            title: "Defender recent scan",
            severity: Severity::Low,
            description: "A full scan should have completed within 30 days.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::scan)),
        Spec {
            id: "os.defender.pua",
            title: "Defender PUA protection",
            severity: Severity::Low,
            description: "Potentially unwanted application blocking stops adware and bundled installers.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::pua)),
        Spec {
            id: "os.defender.exclusions",
            title: "Defender exclusions",
            severity: Severity::Medium,
            description: "Malware often adds Defender exclusions; each one should be known to the user.",
            requires_admin: true,
            interval_mins: 60,
        }
        .build(probe!(live::exclusions)),
        Spec {
            id: "os.defender.threats",
            title: "Active threats",
            severity: Severity::Critical,
            description: "Threats Defender still lists as active have not been cleaned up.",
            requires_admin: false,
            interval_mins: 15,
        }
        .build(probe!(live::threats)),
        Spec {
            id: "os.defender.cfa",
            title: "Controlled folder access (ransomware protection)",
            severity: Severity::Low,
            description: "Controlled folder access stops unknown programs from changing files in Documents, Pictures and other protected folders.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::cfa)),
        Spec {
            id: "os.defender.network_protection",
            title: "Network protection",
            severity: Severity::Medium,
            description: "Network protection blocks connections to phishing, scam and malware sites from every program, not only the browser.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::network_protection)),
    ]
}

/// `MSFT_MpPreference.EnableControlledFolderAccess`: 0 off, 1 block,
/// 2 audit, 3 block disk changes only, 4 audit disk changes only.
pub fn evaluate_cfa(meta: &CheckMeta, value: Option<u32>) -> Finding {
    let f = match value {
        Some(1) => meta.pass("Controlled folder access protects your folders from ransomware").key("sum.os.defender.cfa.on", &[]),
        Some(2) | Some(4) => meta
            .warn("Controlled folder access only audits; it does not block")
            .key("sum.os.defender.cfa.audit", &[])
            .evidence("variant", "audit"),
        Some(3) => meta
            .warn("Controlled folder access blocks disk changes only, not changes to your files")
            .key("sum.os.defender.cfa.disk_only", &[]),
        _ => meta.warn("Controlled folder access (ransomware protection) is off").key("sum.os.defender.cfa.off", &[]),
    };
    f.evidence("enable_controlled_folder_access", value.map_or("unset".into(), |v| v.to_string()))
}

/// `MSFT_MpPreference.EnableNetworkProtection`: 0 off, 1 block, 2 audit.
pub fn evaluate_network_protection(meta: &CheckMeta, value: Option<u32>) -> Finding {
    let f = match value {
        Some(1) => {
            meta.pass("Network protection blocks dangerous sites for every program").key("sum.os.defender.network_protection.on", &[])
        }
        Some(2) => with_severity(
            meta.warn("Network protection only audits dangerous sites; it does not block")
                .key("sum.os.defender.network_protection.audit", &[]),
            Severity::Low,
        )
        .evidence("variant", "audit"),
        _ => meta
            .warn("Network protection is off, so only the browser checks the sites programs connect to")
            .key("sum.os.defender.network_protection.off", &[]),
    };
    f.evidence("enable_network_protection", value.map_or("unset".into(), |v| v.to_string()))
}

/// Values reported by `MSFT_MpComputerStatus`.
#[derive(Debug, Clone, Default)]
pub struct DefenderStatus {
    pub am_service_enabled: bool,
    pub antivirus_enabled: bool,
    pub realtime_enabled: bool,
    pub tamper_protected: bool,
    pub signature_age_days: u32,
    /// "Normal", "Passive Mode", "SxS Passive Mode", "EDR Block Mode", "Not running".
    pub running_mode: String,
    /// Days since the last scan; `u32::MAX` means never.
    pub full_scan_age_days: u32,
    pub quick_scan_age_days: u32,
}

impl DefenderStatus {
    /// Defender is the primary, active engine (not passive behind another AV).
    pub fn is_primary(&self) -> bool {
        self.am_service_enabled && self.antivirus_enabled && self.running_mode.eq_ignore_ascii_case("Normal")
    }
}

/// An `AntiVirusProduct` from `root\SecurityCenter2` (workstations only;
/// the namespace does not exist on Windows Server).
#[derive(Debug, Clone)]
pub struct AvProduct {
    pub name: String,
    pub product_state: u32,
}

impl AvProduct {
    /// `productState` is undocumented; byte 1 (0x00FF00) holds the scanner
    /// state, where bit 0x10 means "on". E.g. 0x061100 on, 0x060100 off.
    pub fn enabled(&self) -> bool {
        self.product_state & 0x1000 != 0
    }

    /// Byte 0 is 0x00 when definitions are up to date, 0x10 when out of date.
    pub fn up_to_date(&self) -> bool {
        self.product_state & 0x10 == 0
    }

    pub fn is_defender(&self) -> bool {
        let n = self.name.to_ascii_lowercase();
        n.contains("windows defender") || n.contains("microsoft defender")
    }
}

/// Is any antivirus actively protecting the machine? Defender in passive mode
/// is fine when a registered third-party product is on.
///
/// `products` is `None` when Security Center is unavailable, which is always
/// the case on Windows Server. Then only Defender can be read, and a missing
/// or passive Defender becomes a warning that a third-party product could
/// not be verified, never an error.
pub fn evaluate_antivirus(meta: &CheckMeta, defender: Option<&DefenderStatus>, products: Option<&[AvProduct]>) -> Finding {
    if let Some(d) = defender.filter(|d| d.is_primary()) {
        return meta
            .pass("Microsoft Defender is the active antivirus")
            .key("sum.os.defender.antivirus.defender", &[])
            .evidence("defender_mode", &d.running_mode);
    }
    match products {
        Some(products) => evaluate_with_security_center(meta, defender, products),
        None => evaluate_without_security_center(meta, defender),
    }
}

/// [`evaluate_antivirus`] on a client edition, where Security Center should
/// answer. A failed Security Center query is unknown, not "no antivirus":
/// unless Defender itself is protecting, the result is an `Error`.
pub fn evaluate_antivirus_client(meta: &CheckMeta, defender: Option<&DefenderStatus>, products: Result<Vec<AvProduct>, String>) -> Finding {
    match products {
        Ok(products) if defender.is_none() && products.is_empty() => {
            meta.error("Could not read Defender or Security Center antivirus status").key("sum.os.defender.antivirus.unreadable", &[])
        }
        Ok(products) => evaluate_antivirus(meta, defender, Some(&products)),
        Err(_) if defender.is_some_and(DefenderStatus::is_primary) => evaluate_antivirus(meta, defender, Some(&[])),
        Err(e) => meta
            .error(format!("Could not read the antivirus products registered with Security Center: {e}"))
            .key("sum.os.defender.antivirus.security_center_error", &[("error", &e)])
            .evidence("reason", "security_center_unreadable")
            .evidence("defender_mode", defender.map_or("unavailable".to_string(), |d| d.running_mode.clone())),
    }
}

fn evaluate_without_security_center(meta: &CheckMeta, defender: Option<&DefenderStatus>) -> Finding {
    const VERIFY: &str = "Confirm in your antivirus product's console that it is installed, running and up to date. \
         If there is none, install the Microsoft Defender Antivirus feature (Install-WindowsFeature Windows-Defender) and turn it on.";
    let finding = match defender {
        Some(d) if d.running_mode.to_ascii_lowercase().contains("passive") || d.running_mode.eq_ignore_ascii_case("EDR Block Mode") => {
            with_severity(
                meta.warn("Microsoft Defender is in passive mode; the third-party antivirus it defers to could not be verified (no Security Center on this edition)").key("sum.os.defender.antivirus.no_wsc_passive", &[]),
                Severity::Medium,
            )
        }
        Some(_) => with_severity(
            meta.warn("Microsoft Defender is installed but not protecting this machine, and no third-party antivirus could be verified (no Security Center on this edition)").key("sum.os.defender.antivirus.no_wsc_inactive", &[]),
            Severity::High,
        ),
        None => with_severity(
            meta.warn("Microsoft Defender is not installed; a third-party antivirus could not be verified (no Security Center on this edition)").key("sum.os.defender.antivirus.no_wsc_absent", &[]),
            Severity::Medium,
        ),
    };
    finding
        .remediation(VERIFY)
        .evidence("defender_mode", defender.map_or("not installed".to_string(), |d| d.running_mode.clone()))
        .evidence("security_center", "unavailable")
}

fn evaluate_with_security_center(meta: &CheckMeta, defender: Option<&DefenderStatus>, products: &[AvProduct]) -> Finding {
    let third_party: Vec<&AvProduct> = products.iter().filter(|p| !p.is_defender()).collect();
    let enabled_third_party: Vec<&&AvProduct> = third_party.iter().filter(|p| p.enabled()).collect();
    let active_third_party: Vec<String> = enabled_third_party.iter().map(|p| p.name.clone()).collect();
    let third_party_current = enabled_third_party.iter().any(|p| p.up_to_date());
    let registered = join_or_none(&products.iter().map(|p| format!("{} (0x{:06x})", p.name, p.product_state)).collect::<Vec<_>>());
    let mode = defender.map_or("unavailable".to_string(), |d| d.running_mode.clone());

    let finding = if !active_third_party.is_empty() && third_party_current {
        meta.pass(format!("{} is protecting this computer", active_third_party.join(", ")))
            .key("sum.os.defender.antivirus.third_party", &[("list", &active_third_party.join(", "))])
    } else if !active_third_party.is_empty() {
        with_severity(
            meta.warn(format!("{} is on but reports out-of-date definitions", active_third_party.join(", ")))
                .key("sum.os.defender.antivirus.third_party_stale", &[("list", &active_third_party.join(", "))]),
            Severity::High,
        )
        .remediation("Open your antivirus product and update its definitions.")
    } else {
        meta.fail("No antivirus is actively protecting this computer")
            .key("sum.os.defender.antivirus.none", &[])
            .remediation("Open Windows Security > Virus & threat protection and turn protection on, or re-enable your antivirus product.")
    };
    finding.evidence("defender_mode", mode).evidence("registered_products", registered)
}

/// The Defender-specific checks when Defender is not installed at all
/// (Windows Server with the feature removed).
pub fn defender_absent(meta: &CheckMeta) -> Finding {
    meta.not_applicable("Microsoft Defender Antivirus is not installed").key("sum.os.defender.absent", &[])
}

/// Shared gate for the Defender-specific checks: they only matter when
/// Defender is the primary engine.
pub fn defender_not_primary(meta: &CheckMeta, defender: &DefenderStatus) -> Option<Finding> {
    (!defender.is_primary()).then(|| {
        meta.not_applicable("Microsoft Defender is not the active antivirus")
            .key("sum.os.defender.not_primary", &[])
            .evidence("defender_mode", &defender.running_mode)
    })
}

pub fn evaluate_realtime(meta: &CheckMeta, d: &DefenderStatus) -> Finding {
    if let Some(na) = defender_not_primary(meta, d) {
        return na;
    }
    if d.realtime_enabled {
        meta.pass("Real-time protection is on").key("sum.os.defender.realtime.on", &[])
    } else {
        meta.fail("Defender real-time protection is off")
            .key("sum.os.defender.realtime.off", &[])
            .remediation("Open Windows Security > Virus & threat protection > Manage settings and turn on Real-time protection.")
    }
}

/// Tamper protection on Windows Server is only available through Microsoft
/// Defender for Endpoint onboarding, so off there is a Low warning.
pub fn evaluate_tamper(meta: &CheckMeta, edition: Edition, d: &DefenderStatus) -> Finding {
    if let Some(na) = defender_not_primary(meta, d) {
        return na;
    }
    if d.tamper_protected {
        meta.pass("Tamper protection is on").key("sum.os.defender.tamper.on", &[])
    } else if edition.is_server() {
        with_severity(meta.warn("Defender tamper protection is off").key("sum.os.defender.tamper.off", &[]), Severity::Low)
            .remediation("On Windows Server, tamper protection requires onboarding to Microsoft Defender for Endpoint; enable it from the Defender portal.")
    } else {
        meta.fail("Defender tamper protection is off")
            .key("sum.os.defender.tamper.off", &[])
            .remediation("Open Windows Security > Virus & threat protection > Manage settings and turn on Tamper Protection.")
    }
}

pub fn evaluate_signatures(meta: &CheckMeta, d: &DefenderStatus) -> Finding {
    if let Some(na) = defender_not_primary(meta, d) {
        return na;
    }
    let age = d.signature_age_days;
    let finding = if age <= SIGNATURE_WARN_DAYS {
        meta.pass(format!("Antivirus definitions are {age} {} old", khandaq_core::plural(age, "day", "days")))
            .key("sum.os.defender.signatures.age", &[("days", &age.to_string())])
    } else {
        let f = if age > SIGNATURE_FAIL_DAYS {
            meta.fail(format!("Antivirus definitions are {age} days old"))
                .key("sum.os.defender.signatures.age", &[("days", &age.to_string())])
        } else {
            meta.warn(format!("Antivirus definitions are {age} days old"))
                .key("sum.os.defender.signatures.age", &[("days", &age.to_string())])
        };
        f.remediation("Open Windows Security > Virus & threat protection > Protection updates and check for updates.")
    };
    finding.evidence("signature_age_days", age)
}

pub fn evaluate_scan(meta: &CheckMeta, d: &DefenderStatus) -> Finding {
    if let Some(na) = defender_not_primary(meta, d) {
        return na;
    }
    let days = |v: u32| if v == u32::MAX { "never".to_string() } else { v.to_string() };
    let finding = if d.full_scan_age_days <= FULL_SCAN_DAYS {
        meta.pass(format!("Last full scan {} {} ago", d.full_scan_age_days, khandaq_core::plural(d.full_scan_age_days, "day", "days")))
            .key("sum.os.defender.scan.full", &[("days", &d.full_scan_age_days.to_string())])
    } else if d.quick_scan_age_days <= QUICK_SCAN_DAYS {
        meta.warn("No Defender full scan in over 30 days (quick scans are running)")
            .key("sum.os.defender.scan.no_full", &[])
            .remediation("Run a full scan from Windows Security > Virus & threat protection > Scan options.")
    } else {
        with_severity(meta.fail("No Defender scan has completed in over a week").key("sum.os.defender.scan.none", &[]), Severity::Medium)
            .remediation("Run a full scan from Windows Security > Virus & threat protection > Scan options.")
    };
    finding.evidence("full_scan_age_days", days(d.full_scan_age_days)).evidence("quick_scan_age_days", days(d.quick_scan_age_days))
}

/// `MSFT_MpPreference.PUAProtection`: 0 off, 1 block, 2 audit.
pub fn evaluate_pua(meta: &CheckMeta, pua_protection: Option<u32>) -> Finding {
    let finding = match pua_protection {
        Some(1) => meta.pass("Potentially unwanted app blocking is on").key("sum.os.defender.pua.on", &[]),
        Some(2) => meta.warn("Potentially unwanted apps are only audited, not blocked").key("sum.os.defender.pua.audit", &[]),
        _ => meta.warn("Potentially unwanted app blocking is off").key("sum.os.defender.pua.off", &[]),
    };
    let finding = if finding.status == Status::Pass {
        finding
    } else {
        finding.remediation(
            "Open Windows Security > App & browser control > Reputation-based protection and turn on Potentially unwanted app blocking.",
        )
    };
    finding.evidence("pua_protection", pua_protection.map_or("unset".into(), |v| v.to_string()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExclusionKind {
    Path,
    Extension,
    Process,
}

/// Why an exclusion is particularly dangerous, if it is.
pub fn risky_exclusion(kind: ExclusionKind, value: &str) -> Option<&'static str> {
    let v = value.trim().trim_end_matches(['\\', '/']).to_ascii_lowercase();
    match kind {
        ExclusionKind::Path => {
            let bare = v.trim_end_matches("\\*").trim_end_matches('*');
            if bare.is_empty() || (bare.len() <= 2 && bare.ends_with(':')) {
                Some("excludes an entire drive")
            } else if ["\\appdata\\local\\temp", "\\windows\\temp", "\\users\\public", "\\downloads", "%temp%", "%tmp%"]
                .iter()
                .any(|p| v.contains(p))
            {
                Some("excludes a folder where downloaded or dropped files land")
            } else if v.ends_with("\\windows") || v.ends_with("\\windows\\system32") || v.ends_with("\\users") || v.ends_with("\\appdata") {
                Some("excludes a broad system or user folder")
            } else {
                None
            }
        }
        ExclusionKind::Extension => {
            let ext = v.trim_start_matches(['*', '.']);
            ["exe", "dll", "scr", "ps1", "bat", "cmd", "vbs", "js", "jse", "hta", "msi", "lnk", "com", "wsf"]
                .contains(&ext)
                .then_some("excludes an executable or script file type")
        }
        ExclusionKind::Process => {
            let name = v.rsplit(['\\', '/']).next().unwrap_or(&v);
            [
                "powershell.exe",
                "pwsh.exe",
                "cmd.exe",
                "wscript.exe",
                "cscript.exe",
                "mshta.exe",
                "rundll32.exe",
                "regsvr32.exe",
                "explorer.exe",
                "svchost.exe",
            ]
            .contains(&name)
            .then_some("excludes a system or scripting process attackers commonly abuse")
        }
    }
}

/// Defender returns this placeholder instead of the real list to callers
/// that may not see it: non-admins, and admins when `HideExclusionsFromLocalAdmins` is on.
fn is_placeholder(value: &str) -> bool {
    value.trim_start().starts_with("N/A")
}

/// Where an exclusion list came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExclusionSource {
    /// `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions` (and its policy twin), readable by SYSTEM.
    Registry,
    /// `MSFT_MpPreference` over WMI.
    Wmi,
}

/// A list withheld behind the `N/A` placeholder is unknown, never "no exclusions".
pub fn evaluate_exclusions(meta: &CheckMeta, entries: &[(ExclusionKind, String)], source: ExclusionSource) -> Vec<Finding> {
    let source_label = match source {
        ExclusionSource::Registry => "registry",
        ExclusionSource::Wmi => "MSFT_MpPreference",
    };
    if entries.iter().any(|(_, v)| is_placeholder(v)) {
        return vec![meta
            .error("Defender's exclusion list is hidden from this account, so it could not be checked")
            .key("sum.os.defender.exclusions.hidden", &[])
            .evidence("source", source_label)
            .evidence(
                "detail",
                "Defender returned 'N/A' instead of the list. This happens without admin rights, or when HideExclusionsFromLocalAdmins is on and the scan is not running as SYSTEM.",
            )
            .remediation("Let the Al-Khandaq service (SYSTEM) run this check, or run Get-MpPreference as SYSTEM to review the exclusions.")];
    }
    let real: Vec<&(ExclusionKind, String)> = entries.iter().filter(|(_, v)| !v.trim().is_empty()).collect();
    if real.is_empty() {
        return vec![meta.pass("Defender has no exclusions").key("sum.os.defender.exclusions.none", &[]).evidence("source", source_label)];
    }
    real.into_iter()
        .map(|(kind, value)| {
            let label = match kind {
                ExclusionKind::Path => "path",
                ExclusionKind::Extension => "extension",
                ExclusionKind::Process => "process",
            };
            let finding = match risky_exclusion(*kind, value) {
                Some(reason) => with_severity(meta.fail(format!("Defender excludes {label} '{value}', which {reason}")).key("sum.os.defender.exclusions.risky", &[("value", value)]), Severity::High),
                None => meta.warn(format!("Defender excludes {label} '{value}'; make sure you added it")).key("sum.os.defender.exclusions.listed", &[("value", value)]),
            };
            finding
                .evidence("kind", label)
                .evidence("value", value)
                .evidence("source", source_label)
                .watch(Watched::new(format!("{label}|{value}"), value))
                .remediation("If you do not recognise this exclusion, remove it in Windows Security > Virus & threat protection > Manage settings > Exclusions, then run a full scan.")
        })
        .collect()
}

/// An entry from `MSFT_MpThreat`.
#[derive(Debug, Clone)]
pub struct Threat {
    pub id: i64,
    pub name: String,
    pub is_active: bool,
    pub did_execute: bool,
    /// `Resources` of its `MSFT_MpThreatDetection` rows; empty when unknown.
    pub resources: Vec<String>,
}

/// An active threat is a Fail, unless every resource is a file that no longer
/// exists: then only Defender's record remains, a Warn marked
/// `file_gone=true`, Low if it never ran and High if it did. AMSI, command-line and unknown resources have no file to
/// check and stay a Fail.
pub fn evaluate_threats(meta: &CheckMeta, threats: &[Threat]) -> Vec<Finding> {
    let active: Vec<&Threat> = threats.iter().filter(|t| t.is_active).collect();
    if active.is_empty() {
        return vec![
            meta.pass("Defender lists no active threats")
                .key("sum.os.defender.threats.none", &[])
                .evidence("threats_in_history", threats.len()),
        ];
    }
    active
        .into_iter()
        .map(|t| {
            if khandaq_core::resources::all_files_gone(&t.resources, &khandaq_core::resources::file_is_gone) {
                let ran = if t.did_execute { " (it ran before the file went)" } else { "" };
                let key = if t.did_execute { "sum.os.defender.threats.file_gone_ran" } else { "sum.os.defender.threats.file_gone" };
                let mut f = meta
                    .warn(format!("Defender record remains for '{}' but the file is gone{ran}", t.name))
                    .key(key, &[("name", &t.name)])
                    .evidence("threat_id", t.id)
                    .evidence("did_execute", t.did_execute)
                    .evidence(khandaq_core::resources::FILE_GONE, "true")
                    .remediation("The file is no longer on disk. Clear the entry in Windows Security > Protection history. If it ran, run a full scan.");
                f.severity = if t.did_execute { khandaq_core::Severity::High } else { khandaq_core::Severity::Low };
                return f;
            }
            meta.fail(format!("Defender lists '{}' as still active", t.name)).key("sum.os.defender.threats.active", &[("name", &t.name)])
                .evidence("threat_id", t.id)
                .evidence("did_execute", t.did_execute)
                .remediation("Open Windows Security > Virus & threat protection > Protection history and remove or quarantine the threat, then run a full scan.")
        })
        .collect()
}

#[cfg(windows)]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use serde::Deserialize;

    use super::*;
    use crate::util::win;

    #[derive(Deserialize)]
    struct MpStatus {
        #[serde(rename = "AMServiceEnabled")]
        am_service_enabled: Option<bool>,
        #[serde(rename = "AntivirusEnabled")]
        antivirus_enabled: Option<bool>,
        #[serde(rename = "RealTimeProtectionEnabled")]
        realtime_enabled: Option<bool>,
        #[serde(rename = "IsTamperProtected")]
        tamper_protected: Option<bool>,
        #[serde(rename = "AntivirusSignatureAge")]
        signature_age: Option<u32>,
        #[serde(rename = "AMRunningMode")]
        running_mode: Option<String>,
        #[serde(rename = "FullScanAge")]
        full_scan_age: Option<u32>,
        #[serde(rename = "QuickScanAge")]
        quick_scan_age: Option<u32>,
    }

    fn defender_status() -> Result<DefenderStatus, CheckError> {
        let rows: Vec<MpStatus> = win::query(
            win::DEFENDER,
            "SELECT AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, IsTamperProtected, \
             AntivirusSignatureAge, AMRunningMode, FullScanAge, QuickScanAge FROM MSFT_MpComputerStatus",
        )?;
        let s = rows.into_iter().next().ok_or_else(|| CheckError::Wmi("MSFT_MpComputerStatus returned no rows".into()))?;
        Ok(DefenderStatus {
            am_service_enabled: s.am_service_enabled.unwrap_or(false),
            antivirus_enabled: s.antivirus_enabled.unwrap_or(false),
            realtime_enabled: s.realtime_enabled.unwrap_or(false),
            tamper_protected: s.tamper_protected.unwrap_or(false),
            signature_age_days: s.signature_age.unwrap_or(u32::MAX),
            running_mode: s.running_mode.unwrap_or_else(|| "unknown".into()),
            full_scan_age_days: s.full_scan_age.unwrap_or(u32::MAX),
            quick_scan_age_days: s.quick_scan_age.unwrap_or(u32::MAX),
        })
    }

    #[derive(Deserialize)]
    struct AvRow {
        #[serde(rename = "displayName")]
        display_name: Option<String>,
        #[serde(rename = "productState")]
        product_state: Option<u32>,
    }

    /// The WinDefend service is registered whenever Defender Antivirus is installed.
    fn defender_installed() -> bool {
        win::open(&win::hklm(), r"SYSTEM\CurrentControlSet\Services\WinDefend").is_some()
    }

    /// Runs a Defender-specific evaluation, or reports Defender as absent.
    fn with_status(meta: &CheckMeta, eval: impl FnOnce(&DefenderStatus) -> Finding) -> Result<Vec<Finding>, CheckError> {
        match defender_status() {
            Ok(status) => Ok(vec![eval(&status)]),
            Err(_) if !defender_installed() => Ok(vec![defender_absent(meta)]),
            Err(e) => Err(e),
        }
    }

    /// Runs a Defender preference/threat query unless Defender is not installed.
    fn unless_absent(meta: &CheckMeta, run: impl FnOnce() -> Result<Vec<Finding>, CheckError>) -> Result<Vec<Finding>, CheckError> {
        if defender_installed() { run() } else { Ok(vec![defender_absent(meta)]) }
    }

    pub fn antivirus(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let defender = defender_status().ok();
        // Security Center (root\SecurityCenter2) exists only on client editions.
        if ctx.platform.edition.is_server() {
            return Ok(vec![evaluate_antivirus(meta, defender.as_ref(), None)]);
        }
        let products = win::query::<AvRow>(win::SECURITY_CENTER, "SELECT displayName, productState FROM AntiVirusProduct")
            .map(|rows| {
                rows.into_iter()
                    .map(|r| AvProduct { name: r.display_name.unwrap_or_default(), product_state: r.product_state.unwrap_or(0) })
                    .collect()
            })
            .map_err(|e| e.to_string());
        Ok(vec![evaluate_antivirus_client(meta, defender.as_ref(), products)])
    }

    pub fn realtime(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        with_status(meta, |d| evaluate_realtime(meta, d))
    }

    pub fn tamper(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        with_status(meta, |d| evaluate_tamper(meta, ctx.platform.edition, d))
    }

    pub fn signatures(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        with_status(meta, |d| evaluate_signatures(meta, d))
    }

    pub fn scan(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        with_status(meta, |d| evaluate_scan(meta, d))
    }

    #[derive(Deserialize)]
    struct PuaRow {
        #[serde(rename = "PUAProtection")]
        pua_protection: Option<u32>,
    }

    pub fn pua(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        unless_absent(meta, || {
            let rows: Vec<PuaRow> = win::query(win::DEFENDER, "SELECT PUAProtection FROM MSFT_MpPreference")?;
            Ok(vec![evaluate_pua(meta, rows.into_iter().next().and_then(|r| r.pua_protection))])
        })
    }

    #[derive(Deserialize)]
    struct ProtectionRow {
        #[serde(rename = "EnableControlledFolderAccess")]
        cfa: Option<u32>,
        #[serde(rename = "EnableNetworkProtection")]
        network: Option<u32>,
    }

    fn protection(meta: &CheckMeta, pick: fn(&CheckMeta, &ProtectionRow) -> Finding) -> Result<Vec<Finding>, CheckError> {
        unless_absent(meta, || {
            if let Some(na) = defender_status().ok().and_then(|d| defender_not_primary(meta, &d)) {
                return Ok(vec![na]);
            }
            let rows: Vec<ProtectionRow> =
                win::query(win::DEFENDER, "SELECT EnableControlledFolderAccess, EnableNetworkProtection FROM MSFT_MpPreference")?;
            let row = rows.into_iter().next().ok_or_else(|| CheckError::Wmi("MSFT_MpPreference returned no rows".into()))?;
            Ok(vec![pick(meta, &row)])
        })
    }

    pub fn cfa(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        protection(meta, |m, r| evaluate_cfa(m, r.cfa))
    }

    pub fn network_protection(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        protection(meta, |m, r| evaluate_network_protection(m, r.network))
    }

    #[derive(Deserialize)]
    struct ExclusionRow {
        #[serde(rename = "ExclusionPath")]
        path: Option<Vec<String>>,
        #[serde(rename = "ExclusionExtension")]
        extension: Option<Vec<String>>,
        #[serde(rename = "ExclusionProcess")]
        process: Option<Vec<String>>,
    }

    pub fn exclusions(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        unless_absent(meta, || exclusions_inner(meta))
    }

    /// Local preferences and Group Policy; both list each exclusion as a value name.
    const EXCLUSION_KEYS: &[&str] =
        &[r"SOFTWARE\Microsoft\Windows Defender\Exclusions", r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions"];

    /// Exclusions under one registry tree. A missing key is an empty list;
    /// access denied (Defender restricts the key) is an error.
    fn registry_tree(base: &str) -> std::io::Result<Vec<(ExclusionKind, String)>> {
        use std::io::ErrorKind::NotFound;
        use winreg::enums::KEY_READ;
        let root = match win::hklm().open_subkey_with_flags(base, KEY_READ) {
            Ok(k) => k,
            Err(e) if e.kind() == NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut out = Vec::new();
        for (sub, kind) in [("Paths", ExclusionKind::Path), ("Extensions", ExclusionKind::Extension), ("Processes", ExclusionKind::Process)]
        {
            match root.open_subkey_with_flags(sub, KEY_READ) {
                Ok(k) => out.extend(k.enum_values().filter_map(Result::ok).map(|(name, _)| (kind, name))),
                Err(e) if e.kind() == NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    /// The registry lists, readable by SYSTEM even when exclusions are hidden from admins.
    fn registry_exclusions() -> std::io::Result<Vec<(ExclusionKind, String)>> {
        let mut all = Vec::new();
        for base in EXCLUSION_KEYS {
            for entry in registry_tree(base)? {
                if !all.iter().any(|(k, v): &(ExclusionKind, String)| *k == entry.0 && v.eq_ignore_ascii_case(&entry.1)) {
                    all.push(entry);
                }
            }
        }
        Ok(all)
    }

    fn exclusions_inner(meta: &CheckMeta) -> Result<Vec<Finding>, CheckError> {
        if let Ok(entries) = registry_exclusions() {
            return Ok(evaluate_exclusions(meta, &entries, ExclusionSource::Registry));
        }
        let rows: Vec<ExclusionRow> =
            win::query(win::DEFENDER, "SELECT ExclusionPath, ExclusionExtension, ExclusionProcess FROM MSFT_MpPreference")?;
        let row = rows.into_iter().next().ok_or_else(|| CheckError::Wmi("MSFT_MpPreference returned no rows".into()))?;
        let entries: Vec<(ExclusionKind, String)> =
            [(ExclusionKind::Path, row.path), (ExclusionKind::Extension, row.extension), (ExclusionKind::Process, row.process)]
                .into_iter()
                .flat_map(|(kind, values)| values.unwrap_or_default().into_iter().map(move |v| (kind, v)))
                .collect();
        Ok(evaluate_exclusions(meta, &entries, ExclusionSource::Wmi))
    }

    #[derive(Deserialize)]
    struct ThreatRow {
        #[serde(rename = "ThreatID")]
        id: Option<i64>,
        #[serde(rename = "ThreatName")]
        name: Option<String>,
        #[serde(rename = "IsActive")]
        is_active: Option<bool>,
        #[serde(rename = "DidThreatExecute")]
        did_execute: Option<bool>,
    }

    #[derive(Deserialize)]
    struct ThreatDetectionRow {
        #[serde(rename = "ThreatID")]
        id: Option<i64>,
        #[serde(rename = "Resources")]
        resources: Option<Vec<String>>,
    }

    pub fn threats(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        unless_absent(meta, || threats_inner(meta))
    }

    fn threats_inner(meta: &CheckMeta) -> Result<Vec<Finding>, CheckError> {
        let rows: Vec<ThreatRow> = win::query(win::DEFENDER, "SELECT ThreatID, ThreatName, IsActive, DidThreatExecute FROM MSFT_MpThreat")?;
        // Without the resources every active threat simply stays a Fail.
        let detections: Vec<ThreatDetectionRow> =
            win::query(win::DEFENDER, "SELECT ThreatID, Resources FROM MSFT_MpThreatDetection").unwrap_or_default();
        let mut resources: std::collections::HashMap<i64, Vec<String>> = std::collections::HashMap::new();
        for d in detections {
            if let Some(id) = d.id {
                resources.entry(id).or_default().extend(d.resources.unwrap_or_default());
            }
        }
        let threats: Vec<Threat> = rows
            .into_iter()
            .map(|r| {
                let id = r.id.unwrap_or(0);
                Threat {
                    id,
                    name: r.name.unwrap_or_default(),
                    is_active: r.is_active.unwrap_or(false),
                    did_execute: r.did_execute.unwrap_or(false),
                    resources: resources.remove(&id).unwrap_or_default(),
                }
            })
            .collect();
        Ok(evaluate_threats(meta, &threats))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(id: &str) -> CheckMeta {
        checks().into_iter().find(|c| c.meta().id == id).unwrap().meta().clone()
    }

    fn healthy() -> DefenderStatus {
        DefenderStatus {
            am_service_enabled: true,
            antivirus_enabled: true,
            realtime_enabled: true,
            tamper_protected: true,
            signature_age_days: 0,
            running_mode: "Normal".into(),
            full_scan_age_days: 3,
            quick_scan_age_days: 0,
        }
    }

    fn passive() -> DefenderStatus {
        DefenderStatus { running_mode: "Passive Mode".into(), realtime_enabled: false, ..healthy() }
    }

    fn av(name: &str, state: u32) -> AvProduct {
        AvProduct { name: name.into(), product_state: state }
    }

    #[test]
    fn decodes_product_state() {
        assert!(av("Windows Defender", 0x061100).enabled());
        assert!(!av("Windows Defender", 0x060100).enabled());
        assert!(av("X", 0x041000).up_to_date());
        assert!(!av("X", 0x061110).up_to_date());
    }

    #[test]
    fn antivirus_accepts_defender_or_third_party() {
        let m = meta("os.defender.antivirus");
        assert_eq!(evaluate_antivirus(&m, Some(&healthy()), Some(&[av("Windows Defender", 0x061100)])).status, Status::Pass);

        // Passive Defender plus an enabled third-party AV is fine.
        let products = [av("Windows Defender", 0x060100), av("Contoso AV", 0x041000)];
        let f = evaluate_antivirus(&m, Some(&passive()), Some(&products));
        assert_eq!(f.status, Status::Pass);
        assert!(f.summary.contains("Contoso AV"));

        // Passive Defender and the third-party product is switched off.
        let products = [av("Windows Defender", 0x060100), av("Contoso AV", 0x040000)];
        assert_eq!(evaluate_antivirus(&m, Some(&passive()), Some(&products)).status, Status::Fail);

        // Third-party on but stale.
        let products = [av("Windows Defender", 0x060100), av("Contoso AV", 0x041010)];
        assert_eq!(evaluate_antivirus(&m, Some(&passive()), Some(&products)).status, Status::Warn);

        // Defender unreadable and nothing else.
        assert_eq!(evaluate_antivirus(&m, None, Some(&[av("Windows Defender", 0x060100)])).status, Status::Fail);
    }

    /// Re-review: a failed Security Center query read as "no antivirus".
    #[test]
    fn unreadable_security_center_is_unknown_not_a_verdict() {
        let m = meta("os.defender.antivirus");
        let failed = || Err::<Vec<AvProduct>, _>("WMI 0x80041003 access denied".to_string());
        let f = evaluate_antivirus_client(&m, Some(&passive()), failed());
        assert_eq!((f.status, f.evidence["reason"].as_str()), (Status::Error, "security_center_unreadable"));
        assert_eq!(evaluate_antivirus_client(&m, None, failed()).status, Status::Error);
        // Defender protecting answers on its own.
        assert_eq!(evaluate_antivirus_client(&m, Some(&healthy()), failed()).status, Status::Pass);
        assert_eq!(evaluate_antivirus_client(&m, None, Ok(vec![])).status, Status::Error);
        let products = vec![av("Windows Defender", 0x060100), av("Contoso AV", 0x041000)];
        assert_eq!(evaluate_antivirus_client(&m, Some(&passive()), Ok(products)).status, Status::Pass);
    }

    #[test]
    fn antivirus_on_server_without_security_center() {
        use crate::util::platform;
        let m = meta("os.defender.antivirus");
        // The live probe passes `None` for products whenever the edition is a server.
        for edition in [Edition::Server, Edition::DomainController] {
            assert!(platform(edition, 20348).edition.is_server());
        }
        assert!(!platform(Edition::Workstation, 26100).edition.is_server());

        assert_eq!(evaluate_antivirus(&m, Some(&healthy()), None).status, Status::Pass);

        let passive = evaluate_antivirus(&m, Some(&passive()), None);
        assert_eq!((passive.status, passive.severity), (Status::Warn, Severity::Medium));
        assert!(passive.summary.contains("could not be verified"));

        let absent = evaluate_antivirus(&m, None, None);
        assert_eq!((absent.status, absent.severity), (Status::Warn, Severity::Medium));
        assert!(absent.summary.contains("not installed"));
        assert_eq!(absent.evidence["security_center"], "unavailable");

        let stopped =
            DefenderStatus { am_service_enabled: false, antivirus_enabled: false, running_mode: "Not running".into(), ..healthy() };
        let f = evaluate_antivirus(&m, Some(&stopped), None);
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::High));

        assert_eq!(defender_absent(&meta("os.defender.realtime")).status, Status::NotApplicable);
    }

    #[test]
    fn tamper_by_edition() {
        use crate::util::platform;
        let m = meta("os.defender.tamper");
        let off = DefenderStatus { tamper_protected: false, ..healthy() };
        let ws = evaluate_tamper(&m, platform(Edition::Workstation, 26100).edition, &off);
        assert_eq!((ws.status, ws.severity), (Status::Fail, Severity::Medium));
        for edition in [Edition::Server, Edition::DomainController] {
            let f = evaluate_tamper(&m, platform(edition, 20348).edition, &off);
            assert_eq!((f.status, f.severity), (Status::Warn, Severity::Low));
        }
        assert_eq!(evaluate_tamper(&m, Edition::Server, &healthy()).status, Status::Pass);
    }

    #[test]
    fn defender_specific_checks_skip_when_passive() {
        let p = passive();
        assert_eq!(evaluate_realtime(&meta("os.defender.realtime"), &p).status, Status::NotApplicable);
        assert_eq!(evaluate_tamper(&meta("os.defender.tamper"), Edition::Workstation, &p).status, Status::NotApplicable);
        assert_eq!(evaluate_signatures(&meta("os.defender.signatures"), &p).status, Status::NotApplicable);
        assert_eq!(evaluate_scan(&meta("os.defender.scan"), &p).status, Status::NotApplicable);
    }

    #[test]
    fn realtime_and_tamper() {
        let off = DefenderStatus { realtime_enabled: false, tamper_protected: false, ..healthy() };
        assert_eq!(evaluate_realtime(&meta("os.defender.realtime"), &healthy()).status, Status::Pass);
        assert_eq!(evaluate_realtime(&meta("os.defender.realtime"), &off).status, Status::Fail);
        assert_eq!(evaluate_tamper(&meta("os.defender.tamper"), Edition::Workstation, &off).status, Status::Fail);
    }

    #[test]
    fn signature_age_thresholds() {
        let m = meta("os.defender.signatures");
        let at = |days| evaluate_signatures(&m, &DefenderStatus { signature_age_days: days, ..healthy() }).status;
        assert_eq!(at(3), Status::Pass);
        assert_eq!(at(4), Status::Warn);
        assert_eq!(at(7), Status::Warn);
        assert_eq!(at(8), Status::Fail);
    }

    #[test]
    fn scan_age() {
        let m = meta("os.defender.scan");
        let at = |full, quick| evaluate_scan(&m, &DefenderStatus { full_scan_age_days: full, quick_scan_age_days: quick, ..healthy() });
        assert_eq!(at(30, 0).status, Status::Pass);
        assert_eq!(at(u32::MAX, 1).status, Status::Warn);
        let f = at(u32::MAX, 20);
        assert_eq!((f.status, f.severity), (Status::Fail, Severity::Medium));
        assert_eq!(f.evidence["full_scan_age_days"], "never");
    }

    #[test]
    fn cfa_and_network_protection() {
        let m = meta("os.defender.cfa");
        assert_eq!(evaluate_cfa(&m, Some(1)).status, Status::Pass);
        assert_eq!(evaluate_cfa(&m, Some(2)).evidence["variant"], "audit");
        assert_eq!(evaluate_cfa(&m, Some(0)).status, Status::Warn);
        assert_eq!(evaluate_cfa(&m, None).status, Status::Warn);
        let m = meta("os.defender.network_protection");
        assert_eq!(evaluate_network_protection(&m, Some(1)).status, Status::Pass);
        assert_eq!(evaluate_network_protection(&m, Some(2)).severity, Severity::Low);
        assert_eq!(evaluate_network_protection(&m, Some(0)).severity, Severity::Medium);
    }

    #[test]
    fn pua_states() {
        let m = meta("os.defender.pua");
        assert_eq!(evaluate_pua(&m, Some(1)).status, Status::Pass);
        assert_eq!(evaluate_pua(&m, Some(0)).status, Status::Warn);
        assert_eq!(evaluate_pua(&m, Some(2)).status, Status::Warn);
        assert_eq!(evaluate_pua(&m, None).status, Status::Warn);
    }

    #[test]
    fn classifies_exclusions() {
        use ExclusionKind::*;
        assert!(risky_exclusion(Path, r"C:\").is_some());
        assert!(risky_exclusion(Path, r"C:\*").is_some());
        assert!(risky_exclusion(Path, r"C:\Users\bob\Downloads").is_some());
        assert!(risky_exclusion(Path, r"C:\Users\bob\AppData\Local\Temp\x").is_some());
        assert!(risky_exclusion(Path, r"D:\src\bigrepo").is_none());
        assert!(risky_exclusion(Extension, ".exe").is_some());
        assert!(risky_exclusion(Extension, "*.ps1").is_some());
        assert!(risky_exclusion(Extension, "vhdx").is_none());
        assert!(risky_exclusion(Process, r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe").is_some());
        assert!(risky_exclusion(Process, "devenv.exe").is_none());
    }

    #[test]
    fn exclusion_findings() {
        let m = meta("os.defender.exclusions");
        assert_eq!(evaluate_exclusions(&m, &[], ExclusionSource::Registry).first().unwrap().status, Status::Pass);

        let entries = [(ExclusionKind::Path, r"D:\src".to_string()), (ExclusionKind::Extension, "exe".to_string())];
        let f = evaluate_exclusions(&m, &entries, ExclusionSource::Registry);
        assert_eq!(f.len(), 2);
        assert_eq!((f[0].status, f[0].severity), (Status::Warn, Severity::Medium));
        assert_eq!((f[1].status, f[1].severity), (Status::Fail, Severity::High));
    }

    /// Review P0-7: the `N/A` placeholder (HideExclusionsFromLocalAdmins, or no admin
    /// rights) was filtered out and reported as "no exclusions".
    #[test]
    fn hidden_exclusions_are_unknown_not_none() {
        let m = meta("os.defender.exclusions");
        // What MSFT_MpPreference returns to an elevated admin when exclusions are hidden.
        let placeholder = [
            (ExclusionKind::Path, "N/A: Must be and administrator to view exclusions".to_string()),
            (ExclusionKind::Extension, "N/A: Must be and administrator to view exclusions".to_string()),
        ];
        let f = evaluate_exclusions(&m, &placeholder, ExclusionSource::Wmi);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].status, Status::Error);
        assert!(!f[0].summary.contains("no exclusions"));
        assert_eq!(f[0].evidence["source"], "MSFT_MpPreference");
        // A placeholder mixed with a real value is still an incomplete list.
        let mixed = [(ExclusionKind::Path, r"D:\src".to_string()), (ExclusionKind::Process, " N/A".to_string())];
        assert_eq!(evaluate_exclusions(&m, &mixed, ExclusionSource::Wmi)[0].status, Status::Error);
    }

    #[test]
    fn active_threats() {
        let m = meta("os.defender.threats");
        let t = |active| Threat { id: 1, name: "Trojan:Win32/Test".into(), is_active: active, did_execute: false, resources: Vec::new() };
        assert_eq!(evaluate_threats(&m, &[t(false)])[0].status, Status::Pass);
        assert_eq!(evaluate_threats(&m, &[t(true), t(false)]).len(), 1);
        assert_eq!(evaluate_threats(&m, &[t(true)])[0].status, Status::Fail);
    }

    #[test]
    fn active_threat_with_its_file_gone_is_low_only_if_it_never_ran() {
        let m = meta("os.defender.threats");
        let exe = std::env::current_exe().unwrap();
        let gone = format!("file:_{}", exe.with_file_name("kq-no-such-file.exe").display());
        let present = format!("file:_{}", exe.display());
        let t = |resources: Vec<String>| Threat { id: 1, name: "Trojan:Win32/Test".into(), is_active: true, did_execute: true, resources };

        let f = &evaluate_threats(&m, &[t(vec![gone.clone()])])[0];
        assert_eq!((f.status, f.severity), (Status::Warn, khandaq_core::Severity::High));
        assert_eq!(f.evidence["file_gone"], "true");
        assert_eq!(f.evidence["did_execute"], "true");
        assert!(f.summary.contains("it ran"), "{}", f.summary);

        let never_ran = Threat { did_execute: false, ..t(vec![gone.clone()]) };
        let f = &evaluate_threats(&m, &[never_ran])[0];
        assert_eq!((f.status, f.severity), (Status::Warn, khandaq_core::Severity::Low));
        assert_eq!(f.evidence["file_gone"], "true");
        assert_eq!(f.evidence["did_execute"], "false");

        // A file still there, AMSI, a command line or an unknown type: unchanged.
        for r in [present, "amsi:_powershell.exe".to_string(), "CmdLine:_bash -c x".to_string(), "newkind:_x".to_string()] {
            for resources in [vec![r.clone()], vec![gone.clone(), r.clone()]] {
                let f = &evaluate_threats(&m, &[t(resources)])[0];
                assert_eq!(f.status, Status::Fail, "{r}");
                assert!(!f.evidence.contains_key("file_gone"), "{r}");
            }
        }
    }
}
