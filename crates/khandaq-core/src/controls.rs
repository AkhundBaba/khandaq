//! Control frameworks an organisation reports against: CIS Controls v8
//! (Implementation Group 1 safeguards), NIST CSF 2.0 subcategories, ISO/IEC
//! 27001:2022 Annex A controls and UK Cyber Essentials themes.
//!
//! Only control ids are taken from the frameworks. Every title here is our
//! own short wording of what the control is about, not the framework's text;
//! read the framework itself for the requirement. A mapping says a check
//! produces evidence *aligned with* a control. No check, or set of checks,
//! proves a control is met: most controls also need process and people.
//!
//! The table works by check id prefix, most specific first, so a new check
//! under a mapped prefix is mapped too. `unmapped_checks` in the tests lists
//! what a prefix does not reach.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::finding::Status;
use crate::ipc::Acceptance;
use crate::runner::Report;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Framework {
    CisV8Ig1,
    NistCsf2,
    Iso27001,
    CyberEssentials,
}

impl Framework {
    pub const ALL: [Framework; 4] = [Framework::CisV8Ig1, Framework::NistCsf2, Framework::Iso27001, Framework::CyberEssentials];

    pub fn title(self) -> &'static str {
        match self {
            Framework::CisV8Ig1 => "CIS Controls v8, IG1",
            Framework::NistCsf2 => "NIST CSF 2.0",
            Framework::Iso27001 => "ISO/IEC 27001:2022 Annex A",
            Framework::CyberEssentials => "UK Cyber Essentials",
        }
    }
}

/// One control: its framework id and our own wording of its topic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Control {
    pub framework: Framework,
    pub id: &'static str,
    pub topic: &'static str,
}

const fn c(framework: Framework, id: &'static str, topic: &'static str) -> Control {
    Control { framework, id, topic }
}

use Framework::{CisV8Ig1 as CIS, CyberEssentials as CE, Iso27001 as ISO, NistCsf2 as NIST};

/// The controls the checks can speak to, in framework order.
pub static CATALOGUE: &[Control] = &[
    c(CIS, "1.1", "Know every device you own"),
    c(CIS, "2.1", "Know the software installed"),
    c(CIS, "2.2", "Run only software the vendor still supports"),
    c(CIS, "2.3", "Deal with software nobody approved"),
    c(CIS, "3.6", "Encrypt the disks of laptops and desktops"),
    c(CIS, "4.1", "Have and follow a hardening baseline"),
    c(CIS, "4.3", "Lock idle sessions automatically"),
    c(CIS, "4.4", "Firewall on servers"),
    c(CIS, "4.5", "Firewall on user devices"),
    c(CIS, "4.6", "Manage devices over secure protocols"),
    c(CIS, "4.7", "Disable or change built-in default accounts"),
    c(CIS, "5.1", "Know every account"),
    c(CIS, "5.2", "Unique, strong passwords"),
    c(CIS, "5.4", "Admin rights only on separate admin accounts"),
    c(CIS, "7.3", "Patch the operating system automatically"),
    c(CIS, "7.4", "Patch applications automatically"),
    c(CIS, "8.2", "Collect audit logs"),
    c(CIS, "9.1", "Only supported browsers and mail clients"),
    c(CIS, "9.2", "Filter DNS lookups"),
    c(CIS, "10.1", "Run anti-malware"),
    c(CIS, "10.2", "Keep anti-malware signatures current on their own"),
    c(CIS, "10.3", "No autorun from removable media"),
    c(CIS, "11.2", "Automatic backups"),
    c(NIST, "ID.AM-01", "Hardware inventory"),
    c(NIST, "ID.AM-02", "Software and services inventory"),
    c(NIST, "ID.RA-01", "Vulnerabilities in assets are found and recorded"),
    c(NIST, "PR.AA-01", "Identities and credentials are managed"),
    c(NIST, "PR.AA-03", "Users and services authenticate"),
    c(NIST, "PR.AA-05", "Least privilege for access"),
    c(NIST, "PR.DS-01", "Data at rest is protected"),
    c(NIST, "PR.DS-02", "Data in transit is protected"),
    c(NIST, "PR.DS-11", "Backups are made, protected and tested"),
    c(NIST, "PR.PS-01", "Configuration is managed"),
    c(NIST, "PR.PS-02", "Software is kept up to date or removed"),
    c(NIST, "PR.PS-04", "Logs are produced for monitoring"),
    c(NIST, "PR.PS-05", "Unapproved software cannot be installed or run"),
    c(NIST, "PR.IR-01", "Networks are protected from unauthorised access"),
    c(NIST, "DE.CM-09", "Hardware, software and runtime are watched for threats"),
    c(NIST, "RS.MI-01", "Incidents are contained"),
    c(ISO, "A.5.9", "Asset inventory"),
    c(ISO, "A.5.15", "Access control rules"),
    c(ISO, "A.5.17", "Handling of authentication secrets"),
    c(ISO, "A.5.18", "Granting and removing access"),
    c(ISO, "A.7.10", "Removable storage media"),
    c(ISO, "A.8.1", "User endpoint devices"),
    c(ISO, "A.8.2", "Privileged access"),
    c(ISO, "A.8.5", "Secure sign-in"),
    c(ISO, "A.8.7", "Protection against malware"),
    c(ISO, "A.8.8", "Technical vulnerabilities"),
    c(ISO, "A.8.9", "Configuration management"),
    c(ISO, "A.8.12", "Preventing data leaks"),
    c(ISO, "A.8.13", "Backups"),
    c(ISO, "A.8.15", "Logging"),
    c(ISO, "A.8.16", "Monitoring"),
    c(ISO, "A.8.19", "Installing software"),
    c(ISO, "A.8.20", "Network security"),
    c(ISO, "A.8.23", "Web filtering"),
    c(ISO, "A.8.24", "Cryptography"),
    c(CE, "CE.FW", "Firewalls"),
    c(CE, "CE.SC", "Secure configuration"),
    c(CE, "CE.SUM", "Security update management"),
    c(CE, "CE.UAC", "User access control"),
    c(CE, "CE.MP", "Malware protection"),
];

pub fn control(framework: Framework, id: &str) -> Option<&'static Control> {
    CATALOGUE.iter().find(|c| c.framework == framework && c.id == id)
}

/// (check id prefix, control ids across frameworks). The longest matching
/// prefix wins. Ids are written `cis:4.1`, `nist:PR.PS-01`, `iso:A.8.9`, `ce:CE.SC`.
static RULES: &[(&str, &[&str])] = &[
    // Hardware, firmware, boot
    ("hw.", &["cis:4.1", "nist:PR.PS-01", "iso:A.8.9", "ce:CE.SC"]),
    ("hw.bios.info", &["cis:1.1", "nist:ID.AM-01", "iso:A.5.9"]),
    ("hw.tpm.", &["nist:PR.PS-01", "iso:A.8.1", "ce:CE.SC"]),
    ("hw.privacy.", &["nist:PR.PS-01", "iso:A.8.1", "iso:A.8.12"]),
    ("hw.usb.devices", &["cis:1.1", "nist:ID.AM-01", "iso:A.5.9"]),
    ("hw.usb.autoplay", &["cis:10.3", "nist:PR.PS-01", "iso:A.7.10", "iso:A.8.7", "ce:CE.MP"]),
    ("hw.usb.storage_policy", &["nist:PR.DS-01", "iso:A.7.10", "iso:A.8.12"]),
    ("hw.usb.storage_history", &["nist:DE.CM-09", "iso:A.7.10"]),
    ("hw.usb.badusb", &["nist:DE.CM-09", "iso:A.8.7"]),
    ("hw.bluetooth.", &["cis:4.1", "nist:PR.PS-01", "iso:A.8.1", "ce:CE.SC"]),
    // Operating system updates and support
    ("os.update.", &["cis:7.3", "nist:PR.PS-02", "nist:ID.RA-01", "iso:A.8.8", "ce:CE.SUM"]),
    ("os.update.apt_keys", &["cis:7.3", "nist:PR.PS-02", "iso:A.8.8", "iso:A.8.19"]),
    ("os.lifecycle.", &["cis:2.2", "nist:PR.PS-02", "iso:A.8.8", "ce:CE.SUM"]),
    ("os.update.release_support", &["cis:2.2", "nist:PR.PS-02", "iso:A.8.8", "ce:CE.SUM"]),
    // Anti-malware
    ("os.defender.", &["cis:10.1", "nist:DE.CM-09", "iso:A.8.7", "ce:CE.MP"]),
    ("os.defender.signatures", &["cis:10.2", "nist:DE.CM-09", "iso:A.8.7", "ce:CE.MP"]),
    ("os.defender.threats", &["cis:10.1", "nist:DE.CM-09", "nist:RS.MI-01", "iso:A.8.7", "ce:CE.MP"]),
    ("os.defender.cfa", &["cis:10.1", "nist:PR.DS-01", "iso:A.8.7", "ce:CE.MP"]),
    ("os.defender.network_protection", &["cis:10.1", "nist:PR.IR-01", "iso:A.8.7", "iso:A.8.23", "ce:CE.MP"]),
    ("os.asr.", &["cis:10.1", "nist:PR.PS-01", "iso:A.8.7", "ce:CE.MP"]),
    ("av.", &["cis:10.1", "nist:DE.CM-09", "iso:A.8.7", "ce:CE.MP"]),
    ("av.rules.status", &["cis:10.2", "nist:DE.CM-09", "iso:A.8.7", "ce:CE.MP"]),
    ("av.content.age", &["cis:10.2", "nist:DE.CM-09", "iso:A.8.7", "ce:CE.MP"]),
    ("av.quarantine.", &["cis:10.1", "nist:RS.MI-01", "iso:A.8.7", "ce:CE.MP"]),
    ("os.appcontrol.", &["cis:2.3", "nist:PR.PS-05", "iso:A.8.19", "ce:CE.MP"]),
    ("os.drivers.vulnerable", &["nist:ID.RA-01", "nist:PR.PS-05", "iso:A.8.7", "iso:A.8.8", "ce:CE.MP"]),
    ("os.persistence.", &["nist:DE.CM-09", "iso:A.8.7", "iso:A.8.16", "ce:CE.MP"]),
    // Encryption
    ("os.storage.", &["nist:PR.PS-01", "nist:PR.PS-02", "iso:A.8.9"]),
    ("os.health.", &["nist:PR.PS-01", "iso:A.8.9"]),
    ("os.health.startup", &["nist:PR.PS-01", "nist:DE.CM-09", "iso:A.8.9"]),
    // Machine health (wave 5): configuration state, like the storage reports. Defender's load and
    // drive wear are not malware or backup controls, so they never count against those.
    ("hw.disk.", &["nist:PR.PS-01", "iso:A.8.9"]),
    ("os.power.", &["nist:PR.PS-01", "iso:A.8.9"]),
    ("os.search.", &["nist:PR.PS-01", "iso:A.8.9"]),
    ("os.defender.dev_load", &["nist:PR.PS-01", "iso:A.8.9"]),
    ("sw.browser.bloat", &["nist:PR.PS-01", "iso:A.8.9"]),
    ("os.bitlocker.", &["cis:3.6", "nist:PR.DS-01", "iso:A.8.1", "iso:A.8.24"]),
    ("os.encryption.", &["cis:3.6", "nist:PR.DS-01", "iso:A.8.1", "iso:A.8.24"]),
    // Hardening
    ("os.hardening.", &["cis:4.1", "nist:PR.PS-01", "iso:A.8.9", "ce:CE.SC"]),
    ("os.hardening.autorun", &["cis:10.3", "nist:PR.PS-01", "iso:A.7.10", "ce:CE.MP"]),
    ("os.hardening.uac", &["cis:5.4", "nist:PR.AA-05", "iso:A.8.2", "ce:CE.UAC"]),
    ("os.hardening.smartscreen", &["cis:10.1", "nist:PR.PS-05", "iso:A.8.7", "iso:A.8.23", "ce:CE.MP"]),
    ("os.hardening.ps_scriptblock_logging", &["cis:8.2", "nist:PR.PS-04", "iso:A.8.15"]),
    ("os.hardening.ps_module_logging", &["cis:8.2", "nist:PR.PS-04", "iso:A.8.15"]),
    ("os.hardening.ps_transcription", &["cis:8.2", "nist:PR.PS-04", "iso:A.8.15"]),
    ("os.hardening.process_cmdline_audit", &["cis:8.2", "nist:PR.PS-04", "iso:A.8.15"]),
    ("os.hardening.auditd", &["cis:8.2", "nist:PR.PS-04", "iso:A.8.15"]),
    ("os.hardening.exploit_protection", &["cis:4.1", "nist:PR.PS-01", "iso:A.8.7", "iso:A.8.9", "ce:CE.SC"]),
    ("os.office.", &["cis:4.1", "nist:PR.PS-01", "iso:A.8.9", "ce:CE.SC"]),
    ("os.legacy.", &["cis:4.1", "nist:PR.DS-02", "iso:A.8.24", "ce:CE.SC"]),
    ("os.crypto.", &["cis:4.1", "nist:PR.DS-02", "iso:A.8.24", "ce:CE.SC"]),
    ("os.dc.", &["cis:4.1", "nist:PR.PS-01", "nist:PR.AA-03", "iso:A.8.5", "iso:A.8.9", "ce:CE.SC"]),
    ("os.privacy.", &["nist:PR.DS-01", "iso:A.8.12", "ce:CE.SC"]),
    ("os.inventory.", &["cis:2.1", "nist:ID.AM-02", "iso:A.5.9"]),
    ("os.device.", &["nist:ID.AM-01", "iso:A.8.1"]),
    // Browsers
    ("os.browser.", &["cis:9.1", "nist:PR.PS-01", "iso:A.8.9", "ce:CE.SC"]),
    ("os.browser.ie11", &["cis:2.2", "cis:9.1", "nist:PR.PS-02", "iso:A.8.8", "ce:CE.SUM"]),
    ("sw.browser.extensions", &["nist:PR.PS-05", "iso:A.8.19", "ce:CE.SC"]),
    ("sw.browser.safebrowsing", &["nist:DE.CM-09", "iso:A.8.23", "ce:CE.MP"]),
    // Backups
    ("os.backup.", &["cis:11.2", "nist:PR.DS-11", "iso:A.8.13"]),
    // Accounts and sign-in
    ("os.accounts.", &["cis:5.4", "nist:PR.AA-05", "iso:A.8.2", "ce:CE.UAC"]),
    ("os.accounts.guest", &["cis:4.7", "nist:PR.AA-05", "iso:A.5.18", "ce:CE.UAC"]),
    ("os.accounts.builtin_admin", &["cis:4.7", "cis:5.4", "nist:PR.AA-05", "iso:A.8.2", "ce:CE.UAC"]),
    ("os.accounts.no_password", &["cis:5.2", "nist:PR.AA-01", "iso:A.5.17", "ce:CE.UAC"]),
    ("os.accounts.laps", &["cis:5.2", "nist:PR.AA-01", "iso:A.5.17", "ce:CE.UAC"]),
    ("os.ssh.", &["cis:4.6", "nist:PR.AA-03", "iso:A.8.5", "ce:CE.SC"]),
    ("os.ssh.root_login", &["cis:4.6", "cis:5.4", "nist:PR.AA-05", "iso:A.8.2", "ce:CE.UAC"]),
    ("os.identity.", &["cis:5.2", "nist:PR.AA-01", "iso:A.5.17", "ce:CE.UAC"]),
    ("os.identity.screen_lock", &["cis:4.3", "nist:PR.PS-01", "iso:A.8.1", "ce:CE.SC"]),
    ("os.identity.sleep_lock", &["cis:4.3", "nist:PR.PS-01", "iso:A.8.1", "ce:CE.SC"]),
    ("os.identity.autologon", &["cis:4.1", "nist:PR.AA-03", "iso:A.8.5", "ce:CE.SC"]),
    ("os.identity.hello", &["nist:PR.AA-03", "iso:A.8.5", "ce:CE.UAC"]),
    ("os.identity.online_account", &["nist:PR.AA-03", "iso:A.8.5", "ce:CE.UAC"]),
    ("os.identity.cached_logons", &["cis:4.1", "nist:PR.PS-01", "iso:A.8.5", "ce:CE.SC"]),
    ("os.identity.no_lm_hash", &["cis:4.1", "nist:PR.AA-01", "iso:A.8.5", "ce:CE.SC"]),
    ("os.identity.restrict_anonymous", &["cis:4.1", "nist:PR.AA-05", "iso:A.5.15", "ce:CE.SC"]),
    ("os.identity.always_install_elevated", &["cis:5.4", "nist:PR.AA-05", "iso:A.8.2", "ce:CE.UAC"]),
    ("os.identity.hidden_accounts", &["cis:5.1", "nist:PR.AA-01", "iso:A.5.18", "ce:CE.UAC"]),
    ("os.identity.docker_group", &["cis:5.4", "nist:PR.AA-05", "iso:A.8.2", "ce:CE.UAC"]),
    ("os.identity.unattend", &["cis:5.2", "nist:PR.AA-01", "iso:A.5.17", "ce:CE.SC"]),
    // Software
    ("sw.inventory", &["cis:2.1", "nist:ID.AM-02", "iso:A.5.9"]),
    ("sw.vuln.", &["cis:7.4", "nist:ID.RA-01", "iso:A.8.8", "ce:CE.SUM"]),
    ("sw.drivers.", &["cis:10.1", "nist:ID.RA-01", "iso:A.8.7", "ce:CE.MP"]),
    ("sw.eol", &["cis:2.2", "nist:PR.PS-02", "iso:A.8.8", "ce:CE.SUM"]),
    ("sw.updates", &["cis:7.4", "nist:PR.PS-02", "iso:A.8.8", "ce:CE.SUM"]),
    ("sw.winget.", &["cis:7.4", "nist:PR.PS-02", "iso:A.8.8", "ce:CE.SUM"]),
    ("sw.ai.", &["nist:PR.PS-05", "iso:A.8.19", "ce:CE.SC"]),
    // AI tools (wave 4): inventory, the approved list, settings, secrets in MCP configs, model files, the monitor.
    ("sw.ai.tools", &["cis:2.1", "nist:ID.AM-02", "iso:A.5.9"]),
    ("sw.ai.approved", &["cis:2.3", "nist:PR.PS-05", "iso:A.8.19", "ce:CE.SC"]),
    ("sw.ai.config", &["nist:PR.PS-01", "nist:PR.AA-05", "iso:A.8.9", "ce:CE.SC"]),
    ("sw.ai.mcp", &["nist:PR.PS-05", "nist:PR.AA-01", "iso:A.8.19", "iso:A.5.17", "ce:CE.SC"]),
    ("sw.ai.models", &["nist:DE.CM-09", "iso:A.8.7", "ce:CE.MP"]),
    ("sw.ai.changes", &["nist:DE.CM-09", "iso:A.8.16"]),
    // Developer tools, Docker and browsers (wave 2).
    ("sw.dev.", &["nist:PR.PS-01", "iso:A.8.9", "ce:CE.SC"]),
    ("sw.browser.notifications", &["nist:DE.CM-09", "iso:A.8.23", "ce:CE.MP"]),
    ("net.docker.", &["cis:4.1", "nist:PR.IR-01", "iso:A.8.20", "ce:CE.FW", "ce:CE.SC"]),
    ("os.identity.docker_access", &["cis:5.4", "nist:PR.AA-05", "iso:A.8.2", "ce:CE.UAC"]),
    ("sw.remote.", &["cis:2.3", "nist:PR.AA-05", "iso:A.5.15", "iso:A.8.19", "ce:CE.SC"]),
    // Network
    ("net.firewall.", &["cis:4.4", "cis:4.5", "nist:PR.IR-01", "iso:A.8.20", "ce:CE.FW"]),
    ("net.ports.", &["cis:4.1", "nist:PR.IR-01", "iso:A.8.20", "ce:CE.FW", "ce:CE.SC"]),
    ("net.remote.", &["cis:4.1", "nist:PR.IR-01", "iso:A.8.20", "ce:CE.FW", "ce:CE.SC"]),
    ("net.wifi.", &["nist:PR.DS-02", "nist:PR.IR-01", "iso:A.8.20", "ce:CE.SC"]),
    ("net.dns.", &["cis:9.2", "nist:PR.IR-01", "iso:A.8.20", "iso:A.8.23"]),
    ("net.proxy.", &["nist:DE.CM-09", "iso:A.8.20", "ce:CE.SC"]),
    ("net.hosts.", &["nist:DE.CM-09", "iso:A.8.20", "ce:CE.MP"]),
    ("net.certs.", &["nist:PR.DS-02", "iso:A.8.24", "ce:CE.SC"]),
    ("net.ai.", &["cis:4.1", "nist:PR.IR-01", "nist:PR.PS-05", "iso:A.8.20", "ce:CE.FW", "ce:CE.SC"]),
    ("net.router.", &["cis:4.1", "nist:PR.IR-01", "iso:A.8.20", "ce:CE.FW"]),
];

fn parse_ref(r: &str) -> Option<&'static Control> {
    let (fw, id) = r.split_once(':')?;
    let fw = match fw {
        "cis" => CIS,
        "nist" => NIST,
        "iso" => ISO,
        "ce" => CE,
        _ => return None,
    };
    control(fw, id)
}

/// The controls a check produces evidence for (empty if none fits).
pub fn controls_for(check_id: &str) -> Vec<&'static Control> {
    RULES
        .iter()
        .filter(|(p, _)| check_id.starts_with(p))
        .max_by_key(|(p, _)| p.len())
        .map(|(_, refs)| refs.iter().filter_map(|r| parse_ref(r)).collect())
        .unwrap_or_default()
}

/// Where a control stands on this machine, from the checks mapped to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlState {
    /// A mapped check fails.
    Failing,
    /// A mapped check warns.
    Attention,
    /// Every mapped check passes (or the problem is accepted ◆).
    Aligned,
    /// The mapped checks could not run.
    Unknown,
    /// No mapped check ran on this machine.
    NotAssessed,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ControlCoverage {
    pub id: &'static str,
    pub topic: &'static str,
    pub state: ControlState,
    /// Check ids that ran and map here.
    pub checks: Vec<String>,
    pub failed: usize,
    pub warnings: usize,
    pub passed: usize,
    pub accepted: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FrameworkCoverage {
    pub framework: Framework,
    pub title: &'static str,
    pub controls: Vec<ControlCoverage>,
    /// Controls with at least one check that ran.
    pub assessed: usize,
    pub aligned: usize,
}

/// Per framework, every catalogue control with the state of its checks.
pub fn coverage(report: &Report, acceptances: &[Acceptance]) -> Vec<FrameworkCoverage> {
    // control -> (checks, [failed, warn, pass, accepted, errors])
    type Tally = (BTreeSet<String>, [usize; 5]);
    let mut acc: BTreeMap<(Framework, &str), Tally> = BTreeMap::new();
    for run in &report.runs {
        let mapped = controls_for(&run.check_id);
        if mapped.is_empty() {
            continue;
        }
        for f in &run.findings {
            let accepted = f.is_problem() && acceptances.iter().any(|a| a.covers(f));
            for ctl in &mapped {
                let e = acc.entry((ctl.framework, ctl.id)).or_default();
                e.0.insert(run.check_id.clone());
                let slot = match (accepted, f.status) {
                    (true, _) => 3,
                    (_, Status::Fail) => 0,
                    (_, Status::Warn) => 1,
                    (_, Status::Pass) | (_, Status::NotApplicable) => 2,
                    (_, Status::Error) => 4,
                };
                e.1[slot] += 1;
            }
        }
    }
    Framework::ALL
        .iter()
        .map(|&fw| {
            let controls: Vec<ControlCoverage> = CATALOGUE
                .iter()
                .filter(|c| c.framework == fw)
                .map(|c| {
                    let (checks, n) = acc.remove(&(fw, c.id)).unwrap_or_default();
                    let state = if checks.is_empty() {
                        ControlState::NotAssessed
                    } else if n[0] > 0 {
                        ControlState::Failing
                    } else if n[1] > 0 {
                        ControlState::Attention
                    } else if n[2] + n[3] > 0 {
                        ControlState::Aligned
                    } else {
                        ControlState::Unknown
                    };
                    ControlCoverage {
                        id: c.id,
                        topic: c.topic,
                        state,
                        checks: checks.into_iter().collect(),
                        failed: n[0],
                        warnings: n[1],
                        passed: n[2],
                        accepted: n[3],
                    }
                })
                .collect();
            FrameworkCoverage {
                framework: fw,
                title: fw.title(),
                assessed: controls.iter().filter(|c| c.state != ControlState::NotAssessed).count(),
                aligned: controls.iter().filter(|c| c.state == ControlState::Aligned).count(),
                controls,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Domain, Finding, Severity};
    use crate::runner::CheckRun;

    #[test]
    fn every_rule_names_catalogue_controls_and_every_control_is_reachable() {
        let mut used = BTreeSet::new();
        for (prefix, refs) in RULES {
            assert!(!refs.is_empty(), "{prefix}: no controls");
            for r in *refs {
                let ctl = parse_ref(r).unwrap_or_else(|| panic!("{prefix}: unknown control {r}"));
                used.insert((ctl.framework, ctl.id));
            }
        }
        for c in CATALOGUE {
            assert!(used.contains(&(c.framework, c.id)), "{:?} {} has no check", c.framework, c.id);
        }
        let mut seen = BTreeSet::new();
        for (prefix, _) in RULES {
            assert!(seen.insert(*prefix), "{prefix} twice");
        }
    }

    #[test]
    fn every_framework_reaches_most_mapped_checks() {
        // Checks with no fitting control in a framework are allowed; a check
        // that fits no framework at all should be rare and deliberate.
        let unmapped: Vec<&str> = crate::frameworks::MAPPINGS.iter().map(|m| m.check_id).filter(|id| controls_for(id).is_empty()).collect();
        assert!(unmapped.is_empty(), "checks without any control: {unmapped:?}");
    }

    #[test]
    fn the_longest_prefix_wins() {
        let ids = |check: &str| controls_for(check).iter().map(|c| format!("{:?}:{}", c.framework, c.id)).collect::<Vec<_>>();
        assert!(ids("os.hardening.uac").contains(&"CisV8Ig1:5.4".to_string()));
        assert!(!ids("os.hardening.uac").contains(&"CisV8Ig1:4.1".to_string()));
        assert!(ids("os.hardening.smb1").contains(&"CisV8Ig1:4.1".to_string()));
        assert!(controls_for("zz.unknown").is_empty());
    }

    #[test]
    fn coverage_states() {
        let f = |id: &str, st| Finding::new(id, Domain::Os, Severity::High, st, "x");
        let runs = vec![
            CheckRun {
                check_id: "net.firewall.profiles".into(),
                title: "t".into(),
                duration_ms: 1,
                findings: vec![f("net.firewall.profiles", Status::Pass)],
            },
            CheckRun {
                check_id: "os.update.pending".into(),
                title: "t".into(),
                duration_ms: 1,
                findings: vec![f("os.update.pending", Status::Fail)],
            },
            CheckRun {
                check_id: "os.backup.recent".into(),
                title: "t".into(),
                duration_ms: 1,
                findings: vec![f("os.backup.recent", Status::Error)],
            },
        ];
        let report = Report {
            started_at: khandaq_time::UtcTimestamp::now(),
            duration_ms: 1,
            elevated: true,
            platform: crate::platform::PlatformInfo::detect(),
            score: crate::score::compute(runs.iter().flat_map(|r| r.findings.iter())),
            runs,
        };
        let cov = coverage(&report, &[]);
        assert_eq!(cov.len(), 4);
        let ce = cov.iter().find(|c| c.framework == CE).unwrap();
        let state = |id: &str| ce.controls.iter().find(|c| c.id == id).unwrap().state;
        assert_eq!(state("CE.FW"), ControlState::Aligned);
        assert_eq!(state("CE.SUM"), ControlState::Failing);
        assert_eq!(state("CE.MP"), ControlState::NotAssessed);
        let cis = cov.iter().find(|c| c.framework == CIS).unwrap();
        assert_eq!(cis.controls.iter().find(|c| c.id == "11.2").unwrap().state, ControlState::Unknown);
        assert_eq!(ce.assessed, 2);
        assert_eq!(ce.aligned, 1);

        // An accepted failure counts as aligned (◆), not failing.
        let accept = Acceptance {
            check_id: "os.update.pending".into(),
            subject: None,
            by: "admin".into(),
            at: khandaq_time::UtcTimestamp::now(),
            note: None,
            review_on: None,
        };
        let cov = coverage(&report, &[accept]);
        let ce = cov.iter().find(|c| c.framework == CE).unwrap();
        let sum = ce.controls.iter().find(|c| c.id == "CE.SUM").unwrap();
        assert_eq!((sum.state, sum.accepted), (ControlState::Aligned, 1));
    }
}
