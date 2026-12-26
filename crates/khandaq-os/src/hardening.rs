//! Windows hardening settings (HARDENING section of the audit script plus
//! Microsoft security baseline / DISA STIG items that are cheap to read).

use khandaq_core::{Check, CheckMeta, Finding, Severity, Targets};

use crate::users::{self, Coverage};
use crate::util::{Spec, probe, with_severity};

const BASELINE: &str = "https://learn.microsoft.com/windows/security/operating-system-security/device-management/windows-security-configuration-framework/windows-security-baselines";

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.hardening.smb1",
            title: "SMBv1 disabled",
            severity: Severity::High,
            description: "SMBv1 is a legacy file-sharing protocol exploited by wormable malware such as WannaCry.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::smb1)),
        Spec {
            id: "os.hardening.lsa_protection",
            title: "LSA protection",
            severity: Severity::Medium,
            description: "Running LSASS as a protected process (RunAsPPL) blocks credential dumping tools.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::lsa_protection)),
        Spec {
            id: "os.hardening.uac",
            title: "User Account Control",
            severity: Severity::High,
            description: "UAC stops programs from silently gaining administrator rights.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::uac)),
        Spec {
            id: "os.hardening.powershell_v2",
            title: "PowerShell 2.0 engine removed",
            severity: Severity::Medium,
            description: "The PowerShell 2.0 engine bypasses script logging and AMSI; attackers downgrade to it.",
            requires_admin: false,
            interval_mins: 24 * 60,
        }
        .build(probe!(live::powershell_v2)),
        Spec {
            id: "os.hardening.wdigest",
            title: "WDigest credential caching",
            severity: Severity::High,
            description: "With WDigest UseLogonCredential set, Windows keeps plaintext passwords in memory.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::wdigest)),
        Spec {
            id: "os.hardening.llmnr",
            title: "LLMNR disabled",
            severity: Severity::Medium,
            description: "LLMNR name resolution lets anyone on the same network capture password hashes.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::llmnr)),
        Spec {
            id: "os.hardening.netbios",
            title: "NetBIOS over TCP/IP",
            severity: Severity::Low,
            description: "NetBIOS name resolution can be poisoned on shared networks like LLMNR.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::netbios)),
        Spec {
            id: "os.hardening.autorun",
            title: "AutoRun / AutoPlay",
            severity: Severity::Low,
            description: "AutoRun and AutoPlay can launch content from inserted media without a deliberate click.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        // Servers have no interactive removable-media users; AutoPlay is moot there.
        .build_for(Targets::WINDOWS_WORKSTATION, probe!(live::autorun)),
        Spec {
            id: "os.hardening.ps_scriptblock_logging",
            title: "PowerShell script block logging",
            severity: Severity::Low,
            description: "Script block logging records the PowerShell code that runs, which is key evidence after an attack.",
            requires_admin: false,
            interval_mins: 24 * 60,
        }
        .build(probe!(live::scriptblock_logging)),
        Spec {
            id: "os.hardening.smartscreen",
            title: "SmartScreen for apps and files",
            severity: Severity::Medium,
            description: "SmartScreen warns before running unrecognised downloaded programs.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::smartscreen)),
    ]
}

/// `Win32_OptionalFeature.InstallState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeatureState {
    Enabled,
    Disabled,
    Absent,
    Unknown,
}

impl FeatureState {
    pub fn from_install_state(v: u32) -> Self {
        match v {
            1 => Self::Enabled,
            2 => Self::Disabled,
            3 => Self::Absent,
            _ => Self::Unknown,
        }
    }
}

/// SMBv1 inputs: the optional feature, the server's `SMB1` parameter, and the
/// SMBv1 client driver (`mrxsmb10`) start type (4 = disabled).
pub fn evaluate_smb1(meta: &CheckMeta, feature: Option<FeatureState>, server_param: Option<u32>, client_start: Option<u32>) -> Finding {
    let server_on = matches!(feature, Some(FeatureState::Enabled)) && server_param != Some(0);
    let client_on = client_start.is_some_and(|s| s != 4);
    let finding = match (server_on, client_on) {
        (false, false) if feature.is_none() && client_start.is_none() => {
            meta.error("Could not determine whether SMBv1 is installed").key("sum.os.hardening.smb1.unknown", &[])
        }
        (false, false) => meta.pass("SMBv1 is not enabled").key("sum.os.hardening.smb1.off", &[]),
        (true, _) => meta.fail("SMBv1 server is enabled").key("sum.os.hardening.smb1.server", &[]),
        (false, true) => meta.fail("SMBv1 client driver is enabled").key("sum.os.hardening.smb1.client", &[]),
    };
    let finding = if finding.is_problem() {
        finding.remediation("Remove the 'SMB 1.0/CIFS File Sharing Support' feature in Turn Windows features on or off, then restart.")
    } else {
        finding
    };
    finding
        .evidence("feature", feature.map_or("unknown".into(), |f| format!("{f:?}")))
        .evidence("server_smb1_param", server_param.map_or("unset".into(), |v| v.to_string()))
        .evidence("mrxsmb10_start", client_start.map_or("absent".into(), |v| v.to_string()))
        .reference(BASELINE)
}

/// First build that enforces `RunAsPPL=2` (Windows 11 22H2). Older builds,
/// including Windows 10 and Server 2016-2022, only honour 1.
pub const LSA_PPL_VALUE2_MIN_BUILD: u32 = 22621;

/// `PROCESS_PROTECTION_LEVEL` of LSASS, from `GetProcessInformation`.
pub const PROTECTION_LEVEL_NONE: u32 = 0xFFFF_FFFE;

/// `RunAsPPL` (and the UEFI-locked `RunAsPPLBoot`) on this `build`, checked
/// against what LSASS is actually running as: `lsass_protection` is its
/// protection level, `None` when it could not be read. Configuration alone
/// never passes, because a blocked plug-in or a pending restart leaves LSASS
/// unprotected.
pub fn evaluate_lsa(
    meta: &CheckMeta,
    build: Option<u32>,
    run_as_ppl: Option<u32>,
    run_as_ppl_boot: Option<u32>,
    lsass_protection: Option<u32>,
) -> Finding {
    let value2_enforced = build.is_some_and(|b| b >= LSA_PPL_VALUE2_MIN_BUILD);
    let enforced = |v: Option<u32>| match v {
        Some(1) => true,
        Some(2) => value2_enforced,
        _ => false,
    };
    let configured = enforced(run_as_ppl) || enforced(run_as_ppl_boot);
    let value2_ignored = !configured && !value2_enforced && (run_as_ppl == Some(2) || run_as_ppl_boot == Some(2));
    let running = lsass_protection.map(|level| level != PROTECTION_LEVEL_NONE);
    let fix = "Turn on Windows Security > Device security > Core isolation > Local Security Authority protection, then restart.";
    let fix_v2 = r"Set HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL to 1 (this Windows build ignores 2), then restart.";
    let finding = match running {
        Some(true) => meta.pass("LSA protection is running (LSASS is a protected process)").key("sum.os.hardening.lsa_protection.on", &[]),
        Some(false) if configured => meta
            .fail("LSA protection is configured but LSASS is not running as a protected process")
            .key("sum.os.hardening.lsa_protection.not_running", &[])
            .remediation("Restart the computer. If it stays off, check Event Viewer > Applications and Services Logs > Microsoft > Windows > CodeIntegrity > Operational for LSA plug-ins that were blocked."),
        _ if value2_ignored => meta.fail("RunAsPPL is 2, which this Windows build does not enforce, so LSASS is unprotected").key("sum.os.hardening.lsa_protection.value2_ignored", &[]).remediation(fix_v2),
        Some(false) => meta.fail("LSA protection (RunAsPPL) is off").key("sum.os.hardening.lsa_protection.off", &[]).remediation(fix),
        None if configured => meta
            .warn("LSA protection is configured, but it could not be confirmed that LSASS is running protected")
            .key("sum.os.hardening.lsa_protection.unconfirmed", &[])
            .remediation("Run the scan as administrator, or check System event 12 from Wininit ('LSASS.exe was started as a protected process')."),
        // 22H2 and later can turn it on by default without the registry value.
        None if value2_enforced => meta.warn("LSA protection is not configured and its running state could not be read").key("sum.os.hardening.lsa_protection.unknown", &[]).remediation(fix),
        None => meta.fail("LSA protection (RunAsPPL) is off").key("sum.os.hardening.lsa_protection.off", &[]).remediation(fix),
    };
    let unset = |v: Option<u32>| v.map_or("unset".into(), |v| v.to_string());
    finding
        .evidence("RunAsPPL", unset(run_as_ppl))
        .evidence("RunAsPPLBoot", unset(run_as_ppl_boot))
        .evidence("build", build.map_or("unknown".into(), |b| b.to_string()))
        .evidence(
            "lsass_protection",
            match lsass_protection {
                None => "unreadable".into(),
                Some(PROTECTION_LEVEL_NONE) => "none".into(),
                Some(level) => format!("level {level}"),
            },
        )
        .reference("https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection")
        .reference(BASELINE)
}

/// [`evaluate_lsa`] for a run that may not be elevated: a standard user
/// cannot open LSASS to read its protection level, so what would be an
/// "unconfirmed" warning is a `not_elevated` error instead (no points lost;
/// an elevated or service scan confirms it).
pub fn evaluate_lsa_as(
    meta: &CheckMeta,
    elevated: bool,
    build: Option<u32>,
    run_as_ppl: Option<u32>,
    run_as_ppl_boot: Option<u32>,
    lsass_protection: Option<u32>,
) -> Finding {
    let f = evaluate_lsa(meta, build, run_as_ppl, run_as_ppl_boot, lsass_protection);
    if elevated || lsass_protection.is_some() || f.status != khandaq_core::Status::Warn {
        return f;
    }
    // The registry, which a standard user can read, says it is on: report
    // that as a note (no points lost) rather than "could not be confirmed"
    // (launch audit S10). Only the running state is left unverified.
    let on = |v: Option<u32>| matches!(v, Some(1)) || (v == Some(2) && build.is_some_and(|b| b >= LSA_PPL_VALUE2_MIN_BUILD));
    if let Some((name, value)) = [("RunAsPPL", run_as_ppl), ("RunAsPPLBoot", run_as_ppl_boot)].into_iter().find(|(_, v)| on(*v)) {
        let value = value.unwrap_or_default().to_string();
        let mut note = meta
            .warn(format!(
                "LSA protection is turned on ({name}={value}); that LSASS is running protected can only be verified with administrator rights"
            ))
            .key("sum.os.hardening.lsa_protection.configured", &[("name", name), ("value", &value)])
            .evidence("runtime", "not verified (needs administrator rights)");
        note.severity = khandaq_core::Severity::Info;
        note.evidence.extend(f.evidence);
        note.references = f.references;
        return note;
    }
    let mut e = meta
        .error("LSA protection could not be confirmed without administrator rights; run Al-Khandaq elevated or as the service")
        .key("sum.os.hardening.lsa_protection.needs_admin", &[])
        .evidence("reason", khandaq_core::score::NOT_ELEVATED_REASON);
    e.evidence.extend(f.evidence);
    e.references = f.references;
    e
}

/// UAC settings; missing values mean the Windows defaults (1, 5, 1).
pub fn evaluate_uac(meta: &CheckMeta, enable_lua: Option<u32>, consent_admin: Option<u32>, secure_desktop: Option<u32>) -> Finding {
    let lua = enable_lua.unwrap_or(1);
    let consent = consent_admin.unwrap_or(5);
    let secure = secure_desktop.unwrap_or(1);
    // `level_id` names the summary key of each level a passing check can report.
    let (level, level_id) = match (consent, secure) {
        (0, _) => ("never notify", "never"),
        (1 | 2, _) => ("always notify", "always"),
        (5, 1) | (3 | 4, 1) => ("notify when apps make changes (default)", "default"),
        (5, _) | (3 | 4, _) => ("notify without dimming the desktop", "no_dim"),
        _ => ("custom", "custom"),
    };
    let fix = "Open Control Panel > User Accounts > Change User Account Control settings and choose the default level or higher.";
    let finding = if lua == 0 {
        meta.fail("User Account Control is disabled").key("sum.os.hardening.uac.off", &[]).remediation(fix)
    } else if consent == 0 {
        with_severity(
            meta.fail("UAC never prompts administrators (elevation is silent)").key("sum.os.hardening.uac.silent", &[]),
            Severity::Medium,
        )
        .remediation(fix)
    } else if secure == 0 {
        with_severity(
            meta.warn("UAC prompts are not shown on the secure desktop").key("sum.os.hardening.uac.no_secure_desktop", &[]),
            Severity::Low,
        )
        .remediation(fix)
    } else {
        meta.pass(format!("UAC is on: {level}")).key(format!("sum.os.hardening.uac.on.{level_id}"), &[])
    };
    finding
        .evidence("EnableLUA", lua)
        .evidence("ConsentPromptBehaviorAdmin", consent)
        .evidence("PromptOnSecureDesktop", secure)
        .evidence("level", level)
}

/// PowerShell 2.0 is shipped as two optional features; either enabled is a finding.
/// Recent Windows 11 builds no longer include it at all.
pub fn evaluate_powershell_v2(meta: &CheckMeta, features: &[(String, FeatureState)]) -> Finding {
    let enabled: Vec<&str> = features.iter().filter(|(_, s)| *s == FeatureState::Enabled).map(|(n, _)| n.as_str()).collect();
    let finding = if enabled.is_empty() {
        meta.pass("The PowerShell 2.0 engine is not installed").key("sum.os.hardening.powershell_v2.absent", &[])
    } else {
        meta.fail("The PowerShell 2.0 engine is installed")
            .key("sum.os.hardening.powershell_v2.installed", &[])
            .remediation("Turn off 'Windows PowerShell 2.0' in Turn Windows features on or off.")
            .reference("DISA STIG WN10-00-000155")
    };
    let states: Vec<String> = features.iter().map(|(n, s)| format!("{n}={s:?}")).collect();
    finding.evidence("features", if states.is_empty() { "not present".into() } else { states.join("; ") })
}

pub fn evaluate_wdigest(meta: &CheckMeta, use_logon_credential: Option<u32>) -> Finding {
    let finding = if use_logon_credential == Some(1) {
        meta.fail("WDigest is set to keep plaintext passwords in memory").key("sum.os.hardening.wdigest.on", &[]).remediation(
            r"Set HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential to 0, then sign out and back in.",
        )
    } else {
        meta.pass("WDigest does not cache plaintext passwords").key("sum.os.hardening.wdigest.off", &[])
    };
    finding
        .evidence("UseLogonCredential", use_logon_credential.map_or("unset".into(), |v| v.to_string()))
        .reference("DISA STIG WN10-CC-000038")
}

/// `EnableMulticast` policy: 0 disables LLMNR; unset means enabled.
pub fn evaluate_llmnr(meta: &CheckMeta, enable_multicast: Option<u32>) -> Finding {
    let finding = if enable_multicast == Some(0) {
        meta.pass("LLMNR is disabled by policy").key("sum.os.hardening.llmnr.off", &[])
    } else {
        meta.warn("LLMNR is enabled").key("sum.os.hardening.llmnr.on", &[])
            .remediation(r"Set the policy Computer Configuration > Administrative Templates > Network > DNS Client > Turn off multicast name resolution to Enabled.")
    };
    finding.evidence("EnableMulticast", enable_multicast.map_or("unset".into(), |v| v.to_string())).reference(BASELINE)
}

/// The NetBT `Interfaces` entries (`Tcpip_{GUID}`) of adapters that are up.
/// The registry keeps an entry for every adapter the machine ever had, so
/// counting them all reports hardware that is long gone.
pub fn active_netbios_interfaces(all: Vec<(String, u32)>, active_guids: &[String]) -> Vec<(String, u32)> {
    all.into_iter()
        .filter(|(name, _)| {
            let guid = name.strip_prefix("Tcpip_").unwrap_or(name);
            active_guids.iter().any(|a| a.eq_ignore_ascii_case(guid))
        })
        .collect()
}

/// A Hyper-V switch only this PC and its virtual machines are on (WSL, Default Switch): NetBIOS
/// there never reaches a network, and Windows makes the adapter anew at each start. A switch
/// bridged to a real network has a gateway and still counts.
#[cfg_attr(not(windows), allow(dead_code))] // reached from the Windows probe and tests only
pub fn host_only_switch(description: &str, has_gateway: bool) -> bool {
    !has_gateway && description.starts_with("Hyper-V Virtual Ethernet Adapter")
}

/// Per-interface `NetbiosOptions` of the active adapters: 0 = DHCP decides
/// (usually on), 1 = on, 2 = off.
pub fn evaluate_netbios(meta: &CheckMeta, interfaces: &[(String, u32)]) -> Finding {
    if interfaces.is_empty() {
        return meta.not_applicable("No network interfaces with NetBIOS settings").key("sum.os.hardening.netbios.none", &[]);
    }
    let on: Vec<&str> = interfaces.iter().filter(|(_, v)| *v != 2).map(|(n, _)| n.as_str()).collect();
    let finding = if on.is_empty() {
        meta.pass("NetBIOS over TCP/IP is disabled on every interface").key("sum.os.hardening.netbios.off", &[])
    } else {
        meta.warn(format!("NetBIOS over TCP/IP may be active on {} of {} {}", on.len(), interfaces.len(), khandaq_core::plural(interfaces.len(), "interface", "interfaces"))).key("sum.os.hardening.netbios.on", &[("count", &on.len().to_string()), ("n", &interfaces.len().to_string())])
            .remediation("In each adapter's IPv4 properties > Advanced > WINS, choose 'Disable NetBIOS over TCP/IP' unless you need legacy file sharing.")
    };
    finding.evidence("interfaces_enabled", on.len()).evidence("interfaces_total", interfaces.len())
}

/// AutoRun is off when `NoDriveTypeAutoRun` covers every drive type (0xFF,
/// machine or user policy); AutoPlay is off when the user disabled it.
pub fn evaluate_autorun(
    meta: &CheckMeta,
    no_drive_type_machine: Option<u32>,
    no_drive_type_user: Option<u32>,
    disable_autoplay: Option<u32>,
) -> Finding {
    let all_drives = |v: Option<u32>| v.is_some_and(|x| x & 0xFF == 0xFF);
    let autorun_off = all_drives(no_drive_type_machine) || all_drives(no_drive_type_user);
    let autoplay_off = disable_autoplay == Some(1);
    let finding = if autorun_off || autoplay_off {
        if autorun_off {
            meta.pass("AutoRun is disabled for all drives").key("sum.os.hardening.autorun.autorun_off", &[])
        } else {
            meta.pass("AutoPlay is turned off").key("sum.os.hardening.autorun.autoplay_off", &[])
        }
    } else {
        meta.warn("AutoPlay is on for removable media")
            .key("sum.os.hardening.autorun.on", &[])
            .remediation("Open Settings > Bluetooth & devices > AutoPlay and turn off 'Use AutoPlay for all media and devices'.")
    };
    let hex = |v: Option<u32>| v.map_or("unset".into(), |x| format!("0x{x:02x}"));
    finding
        .evidence("NoDriveTypeAutoRun_machine", hex(no_drive_type_machine))
        .evidence("NoDriveTypeAutoRun_user", hex(no_drive_type_user))
        .evidence("DisableAutoplay", disable_autoplay.map_or("unset".into(), |v| v.to_string()))
}

/// One user's AutoPlay settings from their own hive.
#[derive(Debug, Clone)]
pub struct UserAutoplay {
    pub user: String,
    pub no_drive_type: Option<u32>,
    pub disable_autoplay: Option<u32>,
}

/// AutoRun/AutoPlay for every user the scan could read. The machine policy
/// covers everyone at once; otherwise each user's own setting decides.
pub fn evaluate_autorun_users(meta: &CheckMeta, machine: Option<u32>, users: &[UserAutoplay], coverage: &Coverage) -> Vec<Finding> {
    if machine.is_some_and(|x| x & 0xFF == 0xFF) {
        return vec![coverage.annotate(evaluate_autorun(meta, machine, None, None))];
    }
    if users.is_empty() {
        let f = meta
            .error("Could not read any user's AutoPlay setting (no user is signed in)")
            .key("sum.os.hardening.autorun.no_users", &[])
            .evidence("NoDriveTypeAutoRun_machine", machine.map_or("unset".into(), |x| format!("0x{x:02x}")));
        return vec![coverage.annotate(f)];
    }
    let findings = users
        .iter()
        .map(|u| {
            let mut f = evaluate_autorun(meta, machine, u.no_drive_type, u.disable_autoplay);
            f.summary = format!("{} for user {}", f.summary, u.user);
            // Each variant has a `<key>.user` form with the user appended.
            if let Some(m) = f.summary_key.as_mut() {
                m.key.push_str(".user");
                m.args.insert("user".into(), u.user.clone());
            }
            coverage.annotate(f.evidence("user", &u.user).evidence("subject", users::subject(&u.user, "AutoPlay")))
        })
        .collect();
    coverage.report_gap(meta, findings)
}

pub fn evaluate_scriptblock_logging(meta: &CheckMeta, enabled: Option<u32>) -> Finding {
    let finding = if enabled == Some(1) {
        meta.pass("PowerShell script block logging is on").key("sum.os.hardening.ps_scriptblock_logging.on", &[])
    } else {
        meta.warn("PowerShell script block logging is off").key("sum.os.hardening.ps_scriptblock_logging.off", &[])
            .remediation("Enable the policy Administrative Templates > Windows Components > Windows PowerShell > Turn on PowerShell Script Block Logging.")
    };
    finding.evidence("EnableScriptBlockLogging", enabled.map_or("unset".into(), |v| v.to_string())).reference(BASELINE)
}

/// Explorer's `SmartScreenEnabled` ("Off" / "Warn" / "RequireAdmin") and the
/// `EnableSmartScreen` policy (0 = off).
pub fn evaluate_smartscreen(meta: &CheckMeta, explorer: Option<&str>, policy: Option<u32>) -> Finding {
    let finding = if policy == Some(0) {
        meta.fail("SmartScreen is turned off by policy").key("sum.os.hardening.smartscreen.policy_off", &[])
    } else if explorer.is_some_and(|v| v.eq_ignore_ascii_case("off")) {
        meta.fail("SmartScreen for apps and files is turned off").key("sum.os.hardening.smartscreen.off", &[])
    } else {
        meta.pass("SmartScreen for apps and files is on").key("sum.os.hardening.smartscreen.on", &[])
    };
    let finding = if finding.is_problem() {
        finding
            .remediation("Open Windows Security > App & browser control > Reputation-based protection and turn on 'Check apps and files'.")
    } else {
        finding
    };
    finding
        .evidence("SmartScreenEnabled", explorer.unwrap_or("unset"))
        .evidence("EnableSmartScreen_policy", policy.map_or("unset".into(), |v| v.to_string()))
}

#[cfg(windows)]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use serde::Deserialize;

    use super::*;
    use crate::util::win;

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct OptionalFeature {
        name: String,
        install_state: Option<u32>,
    }

    fn features(names: &[&str]) -> Result<Vec<(String, FeatureState)>, CheckError> {
        let filter: Vec<String> = names.iter().map(|n| format!("Name='{n}'")).collect();
        let rows: Vec<OptionalFeature> =
            win::query(win::CIMV2, &format!("SELECT Name, InstallState FROM Win32_OptionalFeature WHERE {}", filter.join(" OR ")))?;
        Ok(rows.into_iter().map(|r| (r.name, r.install_state.map_or(FeatureState::Unknown, FeatureState::from_install_state))).collect())
    }

    pub fn smb1(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let hklm = win::hklm();
        // A feature missing from the list means it is not part of this image at all.
        let feature = features(&["SMB1Protocol"]).ok().map(|f| f.first().map_or(FeatureState::Absent, |(_, s)| *s));
        let server = win::dword(&hklm, r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1");
        let client = win::dword(&hklm, r"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start");
        Ok(vec![evaluate_smb1(meta, feature, server, client)])
    }

    pub fn lsa_protection(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let hklm = win::hklm();
        let lsa = r"SYSTEM\CurrentControlSet\Control\Lsa";
        let level = win::dword(&hklm, lsa, "LsaPid").and_then(lsass_protection_level);
        Ok(vec![evaluate_lsa_as(
            meta,
            ctx.is_elevated,
            ctx.platform.build,
            win::dword(&hklm, lsa, "RunAsPPL"),
            win::dword(&hklm, lsa, "RunAsPPLBoot"),
            level,
        )])
    }

    /// Protection level of the LSASS process `pid`, or `None` when it cannot be opened
    /// or is not `%SystemRoot%\System32\lsass.exe`.
    fn lsass_protection_level(pid: u32) -> Option<u32> {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Threading::{
            GetProcessInformation, OpenProcess, PROCESS_NAME_WIN32, PROCESS_PROTECTION_LEVEL_INFORMATION,
            PROCESS_QUERY_LIMITED_INFORMATION, ProcessProtectionLevelInfo, QueryFullProcessImageNameW,
        };
        use windows::core::PWSTR;

        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let image = QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
                .ok()
                .map(|()| String::from_utf16_lossy(&buf[..len as usize]).to_ascii_lowercase());
            let mut info = PROCESS_PROTECTION_LEVEL_INFORMATION::default();
            let read = GetProcessInformation(
                handle,
                ProcessProtectionLevelInfo,
                (&mut info as *mut PROCESS_PROTECTION_LEVEL_INFORMATION).cast(),
                size_of::<PROCESS_PROTECTION_LEVEL_INFORMATION>() as u32,
            );
            let _ = CloseHandle(handle);
            read.ok()?;
            image.filter(|p| p.ends_with(r"\system32\lsass.exe"))?;
            Some(info.ProtectionLevel.0)
        }
    }

    pub fn uac(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let hklm = win::hklm();
        let pol = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
        // Unset means the Windows default; unreadable must not.
        Ok(vec![evaluate_uac(
            meta,
            win::dword_checked(&hklm, pol, "EnableLUA")?,
            win::dword_checked(&hklm, pol, "ConsentPromptBehaviorAdmin")?,
            win::dword_checked(&hklm, pol, "PromptOnSecureDesktop")?,
        )])
    }

    pub fn powershell_v2(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let f = features(&["MicrosoftWindowsPowerShellV2Root", "MicrosoftWindowsPowerShellV2"])?;
        Ok(vec![evaluate_powershell_v2(meta, &f)])
    }

    pub fn wdigest(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let v = win::dword_checked(&win::hklm(), r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential")?;
        Ok(vec![evaluate_wdigest(meta, v)])
    }

    pub fn llmnr(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let v = win::dword(&win::hklm(), r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast");
        Ok(vec![evaluate_llmnr(meta, v)])
    }

    pub fn netbios(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let path = r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces";
        let Some(root) = win::open(&win::hklm(), path) else {
            return Ok(vec![meta.not_applicable("NetBT is not installed").key("sum.os.hardening.netbios.no_netbt", &[])]);
        };
        let interfaces: Vec<(String, u32)> = root
            .enum_keys()
            .filter_map(Result::ok)
            .map(|name| {
                let opt = root.open_subkey(&name).ok().and_then(|k| k.get_value::<u32, _>("NetbiosOptions").ok()).unwrap_or(0);
                (name, opt)
            })
            .collect();
        let known = interfaces.len();
        let active = active_netbios_interfaces(interfaces, &adapters_up()?);
        let ignored = known - active.len();
        Ok(vec![evaluate_netbios(meta, &active).evidence("interfaces_inactive_ignored", ignored)])
    }

    /// GUIDs (`{...}`) of the network adapters that are up, loopback and host-only switches excluded.
    fn adapters_up() -> Result<Vec<String>, CheckError> {
        use windows::Win32::NetworkManagement::IpHelper::{
            GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST,
            GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
        };
        use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
        use windows::Win32::Networking::WinSock::AF_UNSPEC;
        const ERROR_BUFFER_OVERFLOW: u32 = 111;
        const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

        let flags =
            GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_INCLUDE_GATEWAYS;
        let mut size = 16 * 1024u32;
        let mut attempts = 0;
        let buf = loop {
            // u64s: the list needs 8-byte alignment.
            let mut buf = vec![0u64; (size as usize).div_ceil(8)];
            // SAFETY: `buf` is writable for `size` bytes and outlives the call.
            match unsafe { GetAdaptersAddresses(AF_UNSPEC.0 as u32, flags, None, Some(buf.as_mut_ptr().cast()), &mut size) } {
                0 => break buf,
                ERROR_BUFFER_OVERFLOW if attempts < 3 => attempts += 1,
                code => return Err(CheckError::Win32(format!("GetAdaptersAddresses failed: {code}"))),
            }
        };
        let mut up = Vec::new();
        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            // SAFETY: the API linked these nodes inside `buf`, which is still alive.
            let a = unsafe { &*cur };
            cur = a.Next;
            if a.OperStatus == IfOperStatusUp && a.IfType != IF_TYPE_SOFTWARE_LOOPBACK {
                // SAFETY: Description is a NUL-terminated string inside `buf`.
                let description = unsafe { a.Description.to_string() }.unwrap_or_default();
                if super::host_only_switch(&description, !a.FirstGatewayAddress.is_null()) {
                    continue;
                }
                // SAFETY: AdapterName is a NUL-terminated string inside `buf`.
                if let Ok(guid) = unsafe { a.AdapterName.to_string() } {
                    up.push(guid);
                }
            }
        }
        Ok(up)
    }

    pub fn autorun(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let pol = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer";
        let machine = win::dword(&win::hklm(), pol, "NoDriveTypeAutoRun");
        let (people, coverage) = crate::users::users(ctx.is_elevated);
        let per_user: Vec<UserAutoplay> = people
            .iter()
            .filter_map(|u| {
                let hive = u.hive.as_ref()?;
                Some(UserAutoplay {
                    user: u.name.clone(),
                    no_drive_type: win::dword(hive, pol, "NoDriveTypeAutoRun"),
                    disable_autoplay: win::dword(
                        hive,
                        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers",
                        "DisableAutoplay",
                    ),
                })
            })
            .collect();
        Ok(evaluate_autorun_users(meta, machine, &per_user, &coverage))
    }

    pub fn scriptblock_logging(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let v = win::dword(&win::hklm(), r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging");
        Ok(vec![evaluate_scriptblock_logging(meta, v)])
    }

    pub fn smartscreen(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let hklm = win::hklm();
        let explorer = win::string_checked(&hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled")?;
        let policy = win::dword_checked(&hklm, r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen")?;
        Ok(vec![evaluate_smartscreen(meta, explorer.as_deref(), policy)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    #[test]
    fn autorun_is_workstation_only() {
        use crate::util::platform;
        use khandaq_core::Edition;
        let t = meta("os.hardening.autorun").targets;
        assert!(t.includes(&platform(Edition::Workstation, 26100)));
        assert!(!t.includes(&platform(Edition::Server, 20348)));
        assert!(!t.includes(&platform(Edition::DomainController, 20348)));
        // Everything else in this module still runs on servers.
        assert!(meta("os.hardening.smb1").targets.includes(&platform(Edition::DomainController, 20348)));
    }

    fn meta(id: &str) -> CheckMeta {
        checks().into_iter().find(|c| c.meta().id == id).unwrap().meta().clone()
    }

    #[test]
    fn smb1() {
        let m = meta("os.hardening.smb1");
        use FeatureState::*;
        assert_eq!(evaluate_smb1(&m, Some(Absent), None, None).status, Status::Pass);
        assert_eq!(evaluate_smb1(&m, Some(Disabled), None, Some(4)).status, Status::Pass);
        assert_eq!(evaluate_smb1(&m, Some(Enabled), None, Some(2)).status, Status::Fail);
        // Feature installed but the server parameter switches the protocol off; client driver disabled.
        assert_eq!(evaluate_smb1(&m, Some(Enabled), Some(0), Some(4)).status, Status::Pass);
        // Feature state unreadable, client driver on.
        assert_eq!(evaluate_smb1(&m, None, None, Some(3)).status, Status::Fail);
        assert_eq!(evaluate_smb1(&m, None, None, None).status, Status::Error);
    }

    const WIN10_22H2: u32 = 19045;
    const SERVER_2022: u32 = 20348;
    const WIN11_22H2: u32 = 22621;
    const LSA_LIGHT: u32 = 4;

    #[test]
    fn lsa() {
        let m = meta("os.hardening.lsa_protection");
        let s = |build, ppl, boot, level| evaluate_lsa(&m, Some(build), ppl, boot, level).status;
        // Confirmed running wins, whatever the registry says.
        assert_eq!(s(WIN11_22H2, Some(1), None, Some(LSA_LIGHT)), Status::Pass);
        assert_eq!(s(WIN11_22H2, None, None, Some(LSA_LIGHT)), Status::Pass);
        assert_eq!(s(WIN11_22H2, Some(2), None, Some(PROTECTION_LEVEL_NONE)), Status::Fail);
        assert_eq!(s(WIN11_22H2, Some(0), None, Some(PROTECTION_LEVEL_NONE)), Status::Fail);
        assert_eq!(s(WIN10_22H2, None, None, None), Status::Fail);
    }

    /// Second re-review: a standard user's scan lost points for "could not be
    /// confirmed", which only means LSASS cannot be opened unelevated.
    #[test]
    fn unconfirmed_lsa_unelevated_is_not_elevated_not_a_warning() {
        let m = meta("os.hardening.lsa_protection");
        let f = evaluate_lsa_as(&m, false, Some(WIN11_22H2), None, None, None);
        assert_eq!((f.status, f.evidence["reason"].as_str()), (Status::Error, khandaq_core::score::NOT_ELEVATED_REASON));
        assert_eq!(f.evidence["lsass_protection"], "unreadable");
        for ppl in [Some(1), Some(2), None] {
            assert_eq!(evaluate_lsa_as(&m, true, Some(WIN11_22H2), ppl, None, None).status, Status::Warn, "elevated: a real warning");
        }
        // Launch audit S10: RunAsPPL=1 or 2 (on 22H2+) is a definite answer a standard user can
        // read: a note that costs nothing, not "could not be confirmed".
        for ppl in [1, 2] {
            let f = evaluate_lsa_as(&m, false, Some(WIN11_22H2), Some(ppl), None, None);
            assert_eq!((f.status, f.severity), (Status::Warn, Severity::Info), "{ppl}");
            assert!(!f.counts_as_problem());
            assert!(f.summary.starts_with(&format!("LSA protection is turned on (RunAsPPL={ppl})")), "{}", f.summary);
            assert_eq!(f.evidence["runtime"], "not verified (needs administrator rights)");
        }
        // What the registry alone proves still counts unelevated.
        assert_eq!(evaluate_lsa_as(&m, false, Some(WIN10_22H2), None, None, None).status, Status::Fail);
        assert_eq!(evaluate_lsa_as(&m, false, Some(WIN10_22H2), Some(2), None, None).status, Status::Fail);
        assert_eq!(evaluate_lsa_as(&m, false, Some(WIN11_22H2), None, None, Some(LSA_LIGHT)).status, Status::Pass);
    }

    /// Review P0-7: `RunAsPPL=2` passed on every build, but only Windows 11
    /// 22H2+ enforces it, and configuration was never checked against LSASS.
    #[test]
    fn lsa_value_2_is_gated_by_build_and_unconfirmed_never_passes() {
        let m = meta("os.hardening.lsa_protection");
        for build in [WIN10_22H2, SERVER_2022] {
            let f = evaluate_lsa(&m, Some(build), Some(2), None, None);
            assert_eq!(f.status, Status::Fail, "build {build}");
            assert!(f.summary.contains("does not enforce"));
            assert_eq!(evaluate_lsa(&m, Some(build), None, Some(2), None).status, Status::Fail);
            // Value 1 is honoured on old builds, but unconfirmed is only a warning.
            assert_eq!(evaluate_lsa(&m, Some(build), Some(1), None, None).status, Status::Warn);
        }
        let f = evaluate_lsa(&m, Some(WIN11_22H2), Some(2), None, None);
        assert_eq!(f.status, Status::Warn, "configured on 22H2 but unconfirmed");
        assert_eq!(f.evidence["lsass_protection"], "unreadable");
        assert_eq!(evaluate_lsa(&m, None, Some(2), None, None).status, Status::Fail, "unknown build: 2 is not trusted");
        assert_eq!(
            evaluate_lsa(&m, Some(WIN11_22H2), Some(1), None, Some(PROTECTION_LEVEL_NONE)).summary,
            "LSA protection is configured but LSASS is not running as a protected process"
        );
    }

    #[test]
    fn uac_levels() {
        let m = meta("os.hardening.uac");
        let f = evaluate_uac(&m, None, None, None);
        assert_eq!(f.status, Status::Pass);
        assert_eq!(f.evidence["level"], "notify when apps make changes (default)");
        assert_eq!(evaluate_uac(&m, Some(1), Some(2), Some(1)).evidence["level"], "always notify");
        let off = evaluate_uac(&m, Some(0), Some(5), Some(1));
        assert_eq!((off.status, off.severity), (Status::Fail, Severity::High));
        let silent = evaluate_uac(&m, Some(1), Some(0), Some(1));
        assert_eq!((silent.status, silent.severity), (Status::Fail, Severity::Medium));
        let no_dim = evaluate_uac(&m, Some(1), Some(5), Some(0));
        assert_eq!((no_dim.status, no_dim.severity), (Status::Warn, Severity::Low));
    }

    #[test]
    fn powershell_v2() {
        let m = meta("os.hardening.powershell_v2");
        let f = |s| {
            vec![("MicrosoftWindowsPowerShellV2Root".to_string(), s), ("MicrosoftWindowsPowerShellV2".to_string(), FeatureState::Disabled)]
        };
        assert_eq!(evaluate_powershell_v2(&m, &f(FeatureState::Enabled)).status, Status::Fail);
        assert_eq!(evaluate_powershell_v2(&m, &f(FeatureState::Disabled)).status, Status::Pass);
        assert_eq!(evaluate_powershell_v2(&m, &[]).status, Status::Pass);
    }

    #[test]
    fn registry_toggles() {
        assert_eq!(evaluate_wdigest(&meta("os.hardening.wdigest"), Some(1)).status, Status::Fail);
        assert_eq!(evaluate_wdigest(&meta("os.hardening.wdigest"), None).status, Status::Pass);
        assert_eq!(evaluate_llmnr(&meta("os.hardening.llmnr"), Some(0)).status, Status::Pass);
        assert_eq!(evaluate_llmnr(&meta("os.hardening.llmnr"), None).status, Status::Warn);
        assert_eq!(evaluate_scriptblock_logging(&meta("os.hardening.ps_scriptblock_logging"), Some(1)).status, Status::Pass);
        assert_eq!(evaluate_scriptblock_logging(&meta("os.hardening.ps_scriptblock_logging"), Some(0)).status, Status::Warn);
    }

    #[test]
    fn host_only_switches_are_not_a_network() {
        assert!(host_only_switch("Hyper-V Virtual Ethernet Adapter #2", false));
        assert!(!host_only_switch("Hyper-V Virtual Ethernet Adapter", true), "bridged to a real network");
        assert!(!host_only_switch("Example Wi-Fi 6 Adapter", false));
    }

    #[test]
    fn netbios_counts_only_adapters_that_are_up() {
        let all: Vec<(String, u32)> =
            vec![("Tcpip_{AAA-1}".into(), 0), ("Tcpip_{BBB-2}".into(), 2), ("Tcpip_{DEAD-3}".into(), 0), ("Tcpip6_{CCC}".into(), 0)];
        let active = active_netbios_interfaces(all, &["{aaa-1}".to_string(), "{BBB-2}".to_string()]);
        assert_eq!(active, [("Tcpip_{AAA-1}".to_string(), 0), ("Tcpip_{BBB-2}".to_string(), 2)]);
        let f = evaluate_netbios(&meta("os.hardening.netbios"), &active);
        assert_eq!((f.evidence["interfaces_enabled"].as_str(), f.evidence["interfaces_total"].as_str()), ("1", "2"));
        assert!(active_netbios_interfaces(vec![("Tcpip_{GONE}".into(), 0)], &[]).is_empty(), "offline: nothing to count");
    }

    #[test]
    fn netbios() {
        let m = meta("os.hardening.netbios");
        let i = |v: u32| ("Tcpip_{x}".to_string(), v);
        assert_eq!(evaluate_netbios(&m, &[i(2), i(2)]).status, Status::Pass);
        assert_eq!(evaluate_netbios(&m, &[i(2), i(0)]).status, Status::Warn);
        assert_eq!(evaluate_netbios(&m, &[]).status, Status::NotApplicable);
    }

    #[test]
    fn autorun() {
        let m = meta("os.hardening.autorun");
        assert_eq!(evaluate_autorun(&m, Some(0xFF), None, None).status, Status::Pass);
        assert_eq!(evaluate_autorun(&m, None, Some(0xFF), None).status, Status::Pass);
        assert_eq!(evaluate_autorun(&m, Some(0x91), None, Some(1)).status, Status::Pass);
        assert_eq!(evaluate_autorun(&m, Some(0x91), None, Some(0)).status, Status::Warn);
        assert_eq!(evaluate_autorun(&m, None, None, None).status, Status::Warn);
    }

    /// Review P0-7: as SYSTEM the user part came from the SYSTEM profile; now each signed-in user is judged.
    #[test]
    fn autorun_per_user() {
        let m = meta("os.hardening.autorun");
        let u = |user: &str, autoplay| UserAutoplay { user: user.into(), no_drive_type: None, disable_autoplay: autoplay };
        let all = Coverage { all_users: true, hives_not_loaded: vec![], ..Default::default() };
        let f = evaluate_autorun_users(&m, None, &[u("bob", Some(1)), u("alice", None)], &all);
        assert_eq!(f.len(), 2);
        assert_eq!((f[0].status, f[0].evidence["subject"].as_str()), (Status::Pass, r"bob\AutoPlay"));
        assert_eq!((f[1].status, f[1].evidence["subject"].as_str()), (Status::Warn, r"alice\AutoPlay"));
        assert!(f[1].summary.ends_with("for user alice"));
        // Machine policy covers everyone.
        let f = evaluate_autorun_users(&m, Some(0xFF), &[u("alice", None)], &all);
        assert_eq!((f.len(), f[0].status), (1, Status::Pass));
        // Nobody signed in: unknown, not a guess.
        assert_eq!(evaluate_autorun_users(&m, None, &[], &all)[0].status, Status::Error);
        let f = evaluate_autorun_users(&m, None, &[u("me", Some(1))], &Coverage::current_user_only());
        assert_eq!(f[0].evidence["scope"], "current user only");
    }

    #[test]
    fn smartscreen() {
        let m = meta("os.hardening.smartscreen");
        assert_eq!(evaluate_smartscreen(&m, Some("Warn"), None).status, Status::Pass);
        assert_eq!(evaluate_smartscreen(&m, None, None).status, Status::Pass);
        assert_eq!(evaluate_smartscreen(&m, Some("Off"), None).status, Status::Fail);
        assert_eq!(evaluate_smartscreen(&m, Some("Warn"), Some(0)).status, Status::Fail);
    }
}
