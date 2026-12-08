//! Event logging and legacy components from the Essential Eight user
//! application hardening strategy: process-creation events with command
//! lines, PowerShell module logging and transcription (ML2 for
//! internet-facing servers, ML3 for workstations), and .NET Framework 3.5
//! removed (ML3).

use khandaq_core::{Check, CheckMeta, Finding, Severity};

use crate::util::{Spec, probe};

const AUDIT_DOCS: &str = "https://learn.microsoft.com/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing";

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.hardening.process_cmdline_audit",
            title: "Process creation logged with command lines",
            severity: Severity::Low,
            description: "Logging every new process with its command line shows what an attacker ran, which is central to investigating an incident.",
            requires_admin: false,
            interval_mins: 24 * 60,
        }
        .build(probe!(live::cmdline)),
        Spec {
            id: "os.hardening.ps_module_logging",
            title: "PowerShell module logging",
            severity: Severity::Low,
            description: "Module logging records the PowerShell commands that run, including those from modules attackers load.",
            requires_admin: false,
            interval_mins: 24 * 60,
        }
        .build(probe!(live::module_logging)),
        Spec {
            id: "os.hardening.ps_transcription",
            title: "PowerShell transcription",
            severity: Severity::Low,
            description: "Transcription saves the full input and output of every PowerShell session to files for later investigation.",
            requires_admin: false,
            interval_mins: 24 * 60,
        }
        .build(probe!(live::transcription)),
        Spec {
            id: "os.hardening.netfx3",
            title: ".NET Framework 3.5 removed",
            severity: Severity::Low,
            description: ".NET Framework 3.5 (with 2.0 and 3.0) lacks the AMSI scanning of later versions, so attackers use it to run code unseen.",
            requires_admin: false,
            interval_mins: 24 * 60,
        }
        .build(probe!(live::netfx3)),
    ]
}

/// Whether the "Audit Process Creation" subcategory logs successes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditState {
    On,
    Off,
    /// Reading audit policy needs administrator rights.
    Unreadable,
}

/// `include_cmdline`: `ProcessCreationIncludeCmdLine_Enabled`; `sysmon`: a
/// Sysmon service is running, which records process creation with command
/// lines on its own (event 1).
pub fn evaluate_cmdline(meta: &CheckMeta, include_cmdline: Option<u32>, audit: AuditState, sysmon: bool, elevated: bool) -> Finding {
    let fix = "Enable 'Audit Process Creation' (Success) under Advanced Audit Policy > Detailed Tracking, and the policy \
               'Include command line in process creation events', then forward the Security log to a central collector.";
    let f = if sysmon {
        meta.pass("Sysmon records process creation with command lines").key("sum.os.hardening.process_cmdline_audit.sysmon", &[])
    } else if include_cmdline != Some(1) {
        meta.warn("Process creation events do not record command lines")
            .key("sum.os.hardening.process_cmdline_audit.no_cmdline", &[])
            .remediation(fix)
    } else {
        match audit {
            AuditState::On => {
                meta.pass("Process creation is audited with command lines").key("sum.os.hardening.process_cmdline_audit.on", &[])
            }
            AuditState::Off => meta
                .warn("Command lines are set to be recorded, but process creation auditing is off")
                .key("sum.os.hardening.process_cmdline_audit.audit_off", &[])
                .remediation(fix),
            AuditState::Unreadable if !elevated => meta
                .error(
                    "Command lines are set to be recorded; whether process creation is audited can only be read with administrator rights",
                )
                .key("sum.os.hardening.process_cmdline_audit.needs_admin", &[])
                .evidence("reason", khandaq_core::score::NOT_ELEVATED_REASON),
            AuditState::Unreadable => meta
                .error("Could not read the audit policy for process creation")
                .key("sum.os.hardening.process_cmdline_audit.unreadable", &[]),
        }
    };
    f.evidence("ProcessCreationIncludeCmdLine_Enabled", include_cmdline.map_or("unset".into(), |v| v.to_string()))
        .evidence("audit_process_creation", format!("{audit:?}"))
        .evidence("sysmon", sysmon)
        .reference(AUDIT_DOCS)
}

/// `EnableModuleLogging` and the value names under `ModuleLogging\ModuleNames`.
pub fn evaluate_module_logging(meta: &CheckMeta, enabled: Option<u32>, modules: &[String]) -> Finding {
    let all = modules.iter().any(|m| m.trim() == "*");
    let fix = "Enable the policy Windows Components > Windows PowerShell > Turn on Module Logging, with module name '*'.";
    let f = match (enabled, all) {
        (Some(1), true) => meta.pass("PowerShell module logging is on for all modules").key("sum.os.hardening.ps_module_logging.on", &[]),
        (Some(1), false) => meta
            .warn("PowerShell module logging is on, but not for all modules ('*')")
            .key("sum.os.hardening.ps_module_logging.partial", &[])
            .remediation(fix),
        _ => meta.warn("PowerShell module logging is off").key("sum.os.hardening.ps_module_logging.off", &[]).remediation(fix),
    };
    f.evidence("EnableModuleLogging", enabled.map_or("unset".into(), |v| v.to_string()))
        .evidence("ModuleNames", if modules.is_empty() { "(none)".into() } else { modules.join(", ") })
}

pub fn evaluate_transcription(meta: &CheckMeta, enabled: Option<u32>, output_directory: Option<&str>) -> Finding {
    let f = if enabled == Some(1) {
        meta.pass("PowerShell transcription is on").key("sum.os.hardening.ps_transcription.on", &[])
    } else {
        meta.warn("PowerShell transcription is off").key("sum.os.hardening.ps_transcription.off", &[]).remediation(
            "Enable the policy Windows Components > Windows PowerShell > Turn on PowerShell Transcription, writing to a protected folder or share.",
        )
    };
    f.evidence("EnableTranscripting", enabled.map_or("unset".into(), |v| v.to_string()))
        .evidence("OutputDirectory", output_directory.unwrap_or("default (each user's Documents)"))
}

/// `InstallState` of `NetFx3` (and `NetFx3ServerFeatures` on servers).
pub fn evaluate_netfx3(meta: &CheckMeta, features: &[(String, u32)]) -> Finding {
    let f = if features.iter().any(|(_, s)| *s == 1) {
        meta.warn(".NET Framework 3.5 is installed").key("sum.os.hardening.netfx3.installed", &[]).remediation(
            "Turn off '.NET Framework 3.5 (includes .NET 2.0 and 3.0)' in Turn Windows features on or off, unless an application still needs it.",
        )
    } else {
        meta.pass(".NET Framework 3.5 is not installed").key("sum.os.hardening.netfx3.absent", &[])
    };
    let states: Vec<String> = features.iter().map(|(n, s)| format!("{n}={s}")).collect();
    f.evidence("features", if states.is_empty() { "not present".into() } else { states.join("; ") })
}

#[cfg(windows)]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::*;
    use crate::util::win;

    const PS: &str = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell";

    /// Audit Process Creation: {0CCE922B-69AE-11D9-BED3-505054503030}.
    fn process_creation_audit() -> AuditState {
        use windows::Win32::Foundation::{CloseHandle, HANDLE, LUID};
        use windows::Win32::Security::Authentication::Identity::{AUDIT_POLICY_INFORMATION, AuditFree, AuditQuerySystemPolicy};
        use windows::Win32::Security::{
            AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, SE_SECURITY_NAME,
            TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
        };
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        use windows::core::GUID;

        const PROCESS_CREATION: GUID = GUID::from_u128(0x0cce922b_69ae_11d9_bed3_505054503030);
        const POLICY_AUDIT_EVENT_SUCCESS: u32 = 1;
        unsafe {
            // auditpol does the same: the query needs SeSecurityPrivilege enabled in our own token,
            // which is put back as it was afterwards.
            let mut token = HANDLE::default();
            let mut previous = TOKEN_PRIVILEGES::default();
            let mut adjusted = false;
            if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token).is_ok() {
                let mut luid = LUID::default();
                if LookupPrivilegeValueW(None, SE_SECURITY_NAME, &mut luid).is_ok() {
                    let privileges = TOKEN_PRIVILEGES {
                        PrivilegeCount: 1,
                        Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
                    };
                    let mut len = 0u32;
                    adjusted = AdjustTokenPrivileges(
                        token,
                        false,
                        Some(&privileges),
                        size_of::<TOKEN_PRIVILEGES>() as u32,
                        Some(&mut previous),
                        Some(&mut len),
                    )
                    .is_ok();
                }
            }
            let mut info: *mut AUDIT_POLICY_INFORMATION = std::ptr::null_mut();
            let read = AuditQuerySystemPolicy(&[PROCESS_CREATION], &mut info) != 0 && !info.is_null();
            if adjusted && previous.PrivilegeCount > 0 {
                let _ = AdjustTokenPrivileges(token, false, Some(&previous), 0, None, None);
            }
            if !token.is_invalid() {
                let _ = CloseHandle(token);
            }
            if !read {
                return AuditState::Unreadable;
            }
            let on = (*info).AuditingInformation & POLICY_AUDIT_EVENT_SUCCESS != 0;
            AuditFree(info.cast());
            if on { AuditState::On } else { AuditState::Off }
        }
    }

    pub fn cmdline(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let include = win::dword(
            &win::hklm(),
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit",
            "ProcessCreationIncludeCmdLine_Enabled",
        );
        let sysmon = ["Sysmon64", "Sysmon"].iter().any(|s| win::service_running(s) == Some(true));
        let audit = if sysmon || include != Some(1) { AuditState::Unreadable } else { process_creation_audit() };
        Ok(vec![evaluate_cmdline(meta, include, audit, sysmon, ctx.is_elevated)])
    }

    pub fn module_logging(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let hklm = win::hklm();
        let enabled = win::dword(&hklm, &format!(r"{PS}\ModuleLogging"), "EnableModuleLogging");
        let modules: Vec<String> = win::open(&hklm, &format!(r"{PS}\ModuleLogging\ModuleNames"))
            .map(|k| k.enum_values().filter_map(Result::ok).map(|(name, _)| name).collect())
            .unwrap_or_default();
        Ok(vec![evaluate_module_logging(meta, enabled, &modules)])
    }

    pub fn transcription(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let hklm = win::hklm();
        let key = format!(r"{PS}\Transcription");
        let dir = win::string(&hklm, &key, "OutputDirectory").filter(|d| !d.trim().is_empty());
        Ok(vec![evaluate_transcription(meta, win::dword(&hklm, &key, "EnableTranscripting"), dir.as_deref())])
    }

    pub fn netfx3(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(vec![evaluate_netfx3(meta, &win::optional_features(&["NetFx3", "NetFx3ServerFeatures"])?)])
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;

    fn meta(id: &str) -> CheckMeta {
        checks().into_iter().find(|c| c.meta().id == id).unwrap().meta().clone()
    }

    #[test]
    fn cmdline() {
        let m = meta("os.hardening.process_cmdline_audit");
        assert_eq!(evaluate_cmdline(&m, None, AuditState::Unreadable, false, false).status, Status::Warn);
        assert_eq!(evaluate_cmdline(&m, Some(1), AuditState::On, false, true).status, Status::Pass);
        assert_eq!(evaluate_cmdline(&m, Some(1), AuditState::Off, false, true).status, Status::Warn);
        assert_eq!(evaluate_cmdline(&m, None, AuditState::Unreadable, true, false).status, Status::Pass, "Sysmon");
        // Configured, but a standard user cannot read the audit policy: unknown, never a pass.
        let f = evaluate_cmdline(&m, Some(1), AuditState::Unreadable, false, false);
        assert_eq!((f.status, f.evidence["reason"].as_str()), (Status::Error, khandaq_core::score::NOT_ELEVATED_REASON));
        assert!(!evaluate_cmdline(&m, Some(1), AuditState::Unreadable, false, true).evidence.contains_key("reason"));
    }

    #[test]
    fn powershell_logging() {
        let m = meta("os.hardening.ps_module_logging");
        assert_eq!(evaluate_module_logging(&m, Some(1), &["*".into()]).status, Status::Pass);
        assert_eq!(evaluate_module_logging(&m, Some(1), &["Microsoft.PowerShell.*".into()]).status, Status::Warn);
        assert_eq!(evaluate_module_logging(&m, None, &["*".into()]).status, Status::Warn);
        let t = meta("os.hardening.ps_transcription");
        assert_eq!(evaluate_transcription(&t, Some(1), Some(r"\\logs\ps$")).status, Status::Pass);
        assert_eq!(evaluate_transcription(&t, Some(0), None).status, Status::Warn);
    }

    #[test]
    fn netfx3() {
        let m = meta("os.hardening.netfx3");
        let f = |s: u32| vec![("NetFx3".to_string(), s)];
        assert_eq!(evaluate_netfx3(&m, &f(1)).status, Status::Warn);
        assert_eq!(evaluate_netfx3(&m, &f(2)).status, Status::Pass);
        assert_eq!(evaluate_netfx3(&m, &[]).status, Status::Pass);
    }
}
