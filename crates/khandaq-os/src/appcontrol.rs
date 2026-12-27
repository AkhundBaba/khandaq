//! Application control (Essential Eight ML1): App Control for Business
//! (WDAC), Smart App Control or AppLocker actually enforcing, and PowerShell
//! Constrained Language Mode, which those same policies switch on.
//!
//! The user-mode code integrity state comes from `Win32_DeviceGuard`, which
//! reports what the kernel enforces whatever deployed the policy (Group
//! Policy, Intune, Smart App Control, S mode). AppLocker is read from its
//! Group Policy keys; rules pushed by MDM are not read there, so a running
//! Application Identity service without readable rules is reported as
//! unknown rather than as "no application control".

use khandaq_core::{Check, CheckMeta, Finding, Severity};

use crate::util::{Spec, probe, with_severity};

const WDAC_DOCS: &str =
    "https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/appcontrol";

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.appcontrol.enforced",
            title: "Application control enforced",
            severity: Severity::Medium,
            description: "Application control (App Control for Business, Smart App Control or AppLocker) lets only approved programs run, which stops most malware outright.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::enforced)),
        Spec {
            id: "os.hardening.ps_clm",
            title: "PowerShell Constrained Language Mode",
            severity: Severity::Low,
            description: "Constrained Language Mode, applied by application control script rules, blocks the PowerShell features attackers use to run code in memory.",
            requires_admin: false,
            interval_mins: 24 * 60,
        }
        .build(probe!(live::clm)),
    ]
}

/// One AppLocker rule collection (Exe, Script, …) from Group Policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RuleSet {
    /// Rules in the collection.
    pub rules: usize,
    /// `EnforcementMode`: 0 audit only, 1 enforce; unset with rules present
    /// means "not configured", which AppLocker enforces.
    pub enforcement: Option<u32>,
}

impl RuleSet {
    pub fn enforced(&self) -> bool {
        self.rules > 0 && self.enforcement != Some(0)
    }

    pub fn audit_only(&self) -> bool {
        self.rules > 0 && self.enforcement == Some(0)
    }

    fn describe(&self) -> String {
        match (self.rules, self.enforcement) {
            (0, _) => "no rules".into(),
            (n, Some(0)) => format!("{n} rule(s), audit only"),
            (n, _) => format!("{n} rule(s), enforced"),
        }
    }
}

/// What the machine reports about application control.
#[derive(Debug, Clone, Default)]
pub struct AppControlState {
    /// `Win32_DeviceGuard.UsermodeCodeIntegrityPolicyEnforcementStatus`:
    /// 0 off, 1 audit, 2 enforced; `None` when WMI could not be read.
    pub umci: Option<u32>,
    /// `CI\Policy\VerifiedAndReputablePolicyState` (Smart App Control): 0 off, 1 on, 2 evaluation.
    pub smart_app_control: Option<u32>,
    pub applocker_exe: RuleSet,
    pub applocker_script: RuleSet,
    /// Application Identity (AppIDSvc), which AppLocker needs to enforce anything.
    pub appid_running: Option<bool>,
    /// An organisation manages this PC, so someone can write and deploy a policy.
    pub managed: bool,
}

impl AppControlState {
    fn annotate(&self, f: Finding) -> Finding {
        let opt = |v: Option<u32>| v.map_or("unknown".into(), |v| v.to_string());
        f.evidence("usermode_ci_enforcement", opt(self.umci))
            .evidence("smart_app_control", opt(self.smart_app_control))
            .evidence("applocker_exe", self.applocker_exe.describe())
            .evidence("applocker_script", self.applocker_script.describe())
            .evidence("appidsvc", self.appid_running.map_or("unknown", |r| if r { "running" } else { "not running" }))
            .reference(WDAC_DOCS)
    }

    fn smart_app_control_on(&self) -> bool {
        self.smart_app_control == Some(1)
    }
}

pub fn evaluate_enforced(meta: &CheckMeta, s: &AppControlState) -> Finding {
    let fix = "Deploy App Control for Business (WDAC) or AppLocker rules that allow only approved programs, starting in audit mode.";
    // Off on almost every personal PC, and a choice rather than a fault: it also blocks unsigned programs the owner wants.
    let home_fix = "Optional: turn on Smart App Control (Windows Security > App & browser control > Smart App Control settings). \
                    It blocks programs that are not signed or well known, including ones you build yourself, and cannot make exceptions; \
                    leave it off if you need such programs.";
    let exe = s.applocker_exe;
    let f = if s.umci == Some(2) {
        if s.smart_app_control_on() {
            meta.pass("Smart App Control is enforcing: only trusted programs can run").key("sum.os.appcontrol.enforced.sac", &[])
        } else {
            meta.pass("App Control for Business is enforcing a code integrity policy for programs")
                .key("sum.os.appcontrol.enforced.wdac", &[])
        }
    } else if exe.enforced() && s.appid_running == Some(true) {
        meta.pass(format!("AppLocker is enforcing {} executable {}", exe.rules, khandaq_core::plural(exe.rules, "rule", "rules")))
            .key("sum.os.appcontrol.enforced.applocker", &[("n", &exe.rules.to_string())])
    } else if exe.enforced() && s.appid_running == Some(false) {
        meta.fail("AppLocker executable rules are set to enforce, but the Application Identity service is not running, so nothing is enforced").key("sum.os.appcontrol.enforced.appid_stopped", &[])
            .remediation("Set the Application Identity (AppIDSvc) service to start automatically, through the same Group Policy that deploys the rules, then restart.")
    } else if exe.enforced() {
        meta.error(
            "AppLocker executable rules are set to enforce, but whether the Application Identity service is running could not be read",
        )
        .key("sum.os.appcontrol.enforced.appid_unknown", &[])
    } else if s.umci == Some(1) || exe.audit_only() {
        with_severity(
            meta.warn("Application control is in audit mode only: it logs programs it would block but lets them run")
                .key("sum.os.appcontrol.enforced.audit", &[]),
            Severity::Low,
        )
        .remediation("Review the audit events (CodeIntegrity or AppLocker logs), then switch the policy to enforced.")
    } else if s.smart_app_control == Some(2) {
        with_severity(meta.warn("Smart App Control is still in evaluation mode and does not block anything yet").key("sum.os.appcontrol.enforced.sac_eval", &[]), Severity::Low)
            .remediation("Windows decides whether to turn Smart App Control on after evaluation; for a managed PC deploy App Control for Business instead.")
    } else if s.appid_running == Some(true) {
        // AppIDSvc only starts when something configured AppLocker, e.g. MDM rules that live outside the Group Policy keys read here.
        meta.error(
            "The AppLocker service is running but no AppLocker rules were found in Group Policy (rules from Intune or MDM are not read)",
        )
        .key("sum.os.appcontrol.enforced.mdm_rules", &[])
    } else if s.umci.is_none() {
        meta.error("Could not read the code integrity state from Win32_DeviceGuard, and no AppLocker rules were found")
            .key("sum.os.appcontrol.enforced.unreadable", &[])
    } else if !s.managed {
        with_severity(
            meta.warn("Smart App Control is off, so Windows does not block unknown programs before they run")
                .key("sum.os.appcontrol.enforced.home", &[]),
            Severity::Low,
        )
        .remediation(home_fix)
        .evidence("managed", "false")
    } else {
        meta.fail("No application control is enforced: any program a user downloads can run")
            .key("sum.os.appcontrol.enforced.none", &[])
            .remediation(fix)
    };
    s.annotate(f)
}

/// Machine-wide `__PSLockdownPolicy`: 4 forces Constrained Language Mode,
/// but only as an unsupported environment variable anyone can work around.
pub fn evaluate_clm(meta: &CheckMeta, s: &AppControlState, lockdown_env: Option<&str>) -> Finding {
    let script = s.applocker_script;
    let fix = "Enforce App Control for Business or AppLocker script rules; PowerShell then runs in Constrained Language Mode for everything the policy does not allow.";
    let f = if script.enforced() && s.appid_running == Some(true) {
        meta.pass("AppLocker script rules put PowerShell in Constrained Language Mode").key("sum.os.hardening.ps_clm.applocker", &[])
    } else if s.umci == Some(2) {
        // Script enforcement is on in every App Control policy unless it opts out with "Disabled:Script Enforcement".
        meta.pass("App Control for Business is enforcing, which runs PowerShell in Constrained Language Mode")
            .key("sum.os.hardening.ps_clm.wdac", &[])
            .evidence("basis", "script enforcement is part of the policy unless it sets Disabled:Script Enforcement")
    } else if lockdown_env.is_some_and(|v| v.trim() == "4") {
        meta.warn("Constrained Language Mode is set only through the __PSLockdownPolicy variable, which is unsupported and easy to bypass")
            .key("sum.os.hardening.ps_clm.env_only", &[])
            .remediation(fix)
    } else if script.enforced() && s.appid_running != Some(true) {
        meta.warn("AppLocker script rules exist, but the Application Identity service is not running, so PowerShell is not constrained")
            .key("sum.os.hardening.ps_clm.appid_stopped", &[])
            .remediation("Set the Application Identity (AppIDSvc) service to start automatically, then restart.")
    } else if s.umci.is_none() && s.appid_running.is_none() {
        meta.error("Could not read the application control state that decides PowerShell's language mode")
            .key("sum.os.hardening.ps_clm.unreadable", &[])
    } else if !s.managed {
        // It comes only with an application control policy, which os.appcontrol.enforced already judges.
        meta.not_applicable("Constrained Language Mode comes with an organisation's application control policy; this PC has none")
            .key("sum.os.hardening.ps_clm.unmanaged", &[])
    } else {
        meta.warn("PowerShell runs in Full Language Mode for everyone").key("sum.os.hardening.ps_clm.full", &[]).remediation(fix)
    };
    s.annotate(f).evidence("__PSLockdownPolicy", lockdown_env.unwrap_or("unset"))
}

#[cfg(windows)]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use serde::Deserialize;

    use super::*;
    use crate::util::win;

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct DeviceGuard {
        usermode_code_integrity_policy_enforcement_status: Option<u32>,
    }

    const SRP: &str = r"SOFTWARE\Policies\Microsoft\Windows\SrpV2";

    fn rule_set(collection: &str) -> RuleSet {
        let Some(key) = win::open(&win::hklm(), &format!(r"{SRP}\{collection}")) else {
            return RuleSet::default();
        };
        RuleSet { rules: key.enum_keys().filter_map(Result::ok).count(), enforcement: key.get_value::<u32, _>("EnforcementMode").ok() }
    }

    pub(crate) fn state() -> AppControlState {
        let umci = win::query::<DeviceGuard>(
            r"ROOT\Microsoft\Windows\DeviceGuard",
            "SELECT UsermodeCodeIntegrityPolicyEnforcementStatus FROM Win32_DeviceGuard",
        )
        .ok()
        .and_then(|rows| rows.into_iter().next())
        .map(|r| r.usermode_code_integrity_policy_enforcement_status.unwrap_or(0));
        AppControlState {
            umci,
            smart_app_control: win::dword(&win::hklm(), r"SYSTEM\CurrentControlSet\Control\CI\Policy", "VerifiedAndReputablePolicyState"),
            applocker_exe: rule_set("Exe"),
            applocker_script: rule_set("Script"),
            appid_running: win::service_running("AppIDSvc"),
            // Servers always have an administrator who decides what runs.
            managed: khandaq_core::PlatformInfo::detect().edition.is_server() || crate::identity::managed(),
        }
    }

    pub fn enforced(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(vec![evaluate_enforced(meta, &state())])
    }

    pub fn clm(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let env = win::string(&win::hklm(), r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", "__PSLockdownPolicy");
        Ok(vec![evaluate_clm(meta, &state(), env.as_deref())])
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;

    fn meta(id: &str) -> CheckMeta {
        checks().into_iter().find(|c| c.meta().id == id).unwrap().meta().clone()
    }

    fn rules(n: usize, mode: Option<u32>) -> RuleSet {
        RuleSet { rules: n, enforcement: mode }
    }

    #[test]
    fn enforced() {
        let m = meta("os.appcontrol.enforced");
        let s = |umci, sac, exe, appid| AppControlState {
            umci,
            smart_app_control: sac,
            applocker_exe: exe,
            applocker_script: RuleSet::default(),
            appid_running: appid,
            managed: true,
        };
        let st = |state: AppControlState| evaluate_enforced(&m, &state).status;
        let home = evaluate_enforced(&m, &AppControlState { managed: false, ..s(Some(0), Some(0), RuleSet::default(), Some(false)) });
        assert_eq!((home.status, home.severity), (Status::Warn, Severity::Low), "still reported on a personal PC, as a choice");
        assert!(!home.remediation.unwrap().contains("AppLocker"), "no organisation-only advice");
        // A fresh Windows 11 laptop at work: kernel CI only, AppLocker unused.
        assert_eq!(st(s(Some(0), Some(0), RuleSet::default(), Some(false))), Status::Fail);
        assert_eq!(st(s(Some(2), Some(0), RuleSet::default(), Some(false))), Status::Pass);
        let sac = evaluate_enforced(&m, &s(Some(2), Some(1), RuleSet::default(), Some(false)));
        assert!(sac.summary.starts_with("Smart App Control"));
        assert_eq!(st(s(Some(0), Some(2), RuleSet::default(), Some(false))), Status::Warn, "evaluation mode blocks nothing");
        assert_eq!(st(s(Some(1), Some(0), RuleSet::default(), Some(false))), Status::Warn);
        // AppLocker: rules with "not configured" enforcement are enforced, but only with AppIDSvc running.
        assert_eq!(st(s(Some(0), None, rules(3, None), Some(true))), Status::Pass);
        assert_eq!(st(s(Some(0), None, rules(3, Some(1)), Some(true))), Status::Pass);
        assert_eq!(st(s(Some(0), None, rules(3, Some(1)), Some(false))), Status::Fail);
        assert_eq!(st(s(Some(0), None, rules(3, Some(1)), None)), Status::Error);
        assert_eq!(st(s(Some(0), None, rules(3, Some(0)), Some(true))), Status::Warn);
        assert_eq!(st(s(Some(0), None, rules(0, Some(1)), Some(false))), Status::Fail, "enforce with no rules is nothing");
    }

    /// Never "no application control" when it could not be read, or when
    /// AppLocker may be configured somewhere these keys do not show.
    #[test]
    fn unknown_is_not_a_fail() {
        let m = meta("os.appcontrol.enforced");
        let none = AppControlState::default();
        assert_eq!(evaluate_enforced(&m, &none).status, Status::Error);
        let mdm = AppControlState { umci: Some(0), appid_running: Some(true), ..Default::default() };
        assert_eq!(evaluate_enforced(&m, &mdm).status, Status::Error);
    }

    #[test]
    fn clm() {
        let m = meta("os.hardening.ps_clm");
        let base =
            AppControlState { umci: Some(0), smart_app_control: Some(0), appid_running: Some(false), managed: true, ..Default::default() };
        assert_eq!(evaluate_clm(&m, &base, None).status, Status::Warn);
        let home = AppControlState { managed: false, ..base.clone() };
        assert_eq!(evaluate_clm(&m, &home, None).status, Status::NotApplicable);
        let f = evaluate_clm(&m, &base, Some("4"));
        assert!(f.summary.contains("__PSLockdownPolicy"));
        assert_eq!(f.status, Status::Warn, "the variable alone is not a control");
        let wdac = AppControlState { umci: Some(2), ..base.clone() };
        assert_eq!(evaluate_clm(&m, &wdac, None).status, Status::Pass);
        let applocker = AppControlState { applocker_script: rules(2, None), appid_running: Some(true), ..base.clone() };
        assert_eq!(evaluate_clm(&m, &applocker, None).status, Status::Pass);
        let stopped = AppControlState { applocker_script: rules(2, None), ..base.clone() };
        assert_eq!(evaluate_clm(&m, &stopped, None).status, Status::Warn);
        assert_eq!(evaluate_clm(&m, &AppControlState::default(), None).status, Status::Error);
    }
}
