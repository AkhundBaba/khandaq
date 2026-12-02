//! Microsoft Defender attack surface reduction (ASR) rules: the Office and
//! PDF rules the Essential Eight asks for (user application hardening ML2)
//! and the "Block Win32 API calls from Office macros" rule (Office macro
//! settings ML2).
//!
//! The effective rules come from `MSFT_MpPreference`, which shows them to
//! standard users (only their exclusions are hidden). ASR rules are part of
//! Defender Antivirus and do nothing while another antivirus is primary.

use khandaq_core::{Check, CheckMeta, Finding, Severity};

use crate::util::{Spec, probe, with_severity};

const ASR_DOCS: &str = "https://learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-reference";

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.asr.rules",
            title: "Attack surface reduction rules",
            severity: Severity::Low,
            description: "Defender's attack surface reduction rules stop Office and PDF readers from starting programs, writing executables or injecting code.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::rules)),
        Spec {
            id: "os.office.macro_win32_api",
            title: "Office macros blocked from Win32 API calls",
            severity: Severity::Low,
            description: "The ASR rule 'Block Win32 API calls from Office macros' stops macros from loading code straight into memory.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::win32_api)),
    ]
}

pub const OFFICE_CHILD_PROCESSES: &str = "d4f940ab-401b-4efc-aadc-ad5f3c50688a";
pub const OFFICE_EXECUTABLE_CONTENT: &str = "3b576869-a4ec-4529-8536-b80a7769e899";
pub const OFFICE_CODE_INJECTION: &str = "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84";
pub const OFFICE_WIN32_API: &str = "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b";
pub const ADOBE_READER_CHILD_PROCESSES: &str = "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c";

/// Every rule Microsoft documents, for evidence: (GUID, short name).
pub const RULES: &[(&str, &str)] = &[
    (OFFICE_CHILD_PROCESSES, "Office child processes"),
    (OFFICE_EXECUTABLE_CONTENT, "Office executable content"),
    (OFFICE_CODE_INJECTION, "Office code injection"),
    (OFFICE_WIN32_API, "Win32 API calls from Office macros"),
    ("26190899-1602-49e8-8b27-eb1d0a1ce869", "Office communication app child processes"),
    (ADOBE_READER_CHILD_PROCESSES, "Adobe Reader child processes"),
    ("be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", "Executable content from email"),
    ("d3e037e1-3eb8-44c8-a917-57927947596d", "Scripts launching downloaded executables"),
    ("5beb7efe-fd9a-4556-801d-275e5ffc04cc", "Obfuscated scripts"),
    ("9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", "Credential stealing from LSASS"),
    ("56a863a9-875e-4185-98a7-b882c64b5ce5", "Vulnerable signed drivers"),
    ("b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4", "Untrusted processes from USB"),
    ("e6db77e5-3df2-4cf1-b95a-636979351e5b", "WMI event subscription persistence"),
    ("d1e49aac-8f56-4280-b9ba-993a6d77406c", "PsExec and WMI process creation"),
    ("01443614-cd74-433a-b99e-2ecdc07bfc25", "Executables failing prevalence, age or trust"),
    ("c1db55ab-c21a-4637-bb3f-a12568109d35", "Advanced ransomware protection"),
    ("33ddedf1-c6e0-47cb-833e-de6133960387", "Rebooting into Safe Mode"),
    ("c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb", "Copied or impersonated system tools"),
    ("a8f5898e-1dc8-49a9-9878-85004b8a61e6", "Webshell creation on servers"),
];

/// A rule's action: `AttackSurfaceReductionRules_Actions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleAction {
    Off,
    Block,
    Audit,
    /// Blocks, but the user may choose to unblock.
    Warn,
}

impl RuleAction {
    pub fn from_code(v: u32) -> Self {
        match v {
            1 => Self::Block,
            2 => Self::Audit,
            6 => Self::Warn,
            _ => Self::Off, // 0 disabled, 5 not configured
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Block => "block",
            Self::Audit => "audit",
            Self::Warn => "warn",
        }
    }
}

/// The rules configured on the machine, by lower-case GUID.
#[derive(Debug, Clone, Default)]
pub struct AsrState {
    pub rules: Vec<(String, RuleAction)>,
}

impl AsrState {
    /// Pairs `AttackSurfaceReductionRules_Ids` with `_Actions`.
    pub fn from_lists(ids: &[String], actions: &[u32]) -> Self {
        Self { rules: ids.iter().zip(actions).map(|(id, a)| (id.trim().to_ascii_lowercase(), RuleAction::from_code(*a))).collect() }
    }

    pub fn action(&self, guid: &str) -> RuleAction {
        self.rules.iter().find(|(id, _)| id == guid).map_or(RuleAction::Off, |(_, a)| *a)
    }

    fn summary(&self) -> String {
        let named: Vec<String> = RULES
            .iter()
            .filter_map(|(guid, name)| match self.action(guid) {
                RuleAction::Off => None,
                a => Some(format!("{name}={}", a.label())),
            })
            .collect();
        if named.is_empty() { "(none)".into() } else { named.join("; ") }
    }
}

/// Why ASR could not be judged: Defender is absent or not the active antivirus.
pub fn defender_inactive(meta: &CheckMeta, running_mode: Option<&str>) -> Option<Finding> {
    match running_mode {
        Some(mode) if mode.eq_ignore_ascii_case("normal") => None,
        mode => Some(
            meta.error("ASR rules are a Microsoft Defender Antivirus feature and Defender is not the active antivirus here, so this could not be checked").key("sum.os.asr.defender_inactive", &[])
                .evidence("defender_mode", mode.unwrap_or("not installed"))
                .remediation("Check the equivalent protection in your antivirus or EDR product."),
        ),
    }
}

/// `office` and `pdf_reader`: whether those products are installed, which decides which rules matter.
pub fn evaluate_rules(meta: &CheckMeta, s: &AsrState, office: bool, pdf_reader: bool) -> Finding {
    let mut wanted: Vec<(&str, &str)> = Vec::new();
    if office {
        wanted.extend([
            (OFFICE_CHILD_PROCESSES, "Office child processes"),
            (OFFICE_EXECUTABLE_CONTENT, "Office executable content"),
            (OFFICE_CODE_INJECTION, "Office code injection"),
        ]);
    }
    if pdf_reader {
        wanted.push((ADOBE_READER_CHILD_PROCESSES, "Adobe Reader child processes"));
    }
    // The evidence names the rules the summary counts (launch audit S4: "3 of 3" next to a list of 5);
    // other configured rules are listed apart.
    let blocked = wanted.iter().filter(|(guid, _)| s.action(guid) == RuleAction::Block).count();
    let rules = wanted.iter().map(|(guid, name)| format!("{name}={}", s.action(guid).label())).collect::<Vec<_>>().join("; ");
    let other: Vec<String> = RULES
        .iter()
        .filter(|(guid, _)| !wanted.iter().any(|(w, _)| w == guid))
        .filter_map(|(guid, name)| match s.action(guid) {
            RuleAction::Off => None,
            a => Some(format!("{name}={}", a.label())),
        })
        .collect();
    let f = if wanted.is_empty() {
        meta.not_applicable(
            "Neither Microsoft Office nor Adobe Reader is installed, so the Essential Eight ASR rules have nothing to protect",
        )
        .key("sum.os.asr.rules.na", &[])
    } else {
        let not_blocking: Vec<String> = wanted
            .iter()
            .filter(|(guid, _)| s.action(guid) != RuleAction::Block)
            .map(|(guid, name)| format!("{name} ({})", s.action(guid).label()))
            .collect();
        if not_blocking.is_empty() {
            meta.pass(format!("All {} Office and PDF reader ASR rules block", wanted.len()))
                .key("sum.os.asr.rules.ok", &[("n", &wanted.len().to_string())])
        } else {
            meta.warn(format!("{} of {} Office and PDF reader ASR rules do not block: {}", not_blocking.len(), wanted.len(), not_blocking.join(", "))).key("sum.os.asr.rules.missing", &[("count", &not_blocking.len().to_string()), ("n", &wanted.len().to_string()), ("list", &not_blocking.join(", "))])
                .remediation("Set these attack surface reduction rules to Block with Intune, Group Policy or Set-MpPreference, after a period in Audit mode to find what they would break.")
        }
    };
    let f =
        if wanted.is_empty() { f.evidence("rules", s.summary()) } else { f.evidence("rules", rules).evidence("rules_blocking", blocked) };
    let f = if other.is_empty() { f } else { f.evidence("other_rules", other.join("; ")) };
    f.reference(ASR_DOCS)
}

pub fn evaluate_win32_api(meta: &CheckMeta, s: &AsrState, office: bool) -> Finding {
    if !office {
        return meta.not_applicable("Microsoft Office is not installed").key("sum.os.office.macro_win32_api.no_office", &[]);
    }
    let fix = "Set the ASR rule 'Block Win32 API calls from Office macros' (92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b) to Block.";
    let action = s.action(OFFICE_WIN32_API);
    let f = match action {
        RuleAction::Block => {
            meta.pass("Office macros are blocked from making Win32 API calls").key("sum.os.office.macro_win32_api.block", &[])
        }
        RuleAction::Warn => with_severity(
            meta.warn("The Win32 API rule for Office macros only warns; users can let the macro through")
                .key("sum.os.office.macro_win32_api.warn", &[]),
            Severity::Low,
        )
        .remediation(fix),
        RuleAction::Audit => with_severity(
            meta.warn("The Win32 API rule for Office macros is in audit mode and blocks nothing")
                .key("sum.os.office.macro_win32_api.audit", &[]),
            Severity::Low,
        )
        .remediation(fix),
        RuleAction::Off => meta
            .fail("Office macros can make Win32 API calls (the ASR rule is off)")
            .key("sum.os.office.macro_win32_api.off", &[])
            .remediation(fix),
    };
    f.evidence("rule", OFFICE_WIN32_API).evidence("action", action.label()).reference(ASR_DOCS)
}

#[cfg(windows)]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use serde::Deserialize;

    use super::*;
    use crate::util::win;

    #[derive(Deserialize)]
    struct Preference {
        #[serde(rename = "AttackSurfaceReductionRules_Ids")]
        ids: Option<Vec<String>>,
        #[serde(rename = "AttackSurfaceReductionRules_Actions")]
        actions: Option<Vec<u8>>,
    }

    #[derive(Deserialize)]
    struct Status {
        #[serde(rename = "AMRunningMode")]
        running_mode: Option<String>,
    }

    /// Defender's running mode, then the configured rules.
    fn read(meta: &CheckMeta) -> Result<Result<AsrState, Finding>, CheckError> {
        let mode = win::query::<Status>(win::DEFENDER, "SELECT AMRunningMode FROM MSFT_MpComputerStatus")
            .ok()
            .and_then(|rows| rows.into_iter().next())
            .and_then(|s| s.running_mode);
        if let Some(f) = defender_inactive(meta, mode.as_deref()) {
            return Ok(Err(f));
        }
        let rows: Vec<Preference> = win::query(
            win::DEFENDER,
            "SELECT AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions FROM MSFT_MpPreference",
        )?;
        let row = rows.into_iter().next().ok_or_else(|| CheckError::Wmi("MSFT_MpPreference returned no rows".into()))?;
        let actions: Vec<u32> = row.actions.unwrap_or_default().into_iter().map(u32::from).collect();
        Ok(Ok(AsrState::from_lists(&row.ids.unwrap_or_default(), &actions)))
    }

    fn office_installed() -> bool {
        !crate::office::live::installed_apps().is_empty()
    }

    pub fn rules(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let pdf = win::app_path("AcroRd32.exe").is_some() || win::app_path("Acrobat.exe").is_some();
        Ok(vec![match read(meta)? {
            Ok(state) => evaluate_rules(meta, &state, office_installed(), pdf),
            Err(f) => f,
        }])
    }

    pub fn win32_api(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if !office_installed() {
            return Ok(vec![evaluate_win32_api(meta, &AsrState::default(), false)]);
        }
        Ok(vec![match read(meta)? {
            Ok(state) => evaluate_win32_api(meta, &state, true),
            Err(f) => f,
        }])
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;

    fn meta(id: &str) -> CheckMeta {
        checks().into_iter().find(|c| c.meta().id == id).unwrap().meta().clone()
    }

    fn state(pairs: &[(&str, u32)]) -> AsrState {
        let ids: Vec<String> = pairs.iter().map(|(g, _)| g.to_ascii_uppercase()).collect();
        let actions: Vec<u32> = pairs.iter().map(|(_, a)| *a).collect();
        AsrState::from_lists(&ids, &actions)
    }

    #[test]
    fn office_and_pdf_rules() {
        let m = meta("os.asr.rules");
        let none = AsrState::default();
        let f = evaluate_rules(&m, &none, true, false);
        assert_eq!(f.status, Status::Warn);
        assert!(f.summary.starts_with("3 of 3"), "{}", f.summary);
        assert_eq!(f.evidence["rules"], "Office child processes=off; Office executable content=off; Office code injection=off");
        // Launch audit S4: the evidence lists the rules the summary counts; others go apart.
        let mixed =
            state(&[(OFFICE_CHILD_PROCESSES, 2), ("9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", 1), ("be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", 2)]);
        let f = evaluate_rules(&m, &mixed, true, false);
        assert!(f.summary.starts_with("3 of 3"), "{}", f.summary);
        assert_eq!(f.evidence["rules"].split("; ").count(), 3);
        assert_eq!(f.evidence["rules_blocking"], "0");
        assert_eq!(f.evidence["other_rules"], "Executable content from email=audit; Credential stealing from LSASS=block");
        let all = state(&[
            (OFFICE_CHILD_PROCESSES, 1),
            (OFFICE_EXECUTABLE_CONTENT, 1),
            (OFFICE_CODE_INJECTION, 1),
            (ADOBE_READER_CHILD_PROCESSES, 2),
        ]);
        assert_eq!(evaluate_rules(&m, &all, true, false).status, Status::Pass);
        let f = evaluate_rules(&m, &all, true, true);
        assert_eq!(f.status, Status::Warn, "Adobe rule only audits");
        assert!(f.summary.contains("Adobe Reader child processes (audit)"));
        assert_eq!(evaluate_rules(&m, &none, false, false).status, Status::NotApplicable);
    }

    #[test]
    fn win32_api_rule() {
        let m = meta("os.office.macro_win32_api");
        let s = |code| evaluate_win32_api(&m, &state(&[(OFFICE_WIN32_API, code)]), true).status;
        assert_eq!(s(1), Status::Pass);
        assert_eq!(s(2), Status::Warn);
        assert_eq!(s(6), Status::Warn);
        assert_eq!(s(0), Status::Fail);
        assert_eq!(s(5), Status::Fail, "not configured");
        assert_eq!(evaluate_win32_api(&m, &AsrState::default(), true).status, Status::Fail);
        assert_eq!(evaluate_win32_api(&m, &AsrState::default(), false).status, Status::NotApplicable);
    }

    /// With a third-party antivirus primary, ASR is not running: unknown, never "off".
    #[test]
    fn inactive_defender_is_unknown() {
        let m = meta("os.office.macro_win32_api");
        assert!(defender_inactive(&m, Some("Normal")).is_none());
        assert_eq!(defender_inactive(&m, Some("Passive Mode")).unwrap().status, Status::Error);
        assert_eq!(defender_inactive(&m, None).unwrap().status, Status::Error);
    }
}
