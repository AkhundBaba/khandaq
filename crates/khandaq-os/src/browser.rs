//! Browser hardening (Essential Eight user application hardening, ML1):
//! Internet Explorer 11 disabled or removed, and Edge / Chrome security
//! settings that users cannot turn off.
//!
//! Only machine-wide policy (`HKLM\SOFTWARE\Policies`) is read: it applies to
//! every user and only an administrator can change it. Java applets cannot
//! run in any current browser (the plug-in interface is gone), so that part
//! of the requirement holds by itself; blocking web adverts needs an ad
//! blocker or filtering proxy this check cannot see, so it is reported as
//! evidence, not judged.

use khandaq_core::{Check, CheckMeta, Finding, Severity, Targets};

use crate::util::{Spec, probe, with_severity};

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.browser.ie11",
            title: "Internet Explorer 11 disabled",
            severity: Severity::Medium,
            description: "Internet Explorer 11 is out of support and still exploitable through its components; it should be removed or disabled.",
            requires_admin: false,
            interval_mins: 24 * 60,
        }
        .build(probe!(live::ie11)),
        Spec {
            id: "os.browser.policy",
            title: "Browser security settings locked",
            severity: Severity::Low,
            description: "When policy enforces SmartScreen or Safe Browsing and blocks clicking through warnings, a user or malware cannot quietly turn browser protection off.",
            requires_admin: false,
            interval_mins: 12 * 60,
        }
        .build_for(Targets::WINDOWS_WORKSTATION, probe!(live::policy)),
    ]
}

/// `InstallState` of the Internet Explorer optional feature(s); an empty
/// list means the feature is not in this Windows image (Windows 11).
pub fn evaluate_ie11(meta: &CheckMeta, features: &[(String, u32)], disable_policy: Option<u32>) -> Finding {
    let enabled = features.iter().any(|(_, s)| *s == 1);
    let f = if !enabled {
        if features.is_empty() {
            meta.pass("Internet Explorer 11 is not part of this Windows").key("sum.os.browser.ie11.absent", &[])
        } else {
            meta.pass("Internet Explorer 11 is removed or turned off").key("sum.os.browser.ie11.off", &[])
        }
    } else if disable_policy.is_some() {
        meta.pass("Internet Explorer 11 is disabled by policy").key("sum.os.browser.ie11.policy", &[])
    } else {
        meta.warn("Internet Explorer 11 is still installed and not disabled by policy").key("sum.os.browser.ie11.installed", &[])
            .remediation("Turn off 'Internet Explorer 11' in Turn Windows features on or off, or enable the policy 'Disable Internet Explorer 11 as a standalone browser'.")
    };
    let states: Vec<String> = features.iter().map(|(n, s)| format!("{n}={s}")).collect();
    f.evidence("features", if states.is_empty() { "not present".into() } else { states.join("; ") })
        .evidence("NotifyDisableIEOptions", disable_policy.map_or("unset".into(), |v| v.to_string()))
}

/// The policy values that decide one Chromium browser's protection.
#[derive(Debug, Clone, Default)]
pub struct BrowserPolicy {
    pub browser: &'static str,
    /// Edge `SmartScreenEnabled`, or Chrome `SafeBrowsingProtectionLevel` (0 off, 1 standard, 2 enhanced)
    /// falling back to the older `SafeBrowsingEnabled`.
    pub protection: Option<u32>,
    /// Edge `PreventSmartScreenPromptOverride` / Chrome `DisableSafeBrowsingProceedAnyway`.
    pub no_override: Option<u32>,
    /// Edge `PreventSmartScreenPromptOverrideForFiles`; Chrome has no separate setting.
    pub no_override_files: Option<u32>,
    /// `AdsSettingForIntrusiveAdsSites`: 2 blocks ads on sites with intrusive ads.
    pub intrusive_ads: Option<u32>,
}

pub fn evaluate_browser(meta: &CheckMeta, p: &BrowserPolicy) -> Finding {
    let edge = p.browser == "Microsoft Edge";
    let protection = if edge { "SmartScreen" } else { "Safe Browsing" };
    let locked = p.protection.is_some_and(|v| v >= 1) && p.no_override == Some(1) && (!edge || p.no_override_files == Some(1));
    let f = if p.protection == Some(0) {
        with_severity(
            meta.fail(format!("{}: {protection} is turned off by policy", p.browser))
                .key("sum.os.browser.policy.off", &[("browser", p.browser), ("protection", protection)]),
            Severity::Medium,
        )
    } else if locked {
        meta.pass(format!("{}: {protection} is enforced by policy and its warnings cannot be bypassed", p.browser))
            .key("sum.os.browser.policy.locked", &[("browser", p.browser), ("protection", protection)])
    } else if p.protection.is_some() {
        meta.warn(format!("{}: {protection} is on by policy, but users can click through its warnings", p.browser))
            .key("sum.os.browser.policy.bypass", &[("browser", p.browser), ("protection", protection)])
    } else {
        meta.warn(format!("{}: no policy enforces {protection}, so users can turn it off", p.browser))
            .key("sum.os.browser.policy.unset", &[("browser", p.browser), ("protection", protection)])
    };
    let f = if f.is_problem() {
        let names = if edge {
            "SmartScreenEnabled, PreventSmartScreenPromptOverride and PreventSmartScreenPromptOverrideForFiles"
        } else {
            "SafeBrowsingProtectionLevel (1 or 2) and DisableSafeBrowsingProceedAnyway"
        };
        f.remediation(format!("Use the fix here, or set the {} policies {names} in Group Policy. Afterwards nobody can continue past a warning, even a mistaken one.", p.browser))
    } else {
        f
    };
    let v = |v: Option<u32>| v.map_or("unset".into(), |v| v.to_string());
    f.evidence("protection_policy", v(p.protection))
        .evidence("override_blocked", v(p.no_override))
        .evidence("intrusive_ads_policy", v(p.intrusive_ads))
        .evidence("java", "not supported by current browsers")
        .evidence("ad_blocking", "not assessed (needs an ad blocker or filtering proxy)")
        .evidence("subject", p.browser)
}

pub fn evaluate_policy(meta: &CheckMeta, browsers: &[BrowserPolicy]) -> Vec<Finding> {
    if browsers.is_empty() {
        return vec![meta.not_applicable("Neither Microsoft Edge nor Google Chrome is installed").key("sum.os.browser.policy.na", &[])];
    }
    browsers.iter().map(|b| evaluate_browser(meta, b)).collect()
}

#[cfg(windows)]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::*;
    use crate::util::win;

    pub fn ie11(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let features = win::optional_features(&[
            "Internet-Explorer-Optional-amd64",
            "Internet-Explorer-Optional-x86",
            "Internet-Explorer-Optional-arm64",
        ])?;
        let policy = win::dword(&win::hklm(), r"SOFTWARE\Policies\Microsoft\Internet Explorer\Main", "NotifyDisableIEOptions");
        Ok(vec![evaluate_ie11(meta, &features, policy)])
    }

    pub fn policy(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let hklm = win::hklm();
        let mut browsers = Vec::new();
        if win::app_path("msedge.exe").is_some() {
            let k = r"SOFTWARE\Policies\Microsoft\Edge";
            browsers.push(BrowserPolicy {
                browser: "Microsoft Edge",
                protection: win::dword(&hklm, k, "SmartScreenEnabled"),
                no_override: win::dword(&hklm, k, "PreventSmartScreenPromptOverride"),
                no_override_files: win::dword(&hklm, k, "PreventSmartScreenPromptOverrideForFiles"),
                intrusive_ads: win::dword(&hklm, k, "AdsSettingForIntrusiveAdsSites"),
            });
        }
        if win::app_path("chrome.exe").is_some() {
            let k = r"SOFTWARE\Policies\Google\Chrome";
            browsers.push(BrowserPolicy {
                browser: "Google Chrome",
                protection: win::dword(&hklm, k, "SafeBrowsingProtectionLevel").or_else(|| win::dword(&hklm, k, "SafeBrowsingEnabled")),
                no_override: win::dword(&hklm, k, "DisableSafeBrowsingProceedAnyway"),
                no_override_files: None,
                intrusive_ads: win::dword(&hklm, k, "AdsSettingForIntrusiveAdsSites"),
            });
        }
        Ok(evaluate_policy(meta, &browsers))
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
    fn ie11() {
        let m = meta("os.browser.ie11");
        let f = |s: u32| vec![("Internet-Explorer-Optional-amd64".to_string(), s)];
        assert_eq!(evaluate_ie11(&m, &[], None).status, Status::Pass, "Windows 11 has no IE11 feature");
        assert_eq!(evaluate_ie11(&m, &f(2), None).status, Status::Pass);
        assert_eq!(evaluate_ie11(&m, &f(1), None).status, Status::Warn);
        assert_eq!(evaluate_ie11(&m, &f(1), Some(1)).status, Status::Pass);
    }

    #[test]
    fn browser_policy() {
        let m = meta("os.browser.policy");
        let edge = |p, o, of| BrowserPolicy {
            browser: "Microsoft Edge",
            protection: p,
            no_override: o,
            no_override_files: of,
            intrusive_ads: None,
        };
        assert_eq!(evaluate_browser(&m, &edge(Some(1), Some(1), Some(1))).status, Status::Pass);
        assert_eq!(evaluate_browser(&m, &edge(Some(1), Some(1), None)).status, Status::Warn, "downloads can still be clicked through");
        assert_eq!(evaluate_browser(&m, &edge(None, None, None)).status, Status::Warn);
        let off = evaluate_browser(&m, &edge(Some(0), Some(1), Some(1)));
        assert_eq!((off.status, off.severity), (Status::Fail, Severity::Medium));
        let chrome = BrowserPolicy { browser: "Google Chrome", protection: Some(2), no_override: Some(1), ..Default::default() };
        assert_eq!(evaluate_browser(&m, &chrome).status, Status::Pass);
        assert_eq!(evaluate_policy(&m, &[])[0].status, Status::NotApplicable);
        assert_eq!(evaluate_policy(&m, &[chrome.clone(), edge(None, None, None)]).len(), 2);
    }
}
