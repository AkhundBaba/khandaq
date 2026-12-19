//! `sw.browser.safebrowsing`: Safe Browsing turned off in a Chrome or Brave profile.

use std::path::Path;
use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity};
use serde_json::Value;

use crate::extensions::{CHROMIUM_BROWSERS, chromium_profiles, read_json, user_dirs};
use khandaq_core::safe::userfile::{self, Owner};

/// Safe Browsing state from a profile's `Preferences`: `Some(false)` only
/// when explicitly disabled (absent means the default, which is on).
#[derive(Debug, PartialEq)]
pub enum Protection {
    Off,
    Standard,
    Enhanced,
}

pub fn protection(preferences: &Value) -> Protection {
    let sb = &preferences["safebrowsing"];
    if sb["enabled"].as_bool() == Some(false) {
        Protection::Off
    } else if sb["enhanced"].as_bool() == Some(true) {
        Protection::Enhanced
    } else {
        Protection::Standard
    }
}

pub struct SafeBrowsing {
    meta: CheckMeta,
}

impl SafeBrowsing {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "sw.browser.safebrowsing",
                title: "Browser Safe Browsing",
                domain: Domain::Software,
                // Browser use is a workstation activity; servers are not for browsing.
                targets: khandaq_core::Targets::WINDOWS_WORKSTATION,
                severity: Severity::Medium,
                description: "Chrome and Brave warn about phishing and malware sites only while Safe Browsing is on.",
                requires_admin: false,
                interval: Duration::from_secs(6 * 60 * 60),
            },
        }
    }
}

impl Check for SafeBrowsing {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if !cfg!(windows) {
            return Ok(vec![self.meta.not_applicable("Windows-only check").key("sum.common.windows_only", &[])]);
        }
        let mut findings = Vec::new();
        let mut checked = Vec::new();
        for user in user_dirs() {
            // `<home>\AppData\Local`: the files must belong to that home's account.
            let owner = user.local.parent().and_then(Path::parent).map_or(Owner::Unknown, userfile::owner_of_home);
            // Edge uses Microsoft Defender SmartScreen instead; see the OS checks.
            for (browser, rel) in CHROMIUM_BROWSERS.iter().filter(|(b, _)| *b != "Edge") {
                for profile in chromium_profiles(&user.local.join(rel)) {
                    // Read as the profile owner's own file, never through a link.
                    let Some(prefs) = read_json(&profile.join("Preferences"), &owner) else {
                        continue;
                    };
                    let profile_name = profile.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    let state = protection(&prefs);
                    checked.push(format!("{browser}/{}/{profile_name}: {state:?}", user.name));
                    if state == Protection::Off {
                        findings.push(
                            self.meta
                                .fail(format!("Safe Browsing is turned off in {browser} ({}, {profile_name})", user.name))
                                .key(
                                    "sum.sw.browser.safebrowsing.off",
                                    &[("browser", *browser), ("user", &user.name), ("profile", &profile_name)],
                                )
                                .evidence("browser", *browser)
                                .evidence("user", &user.name)
                                .evidence("profile", &profile_name)
                                .remediation(format!(
                                    "In {browser}, open Settings > Privacy and security > Security and choose Standard or Enhanced protection."
                                )),
                        );
                    }
                }
            }
        }
        if checked.is_empty() {
            return Ok(vec![
                self.meta.not_applicable("No Chrome or Brave profile found").key("sum.sw.browser.safebrowsing.no_profile", &[]),
            ]);
        }
        if findings.is_empty() {
            findings.push(
                self.meta
                    .pass("Safe Browsing is on in every Chrome and Brave profile")
                    .key("sum.sw.browser.safebrowsing.on", &[])
                    .evidence("profiles", checked.join("; ")),
            );
        }
        // Profiles reached through a link are said to be unchecked, never a silent pass.
        Ok(khandaq_core::safe::userfile::report_linked(&self.meta, findings))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn platform(edition: khandaq_core::Edition) -> khandaq_core::PlatformInfo {
        khandaq_core::PlatformInfo {
            family: khandaq_core::OsFamily::Windows,
            edition,
            name: String::new(),
            version: String::new(),
            build: Some(20348),
            distro: None,
            wsl: false,
        }
    }

    #[test]
    fn browser_checks_are_workstation_only() {
        use khandaq_core::Edition;
        let checks: [Box<dyn Check>; 2] = [Box::new(SafeBrowsing::new()), Box::new(crate::extensions::BrowserExtensions::new())];
        for c in checks {
            let t = c.meta().targets;
            assert!(t.includes(&platform(Edition::Workstation)), "{}", c.meta().id);
            assert!(!t.includes(&platform(Edition::Server)), "{}", c.meta().id);
            assert!(!t.includes(&platform(Edition::DomainController)), "{}", c.meta().id);
        }
    }

    #[test]
    fn reads_protection_level() {
        assert_eq!(protection(&json!({})), Protection::Standard);
        assert_eq!(protection(&json!({"safebrowsing": {"enabled": true}})), Protection::Standard);
        assert_eq!(protection(&json!({"safebrowsing": {"enabled": true, "enhanced": true}})), Protection::Enhanced);
        assert_eq!(protection(&json!({"safebrowsing": {"enabled": false, "enhanced": true}})), Protection::Off);
    }
}
