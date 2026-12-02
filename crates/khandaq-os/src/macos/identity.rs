//! `os.identity.password_policy` on macOS: the minimum password length in
//! the global account policy (`pwpolicy -getaccountpolicies`, an XML plist
//! whose policy strings are fixed identifiers in every language).
//!
//! A configuration profile's Passcode payload and `pwpolicy
//! -setaccountpolicies` both end up there. macOS already slows down repeated
//! wrong passwords at the login window on its own, so only the length is
//! judged, the counterpart of the Windows check's "length" variant.

use khandaq_core::{Check, CheckMeta, Finding, Severity};

use super::{Spec, probe};

/// Shortest minimum length that passes (the CIS macOS benchmark's 15 is
/// for managed fleets; 8 is the floor for a personal Mac).
pub const MIN_LENGTH: u32 = 8;

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.identity.password_policy",
            title: "Password length policy",
            severity: Severity::Low,
            description: "A minimum password length stops accounts with trivially short passwords.",
            requires_admin: false,
            interval_mins: 12 * 60,
        }
        .build(probe!(live::password_policy)),
    ]
}

/// The minimum length set by a `policyAttributePassword matches '.{N,}…'`
/// policy, the largest if there are several; `None` when there is none.
pub fn parse_min_length(xml: &str) -> Option<u32> {
    xml.match_indices("policyAttributePassword matches")
        .filter_map(|(i, _)| {
            let rest = &xml[i..];
            let line = rest.lines().next()?;
            let (_, after) = line.split_once(".{")?;
            after.split([',', '}']).next()?.trim().parse::<u32>().ok()
        })
        .max()
}

pub fn evaluate(meta: &CheckMeta, min_length: Option<u32>) -> Finding {
    match min_length {
        Some(n) if n >= MIN_LENGTH => {
            let n = n.to_string();
            meta.pass(format!("Passwords must be at least {n} characters"))
                .key("sum.os.identity.password_policy.mac_ok", &[("n", &n)])
                .evidence("min_length", &n)
        }
        Some(n) => {
            let n = n.to_string();
            meta.warn(format!("Passwords may be as short as {n} characters"))
                .key("sum.os.identity.password_policy.mac_short", &[("n", &n), ("min", &MIN_LENGTH.to_string())])
                .evidence("min_length", &n)
                .evidence("variant", "length")
                .remediation("Require passwords of at least 8 characters with a configuration profile (Passcode payload) or pwpolicy.")
        }
        None => meta
            .warn("No minimum password length is set")
            .key("sum.os.identity.password_policy.mac_none", &[])
            .evidence("variant", "length")
            .remediation("Require passwords of at least 8 characters with a configuration profile (Passcode payload) or pwpolicy."),
    }
}

#[cfg(target_os = "macos")]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::{evaluate, parse_min_length};
    use crate::macos::run_tool;

    pub fn password_policy(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(vec![match run_tool(meta, "/usr/bin/pwpolicy", &["-getaccountpolicies"]) {
            Ok(xml) => evaluate(meta, parse_min_length(&xml)),
            // "No account policies" exits non-zero on some releases.
            Err(f) if f.evidence.values().any(|v| v.contains("No account policies")) => evaluate(meta, None),
            Err(f) => f,
        }])
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;
    use crate::macos::tests::meta;

    const POLICIES: &str = "Getting global account policies\n<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">\n<dict>\n\
\t<key>policyCategoryPasswordContent</key>\n\t<array>\n\t\t<dict>\n\t\t\t<key>policyContent</key>\n\
\t\t\t<string>policyAttributePassword matches '.{12,}+'</string>\n\t\t\t<key>policyIdentifier</key>\n\
\t\t\t<string>com.apple.policy.legacy.minChars</string>\n\t\t</dict>\n\t\t<dict>\n\t\t\t<key>policyContent</key>\n\
\t\t\t<string>policyAttributePassword matches '(.*[0-9].*){1,}+'</string>\n\t\t</dict>\n\t</array>\n</dict>\n</plist>\n";

    #[test]
    fn reads_the_minimum_length() {
        assert_eq!(parse_min_length(POLICIES), Some(12));
        assert_eq!(parse_min_length("Getting global account policies\n<plist version=\"1.0\">\n<dict/>\n</plist>\n"), None);
        let m = meta(Severity::Low);
        assert_eq!(evaluate(&m, Some(12)).status, Status::Pass);
        assert_eq!(evaluate(&m, Some(4)).status, Status::Warn);
        assert_eq!(evaluate(&m, None).status, Status::Warn);
    }
}
