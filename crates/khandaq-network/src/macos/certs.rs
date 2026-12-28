//! `net.certs.roots` on macOS: certificates someone marked as trusted, from
//! `security dump-trust-settings` for the admin domain (`-d`, the whole Mac)
//! and the user domain (the account running the scan). Apple's own roots live
//! in the system domain and are not listed.

use khandaq_core::finding::Watched;
use khandaq_core::{CheckMeta, Finding, Severity};

use super::{MacCheck, check, probe};
use crate::WithSeverity;
use crate::certs::interception_tool;

pub(crate) fn roots() -> MacCheck {
    check(
        "net.certs.roots",
        "Locally added root certificates",
        Severity::Low,
        "An extra trusted root CA lets whoever holds its key impersonate any HTTPS site to this Mac.",
        60,
        probe!(live::run),
    )
}

/// Certificate names from `security dump-trust-settings`, e.g.
/// "Number of trusted certs = 1" then "Cert 0: mitmproxy". "No Trust Settings
/// were found" (exit 1) means none.
pub(crate) fn parse_trust_settings(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            let rest = l.trim().strip_prefix("Cert ")?;
            let (index, name) = rest.split_once(':')?;
            index.trim().parse::<u32>().ok()?;
            Some(name.trim().to_string())
        })
        .collect()
}

/// `(domain, certificate names)` pairs, e.g. `("admin", ["Corp Root CA"])`.
pub(crate) fn assess(meta: &CheckMeta, domains: &[(&str, Vec<String>)]) -> Vec<Finding> {
    let mut out = Vec::new();
    for (domain, names) in domains {
        let scope = if *domain == "admin" { "for every user" } else { "for this user" };
        let key = if *domain == "admin" { "sum.net.certs.roots.mac_added_all" } else { "sum.net.certs.roots.mac_added_user" };
        for name in names {
            out.push(
                if interception_tool(name) {
                    meta.warn(format!("Trusted root '{name}' belongs to an HTTPS interception tool"))
                        .key("sum.net.certs.roots.interception", &[("subject", name)])
                        .with_severity(Severity::Medium)
                        .remediation(
                            "If you are not actively debugging HTTPS traffic, delete it in Keychain Access (System or login keychain).",
                        )
                } else {
                    meta.warn(format!("Root certificate '{name}' was added and trusted {scope}"))
                        .key(key, &[("subject", name)])
                        .with_severity(Severity::Info)
                        .remediation("Confirm you or your employer installed this CA; otherwise delete it in Keychain Access.")
                }
                .evidence("domain", domain)
                .evidence("subject", name)
                .watch(Watched::new(format!("{domain}|{name}"), name)),
            );
        }
    }
    if out.is_empty() {
        out.push(meta.pass("No root certificates were added to the trusted list").key("sum.net.certs.roots.mac_none", &[]));
    }
    out
}

#[cfg(target_os = "macos")]
mod live {
    use std::time::Duration;

    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use khandaq_os::macos::sys;

    use super::{assess, parse_trust_settings};

    pub(crate) fn run(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let mut domains = Vec::new();
        for (domain, args) in [("admin", &["dump-trust-settings", "-d"][..]), ("user", &["dump-trust-settings"][..])] {
            let out = match sys::run("security", args, Duration::from_secs(15)) {
                Ok(out) => out,
                Err(e) => {
                    return Ok(vec![
                        meta.error(format!("Could not run `security`: {e}"))
                            .key("sum.common.tool_run_error", &[("name", "security"), ("error", &e.to_string())]),
                    ]);
                }
            };
            let text = format!("{}\n{}", out.stdout, out.stderr);
            // Exit 1 with this message is the normal "nothing added" answer.
            if !out.ok() && !text.contains("No Trust Settings were found") {
                return Ok(vec![
                    meta.error(format!("`security dump-trust-settings` failed for the {domain} domain"))
                        .key("sum.net.certs.roots.mac_dump_failed", &[("domain", domain)])
                        .evidence("output", text.trim()),
                ]);
            }
            domains.push((domain, parse_trust_settings(&out.stdout)));
        }
        Ok(assess(meta, &domains))
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::{Check, Severity, Status};

    use super::*;

    const ADDED: &str = "Number of trusted certs = 2
Cert 0: mitmproxy
   Number of trust settings : 1
   Trust Setting 0:
      Result Type    : kSecTrustSettingsResultTrustRoot
Cert 1: Example Corp Root CA
   Number of trust settings : 0
";

    #[test]
    fn trust_settings() {
        assert_eq!(parse_trust_settings(ADDED), vec!["mitmproxy", "Example Corp Root CA"]);
        assert!(parse_trust_settings("SecTrustSettingsCopyCertificates: No Trust Settings were found.\n").is_empty());

        let check = roots();
        let f = assess(check.meta(), &[("admin", parse_trust_settings(ADDED)), ("user", vec![])]);
        assert_eq!(f.len(), 2);
        assert_eq!((f[0].status, f[0].severity), (Status::Warn, Severity::Medium));
        assert_eq!(f[1].severity, Severity::Info);
        assert_eq!(assess(check.meta(), &[("admin", vec![]), ("user", vec![])])[0].status, Status::Pass);
    }
}
