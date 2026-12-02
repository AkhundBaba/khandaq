//! System Integrity Protection (`csrutil status`), Authenticated Root
//! (`csrutil authenticated-root status`: the system volume's cryptographic
//! seal is checked at boot) and Gatekeeper (`spctl --status`). All are on by
//! default; turning one off needs an administrator, and the first two the
//! Recovery environment, so a disabled one is a deliberate (or malicious) change.

use khandaq_core::{Check, CheckMeta, Finding, Severity};

use super::{Spec, probe};

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.hardening.sip",
            title: "System Integrity Protection",
            severity: Severity::High,
            description: "SIP stops even administrator processes from changing system files, kernel extensions and protected apps.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::sip)),
        Spec {
            id: "os.hardening.authenticated_root",
            title: "Sealed system volume",
            severity: Severity::High,
            description: "With Authenticated Root on, the Mac refuses to start from a system volume that has been modified.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::authenticated_root)),
        Spec {
            id: "os.hardening.gatekeeper",
            title: "Gatekeeper",
            severity: Severity::High,
            description: "Gatekeeper blocks apps that are not signed by an identified developer and checked (notarized) by Apple.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::gatekeeper)),
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sip {
    Enabled,
    Disabled,
    /// Some protections were turned off one by one (`csrutil enable --without ...`).
    Custom,
    Unknown,
}

/// Parses `csrutil status`, e.g. "System Integrity Protection status: enabled."
/// or "... status: unknown (Custom Configuration)." followed by a per-protection list.
pub fn parse_sip(text: &str) -> Sip {
    let Some(line) = text.lines().find(|l| l.contains("System Integrity Protection status:")) else { return Sip::Unknown };
    let status = line.split_once(':').map_or("", |(_, s)| s).trim().to_ascii_lowercase();
    if status.contains("custom configuration") {
        Sip::Custom
    } else if status.starts_with("enabled") {
        Sip::Enabled
    } else if status.starts_with("disabled") {
        Sip::Disabled
    } else {
        Sip::Unknown
    }
}

pub fn evaluate_sip(meta: &CheckMeta, state: &Sip, raw: &str) -> Finding {
    let raw = raw.trim();
    let remediation = "Start the Mac in Recovery, open Terminal and run `csrutil enable`, then restart.";
    match state {
        Sip::Enabled => meta.pass("System Integrity Protection is on").key("sum.os.hardening.sip.on", &[]).evidence("csrutil", raw),
        Sip::Disabled => meta
            .fail("System Integrity Protection is off")
            .key("sum.os.hardening.sip.off", &[])
            .evidence("csrutil", raw)
            .remediation(remediation),
        Sip::Custom => meta
            .fail("System Integrity Protection is partly off (custom configuration)")
            .key("sum.os.hardening.sip.partial", &[])
            .evidence("csrutil", raw)
            .remediation(remediation),
        Sip::Unknown => meta
            .error("Could not read the System Integrity Protection state")
            .key("sum.os.hardening.sip.unknown", &[])
            .evidence("csrutil", raw),
    }
}

/// Parses `csrutil authenticated-root status`: "Authenticated Root status: enabled".
pub fn parse_authenticated_root(text: &str) -> Option<bool> {
    let line = text.lines().find(|l| l.contains("Authenticated Root status:"))?;
    match line.split_once(':')?.1.trim().trim_end_matches('.') {
        "enabled" => Some(true),
        "disabled" => Some(false),
        _ => None,
    }
}

pub fn evaluate_authenticated_root(meta: &CheckMeta, enabled: Option<bool>, raw: &str) -> Finding {
    let raw = raw.trim();
    match enabled {
        Some(true) => meta
            .pass("The system volume's seal is checked at startup")
            .key("sum.os.hardening.authenticated_root.on", &[])
            .evidence("csrutil", raw),
        Some(false) => meta
            .fail("The system volume's seal is not checked: a modified macOS can start")
            .key("sum.os.hardening.authenticated_root.off", &[])
            .evidence("csrutil", raw)
            .remediation("Start the Mac in Recovery, open Terminal and run `csrutil authenticated-root enable`, then restart."),
        None => meta
            .error("Could not read the Authenticated Root state")
            .key("sum.os.hardening.authenticated_root.unknown", &[])
            .evidence("csrutil", raw),
    }
}

/// Parses `spctl --status`: "assessments enabled" or "assessments disabled".
pub fn parse_gatekeeper(text: &str) -> Option<bool> {
    match text.trim() {
        "assessments enabled" => Some(true),
        "assessments disabled" => Some(false),
        _ => None,
    }
}

pub fn evaluate_gatekeeper(meta: &CheckMeta, enabled: Option<bool>, raw: &str) -> Finding {
    let raw = raw.trim();
    match enabled {
        Some(true) => meta.pass("Gatekeeper is on").key("sum.os.hardening.gatekeeper.on", &[]).evidence("spctl", raw),
        Some(false) => meta
            .fail("Gatekeeper is off: unsigned and unchecked apps can run")
            .key("sum.os.hardening.gatekeeper.off", &[])
            .evidence("spctl", raw)
            .remediation("Run `sudo spctl --global-enable` in Terminal, then check System Settings > Privacy & Security."),
        None => meta.error("Could not read the Gatekeeper state").key("sum.os.hardening.gatekeeper.unknown", &[]).evidence("spctl", raw),
    }
}

#[cfg(target_os = "macos")]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::{evaluate_authenticated_root, evaluate_gatekeeper, evaluate_sip, parse_authenticated_root, parse_gatekeeper, parse_sip};
    use crate::macos::run_tool;

    pub fn sip(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(vec![match run_tool(meta, "csrutil", &["status"]) {
            Ok(out) => evaluate_sip(meta, &parse_sip(&out), &out),
            Err(finding) => finding,
        }])
    }

    pub fn authenticated_root(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(vec![match run_tool(meta, "csrutil", &["authenticated-root", "status"]) {
            Ok(out) => evaluate_authenticated_root(meta, parse_authenticated_root(&out), &out),
            Err(finding) => finding,
        }])
    }

    pub fn gatekeeper(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(vec![match run_tool(meta, "spctl", &["--status"]) {
            Ok(out) => evaluate_gatekeeper(meta, parse_gatekeeper(&out), &out),
            Err(finding) => finding,
        }])
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;
    use crate::macos::tests::meta;

    #[test]
    fn csrutil_states() {
        assert_eq!(parse_sip("System Integrity Protection status: enabled.\n"), Sip::Enabled);
        assert_eq!(parse_sip("System Integrity Protection status: disabled.\n"), Sip::Disabled);
        let custom = "System Integrity Protection status: unknown (Custom Configuration).\n\nConfiguration:\n\tKext Signing: disabled\n";
        assert_eq!(parse_sip(custom), Sip::Custom);
        assert_eq!(parse_sip("csrutil: command not found"), Sip::Unknown);

        let m = meta(Severity::High);
        assert_eq!(evaluate_sip(&m, &Sip::Enabled, "").status, Status::Pass);
        assert_eq!(evaluate_sip(&m, &Sip::Custom, custom).status, Status::Fail);
        assert_eq!(evaluate_sip(&m, &Sip::Unknown, "").status, Status::Error);
    }

    #[test]
    fn authenticated_root_states() {
        assert_eq!(parse_authenticated_root("Authenticated Root status: enabled\n"), Some(true));
        assert_eq!(parse_authenticated_root("Authenticated Root status: disabled\n"), Some(false));
        assert_eq!(parse_authenticated_root("usage: csrutil\n"), None);

        let m = meta(Severity::High);
        assert_eq!(evaluate_authenticated_root(&m, Some(true), "").status, Status::Pass);
        assert_eq!(evaluate_authenticated_root(&m, Some(false), "").status, Status::Fail);
        assert_eq!(evaluate_authenticated_root(&m, None, "").status, Status::Error);
    }

    #[test]
    fn spctl_states() {
        assert_eq!(parse_gatekeeper("assessments enabled\n"), Some(true));
        assert_eq!(parse_gatekeeper("assessments disabled\n"), Some(false));
        assert_eq!(parse_gatekeeper("spctl: unexpected\n"), None);

        let m = meta(Severity::High);
        assert_eq!(evaluate_gatekeeper(&m, Some(false), "").status, Status::Fail);
        assert_eq!(evaluate_gatekeeper(&m, None, "").status, Status::Error);
    }
}
