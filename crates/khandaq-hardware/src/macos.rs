//! `hw.boot.secure_boot` on macOS: the startup security policy of an Apple
//! Silicon Mac, from `bputil -d` (root only, read-only).
//!
//! `bputil` also prints the chip's unique ID, volume UUIDs and policy hashes.
//! Only the two fields judged here reach a report. Intel Macs have no `bputil`
//! and keep this setting in the T2 chip, which is not read yet.

// Off macOS the parser is only reached from tests.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};

const BPUTIL: &str = "/usr/bin/bputil";

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![Box::new(StartupSecurity::new())]
}

/// The value of a `Name:   Value   (tag): ...` line. `Security Mode (CSEC): 1`
/// is a different field, so the name must be followed directly by a colon.
fn field<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines().find_map(|l| l.trim().strip_prefix(name)?.strip_prefix(':')?.split_whitespace().next())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Full,
    Reduced,
    Permissive,
}

pub fn parse_mode(text: &str) -> Option<Mode> {
    match field(text, "Security Mode")? {
        "Full" => Some(Mode::Full),
        "Reduced" => Some(Mode::Reduced),
        "Permissive" => Some(Mode::Permissive),
        _ => None,
    }
}

/// Whether third-party kernel extensions may load; `None` when not stated.
pub fn parse_kexts(text: &str) -> Option<bool> {
    match field(text, "3rd Party Kexts Status")? {
        "Enabled" => Some(true),
        "Disabled" => Some(false),
        _ => None,
    }
}

pub fn evaluate(meta: &CheckMeta, mode: Option<Mode>, kexts: Option<bool>) -> Finding {
    let fix = "Start the Mac in Recovery, open Startup Security Utility and choose Full Security.";
    let label = match kexts {
        Some(true) => "allowed",
        Some(false) => "not allowed",
        None => "unknown",
    };
    let finding = match mode {
        Some(Mode::Full) if kexts == Some(true) => meta
            .warn("Full Security, but third-party kernel extensions are allowed")
            .key("sum.hw.boot.secure_boot.mac_full_kexts", &[])
            .remediation(fix),
        Some(Mode::Full) => meta.pass("Startup security is at Full Security").key("sum.hw.boot.secure_boot.mac_full", &[]),
        Some(Mode::Reduced) => meta
            .warn("Startup security is at Reduced Security: older or modified macOS versions can start")
            .key("sum.hw.boot.secure_boot.mac_reduced", &[])
            .remediation(fix),
        Some(Mode::Permissive) => meta
            .fail("Startup security is at Permissive Security: unsigned code can run at boot")
            .key("sum.hw.boot.secure_boot.mac_permissive", &[])
            .remediation(fix),
        None => return meta.error("Could not read the startup security policy").key("sum.hw.boot.secure_boot.mac_unreadable", &[]),
    };
    finding.evidence("third_party_kexts", label)
}

struct StartupSecurity {
    meta: CheckMeta,
}

impl StartupSecurity {
    fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "hw.boot.secure_boot",
                title: "Startup security",
                domain: Domain::Hardware,
                targets: Targets::MACOS,
                severity: Severity::High,
                description: "Full Security only starts the current, Apple-signed macOS; lower settings allow older or modified systems.",
                requires_admin: true,
                interval: Duration::from_secs(6 * 60 * 60),
            },
        }
    }
}

impl Check for StartupSecurity {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if !cfg!(target_os = "macos") {
            return Ok(vec![self.meta.not_applicable("macOS-only check").key("sum.common.macos_only", &[])]);
        }
        if !ctx.is_elevated {
            return Ok(vec![
                self.meta
                    .error("Needs administrator rights; run Al-Khandaq elevated or as the service")
                    .key("sum.hw.boot.secure_boot.mac_needs_admin", &[]),
            ]);
        }
        if !std::path::Path::new(BPUTIL).exists() || cfg!(target_arch = "x86_64") {
            return Ok(vec![
                self.meta
                    .not_applicable("Intel Macs keep this in the T2 chip, which is not checked yet")
                    .key("sum.hw.boot.secure_boot.mac_intel", &[]),
            ]);
        }
        Ok(vec![match std::process::Command::new(BPUTIL).arg("-d").output() {
            Ok(out) => {
                let text = String::from_utf8_lossy(&out.stdout);
                evaluate(&self.meta, parse_mode(&text), parse_kexts(&text))
            }
            Err(e) => self
                .meta
                .error(format!("Could not run bputil: {e}"))
                .key("sum.hw.boot.secure_boot.mac_bputil_error", &[("error", &e.to_string())]),
        }])
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;

    // Trimmed from an Apple M4 on macOS 26, identifiers removed.
    const FULL: &str = "Local policy:
Security Mode                           (CSEC): 1
Local Boot                              (lobo): 1
Security Mode:               Full       (smb0): absent
3rd Party Kexts Status:      Disabled   (smb2): absent
SIP Status:                  Enabled    (sip0): absent
";

    fn meta() -> CheckMeta {
        StartupSecurity::new().meta
    }

    #[test]
    fn modes() {
        assert_eq!(parse_mode(FULL), Some(Mode::Full), "the CSEC line must not be taken for it");
        assert_eq!(parse_kexts(FULL), Some(false));
        let reduced = FULL.replace("Full ", "Reduced ").replace("Disabled", "Enabled");
        assert_eq!(parse_mode(&reduced), Some(Mode::Reduced));
        assert_eq!(parse_kexts(&reduced), Some(true));
        assert_eq!(parse_mode(&FULL.replace("Full ", "Permissive ")), Some(Mode::Permissive));
        assert_eq!(parse_mode("Security Mode                           (CSEC): 1\n"), None);
    }

    #[test]
    fn verdicts() {
        let m = meta();
        assert_eq!(evaluate(&m, Some(Mode::Full), Some(false)).status, Status::Pass);
        assert_eq!(evaluate(&m, Some(Mode::Full), Some(true)).status, Status::Warn);
        assert_eq!(evaluate(&m, Some(Mode::Reduced), Some(false)).status, Status::Warn);
        assert_eq!(evaluate(&m, Some(Mode::Permissive), None).status, Status::Fail);
        assert_eq!(evaluate(&m, None, None).status, Status::Error);
    }

    /// Nothing that identifies the machine may reach a report.
    #[test]
    fn evidence_holds_no_identifiers() {
        let f = evaluate(&meta(), Some(Mode::Full), Some(false));
        assert_eq!(f.evidence.keys().map(String::as_str).collect::<Vec<_>>(), ["third_party_kexts"]);
    }
}
