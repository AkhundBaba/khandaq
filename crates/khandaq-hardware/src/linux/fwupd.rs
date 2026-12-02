//! `hw.fwupd.hsi`: the Host Security ID that fwupd computes from dozens of
//! platform firmware attributes (SPI write protection, Boot Guard, IOMMU,
//! Secure Boot, encrypted RAM, ...). Levels go from HSI:0 (insecure) to
//! HSI:4; a trailing `!` flags runtime issues such as a tainted kernel.
//!
//! fwupd is LGPL, so it is only run as a separate process:
//! `fwupdmgr security --json --force`, which is read-only. The check is
//! informational and skipped when fwupd is not installed.

use khandaq_core::{CheckMeta, Finding, Severity};
use serde_json::Value;

use super::{LinuxCheck, WSL_FIRMWARE, sys};
use crate::{DAILY, WithSeverity};

const HSI_REF: &str = "https://fwupd.github.io/libfwupdplugin/hsi.html";

pub fn check() -> LinuxCheck {
    LinuxCheck::new(
        "hw.fwupd.hsi",
        "Firmware security level (fwupd HSI)",
        Severity::Info,
        "fwupd rates platform firmware protections (SPI lock, Boot Guard, IOMMU, memory encryption) as a Host Security ID level.",
        false,
        DAILY,
        WSL_FIRMWARE,
        |m| {
            if sys::which("fwupdmgr").is_none() {
                return Ok(vec![m.not_applicable("fwupd is not installed").key("sum.hw.fwupd.hsi.not_installed", &[])]);
            }
            let Some(out) = sys::run("fwupdmgr", &["security", "--json", "--force"], sys::CMD_TIMEOUT) else {
                return Ok(vec![m.error("fwupdmgr security did not finish within 60 seconds").key("sum.hw.fwupd.hsi.timeout", &[])]);
            };
            if !out.success {
                return Ok(vec![
                    m.not_applicable("fwupd could not rate this platform")
                        .key("sum.hw.fwupd.hsi.failed", &[])
                        .evidence("stderr", out.stderr.trim()),
                ]);
            }
            Ok(vec![assess(m, &out.stdout)])
        },
    )
}

/// One `SecurityAttributes` entry.
#[derive(Debug, Clone, PartialEq)]
struct Attr {
    id: String,
    level: u64,
    result: String,
    success: bool,
    runtime_issue: bool,
}

#[derive(Debug, Clone, PartialEq)]
struct Hsi {
    /// `HostSecurityId` if fwupd reported one (fwupd 1.8+), e.g. `HSI:2! (v1.9.16)`.
    host_security_id: Option<String>,
    attrs: Vec<Attr>,
}

fn parse(json: &str) -> Option<Hsi> {
    let v: Value = serde_json::from_str(json).ok()?;
    let attrs = v
        .get("SecurityAttributes")?
        .as_array()?
        .iter()
        .filter_map(|a| {
            let flags: Vec<&str> =
                a.get("Flags").and_then(Value::as_array).map(|f| f.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
            if flags.contains(&"obsoleted") {
                return None;
            }
            Some(Attr {
                id: a.get("AppstreamId").and_then(Value::as_str).unwrap_or("unknown").to_string(),
                level: a.get("HsiLevel").and_then(Value::as_u64).unwrap_or(0),
                result: a.get("HsiResult").and_then(Value::as_str).unwrap_or("").to_string(),
                success: flags.contains(&"success"),
                runtime_issue: flags.contains(&"runtime-issue"),
            })
        })
        .collect();
    Some(Hsi { host_security_id: v.get("HostSecurityId").and_then(Value::as_str).map(str::to_string), attrs })
}

/// fwupd's rule: the level is the highest N where every attribute of level
/// 1..=N succeeded.
fn computed_level(attrs: &[Attr]) -> u64 {
    (1..=5).take_while(|l| attrs.iter().filter(|a| a.level == *l).all(|a| a.success)).last().unwrap_or(0)
}

/// `HSI:2! (v1.9.16)` -> (2, true). `None` for `HSI:INVALID...`.
fn parse_host_id(id: &str) -> Option<(u64, bool)> {
    let rest = id.trim().strip_prefix("HSI:")?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    let level = digits.parse().ok()?;
    Some((level, rest[digits.len()..].starts_with('!')))
}

fn assess(m: &CheckMeta, json: &str) -> Finding {
    let Some(hsi) = parse(json) else {
        return m.error("fwupdmgr security output could not be parsed").key("sum.hw.fwupd.hsi.unparsed", &[]);
    };
    if hsi.host_security_id.as_deref().is_some_and(|id| id.contains("INVALID")) {
        return m
            .not_applicable("fwupd cannot rate this platform (usually a virtual machine)")
            .key("sum.hw.fwupd.hsi.invalid", &[])
            .evidence("host_security_id", hsi.host_security_id.as_deref().unwrap_or(""));
    }
    let (level, runtime) = hsi.host_security_id.as_deref().and_then(parse_host_id).unwrap_or_else(|| {
        let runtime = hsi.attrs.iter().any(|a| a.level == 0 && a.runtime_issue && !a.success);
        (computed_level(&hsi.attrs), runtime)
    });
    let failed: Vec<String> = hsi
        .attrs
        .iter()
        .filter(|a| !a.success && (a.level > level || a.level == 0))
        .take(8)
        .map(|a| if a.result.is_empty() { a.id.clone() } else { format!("{} ({})", a.id, a.result) })
        .collect();

    let label = format!("HSI:{level}{}", if runtime { "!" } else { "" });
    let finding = match (level, runtime) {
        (0, _) => m
            .warn(format!("fwupd rates the firmware {label}: basic platform protections are missing"))
            .key("sum.hw.fwupd.hsi.basic", &[("label", &label)])
            .with_severity(Severity::Low),
        (_, true) => m
            .warn(format!("fwupd rates the firmware {label}: runtime security issues were detected"))
            .key("sum.hw.fwupd.hsi.runtime", &[("label", &label)])
            .with_severity(Severity::Low),
        _ => m.pass(format!("fwupd rates the firmware {label}")).key("sum.hw.fwupd.hsi.ok", &[("label", &label)]),
    };
    let finding = if finding.is_problem() {
        finding.remediation(
            "Run `fwupdmgr security` for the failing attributes, install firmware updates with \
             `fwupdmgr update`, and enable protections such as Secure Boot and IOMMU in the UEFI/BIOS setup.",
        )
    } else {
        finding
    };
    finding
        .evidence("hsi_level", level)
        .evidence("runtime_issues", runtime)
        .evidence("host_security_id", hsi.host_security_id.as_deref().unwrap_or("computed from attributes"))
        .evidence("failed_attributes", if failed.is_empty() { "none".into() } else { failed.join(", ") })
        .reference(HSI_REF)
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    const FIXTURE: &str = include_str!("fixtures/fwupd_security.json");

    #[test]
    fn parses_fixture() {
        let hsi = parse(FIXTURE).unwrap();
        assert_eq!(hsi.host_security_id.as_deref(), Some("HSI:1! (v1.9.16)"));
        // The obsoleted attribute is dropped.
        assert_eq!(hsi.attrs.len(), 5);
        assert_eq!(computed_level(&hsi.attrs), 1);
    }

    #[test]
    fn host_ids() {
        assert_eq!(parse_host_id("HSI:2! (v1.9.16)"), Some((2, true)));
        assert_eq!(parse_host_id("HSI:3 (v2.0.1)"), Some((3, false)));
        assert_eq!(parse_host_id("HSI:INVALID:missing-data"), None);
    }

    #[test]
    fn assessments() {
        let m = check().meta;
        let f = assess(&m, FIXTURE);
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Low));
        assert_eq!(f.evidence["hsi_level"], "1");
        assert!(f.evidence["failed_attributes"].contains("org.fwupd.hsi.Kernel.Tainted (tainted)"));
        assert!(f.evidence["failed_attributes"].contains("org.fwupd.hsi.IntelBootguard.Enabled"));

        // Older fwupd without HostSecurityId: computed from attributes.
        let old = FIXTURE.replace("\"HostSecurityId\": \"HSI:1! (v1.9.16)\",", "");
        let f = assess(&m, &old);
        assert_eq!((f.status, f.evidence["hsi_level"].as_str()), (Status::Warn, "1"));
        assert_eq!(f.evidence["runtime_issues"], "true");

        let good = r#"{"HostSecurityId": "HSI:3 (v2.0.1)", "SecurityAttributes": []}"#;
        let f = assess(&m, good);
        assert_eq!((f.status, f.severity), (Status::Pass, Severity::Info));

        let zero = r#"{"SecurityAttributes": [{"AppstreamId": "org.fwupd.hsi.Uefi.SecureBoot", "HsiLevel": 1, "Flags": []}]}"#;
        assert_eq!(assess(&m, zero).status, Status::Warn);

        let vm = r#"{"HostSecurityId": "HSI:INVALID:missing-data (v1.9.16)", "SecurityAttributes": []}"#;
        assert_eq!(assess(&m, vm).status, Status::NotApplicable);
        assert_eq!(assess(&m, "not json").status, Status::Error);
    }
}
