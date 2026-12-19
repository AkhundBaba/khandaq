//! macOS OS checks.
//!
//! Same layout as the Linux modules: pure `parse_*` / `evaluate_*` functions
//! over fixture text (unit-tested on every platform) and a thin
//! `#[cfg(target_os = "macos")] mod live` per module that runs read-only
//! commands. Nothing here changes system state or contacts Apple's servers:
//! pending updates come from the list macOS already cached in the background.

// The pure helpers are only called from the live probes and tests on macOS.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};

mod accounts;
pub(crate) mod encryption;
mod hardening;
mod home;
mod identity;
mod integrity;
mod lifecycle;
pub(crate) mod persistence;
mod startup;
/// File reads and read-only commands with a timeout; shared with the Linux
/// probes and with `khandaq-network`'s macOS probes.
#[cfg(target_os = "macos")]
#[allow(dead_code)]
#[path = "../linux/sys.rs"]
pub mod sys;
pub(crate) mod updates;

/// All macOS checks, in report order.
pub fn checks() -> Vec<Box<dyn Check>> {
    let mut checks = Vec::new();
    checks.extend(lifecycle::checks());
    checks.extend(updates::checks());
    checks.extend(integrity::checks());
    checks.extend(hardening::checks());
    checks.extend(encryption::checks());
    checks.extend(accounts::checks());
    checks.extend(identity::checks());
    checks.extend(persistence::checks());
    checks.extend(startup::checks());
    checks.extend(home::checks());
    checks
}

/// Gathers live state and turns it into findings. Only called on macOS.
pub(crate) type Probe = fn(&CheckMeta, &CheckContext) -> Result<Vec<Finding>, CheckError>;

/// Function-backed check for macOS, the counterpart of the Linux `LinuxCheck`.
struct MacCheck {
    meta: CheckMeta,
    probe: Probe,
}

impl Check for MacCheck {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        (self.probe)(&self.meta, ctx)
    }
}

/// Builder for a [`MacCheck`]; keeps the check tables compact.
pub(crate) struct Spec {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub description: &'static str,
    pub requires_admin: bool,
    pub interval_mins: u64,
}

impl Spec {
    pub fn build(self, probe: Probe) -> Box<dyn Check> {
        Box::new(MacCheck {
            meta: CheckMeta {
                id: self.id,
                title: self.title,
                domain: Domain::Os,
                targets: Targets::MACOS,
                severity: self.severity,
                description: self.description,
                requires_admin: self.requires_admin,
                interval: Duration::from_secs(self.interval_mins * 60),
            },
            probe,
        })
    }
}

/// Picks the live probe on macOS and a stub elsewhere, so probe functions can
/// live behind `#[cfg(target_os = "macos")]`.
macro_rules! probe {
    ($f:path) => {{
        #[cfg(target_os = "macos")]
        let p: $crate::macos::Probe = $f;
        #[cfg(not(target_os = "macos"))]
        let p: $crate::macos::Probe = $crate::macos::unsupported;
        p
    }};
}
pub(crate) use probe;

#[cfg(not(target_os = "macos"))]
pub(crate) fn unsupported(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
    Ok(vec![meta.not_applicable("macOS-only check").key("sum.common.macos_only", &[])])
}

/// Runs a read-only tool and returns its stdout, or an `Error` finding that
/// says which command failed. Shared by the live probes.
#[cfg(target_os = "macos")]
#[allow(clippy::result_large_err)] // A finding is what callers return anyway.
pub(crate) fn run_tool(meta: &CheckMeta, name: &str, args: &[&str]) -> Result<String, Finding> {
    match sys::run(name, args, Duration::from_secs(15)) {
        Ok(out) if out.ok() => Ok(out.stdout),
        Ok(out) => Err(meta
            .error(format!("`{name}` failed"))
            .key("sum.common.tool_failed", &[("name", name)])
            .evidence("stderr", out.stderr.trim())
            .evidence("stdout", out.stdout.trim())),
        Err(e) => Err(meta
            .error(format!("Could not run `{name}`: {e}"))
            .key("sum.common.tool_run_error", &[("name", name), ("error", &e.to_string())])),
    }
}

/// Turns a `plutil -extract` result into the value, `None` when the key or
/// the whole file is missing (both mean "macOS default"), or the error text.
pub(crate) fn plist_outcome(ok: bool, stdout: &str, stderr: &str) -> Result<Option<String>, String> {
    if ok {
        return Ok(Some(stdout.trim_end_matches('\n').to_string()));
    }
    let message = format!("{} {}", stderr.trim(), stdout.trim()).trim().to_string();
    if message.contains("No value at that key path") || message.contains("no such file") { Ok(None) } else { Err(message) }
}

/// Reads a plist boolean as `plutil -extract ... raw` prints it.
pub(crate) fn parse_bool(value: &str) -> Option<bool> {
    match value.trim() {
        "true" | "1" | "YES" => Some(true),
        "false" | "0" | "NO" => Some(false),
        _ => None,
    }
}

/// Reads one key of a plist file; `format` is `raw` for scalars or `json`
/// for arrays and dictionaries without dates.
#[cfg(target_os = "macos")]
pub(crate) fn plist_value(path: &str, key: &str, format: &str) -> Result<Option<String>, String> {
    let out = sys::run("plutil", &["-extract", key, format, "-o", "-", path], Duration::from_secs(10)).map_err(|e| e.to_string())?;
    plist_outcome(out.ok(), &out.stdout, &out.stderr)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn plutil_outcomes() {
        assert_eq!(plist_outcome(true, "true\n", ""), Ok(Some("true".into())));
        let missing_key =
            "/Library/Preferences/x.plist: Could not extract value, error: No value at that key path or invalid key path: autoLoginUser\n";
        assert_eq!(plist_outcome(false, missing_key, ""), Ok(None));
        let missing_file = "/x.plist: (The file \u{201c}x.plist\u{201d} couldn\u{2019}t be opened because there is no such file.)\n";
        assert_eq!(plist_outcome(false, missing_file, ""), Ok(None));
        assert!(plist_outcome(false, "", "permission denied").is_err());
        assert_eq!(parse_bool("1"), Some(true));
        assert_eq!(parse_bool("false\n"), Some(false));
        assert_eq!(parse_bool("maybe"), None);
    }

    pub(crate) fn meta(severity: Severity) -> CheckMeta {
        CheckMeta {
            id: "os.test",
            title: "test",
            domain: Domain::Os,
            targets: Targets::MACOS,
            severity,
            description: "",
            requires_admin: false,
            interval: Duration::from_secs(60),
        }
    }
}
