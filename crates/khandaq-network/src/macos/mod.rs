//! macOS network checks: firewall, listening ports, sharing services, Wi-Fi,
//! DNS, hosts file, proxy, trusted roots.
//!
//! Same split as the other platforms: parsing and classification are plain
//! functions tested with fixture text, and the `#[cfg(target_os = "macos")]`
//! probes only read files and run read-only commands. Ids match the Windows
//! and Linux checks with the same meaning, so a report reads the same everywhere.

// Off macOS the parsers are only reached from tests.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};

mod certs;
mod dns;
mod firewall;
mod hosts;
pub(crate) mod ports;
mod proxy;
mod sharing;
mod wifi;

pub(crate) fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Box::new(firewall::profiles()),
        Box::new(ports::listening()),
        Box::new(sharing::ssh()),
        Box::new(sharing::services()),
        Box::new(hosts::redirects()),
        Box::new(wifi::encryption()),
        Box::new(dns::servers()),
        Box::new(proxy::settings()),
        Box::new(certs::roots()),
    ]
}

type Probe = fn(&CheckMeta, &CheckContext) -> Result<Vec<Finding>, CheckError>;

/// Wraps a macOS-only probe, falling back to `NotApplicable` elsewhere.
#[cfg(target_os = "macos")]
macro_rules! probe {
    ($f:path) => {
        Some($f as crate::macos::Probe)
    };
}
#[cfg(not(target_os = "macos"))]
macro_rules! probe {
    ($f:path) => {
        None
    };
}
pub(crate) use probe;

pub(crate) struct MacCheck {
    meta: CheckMeta,
    probe: Option<Probe>,
}

impl Check for MacCheck {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        match self.probe {
            Some(probe) => probe(&self.meta, ctx),
            None => Ok(vec![self.meta.not_applicable("macOS-only check").key("sum.common.macos_only", &[])]),
        }
    }
}

pub(crate) fn check(
    id: &'static str,
    title: &'static str,
    severity: Severity,
    description: &'static str,
    interval_mins: u64,
    probe: Option<Probe>,
) -> MacCheck {
    MacCheck {
        meta: CheckMeta {
            id,
            title,
            domain: Domain::Network,
            targets: Targets::MACOS,
            severity,
            description,
            requires_admin: false,
            interval: Duration::from_secs(interval_mins * 60),
        },
        probe,
    }
}

/// Runs a read-only tool and returns its stdout, or an `Error` finding.
#[cfg(target_os = "macos")]
#[allow(clippy::result_large_err)] // A finding is what callers return anyway.
pub(crate) fn run_tool(meta: &CheckMeta, program: &str, args: &[&str]) -> Result<String, Finding> {
    match khandaq_os::macos::sys::run(program, args, Duration::from_secs(10)) {
        Ok(out) if out.ok() => Ok(out.stdout),
        Ok(out) => Err(meta
            .error(format!("`{program}` failed"))
            .key("sum.common.tool_failed", &[("name", program)])
            .evidence("stderr", out.stderr.trim())),
        Err(e) => Err(meta
            .error(format!("Could not run `{program}`: {e}"))
            .key("sum.common.tool_run_error", &[("name", program), ("error", &e.to_string())])),
    }
}
