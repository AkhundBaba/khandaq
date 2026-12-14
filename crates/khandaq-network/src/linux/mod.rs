//! Ubuntu/Linux network checks.
//!
//! Same split as the Windows modules: parsing and classification are plain
//! functions tested with fixture text, and the `#[cfg(target_os = "linux")]`
//! probes only read files and run commands. Check ids match the Windows
//! check with the same meaning, so a report reads the same on both.

// Off Linux the parsers are only reached from tests.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};

mod certs;
#[cfg(target_os = "linux")]
mod cmd;
pub(crate) mod dns;
mod firewall;
mod hosts;
pub(crate) mod ports;
pub(crate) mod proxy;
mod wifi;

pub(crate) fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Box::new(firewall::host()),
        Box::new(ports::listening()),
        Box::new(ports::ssh()),
        Box::new(wifi::encryption()),
        Box::new(wifi::open_profiles()),
        Box::new(dns::servers()),
        Box::new(proxy::settings()),
        Box::new(hosts::redirects()),
        Box::new(certs::roots()),
    ]
}

type Probe = fn(&CheckMeta, &CheckContext) -> Result<Vec<Finding>, CheckError>;

/// Wraps a Linux-only probe, falling back to `NotApplicable` elsewhere.
#[cfg(target_os = "linux")]
macro_rules! probe {
    ($f:path) => {
        Some($f as crate::linux::Probe)
    };
}
#[cfg(not(target_os = "linux"))]
macro_rules! probe {
    ($f:path) => {
        None
    };
}
pub(crate) use probe;

/// Like [`crate::NetCheck`], but the probe also sees the platform (desktop vs server, WSL).
pub(crate) struct LinuxCheck {
    meta: CheckMeta,
    probe: Option<Probe>,
}

impl Check for LinuxCheck {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        match self.probe {
            Some(probe) => probe(&self.meta, ctx),
            None => Ok(vec![self.meta.not_applicable("Linux-only check").key("sum.common.linux_only", &[])]),
        }
    }
}

pub(crate) fn check(
    id: &'static str,
    title: &'static str,
    targets: Targets,
    severity: Severity,
    description: &'static str,
    interval_mins: u64,
    probe: Option<Probe>,
) -> LinuxCheck {
    LinuxCheck {
        meta: CheckMeta {
            id,
            title,
            domain: Domain::Network,
            targets,
            severity,
            description,
            requires_admin: false,
            interval: Duration::from_secs(interval_mins * 60),
        },
        probe,
    }
}

/// Reads a text file, treating a missing file as empty.
#[cfg(target_os = "linux")]
pub(crate) fn read_optional(path: &str) -> Result<String, CheckError> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(String::from_utf8_lossy(&bytes).into_owned()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(CheckError::Io(e)),
    }
}

#[cfg(test)]
pub(crate) fn test_platform(edition: khandaq_core::Edition, wsl: bool) -> khandaq_core::PlatformInfo {
    khandaq_core::PlatformInfo {
        family: khandaq_core::OsFamily::Linux,
        edition,
        name: "Ubuntu 24.04.1 LTS".into(),
        version: "24.04".into(),
        build: None,
        distro: Some("ubuntu".into()),
        wsl,
    }
}
