//! Network posture checks: listening ports, firewall, Wi-Fi, DNS, proxy, certificates.
//!
//! Every module keeps its classification logic in plain functions that are
//! unit-tested with fixed inputs; the `#[cfg(windows)]` probes only gather raw
//! state and hand it over.

// The probes are Windows-only, so off Windows most helpers are only reached from tests.
#![cfg_attr(not(windows), allow(dead_code))]

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Finding, Severity};

mod certs;
mod dns;
mod docker;
mod firewall;
mod hosts;
mod linux;
mod macos;
mod ports;
mod proxy;
mod remote;
mod router;
mod wifi;
#[cfg(windows)]
mod win;

/// All checks provided by this crate. Windows and Linux variants of the same
/// check share an id; the runner only keeps the ones targeting this platform.
pub fn checks() -> Vec<Box<dyn Check>> {
    let mut checks: Vec<Box<dyn Check>> = vec![
        Box::new(firewall::profiles()),
        Box::new(firewall::remote_rules()),
        Box::new(ports::listening()),
        Box::new(remote::rdp()),
        Box::new(remote::services()),
        Box::new(remote::assistance()),
        Box::new(remote::smb_shares()),
        Box::new(wifi::encryption()),
        Box::new(wifi::open_profiles()),
        Box::new(dns::servers()),
        Box::new(dns::dhcp()),
        Box::new(proxy::settings()),
        Box::new(hosts::redirects()),
        Box::new(certs::roots()),
        Box::new(docker::DockerTcp::new()),
    ];
    checks.push(Box::new(router::upnp()));
    checks.extend(linux::checks());
    checks.extend(macos::checks());
    checks
}

pub use ports::{Listener, Proto, Scope, bind_scope};

/// Every listening TCP and UDP socket with its owning process, for checks in
/// other crates (`net.ai.*`). `meta` names the check in a helper tool's error (macOS).
pub fn listening_sockets(meta: &CheckMeta) -> Result<Vec<Listener>, CheckError> {
    let _ = meta;
    #[cfg(windows)]
    return ports::sys::listeners();
    #[cfg(target_os = "linux")]
    return linux::ports::sys::listeners().map(|(l, _)| l);
    #[cfg(target_os = "macos")]
    return macos::ports::live::listeners(meta).map_err(|f| CheckError::Other(f.summary));
    #[allow(unreachable_code)]
    Ok(Vec::new())
}

type Probe = fn(&CheckMeta) -> Result<Vec<Finding>, CheckError>;
/// A probe whose verdict depends on the platform (e.g. server vs workstation).
type CtxProbe = fn(&CheckMeta, &CheckContext) -> Result<Vec<Finding>, CheckError>;

/// Wraps a Windows-only probe, falling back to `NotApplicable` elsewhere.
#[cfg(windows)]
macro_rules! probe {
    ($f:path) => {
        Some($f as crate::Probe)
    };
}
#[cfg(not(windows))]
macro_rules! probe {
    ($f:path) => {
        None
    };
}
pub(crate) use probe;

/// Like `probe!`, for a [`CtxProbe`].
#[cfg(windows)]
macro_rules! ctx_probe {
    ($f:path) => {
        Some($f as crate::CtxProbe)
    };
}
#[cfg(not(windows))]
macro_rules! ctx_probe {
    ($f:path) => {
        None
    };
}
pub(crate) use ctx_probe;

/// A check whose `run` is a plain function of its metadata.
pub(crate) struct NetCheck {
    meta: CheckMeta,
    probe: Option<Probe>,
    ctx_probe: Option<CtxProbe>,
}

impl NetCheck {
    pub(crate) fn new(meta: CheckMeta, probe: Option<Probe>) -> Self {
        Self { meta, probe, ctx_probe: None }
    }

    /// A check whose probe also sees the [`CheckContext`] (edition, build).
    pub(crate) fn with_context(meta: CheckMeta, probe: Option<CtxProbe>) -> Self {
        Self { meta, probe: None, ctx_probe: probe }
    }
}

impl Check for NetCheck {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        match (self.probe, self.ctx_probe) {
            (Some(probe), _) => probe(&self.meta),
            (None, Some(probe)) => probe(&self.meta, ctx),
            (None, None) => Ok(vec![self.meta.not_applicable("Windows-only check").key("sum.common.windows_only", &[])]),
        }
    }
}

/// Lets a finding carry a severity other than its check's default.
pub(crate) trait WithSeverity {
    fn with_severity(self, severity: Severity) -> Self;
}

impl WithSeverity for Finding {
    fn with_severity(mut self, severity: Severity) -> Self {
        self.severity = severity;
        self
    }
}

/// Test fixture: a Windows `PlatformInfo` for one edition.
#[cfg(test)]
pub(crate) fn test_platform(edition: khandaq_core::Edition) -> khandaq_core::PlatformInfo {
    khandaq_core::PlatformInfo {
        family: khandaq_core::OsFamily::Windows,
        edition,
        name: String::new(),
        version: String::new(),
        build: Some(if edition.is_server() { 20348 } else { 26100 }),
        distro: None,
        wsl: false,
    }
}

#[cfg(test)]
pub(crate) fn test_meta(severity: Severity) -> CheckMeta {
    CheckMeta {
        id: "net.test",
        title: "test",
        domain: khandaq_core::Domain::Network,
        targets: khandaq_core::Targets::WINDOWS,
        severity,
        description: "",
        requires_admin: false,
        interval: std::time::Duration::from_secs(60),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use khandaq_core::{Edition, OsFamily, PlatformInfo};

    use super::*;

    #[test]
    fn ids_are_unique_per_platform_and_prefixed() {
        let checks = checks();
        for family in [OsFamily::Windows, OsFamily::Linux, OsFamily::MacOS] {
            for edition in [Edition::Workstation, Edition::Server] {
                if family == OsFamily::MacOS && edition == Edition::Server {
                    continue;
                }
                let platform =
                    PlatformInfo { family, edition, name: String::new(), version: String::new(), build: None, distro: None, wsl: false };
                let mut seen = HashSet::new();
                let applicable: Vec<_> = checks.iter().filter(|c| c.meta().targets.includes(&platform)).collect();
                assert!(!applicable.is_empty(), "no checks for {family:?} {edition:?}");
                for c in applicable {
                    let id = c.meta().id;
                    assert!(id.starts_with("net."), "{id}");
                    assert!(seen.insert(id), "duplicate id {id} on {family:?} {edition:?}");
                }
            }
        }
    }
}
