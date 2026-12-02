use std::time::Duration;

use crate::finding::{Domain, Finding, Severity, Status};
use crate::platform::{PlatformInfo, Targets};

/// Static description of a check.
#[derive(Debug, Clone)]
pub struct CheckMeta {
    /// Stable dotted id, e.g. `os.defender.realtime`.
    pub id: &'static str,
    pub title: &'static str,
    pub domain: Domain,
    /// Platforms the check applies to; the runner skips it everywhere else.
    pub targets: Targets,
    /// Severity used when the check fails; individual findings may override.
    pub severity: Severity,
    pub description: &'static str,
    /// Without elevation the check reports `Status::Error` instead of running.
    pub requires_admin: bool,
    /// How often the agent should re-run this check.
    pub interval: Duration,
}

impl CheckMeta {
    /// Shorthand for a finding attributed to this check, using its default severity.
    pub fn finding(&self, status: Status, summary: impl Into<String>) -> Finding {
        Finding::new(self.id, self.domain, self.severity, status, summary)
    }

    pub fn pass(&self, summary: impl Into<String>) -> Finding {
        self.finding(Status::Pass, summary)
    }

    pub fn fail(&self, summary: impl Into<String>) -> Finding {
        self.finding(Status::Fail, summary)
    }

    pub fn warn(&self, summary: impl Into<String>) -> Finding {
        self.finding(Status::Warn, summary)
    }

    pub fn not_applicable(&self, summary: impl Into<String>) -> Finding {
        self.finding(Status::NotApplicable, summary)
    }

    pub fn error(&self, summary: impl Into<String>) -> Finding {
        self.finding(Status::Error, summary)
    }
}

/// Environment handed to every check run.
#[derive(Debug, Clone)]
pub struct CheckContext {
    pub is_elevated: bool,
    pub platform: PlatformInfo,
}

impl CheckContext {
    /// Detects the current process's environment.
    pub fn detect() -> Self {
        Self { is_elevated: crate::platform::is_elevated(), platform: PlatformInfo::detect() }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CheckError {
    #[error("WMI query failed: {0}")]
    Wmi(String),
    #[error("registry access failed: {0}")]
    Registry(String),
    #[error("Windows API call failed: {0}")]
    Win32(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
}

/// A single security check.
///
/// `run` is synchronous on purpose: WMI/COM and most Win32 APIs are blocking
/// and thread-affine. The runner executes checks on worker threads.
pub trait Check: Send + Sync {
    fn meta(&self) -> &CheckMeta;
    fn run(&self, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError>;

    /// A longer per-check limit than the runner's default, for a check that
    /// is slow for a known reason (winget refreshing its source cache). The
    /// runner never shortens its own limit for it.
    fn timeout(&self) -> Option<std::time::Duration> {
        None
    }
}
