//! `av.worker.status`: whether the sandboxed scan worker can start.
//!
//! With [`Mode::Require`] a worker that cannot start means no file is
//! scanned at all, so this is a High failure ("Scanning is paused"), which
//! the tray and the app announce as a new problem. With [`Mode::Prefer`]
//! files are then parsed inside the privileged agent: a warning. With
//! [`Mode::Off`] the admin turned the sandbox off: a warning too.

use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};

use super::{Mode, Status};

pub const ID: &str = "av.worker.status";

/// What the check knows: the mode, the worker status, and (when it had to
/// try) whether a probe start worked.
pub fn evaluate(meta: &CheckMeta, status: &Status) -> Finding {
    let error = status.last_error.clone().unwrap_or_default();
    let f = match (status.mode, status.down_since) {
        (Mode::Off, _) => meta
            .warn("The scan worker is turned off: files are parsed inside the agent")
            .key("sum.av.worker.off", &[])
            .remediation("Set scan_worker = \"require\" in the [security] section of the agent configuration."),
        (Mode::Require, Some(since)) => meta
            .fail("Scanning is paused: the safe scanner could not start")
            .key("sum.av.worker.paused", &[])
            .evidence("down_since", since.to_rfc3339())
            .evidence("files_not_scanned", status.refused)
            .remediation("Restart the Al-Khandaq service. If it keeps failing, reinstall Al-Khandaq or send a diagnostics bundle."),
        (Mode::Prefer, Some(since)) => meta
            .warn("The safe scanner could not start: files are parsed inside the agent")
            .key("sum.av.worker.fallback", &[])
            .evidence("down_since", since.to_rfc3339())
            .evidence("files_scanned_in_agent", status.in_process_fallbacks)
            .remediation("Restart the Al-Khandaq service. If it keeps failing, reinstall Al-Khandaq or send a diagnostics bundle."),
        (_, None) => {
            let sandbox = status.sandbox.clone().unwrap_or_default();
            meta.pass(format!("Files are scanned in a sandboxed worker ({sandbox})")).key("sum.av.worker.ok", &[("sandbox", &sandbox)])
        }
    };
    let f = f.evidence("mode", format!("{:?}", status.mode).to_lowercase());
    if error.is_empty() || status.down_since.is_none() { f } else { f.evidence("error", error) }
}

pub struct WorkerStatus {
    meta: CheckMeta,
}

impl WorkerStatus {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: ID,
                title: "Safe scanner",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                severity: Severity::High,
                description: "Whether the antivirus can parse files in its sandboxed, unprivileged worker process.",
                requires_admin: false,
                interval: Duration::from_secs(3600),
            },
        }
    }
}

impl Default for WorkerStatus {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for WorkerStatus {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        // No worker seen yet, or none could start: try one now, so the
        // finding is true before the first scan and clears once workers start.
        let before = super::status();
        if before.mode != Mode::Off
            && (before.started == 0 || before.down_since.is_some())
            && let Err(e) = super::probe()
        {
            tracing::warn!(error = %e, "scan worker probe failed");
        }
        Ok(vec![evaluate(&self.meta, &super::status())])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status as S;

    fn status(mode: Mode, down: bool) -> Status {
        Status {
            mode,
            sandbox: Some("AppContainer".into()),
            started: 1,
            refused: 3,
            down_since: down.then(khandaq_time::UtcTimestamp::now),
            last_error: Some("cannot start the scan worker: not found".into()),
            ..Status::default()
        }
    }

    #[test]
    fn a_worker_that_cannot_start_pauses_scanning_in_require_mode() {
        let meta = WorkerStatus::new().meta;
        let f = evaluate(&meta, &status(Mode::Require, true));
        assert_eq!(f.status, S::Fail);
        assert_eq!(f.severity, Severity::High);
        assert!(f.summary.starts_with("Scanning is paused"), "{}", f.summary);
        assert_eq!(f.evidence.get("files_not_scanned").map(String::as_str), Some("3"));
        assert!(f.evidence.contains_key("error"));
    }

    #[test]
    fn prefer_and_off_warn_and_a_running_worker_passes() {
        let meta = WorkerStatus::new().meta;
        assert_eq!(evaluate(&meta, &status(Mode::Prefer, true)).status, S::Warn);
        assert_eq!(evaluate(&meta, &status(Mode::Off, false)).status, S::Warn);
        let ok = evaluate(&meta, &status(Mode::Require, false));
        assert_eq!(ok.status, S::Pass);
        assert!(!ok.evidence.contains_key("error"));
    }
}
