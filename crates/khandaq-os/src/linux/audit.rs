//! Linux audit daemon (auditd): records security-relevant events for later
//! investigation. Recommended on servers, optional on desktops.

use khandaq_core::{Check, CheckMeta, Finding, Severity};

use super::{Spec, probe};
use crate::util::with_severity;

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.hardening.auditd",
            title: "Audit daemon (auditd)",
            severity: Severity::Low,
            description: "auditd keeps a tamper-resistant log of logins, privilege use and file changes for investigations.",
            requires_admin: false,
            interval_mins: 6 * 60,
            wsl_skip: Some("the WSL kernel does not provide the audit subsystem"),
        }
        .build(probe!(live::auditd)),
    ]
}

pub fn evaluate(meta: &CheckMeta, installed: bool, active: Option<bool>, is_server: bool) -> Finding {
    let not_running_severity = if is_server { Severity::Low } else { Severity::Info };
    match (installed, active) {
        (false, _) => with_severity(
            meta.warn("auditd is not installed")
                .key("sum.os.hardening.auditd.missing", &[])
                .remediation("Install it with `sudo apt install auditd` and add rules (for example from the Ubuntu Security Guide)."),
            not_running_severity,
        ),
        (true, Some(true)) => meta.pass("auditd is installed and running").key("sum.os.hardening.auditd.running", &[]),
        (true, Some(false)) => with_severity(
            meta.warn("auditd is installed but not running")
                .key("sum.os.hardening.auditd.stopped", &[])
                .remediation("Start it: `sudo systemctl enable --now auditd`."),
            Severity::Low,
        ),
        (true, None) => {
            meta.error("auditd is installed but its service state could not be read").key("sum.os.hardening.auditd.unknown", &[])
        }
    }
}

#[cfg(target_os = "linux")]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use crate::linux::sys;

    pub fn auditd(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let installed = sys::which("auditd").is_some();
        let active = if installed { sys::unit_active("auditd") } else { None };
        Ok(vec![super::evaluate(meta, installed, active, ctx.platform.edition.is_server())])
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;
    use crate::linux::tests::meta;

    #[test]
    fn decisions() {
        let m = meta(Severity::Low);
        let f = evaluate(&m, false, None, false);
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Info));
        assert_eq!(evaluate(&m, false, None, true).severity, Severity::Low);
        assert_eq!(evaluate(&m, true, Some(true), true).status, Status::Pass);
        assert_eq!(evaluate(&m, true, Some(false), false).status, Status::Warn);
        assert_eq!(evaluate(&m, true, None, false).status, Status::Error);
    }
}
