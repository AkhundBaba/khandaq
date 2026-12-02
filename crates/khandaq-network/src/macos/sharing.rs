//! Sharing services that accept connections from the network: Remote Login
//! (`net.remote.ssh`), and Screen Sharing, Remote Management, File Sharing and
//! Remote Apple Events (`net.remote.services`, one finding per service).
//!
//! A switch in System Settings > General > Sharing loads the service's launchd
//! job; `launchctl print system/<label>` succeeds only while it is loaded and
//! works without root.

use khandaq_core::{CheckMeta, Finding, Severity};

use super::{MacCheck, check, probe};

pub(crate) const SSHD: &str = "com.openssh.sshd";

/// (name shown to the user, launchd label).
pub(crate) const SERVICES: &[(&str, &str)] = &[
    ("Screen Sharing", "com.apple.screensharing"),
    ("File Sharing (SMB)", "com.apple.smbd"),
    ("Remote Apple Events", "com.apple.AEServer"),
];

/// Holds "enabled" while Remote Management (Apple Remote Desktop) is on.
pub(crate) const ARD_STATE: &str = "/Library/Application Support/Apple/Remote Desktop/RemoteManagement.launchd";

pub(crate) fn ssh() -> MacCheck {
    check(
        "net.remote.ssh",
        "Remote Login (SSH)",
        Severity::Medium,
        "Remote Login runs an SSH server that anyone on the network can try to log in to.",
        15,
        probe!(live::ssh),
    )
}

pub(crate) fn services() -> MacCheck {
    check(
        "net.remote.services",
        "Remote sharing services",
        Severity::Medium,
        "Screen Sharing, Remote Management, File Sharing and Remote Apple Events let other computers control or read this Mac.",
        15,
        probe!(live::services),
    )
}

/// Reads a `launchctl print system/<label>` result: `Some(true)` loaded,
/// `Some(false)` not loaded, `None` when launchctl failed for another reason.
pub(crate) fn parse_print(ok: bool, stdout: &str, stderr: &str) -> Option<bool> {
    if ok && stdout.contains("= {") {
        Some(true)
    } else if stderr.contains("Could not find service") || stdout.contains("Could not find service") {
        Some(false)
    } else {
        None
    }
}

/// `RemoteManagement.launchd` contents; a missing file means off.
pub(crate) fn parse_ard(contents: Option<&str>) -> bool {
    contents.is_some_and(|c| c.trim() == "enabled")
}

pub(crate) fn evaluate_ssh(meta: &CheckMeta, loaded: Option<bool>) -> Finding {
    match loaded {
        Some(false) => meta.pass("Remote Login (SSH) is off").key("sum.net.remote.ssh.mac_off", &[]),
        Some(true) => meta
            .warn("Remote Login (SSH) is on: other computers can try to log in to this Mac")
            .key("sum.net.remote.ssh.mac_on", &[])
            .evidence("service", SSHD)
            .remediation("If you do not log in to this Mac remotely, turn off System Settings > General > Sharing > Remote Login."),
        None => meta.error("Could not read the Remote Login state").key("sum.net.remote.ssh.mac_unreadable", &[]).evidence("service", SSHD),
    }
}

/// One finding per service that is on, or a single pass when all are off.
pub(crate) fn evaluate_services(meta: &CheckMeta, states: &[(&str, Option<bool>)]) -> Vec<Finding> {
    let mut out = Vec::new();
    for (name, state) in states {
        match state {
            Some(true) => out.push(
                meta.warn(format!("{name} is on"))
                    .key("sum.net.remote.services.mac_on", &[("service", name)])
                    .evidence("service", *name)
                    .remediation(format!("If nobody needs it, turn off {name} in System Settings > General > Sharing.")),
            ),
            Some(false) => {}
            None => out.push(
                meta.error(format!("Could not read whether {name} is on"))
                    .key("sum.net.remote.services.mac_unreadable", &[("service", name)])
                    .evidence("service", *name),
            ),
        }
    }
    if out.is_empty() {
        let names: Vec<&str> = states.iter().map(|(n, _)| *n).collect();
        out.push(
            meta.pass("No remote sharing services are on")
                .key("sum.net.remote.services.mac_none", &[])
                .evidence("checked", names.join(", ")),
        );
    }
    out
}

#[cfg(target_os = "macos")]
mod live {
    use std::time::Duration;

    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use khandaq_os::macos::sys;

    use super::{ARD_STATE, SERVICES, SSHD, evaluate_services, evaluate_ssh, parse_ard, parse_print};

    fn loaded(label: &str) -> Option<bool> {
        let out = sys::run("launchctl", &["print", &format!("system/{label}")], Duration::from_secs(10)).ok()?;
        parse_print(out.ok(), &out.stdout, &out.stderr)
    }

    pub(crate) fn ssh(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(vec![evaluate_ssh(meta, loaded(SSHD))])
    }

    pub(crate) fn services(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let mut states: Vec<(&str, Option<bool>)> = SERVICES.iter().map(|(name, label)| (*name, loaded(label))).collect();
        states.push(("Remote Management", Some(parse_ard(sys::read(ARD_STATE).as_deref()))));
        Ok(evaluate_services(meta, &states))
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::{Check, Status};

    use super::*;

    #[test]
    fn launchctl_print() {
        assert_eq!(parse_print(true, "system/com.openssh.sshd = {\n\tactive count = 0\n", ""), Some(true));
        let missing = "Bad request.\nCould not find service \"com.openssh.sshd\" in domain for system\n";
        assert_eq!(parse_print(false, missing, ""), Some(false));
        assert_eq!(parse_print(false, "", missing), Some(false));
        assert_eq!(parse_print(false, "", "Operation not permitted"), None);
        assert!(parse_ard(Some("enabled\n")));
        assert!(!parse_ard(Some("disabled")) && !parse_ard(None));
    }

    #[test]
    fn findings() {
        let check = ssh();
        assert_eq!(evaluate_ssh(check.meta(), Some(true)).status, Status::Warn);
        assert_eq!(evaluate_ssh(check.meta(), Some(false)).status, Status::Pass);
        assert_eq!(evaluate_ssh(check.meta(), None).status, Status::Error);

        let check = services();
        let all_off = evaluate_services(check.meta(), &[("Screen Sharing", Some(false)), ("Remote Management", Some(false))]);
        assert_eq!((all_off.len(), all_off[0].status), (1, Status::Pass));
        let mixed = evaluate_services(
            check.meta(),
            &[("Screen Sharing", Some(true)), ("File Sharing (SMB)", None), ("Remote Management", Some(false))],
        );
        let statuses: Vec<Status> = mixed.iter().map(|f| f.status).collect();
        assert_eq!(statuses, vec![Status::Warn, Status::Error]);
    }
}
