//! `net.firewall.profiles` on macOS: the application firewall (`socketfilterfw`).

use khandaq_core::{CheckMeta, Finding, Severity};

use super::{MacCheck, check, probe};

pub(crate) const SOCKETFILTERFW: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";

pub(crate) fn profiles() -> MacCheck {
    check(
        "net.firewall.profiles",
        "macOS firewall",
        // macOS ships with the firewall off and few listening services, so
        // an off firewall matters less than on Windows or Linux.
        Severity::Medium,
        "The macOS firewall should be on so apps and sharing services cannot accept unwanted incoming connections.",
        15,
        probe!(live::firewall),
    )
}

/// `socketfilterfw --getglobalstate` state: 0 off, 1 on, 2 block all incoming.
pub(crate) fn parse_global_state(text: &str) -> Option<u8> {
    let (_, rest) = text.split_once("(State = ")?;
    rest.split(')').next()?.trim().parse().ok()
}

/// `socketfilterfw --getstealthmode`: "Firewall stealth mode is on" / "... off".
pub(crate) fn parse_stealth(text: &str) -> Option<bool> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("stealth mode is on") || lower.contains("stealth mode enabled") {
        Some(true)
    } else if lower.contains("stealth mode is off") || lower.contains("stealth mode disabled") {
        Some(false)
    } else {
        None
    }
}

pub(crate) fn evaluate(meta: &CheckMeta, state: Option<u8>, stealth: Option<bool>, raw: &str) -> Finding {
    let stealth_text = match stealth {
        Some(true) => "on",
        Some(false) => "off",
        None => "unknown",
    };
    let finding = match state {
        Some(1) => meta.pass("The macOS firewall is on").key("sum.net.firewall.profiles.mac_on", &[]),
        Some(2) => {
            meta.pass("The macOS firewall is on and blocks all incoming connections").key("sum.net.firewall.profiles.mac_block_all", &[])
        }
        Some(0) => meta
            .fail("The macOS firewall is off")
            .key("sum.net.firewall.profiles.mac_off", &[])
            .remediation("Open System Settings > Network > Firewall and turn it on."),
        _ => {
            return meta
                .error("Could not read the macOS firewall state")
                .key("sum.net.firewall.profiles.mac_unreadable", &[])
                .evidence("socketfilterfw", raw.trim());
        }
    };
    finding.evidence("socketfilterfw", raw.trim()).evidence("stealth_mode", stealth_text)
}

#[cfg(target_os = "macos")]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::{SOCKETFILTERFW, evaluate, parse_global_state, parse_stealth};
    use crate::macos::run_tool;

    pub(crate) fn firewall(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let state = match run_tool(meta, SOCKETFILTERFW, &["--getglobalstate"]) {
            Ok(out) => out,
            Err(finding) => return Ok(vec![finding]),
        };
        let stealth = run_tool(meta, SOCKETFILTERFW, &["--getstealthmode"]).ok().and_then(|o| parse_stealth(&o));
        Ok(vec![evaluate(meta, parse_global_state(&state), stealth, &state)])
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::{Check, Status};

    use super::*;

    #[test]
    fn socketfilterfw_states() {
        assert_eq!(parse_global_state("Firewall is disabled. (State = 0)\n"), Some(0));
        assert_eq!(parse_global_state("Firewall is enabled. (State = 1)\n"), Some(1));
        assert_eq!(parse_global_state("Firewall is blocking all non-essential incoming connections. (State = 2)\n"), Some(2));
        assert_eq!(parse_global_state("garbage"), None);
        assert_eq!(parse_stealth("Firewall stealth mode is off\n"), Some(false));
        assert_eq!(parse_stealth("Firewall stealth mode is on\n"), Some(true));

        let check = profiles();
        let meta = check.meta();
        assert_eq!(evaluate(meta, Some(0), Some(false), "").status, Status::Fail);
        assert_eq!(evaluate(meta, Some(1), None, "").status, Status::Pass);
        assert_eq!(evaluate(meta, Some(2), Some(true), "").status, Status::Pass);
        assert_eq!(evaluate(meta, None, None, "x").status, Status::Error);
    }
}
