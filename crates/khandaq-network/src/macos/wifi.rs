//! `net.wifi.encryption` on macOS: the security of the current Wi-Fi network,
//! from `system_profiler SPAirPortDataType`. macOS hides the network name
//! ("<redacted>") from programs without Location access; the security type
//! is still shown.

use khandaq_core::{CheckMeta, Finding, Severity, Status};

use super::{MacCheck, check, probe};
use crate::WithSeverity;
use crate::wifi::WifiSecurity;

pub(crate) fn encryption() -> MacCheck {
    check(
        "net.wifi.encryption",
        "Wi-Fi encryption",
        Severity::High,
        "Open or WEP Wi-Fi lets anyone nearby read and change unencrypted traffic.",
        15,
        probe!(live::run),
    )
}

/// The network name and `Security:` value under "Current Network Information:".
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CurrentWifi {
    pub ssid: String,
    pub security: String,
}

pub(crate) fn parse_current(text: &str) -> Option<CurrentWifi> {
    let mut lines = text.lines().skip_while(|l| l.trim() != "Current Network Information:").skip(1);
    let ssid_line = lines.next()?;
    let ssid = ssid_line.trim().strip_suffix(':')?.to_string();
    let indent = ssid_line.len() - ssid_line.trim_start().len();
    // The network's own fields are indented deeper than its name.
    for line in lines {
        if line.len() - line.trim_start().len() <= indent {
            break;
        }
        if let Some(value) = line.trim().strip_prefix("Security:") {
            return Some(CurrentWifi { ssid, security: value.trim().to_string() });
        }
    }
    None
}

/// Maps macOS security names ("WPA2 Personal", "WPA2/WPA3 Personal", "WPA3
/// Enterprise", "WEP", "None", "OWE") to a level. Mixed modes that include
/// WPA2 count as WPA2, as nmcli's "WPA1 WPA2" does in the Linux check.
pub(crate) fn classify(security: &str) -> WifiSecurity {
    let s = security.to_ascii_uppercase();
    if s.is_empty() || s == "NONE" || s == "OPEN" {
        WifiSecurity::Open
    } else if s.contains("WEP") {
        WifiSecurity::Wep
    } else if s.contains("WPA2") {
        WifiSecurity::Wpa2
    } else if s.contains("WPA3") {
        WifiSecurity::Wpa3
    } else if s.contains("WPA") {
        WifiSecurity::Wpa
    } else if s.contains("OWE") || s.contains("ENHANCED OPEN") {
        WifiSecurity::Owe
    } else {
        WifiSecurity::Unknown
    }
}

pub(crate) fn assess(meta: &CheckMeta, current: Option<&CurrentWifi>) -> Finding {
    let Some(c) = current else {
        return meta.not_applicable("Not connected to a Wi-Fi network").key("sum.common.no_wifi_connection", &[]);
    };
    let sec = classify(&c.security);
    let (status, severity) = match sec {
        WifiSecurity::Open | WifiSecurity::Wep => (Status::Fail, Severity::High),
        WifiSecurity::Wpa => (Status::Warn, Severity::Medium),
        WifiSecurity::Owe => (Status::Warn, Severity::Low),
        WifiSecurity::Unknown => (Status::Warn, Severity::Info),
        WifiSecurity::Wpa2 | WifiSecurity::Wpa3 => (Status::Pass, meta.severity),
    };
    let key = match (c.ssid == "<redacted>", sec) {
        (true, WifiSecurity::Open) => "sum.net.wifi.encryption.mac_current_open",
        (true, WifiSecurity::Unknown) => "sum.net.wifi.encryption.mac_current_unknown",
        (true, _) => "sum.net.wifi.encryption.mac_current",
        (false, WifiSecurity::Open) => "sum.net.wifi.encryption.open",
        (false, WifiSecurity::Unknown) => "sum.net.wifi.encryption.unknown",
        (false, _) => "sum.net.wifi.encryption.connected",
    };
    let name = if c.ssid == "<redacted>" { "the current Wi-Fi network".to_string() } else { format!("Wi-Fi '{}'", c.ssid) };
    let f = meta
        .finding(status, format!("Connected to {name} using {}", sec.label()))
        .key(key, &[("ssid", &c.ssid), ("security", sec.label())])
        .with_severity(severity)
        .evidence("ssid", &c.ssid)
        .evidence("security", sec.label())
        .evidence("macos_security", &c.security);
    if f.is_problem() {
        f.remediation("Avoid sensitive work on this network or use a VPN; on networks you control switch the router to WPA2-AES or WPA3.")
    } else {
        f
    }
}

#[cfg(target_os = "macos")]
mod live {
    use std::time::Duration;

    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use khandaq_os::macos::sys;

    use super::{assess, parse_current};

    pub(crate) fn run(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        // system_profiler takes about five seconds.
        Ok(vec![match sys::run("system_profiler", &["SPAirPortDataType"], Duration::from_secs(25)) {
            Ok(out) if out.ok() => assess(meta, parse_current(&out.stdout).as_ref()),
            Ok(out) => meta
                .error("`system_profiler` failed")
                .key("sum.common.tool_failed", &[("name", "system_profiler")])
                .evidence("stderr", out.stderr.trim()),
            Err(e) => meta
                .error(format!("Could not run `system_profiler`: {e}"))
                .key("sum.common.tool_run_error", &[("name", "system_profiler"), ("error", &e.to_string())]),
        }])
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::{Check, Status};

    use super::*;

    // Trimmed from a Mac on macOS 26 without Location access.
    const PROFILER: &str = "Wi-Fi:

      Software Versions:
          CoreWLAN: 16.0 (1657)
      Interfaces:
        en0:
          Card Type: Wi-Fi  (0x14E4, 0x4387)
          Status: Connected
          Current Network Information:
            <redacted>:
              PHY Mode: 802.11ax
              Channel: 44 (5GHz, 80MHz)
              Network Type: Infrastructure
              Security: WPA2 Personal
              Signal / Noise: -41 dBm / -94 dBm
          Other Local Wi-Fi Networks:
            Cafe:
              Security: None
";

    #[test]
    fn current_network() {
        let c = parse_current(PROFILER).unwrap();
        assert_eq!(c, CurrentWifi { ssid: "<redacted>".into(), security: "WPA2 Personal".into() });
        let check = encryption();
        let f = assess(check.meta(), Some(&c));
        assert_eq!(f.status, Status::Pass);
        assert_eq!(f.summary, "Connected to the current Wi-Fi network using WPA2");

        let open = CurrentWifi { ssid: "Cafe".into(), security: "None".into() };
        assert_eq!(assess(check.meta(), Some(&open)).status, Status::Fail);
        assert_eq!(assess(check.meta(), None).status, Status::NotApplicable);
        assert!(parse_current("Wi-Fi:\n  Status: Off\n").is_none());
    }

    #[test]
    fn security_names() {
        assert_eq!(classify("WPA2/WPA3 Personal"), WifiSecurity::Wpa2);
        assert_eq!(classify("WPA3 Enterprise"), WifiSecurity::Wpa3);
        assert_eq!(classify("WPA/WPA2 Personal"), WifiSecurity::Wpa2);
        assert_eq!(classify("WPA Personal"), WifiSecurity::Wpa);
        assert_eq!(classify("WEP"), WifiSecurity::Wep);
        assert_eq!(classify("None"), WifiSecurity::Open);
    }
}
