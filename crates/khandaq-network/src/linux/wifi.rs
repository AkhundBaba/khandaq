//! `net.wifi.encryption` and `net.wifi.open_profiles` on Linux desktops,
//! read through NetworkManager.

use khandaq_core::{CheckMeta, Finding, Severity, Status, Targets};

use super::{LinuxCheck, check, probe};
use crate::WithSeverity;
use crate::wifi::WifiSecurity;

pub(crate) fn encryption() -> LinuxCheck {
    check(
        "net.wifi.encryption",
        "Wi-Fi connection security",
        Targets::LINUX_DESKTOP,
        Severity::High,
        "Open or WEP Wi-Fi lets anyone nearby read or tamper with unencrypted traffic.",
        5,
        probe!(sys::run_encryption),
    )
}

pub(crate) fn open_profiles() -> LinuxCheck {
    check(
        "net.wifi.open_profiles",
        "Saved open Wi-Fi networks",
        Targets::LINUX_DESKTOP,
        Severity::Medium,
        "Saved open networks are joined automatically, including by look-alike hotspots using the same name.",
        60,
        probe!(sys::run_profiles),
    )
}

/// Splits one line of `nmcli -t` output on unescaped `:`.
pub(crate) fn split_terse(line: &str) -> Vec<String> {
    let mut fields = vec![String::new()];
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => fields.last_mut().unwrap().extend(chars.next()),
            ':' => fields.push(String::new()),
            _ => fields.last_mut().unwrap().push(c),
        }
    }
    fields
}

/// Maps nmcli's SECURITY column ("WPA2", "WPA1 WPA2", "WPA3", "OWE", "WEP", "" ...) to a level.
pub(crate) fn classify_security(security: &str) -> WifiSecurity {
    let flags: Vec<&str> = security.split_whitespace().collect();
    let has = |f: &str| flags.iter().any(|x| x.eq_ignore_ascii_case(f));
    if flags.is_empty() || security.trim() == "--" {
        WifiSecurity::Open
    } else if has("WPA3") {
        WifiSecurity::Wpa3
    } else if has("WPA2") || has("802.1X") {
        WifiSecurity::Wpa2
    } else if has("WPA1") {
        WifiSecurity::Wpa
    } else if has("WEP") {
        WifiSecurity::Wep
    } else if has("OWE") {
        WifiSecurity::Owe
    } else {
        WifiSecurity::Unknown
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActiveWifi {
    pub ssid: String,
    pub security: String,
}

/// Parses `nmcli -t -f ACTIVE,SSID,SECURITY dev wifi list`, returning the connected network(s).
pub(crate) fn parse_active(text: &str) -> Vec<ActiveWifi> {
    text.lines()
        .filter_map(|line| {
            let f = split_terse(line);
            (f.len() >= 3 && f[0] == "yes").then(|| ActiveWifi { ssid: f[1].clone(), security: f[2].clone() })
        })
        .collect()
}

pub(crate) fn assess_active(meta: &CheckMeta, connected: &[ActiveWifi]) -> Vec<Finding> {
    if connected.is_empty() {
        return vec![meta.not_applicable("Not connected to a Wi-Fi network").key("sum.common.no_wifi_connection", &[])];
    }
    connected
        .iter()
        .map(|c| {
            let sec = classify_security(&c.security);
            let (status, severity) = match sec {
                WifiSecurity::Open | WifiSecurity::Wep => (Status::Fail, Severity::High),
                WifiSecurity::Wpa => (Status::Warn, Severity::Medium),
                WifiSecurity::Owe => (Status::Warn, Severity::Low),
                WifiSecurity::Unknown => (Status::Warn, Severity::Info),
                WifiSecurity::Wpa2 | WifiSecurity::Wpa3 => (Status::Pass, meta.severity),
            };
            let key = match sec {
                WifiSecurity::Open => "sum.net.wifi.encryption.open",
                WifiSecurity::Unknown => "sum.net.wifi.encryption.unknown",
                _ => "sum.net.wifi.encryption.connected",
            };
            let f = meta
                .finding(status, format!("Connected to Wi-Fi '{}' using {}", c.ssid, sec.label()))
                .key(key, &[("ssid", &c.ssid), ("security", sec.label())])
                .with_severity(severity)
                .evidence("ssid", &c.ssid)
                .evidence("security", sec.label())
                .evidence("nmcli_security", &c.security);
            if f.is_problem() {
                f.remediation(
                    "Avoid sensitive work on this network or use a VPN; on networks you control switch the router to WPA2-AES or WPA3.",
                )
            } else {
                f
            }
        })
        .collect()
}

/// Security-relevant fields of a saved NetworkManager connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SavedWifi {
    pub name: String,
    pub ssid: String,
    /// `wifi-security.key-mgmt`; `None` when the connection has no security section.
    pub key_mgmt: Option<String>,
    pub autoconnect: bool,
}

/// Parses a keyfile from `/etc/NetworkManager/system-connections`. `None` for non-Wi-Fi connections.
pub(crate) fn parse_keyfile(text: &str) -> Option<SavedWifi> {
    let mut section = String::new();
    let (mut name, mut ssid, mut kind, mut key_mgmt) = (String::new(), String::new(), String::new(), None);
    let mut autoconnect = true;
    for line in text.lines().map(str::trim) {
        if let Some(s) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = s.to_string();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        let (k, v) = (k.trim(), v.trim());
        match (section.as_str(), k) {
            ("connection", "id") => name = v.to_string(),
            ("connection", "type") => kind = v.to_string(),
            ("connection", "autoconnect") => autoconnect = !v.eq_ignore_ascii_case("false"),
            ("wifi" | "802-11-wireless", "ssid") => ssid = v.to_string(),
            ("wifi-security" | "802-11-wireless-security", "key-mgmt") => key_mgmt = Some(v.to_ascii_lowercase()),
            _ => {}
        }
    }
    matches!(kind.as_str(), "wifi" | "802-11-wireless").then_some(SavedWifi { name, ssid, key_mgmt, autoconnect })
}

/// Parses `nmcli -t -f 802-11-wireless.ssid,...  connection show <uuid>` (`field:value` lines).
pub(crate) fn parse_nmcli_connection(name: &str, text: &str) -> SavedWifi {
    let mut saved = SavedWifi { name: name.to_string(), ssid: String::new(), key_mgmt: None, autoconnect: true };
    for line in text.lines() {
        let f = split_terse(line);
        let (Some(k), Some(v)) = (f.first(), f.get(1)) else { continue };
        match k.as_str() {
            "802-11-wireless.ssid" => saved.ssid = v.clone(),
            "802-11-wireless-security.key-mgmt" if !v.is_empty() && v != "--" => saved.key_mgmt = Some(v.to_ascii_lowercase()),
            "connection.autoconnect" => saved.autoconnect = v != "no",
            _ => {}
        }
    }
    saved
}

fn kind(s: &SavedWifi) -> Option<&'static str> {
    match s.key_mgmt.as_deref() {
        None => Some("open"),
        // Static WEP is key-mgmt=none (with wep-key0..3); dynamic WEP is ieee8021x.
        Some("none" | "ieee8021x") => Some("WEP"),
        _ => None,
    }
}

pub(crate) fn assess_profiles(meta: &CheckMeta, saved: &[SavedWifi]) -> Vec<Finding> {
    let out: Vec<Finding> = saved
        .iter()
        .filter_map(|s| {
            let kind = kind(s)?;
            let key = match (kind == "WEP", s.autoconnect) {
                (true, false) => "sum.net.wifi.open_profiles.wep",
                (true, true) => "sum.net.wifi.open_profiles.wep_auto",
                (false, false) => "sum.net.wifi.open_profiles.open",
                (false, true) => "sum.net.wifi.open_profiles.open_auto",
            };
            let f = meta
                .warn(format!(
                    "Saved Wi-Fi network '{}' is {kind}{}",
                    s.name,
                    if s.autoconnect { " and joins automatically" } else { "" }
                ))
                .key(key, &[("name", &s.name)])
                .evidence("profile", &s.name)
                .evidence("ssid", &s.ssid)
                .evidence("key_mgmt", s.key_mgmt.as_deref().unwrap_or("none (no security section)"))
                .evidence("auto_connect", s.autoconnect)
                .remediation(format!(
                    "Forget the network (Settings > Wi-Fi > Saved Networks) or turn off automatic connection: nmcli connection modify '{}' connection.autoconnect no",
                    s.name
                ));
            Some(if s.autoconnect || kind == "WEP" { f } else { f.with_severity(Severity::Low) })
        })
        .collect();
    if out.is_empty() {
        vec![
            meta.pass(format!("None of the {} saved Wi-Fi networks is open or WEP", saved.len()))
                .key("sum.net.wifi.open_profiles.none", &[("n", &saved.len().to_string())]),
        ]
    } else {
        out
    }
}

#[cfg(target_os = "linux")]
mod sys {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::{SavedWifi, assess_active, assess_profiles, parse_active, parse_keyfile, parse_nmcli_connection, split_terse};
    use crate::linux::cmd::{self, CmdError};

    const CONNECTIONS_DIR: &str = "/etc/NetworkManager/system-connections";

    /// `Some(finding)` when Wi-Fi checks cannot apply here.
    fn not_applicable(meta: &CheckMeta, ctx: &CheckContext) -> Option<Finding> {
        if ctx.platform.wsl {
            return Some(meta.not_applicable("Running under WSL: Wi-Fi is managed by Windows").key("sum.net.wifi.wsl", &[]));
        }
        match cmd::run("nmcli", &["-t", "-f", "TYPE", "device"]) {
            Err(CmdError::NotFound) => {
                Some(meta.not_applicable("NetworkManager (nmcli) is not installed").key("sum.net.wifi.no_nmcli", &[]))
            }
            Err(e) => {
                let error = e.describe();
                Some(
                    meta.not_applicable(format!("NetworkManager is not available: {error}"))
                        .key("sum.net.wifi.nm_unavailable", &[("error", &error)]),
                )
            }
            Ok(out) if !out.lines().any(|l| l.trim() == "wifi") => {
                Some(meta.not_applicable("No Wi-Fi adapter").key("sum.net.wifi.no_adapter_linux", &[]))
            }
            Ok(_) => None,
        }
    }

    pub fn run_encryption(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if let Some(na) = not_applicable(meta, ctx) {
            return Ok(vec![na]);
        }
        // --rescan no: report the cached scan instead of triggering a new one.
        match cmd::run("nmcli", &["-t", "-f", "ACTIVE,SSID,SECURITY", "device", "wifi", "list", "--rescan", "no"]) {
            Ok(out) => Ok(assess_active(meta, &parse_active(&out))),
            Err(e) => {
                let error = e.describe();
                Ok(vec![meta.error(format!("nmcli failed: {error}")).key("sum.net.wifi.nmcli_failed", &[("error", &error)])])
            }
        }
    }

    fn from_keyfiles() -> Option<Vec<SavedWifi>> {
        let entries = std::fs::read_dir(CONNECTIONS_DIR).ok()?;
        let mut saved = Vec::new();
        for entry in entries.flatten() {
            // Keyfiles are root-only (0600); give up and use nmcli if any is unreadable.
            let text = std::fs::read_to_string(entry.path()).ok()?;
            saved.extend(parse_keyfile(&text));
        }
        Some(saved)
    }

    fn from_nmcli() -> Result<Vec<SavedWifi>, CmdError> {
        let list = cmd::run("nmcli", &["-t", "-f", "NAME,UUID,TYPE", "connection", "show"])?;
        let mut saved = Vec::new();
        for line in list.lines() {
            let f = split_terse(line);
            if f.len() < 3 || f[2] != "802-11-wireless" {
                continue;
            }
            // Non-secret settings are readable without root.
            let fields = "802-11-wireless.ssid,802-11-wireless-security.key-mgmt,connection.autoconnect";
            let detail = cmd::run("nmcli", &["-t", "-f", fields, "connection", "show", &f[1]])?;
            saved.push(parse_nmcli_connection(&f[0], &detail));
        }
        Ok(saved)
    }

    pub fn run_profiles(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if let Some(na) = not_applicable(meta, ctx) {
            return Ok(vec![na]);
        }
        let (saved, source) = match from_keyfiles() {
            Some(saved) => (saved, CONNECTIONS_DIR),
            None => match from_nmcli() {
                Ok(saved) => (saved, "nmcli connection show"),
                Err(e) => {
                    let error = e.describe();
                    return Ok(vec![
                        meta.error(format!("Could not list saved Wi-Fi networks: {error}"))
                            .key("sum.net.wifi.list_failed", &[("error", &error)]),
                    ]);
                }
            },
        };
        Ok(assess_profiles(meta, &saved).into_iter().map(|f| f.evidence("source", source)).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_meta;

    #[test]
    fn terse_split() {
        assert_eq!(split_terse("yes:Home\\:Net:WPA2"), vec!["yes", "Home:Net", "WPA2"]);
        assert_eq!(split_terse("no::"), vec!["no", "", ""]);
        assert_eq!(split_terse("a\\\\b:c"), vec!["a\\b", "c"]);
    }

    #[test]
    fn security_levels() {
        assert_eq!(classify_security(""), WifiSecurity::Open);
        assert_eq!(classify_security("--"), WifiSecurity::Open);
        assert_eq!(classify_security("WEP"), WifiSecurity::Wep);
        assert_eq!(classify_security("WPA1"), WifiSecurity::Wpa);
        assert_eq!(classify_security("WPA1 WPA2"), WifiSecurity::Wpa2);
        assert_eq!(classify_security("WPA2 WPA3"), WifiSecurity::Wpa3);
        assert_eq!(classify_security("WPA2 802.1X"), WifiSecurity::Wpa2);
        assert_eq!(classify_security("OWE"), WifiSecurity::Owe);
        assert_eq!(classify_security("FOO"), WifiSecurity::Unknown);
    }

    const DEV_WIFI: &str = "no:Neighbour:WPA2\nyes:Cafe Free\\: Guest:\nno::WPA2\nno:Office:WPA2 802.1X\n";

    #[test]
    fn active() {
        let a = parse_active(DEV_WIFI);
        assert_eq!(a, vec![ActiveWifi { ssid: "Cafe Free: Guest".into(), security: "".into() }]);
        let m = test_meta(Severity::High);
        let f = &assess_active(&m, &a)[0];
        assert_eq!((f.status, f.severity), (Status::Fail, Severity::High));
        let ok = &assess_active(&m, &parse_active("yes:Home:WPA2 WPA3\n"))[0];
        assert_eq!(ok.status, Status::Pass);
        assert_eq!(assess_active(&m, &parse_active("no:Home:WPA2\n"))[0].status, Status::NotApplicable);
    }

    const KEYFILE_OPEN: &str = "[connection]
id=Airport Free WiFi
uuid=5b1c3f5e-1c4e-4d0b-9a55-7d0c5e6f8a90
type=wifi
interface-name=wlp2s0

[wifi]
mode=infrastructure
ssid=Airport Free WiFi

[ipv4]
method=auto
";

    const KEYFILE_PSK: &str = "[connection]
id=Home
type=wifi
autoconnect=true

[wifi]
ssid=Home

[wifi-security]
key-mgmt=wpa-psk
psk=hunter22
";

    const KEYFILE_WEP: &str = "[connection]
id=Old Router
type=802-11-wireless
autoconnect=false

[802-11-wireless]
ssid=OldRouter

[802-11-wireless-security]
key-mgmt=none
wep-key0=0123456789
";

    #[test]
    fn keyfiles() {
        let open = parse_keyfile(KEYFILE_OPEN).unwrap();
        assert_eq!((open.name.as_str(), open.key_mgmt.as_deref(), open.autoconnect), ("Airport Free WiFi", None, true));
        assert_eq!(parse_keyfile(KEYFILE_PSK).unwrap().key_mgmt.as_deref(), Some("wpa-psk"));
        let wep = parse_keyfile(KEYFILE_WEP).unwrap();
        assert_eq!((wep.key_mgmt.as_deref(), wep.autoconnect), (Some("none"), false));
        assert!(parse_keyfile("[connection]\nid=Wired\ntype=ethernet\n").is_none());
    }

    #[test]
    fn nmcli_connection() {
        let s =
            parse_nmcli_connection("Cafe", "802-11-wireless.ssid:Cafe\n802-11-wireless-security.key-mgmt:\nconnection.autoconnect:yes\n");
        assert_eq!((s.key_mgmt, s.autoconnect), (None, true));
        let s =
            parse_nmcli_connection("Home", "802-11-wireless.ssid:Home\n802-11-wireless-security.key-mgmt:sae\nconnection.autoconnect:no\n");
        assert_eq!((s.key_mgmt.as_deref(), s.autoconnect), (Some("sae"), false));
    }

    #[test]
    fn profile_findings() {
        let m = test_meta(Severity::Medium);
        let saved: Vec<SavedWifi> = [KEYFILE_OPEN, KEYFILE_PSK, KEYFILE_WEP].iter().filter_map(|t| parse_keyfile(t)).collect();
        let f = assess_profiles(&m, &saved);
        assert_eq!(f.len(), 2);
        assert!(f[0].summary.contains("open and joins automatically"));
        assert_eq!(f[0].severity, Severity::Medium);
        assert!(f[1].summary.contains("WEP"));
        assert!(f.iter().all(|f| !f.evidence.values().any(|v| v.contains("hunter22"))));
        assert_eq!(assess_profiles(&m, &saved[1..2])[0].status, Status::Pass);
    }
}
