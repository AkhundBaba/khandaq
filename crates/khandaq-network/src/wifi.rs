//! Wi-Fi: encryption of the connected network (`net.wifi.encryption`) and
//! saved open/WEP profiles the machine could join (`net.wifi.open_profiles`).

use std::time::Duration;

use khandaq_core::{CheckMeta, Domain, Finding, Severity, Status};

use crate::{NetCheck, WithSeverity, probe};

pub(crate) fn encryption() -> NetCheck {
    NetCheck::new(
        CheckMeta {
            id: "net.wifi.encryption",
            title: "Wi-Fi encryption",
            domain: Domain::Network,
            targets: khandaq_core::Targets::WINDOWS_WORKSTATION,
            severity: Severity::High,
            description: "On an open or WEP Wi-Fi network anyone nearby can read or tamper with unencrypted traffic.",
            requires_admin: false,
            interval: Duration::from_secs(5 * 60),
        },
        probe!(sys::run_encryption),
    )
}

pub(crate) fn open_profiles() -> NetCheck {
    NetCheck::new(
        CheckMeta {
            id: "net.wifi.open_profiles",
            title: "Saved open Wi-Fi networks",
            domain: Domain::Network,
            targets: khandaq_core::Targets::WINDOWS_WORKSTATION,
            severity: Severity::Medium,
            description: "Saved open networks can be impersonated by anyone, and Windows may join them automatically.",
            requires_admin: false,
            interval: Duration::from_secs(60 * 60),
        },
        probe!(sys::run_profiles),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WifiSecurity {
    Open,
    Wep,
    Wpa,
    Wpa2,
    Wpa3,
    /// Opportunistic Wireless Encryption ("Enhanced Open"): encrypted, unauthenticated.
    Owe,
    Unknown,
}

impl WifiSecurity {
    pub fn label(self) -> &'static str {
        match self {
            WifiSecurity::Open => "open (no encryption)",
            WifiSecurity::Wep => "WEP",
            WifiSecurity::Wpa => "WPA",
            WifiSecurity::Wpa2 => "WPA2",
            WifiSecurity::Wpa3 => "WPA3",
            WifiSecurity::Owe => "Enhanced Open (OWE)",
            WifiSecurity::Unknown => "unknown",
        }
    }
}

// DOT11_CIPHER_ALGORITHM values.
const CIPHER_NONE: i32 = 0;
const CIPHER_WEP40: i32 = 1;
const CIPHER_TKIP: i32 = 2;
const CIPHER_WEP104: i32 = 5;
const CIPHER_WEP: i32 = 0x101;

/// Maps DOT11_AUTH_ALGORITHM / DOT11_CIPHER_ALGORITHM to a security level.
pub(crate) fn classify(auth: i32, cipher: i32) -> WifiSecurity {
    let wep_cipher = matches!(cipher, CIPHER_WEP40 | CIPHER_WEP104 | CIPHER_WEP);
    match auth {
        1 if wep_cipher => WifiSecurity::Wep,
        1 if cipher == CIPHER_NONE => WifiSecurity::Open,
        2 => WifiSecurity::Wep,
        3..=5 => WifiSecurity::Wpa,
        6 | 7 => WifiSecurity::Wpa2,
        8 | 9 | 11 => WifiSecurity::Wpa3,
        10 => WifiSecurity::Owe,
        _ => WifiSecurity::Unknown,
    }
}

pub(crate) fn cipher_name(cipher: i32) -> &'static str {
    match cipher {
        CIPHER_NONE => "none",
        CIPHER_WEP40 => "WEP-40",
        CIPHER_TKIP => "TKIP",
        4 => "CCMP (AES)",
        CIPHER_WEP104 => "WEP-104",
        8 => "GCMP",
        9 => "GCMP-256",
        10 => "CCMP-256",
        CIPHER_WEP => "WEP",
        _ => "other",
    }
}

/// The current connection on one interface.
#[derive(Debug, Clone)]
pub(crate) struct Connection {
    pub interface: String,
    pub ssid: String,
    pub auth: i32,
    pub cipher: i32,
}

pub(crate) fn assess_connection(meta: &CheckMeta, c: &Connection) -> Finding {
    let sec = classify(c.auth, c.cipher);
    let (status, severity) = match sec {
        WifiSecurity::Open | WifiSecurity::Wep => (Status::Fail, Severity::High),
        WifiSecurity::Wpa => (Status::Warn, Severity::Medium),
        WifiSecurity::Wpa2 if c.cipher == CIPHER_TKIP => (Status::Warn, Severity::Low),
        WifiSecurity::Owe => (Status::Warn, Severity::Low),
        WifiSecurity::Unknown => (Status::Warn, Severity::Info),
        WifiSecurity::Wpa2 | WifiSecurity::Wpa3 => (Status::Pass, meta.severity),
    };
    let key = match sec {
        WifiSecurity::Open => "sum.net.wifi.encryption.open",
        WifiSecurity::Unknown => "sum.net.wifi.encryption.unknown",
        _ => "sum.net.wifi.encryption.connected",
    };
    let mut f = meta
        .finding(status, format!("Connected to Wi-Fi '{}' using {}", c.ssid, sec.label()))
        .key(key, &[("ssid", &c.ssid), ("security", sec.label())])
        .with_severity(severity)
        .evidence("ssid", &c.ssid)
        .evidence("interface", &c.interface)
        .evidence("security", sec.label())
        .evidence("auth_algorithm", c.auth)
        .evidence("cipher", cipher_name(c.cipher));
    if f.is_problem() {
        f = f.remediation(
            "Avoid sensitive work on this network or use a VPN; on networks you control switch the router to WPA2-AES or WPA3.",
        );
    }
    f
}

/// Security-relevant fields of a saved WLAN profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SavedProfile {
    pub name: String,
    pub authentication: String,
    pub encryption: String,
    pub auto_connect: bool,
}

fn tag<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&format!("</{name}>"))? + start;
    Some(xml[start..end].trim())
}

/// Parses the profile XML returned by `WlanGetProfile`.
pub(crate) fn parse_profile(name: &str, xml: &str) -> SavedProfile {
    SavedProfile {
        name: name.to_string(),
        authentication: tag(xml, "authentication").unwrap_or("").to_string(),
        encryption: tag(xml, "encryption").unwrap_or("").to_string(),
        // connectionMode defaults to auto when absent.
        auto_connect: tag(xml, "connectionMode").is_none_or(|m| m.eq_ignore_ascii_case("auto")),
    }
}

pub(crate) fn assess_profiles(meta: &CheckMeta, profiles: &[SavedProfile]) -> Vec<Finding> {
    let out: Vec<Finding> = profiles
        .iter()
        .filter_map(|p| {
            let wep = p.encryption.eq_ignore_ascii_case("WEP") || p.authentication.eq_ignore_ascii_case("shared");
            let open = p.authentication.eq_ignore_ascii_case("open") && p.encryption.eq_ignore_ascii_case("none");
            let (kind, key) = match (wep, open, p.auto_connect) {
                (true, _, false) => ("WEP", "sum.net.wifi.open_profiles.wep"),
                (true, _, true) => ("WEP", "sum.net.wifi.open_profiles.wep_auto"),
                (false, true, false) => ("open", "sum.net.wifi.open_profiles.open"),
                (false, true, true) => ("open", "sum.net.wifi.open_profiles.open_auto"),
                (false, false, _) => return None,
            };
            let f = meta
                .warn(format!(
                    "Saved Wi-Fi network '{}' is {kind}{}",
                    p.name,
                    if p.auto_connect { " and joins automatically" } else { "" }
                ))
                .key(key, &[("name", &p.name)])
                .evidence("profile", &p.name)
                .evidence("authentication", &p.authentication)
                .evidence("encryption", &p.encryption)
                .evidence("auto_connect", p.auto_connect)
                .remediation("Forget the network (Settings > Network & internet > Wi-Fi > Manage known networks) or turn off 'Connect automatically'.");
            Some(if p.auto_connect || wep { f } else { f.with_severity(Severity::Low) })
        })
        .collect();
    if out.is_empty() {
        vec![
            meta.pass(format!("None of the {} saved Wi-Fi networks is open or WEP", profiles.len()))
                .key("sum.net.wifi.open_profiles.none", &[("n", &profiles.len().to_string())]),
        ]
    } else {
        out
    }
}

/// No connection could be read. `refused`: an adapter is connected, but Windows would not say
/// to what (it asks for location access), which must never read as "not connected".
#[cfg_attr(not(windows), allow(dead_code))] // reached from the Windows probe and tests only
fn assess_no_connection(meta: &CheckMeta, refused: bool) -> Finding {
    if refused {
        meta.error("Wi-Fi is connected, but Windows did not allow reading how it is encrypted (location access is off)")
            .key("sum.net.wifi.encryption.refused", &[])
    } else {
        meta.not_applicable("Not connected to a Wi-Fi network").key("sum.common.no_wifi_connection", &[])
    }
}

#[cfg(windows)]
mod sys {
    use std::collections::BTreeMap;

    use khandaq_core::{CheckError, CheckMeta, Finding};
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::NetworkManagement::WiFi::{
        WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO, WLAN_INTERFACE_INFO_LIST, WLAN_PROFILE_INFO, WLAN_PROFILE_INFO_LIST,
        WlanCloseHandle, WlanEnumInterfaces, WlanFreeMemory, WlanGetProfile, WlanGetProfileList, WlanOpenHandle, WlanQueryInterface,
        wlan_interface_state_connected, wlan_intf_opcode_current_connection,
    };
    use windows::core::{GUID, PCWSTR, PWSTR};

    use super::{Connection, assess_connection, assess_profiles, parse_profile};
    use crate::win::{from_wide, pwstr};

    const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;

    struct Client(HANDLE);

    impl Drop for Client {
        fn drop(&mut self) {
            unsafe { WlanCloseHandle(self.0, None) };
        }
    }

    enum Open {
        Ready(Client, Vec<(GUID, String, bool)>),
        /// (summary, summary key)
        NoWlan(&'static str, &'static str),
    }

    /// Opens the WLAN client and lists interfaces as (guid, description, connected).
    fn open() -> Result<Open, CheckError> {
        let mut version = 0u32;
        let mut handle = HANDLE::default();
        match unsafe { WlanOpenHandle(2, None, &mut version, &mut handle) } {
            0 => {}
            // WLAN AutoConfig is only running when a Wi-Fi adapter exists.
            ERROR_SERVICE_NOT_ACTIVE => {
                return Ok(Open::NoWlan("WLAN AutoConfig is not running (no Wi-Fi adapter)", "sum.net.wifi.no_autoconfig"));
            }
            code => return Err(CheckError::Win32(format!("WlanOpenHandle failed: {code}"))),
        }
        let client = Client(handle);
        let mut list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
        let code = unsafe { WlanEnumInterfaces(client.0, None, &mut list) };
        if code != 0 {
            return Err(CheckError::Win32(format!("WlanEnumInterfaces failed: {code}")));
        }
        let ifaces = unsafe {
            let n = (*list).dwNumberOfItems as usize;
            let first = (*list).InterfaceInfo.as_ptr();
            let v: Vec<_> = std::slice::from_raw_parts::<WLAN_INTERFACE_INFO>(first, n)
                .iter()
                .map(|i| (i.InterfaceGuid, from_wide(&i.strInterfaceDescription), i.isState == wlan_interface_state_connected))
                .collect();
            WlanFreeMemory(list.cast());
            v
        };
        if ifaces.is_empty() {
            return Ok(Open::NoWlan("No Wi-Fi adapter found", "sum.net.wifi.no_adapter"));
        }
        Ok(Open::Ready(client, ifaces))
    }

    pub fn run_encryption(meta: &CheckMeta) -> Result<Vec<Finding>, CheckError> {
        let (client, ifaces) = match open()? {
            Open::Ready(c, i) => (c, i),
            Open::NoWlan(why, key) => return Ok(vec![meta.not_applicable(why).key(key, &[])]),
        };
        const ERROR_ACCESS_DENIED: u32 = 5;
        let mut out = Vec::new();
        let mut refused = false;
        for (guid, desc, connected) in &ifaces {
            if !connected {
                continue;
            }
            let mut size = 0u32;
            let mut data: *mut core::ffi::c_void = std::ptr::null_mut();
            let code = unsafe { WlanQueryInterface(client.0, guid, wlan_intf_opcode_current_connection, None, &mut size, &mut data, None) };
            if code != 0 {
                // Otherwise the interface dropped its connection between enumeration and query.
                refused |= code == ERROR_ACCESS_DENIED;
                continue;
            }
            let conn = unsafe {
                let attrs = &*(data as *const WLAN_CONNECTION_ATTRIBUTES);
                let ssid = &attrs.wlanAssociationAttributes.dot11Ssid;
                let len = (ssid.uSSIDLength as usize).min(ssid.ucSSID.len());
                let c = Connection {
                    interface: desc.clone(),
                    ssid: String::from_utf8_lossy(&ssid.ucSSID[..len]).into_owned(),
                    auth: attrs.wlanSecurityAttributes.dot11AuthAlgorithm.0,
                    cipher: attrs.wlanSecurityAttributes.dot11CipherAlgorithm.0,
                };
                WlanFreeMemory(data);
                c
            };
            out.push(assess_connection(meta, &conn));
        }
        if out.is_empty() {
            out.push(super::assess_no_connection(meta, refused));
        }
        Ok(out)
    }

    pub fn run_profiles(meta: &CheckMeta) -> Result<Vec<Finding>, CheckError> {
        let (client, ifaces) = match open()? {
            Open::Ready(c, i) => (c, i),
            Open::NoWlan(why, key) => return Ok(vec![meta.not_applicable(why).key(key, &[])]),
        };
        // Profiles with the same name on several adapters are reported once.
        let mut profiles = BTreeMap::new();
        for (guid, ..) in &ifaces {
            let mut list: *mut WLAN_PROFILE_INFO_LIST = std::ptr::null_mut();
            if unsafe { WlanGetProfileList(client.0, guid, None, &mut list) } != 0 {
                continue;
            }
            let names: Vec<(String, Vec<u16>)> = unsafe {
                let n = (*list).dwNumberOfItems as usize;
                let v = std::slice::from_raw_parts::<WLAN_PROFILE_INFO>((*list).ProfileInfo.as_ptr(), n)
                    .iter()
                    .map(|p| (from_wide(&p.strProfileName), p.strProfileName.to_vec()))
                    .collect();
                WlanFreeMemory(list.cast());
                v
            };
            for (name, wname) in names {
                if profiles.contains_key(&name) {
                    continue;
                }
                let mut xml = PWSTR::null();
                // No WLAN_PROFILE_GET_PLAINTEXT_KEY: the key stays encrypted and is never read.
                let code = unsafe { WlanGetProfile(client.0, guid, PCWSTR(wname.as_ptr()), None, &mut xml, None, None) };
                if code != 0 {
                    continue;
                }
                let text = pwstr(xml);
                unsafe { WlanFreeMemory(xml.0 as *const _) };
                profiles.insert(name.clone(), parse_profile(&name, &text));
            }
        }
        let profiles: Vec<_> = profiles.into_values().collect();
        Ok(assess_profiles(meta, &profiles))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_meta;

    #[test]
    fn a_refused_query_is_not_a_missing_connection() {
        let m = test_meta(Severity::High);
        assert_eq!(assess_no_connection(&m, true).status, khandaq_core::Status::Error);
        assert_eq!(assess_no_connection(&m, false).status, khandaq_core::Status::NotApplicable);
    }

    #[test]
    fn workstations_only() {
        use crate::test_platform;
        use khandaq_core::{Check, Edition};
        for c in [encryption(), open_profiles()] {
            let t = c.meta().targets;
            assert!(t.includes(&test_platform(Edition::Workstation)));
            assert!(!t.includes(&test_platform(Edition::Server)));
            assert!(!t.includes(&test_platform(Edition::DomainController)));
        }
    }

    #[test]
    fn auth_mapping() {
        assert_eq!(classify(1, 0), WifiSecurity::Open);
        assert_eq!(classify(1, 0x101), WifiSecurity::Wep);
        assert_eq!(classify(1, 1), WifiSecurity::Wep);
        assert_eq!(classify(2, 5), WifiSecurity::Wep);
        assert_eq!(classify(4, 2), WifiSecurity::Wpa);
        assert_eq!(classify(7, 4), WifiSecurity::Wpa2);
        assert_eq!(classify(6, 4), WifiSecurity::Wpa2);
        assert_eq!(classify(9, 4), WifiSecurity::Wpa3);
        assert_eq!(classify(11, 8), WifiSecurity::Wpa3);
        assert_eq!(classify(10, 4), WifiSecurity::Owe);
        assert_eq!(classify(-2_147_483_648, 4), WifiSecurity::Unknown);
    }

    fn conn(auth: i32, cipher: i32) -> Connection {
        Connection { interface: "Intel Wi-Fi".into(), ssid: "Cafe".into(), auth, cipher }
    }

    #[test]
    fn connection_status() {
        let m = test_meta(Severity::High);
        assert_eq!(assess_connection(&m, &conn(1, 0)).status, Status::Fail);
        assert_eq!(assess_connection(&m, &conn(1, 0x101)).status, Status::Fail);
        assert_eq!(assess_connection(&m, &conn(7, 4)).status, Status::Pass);
        assert_eq!(assess_connection(&m, &conn(9, 4)).status, Status::Pass);
        let tkip = assess_connection(&m, &conn(7, 2));
        assert_eq!((tkip.status, tkip.severity), (Status::Warn, Severity::Low));
        assert_eq!(assess_connection(&m, &conn(4, 2)).status, Status::Warn);
    }

    const OPEN_XML: &str = r#"<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>Airport Free WiFi</name>
  <connectionType>ESS</connectionType>
  <connectionMode>auto</connectionMode>
  <MSM><security><authEncryption>
    <authentication>open</authentication>
    <encryption>none</encryption>
    <useOneX>false</useOneX>
  </authEncryption></security></MSM>
</WLANProfile>"#;

    const WPA2_XML: &str = r#"<WLANProfile><name>Home</name><connectionMode>manual</connectionMode>
<MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption>
</authEncryption><sharedKey><keyType>passPhrase</keyType><protected>true</protected><keyMaterial>01000000D08C</keyMaterial></sharedKey></security></MSM></WLANProfile>"#;

    #[test]
    fn profile_parsing() {
        let p = parse_profile("Airport Free WiFi", OPEN_XML);
        assert_eq!(p.authentication, "open");
        assert_eq!(p.encryption, "none");
        assert!(p.auto_connect);
        let h = parse_profile("Home", WPA2_XML);
        assert_eq!((h.authentication.as_str(), h.encryption.as_str(), h.auto_connect), ("WPA2PSK", "AES", false));
        // Missing connectionMode means auto.
        assert!(parse_profile("x", "<authentication>open</authentication>").auto_connect);
    }

    #[test]
    fn profile_findings() {
        let m = test_meta(Severity::Medium);
        let open_auto = parse_profile("Airport Free WiFi", OPEN_XML);
        let mut open_manual = open_auto.clone();
        open_manual.auto_connect = false;
        let home = parse_profile("Home", WPA2_XML);

        let f = assess_profiles(&m, &[open_auto, open_manual, home.clone()]);
        assert_eq!(f.len(), 2);
        assert_eq!((f[0].status, f[0].severity), (Status::Warn, Severity::Medium));
        assert_eq!(f[1].severity, Severity::Low);
        assert_eq!(assess_profiles(&m, &[home])[0].status, Status::Pass);
    }
}
