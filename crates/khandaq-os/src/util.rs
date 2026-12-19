//! Shared plumbing for the OS checks: a function-backed `Check`, finding
//! helpers, and thin WMI / registry wrappers.

use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};

/// Gathers live state and turns it into findings. Only called on Windows.
pub(crate) type Probe = fn(&CheckMeta, &CheckContext) -> Result<Vec<Finding>, CheckError>;

/// A check whose behaviour is a plain function. Most OS checks are a single
/// registry or WMI read followed by a pure decision, so a struct per check
/// would be boilerplate.
pub(crate) struct OsCheck {
    meta: CheckMeta,
    probe: Probe,
}

impl Check for OsCheck {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    #[cfg(windows)]
    fn run(&self, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        (self.probe)(&self.meta, ctx)
    }

    #[cfg(not(windows))]
    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let _ = self.probe;
        Ok(vec![self.meta.not_applicable("Windows-only check").key("sum.common.windows_only", &[])])
    }
}

/// Builder for an [`OsCheck`]; keeps the check tables in each module compact.
pub(crate) struct Spec {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub description: &'static str,
    pub requires_admin: bool,
    pub interval_mins: u64,
}

impl Spec {
    /// A check for every Windows edition.
    pub fn build(self, probe: Probe) -> Box<dyn Check> {
        self.build_for(Targets::WINDOWS, probe)
    }

    /// A check limited to some Windows editions, e.g. `Targets::WINDOWS_SERVER`.
    pub fn build_for(self, targets: Targets, probe: Probe) -> Box<dyn Check> {
        Box::new(OsCheck {
            meta: CheckMeta {
                id: self.id,
                title: self.title,
                domain: Domain::Os,
                targets,
                severity: self.severity,
                description: self.description,
                requires_admin: self.requires_admin,
                interval: Duration::from_secs(self.interval_mins * 60),
            },
            probe,
        })
    }
}

/// Picks the live probe on Windows and a stub elsewhere, so probe functions
/// can live behind `#[cfg(windows)]`.
macro_rules! probe {
    ($f:path) => {{
        #[cfg(windows)]
        let p: $crate::util::Probe = $f;
        #[cfg(not(windows))]
        let p: $crate::util::Probe = $crate::util::unsupported;
        p
    }};
}
pub(crate) use probe;

#[cfg(not(windows))]
pub(crate) fn unsupported(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
    Ok(vec![meta.not_applicable("Windows-only check").key("sum.common.windows_only", &[])])
}

/// Overrides the check's default severity on one finding.
pub(crate) fn with_severity(mut finding: Finding, severity: Severity) -> Finding {
    finding.severity = severity;
    finding
}

/// Test fixtures: a Windows `PlatformInfo` per edition.
#[cfg(test)]
pub(crate) fn platform(edition: khandaq_core::Edition, build: u32) -> khandaq_core::PlatformInfo {
    khandaq_core::PlatformInfo {
        family: khandaq_core::OsFamily::Windows,
        edition,
        name: String::new(),
        version: String::new(),
        build: Some(build),
        distro: None,
        wsl: false,
    }
}

/// Joins a list for evidence, or "(none)".
pub(crate) fn join_or_none(items: &[String]) -> String {
    if items.is_empty() { "(none)".to_string() } else { items.join("; ") }
}

/// `<TimeCreated SystemTime='2026-10-30T02:00:01.1234567Z'/>` from an event's XML.
pub(crate) fn event_time(xml: &str) -> Option<khandaq_time::UtcTimestamp> {
    let rest = &xml[xml.find("SystemTime=")? + "SystemTime=".len()..];
    let quote = rest.chars().next().filter(|c| *c == '\'' || *c == '"')?;
    let value = rest[1..].split(quote).next()?;
    khandaq_time::UtcTimestamp::parse_from_rfc3339(value).ok()
}

/// A Windows FILETIME (100 ns ticks since 1601) as UTC; `None` for 0.
pub(crate) fn filetime(ticks: u64) -> Option<khandaq_time::UtcTimestamp> {
    const UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
    let since_unix = ticks.checked_sub(UNIX_EPOCH_TICKS).filter(|_| ticks != 0)?;
    khandaq_time::UtcTimestamp::from_timestamp((since_unix / 10_000_000) as i64, ((since_unix % 10_000_000) * 100) as u32)
}

#[cfg(test)]
mod time_tests {
    #[test]
    fn event_and_file_times() {
        let xml = "<Event><System><EventID>4</EventID><TimeCreated SystemTime='2026-10-30T02:00:01.1234567Z'/></System></Event>";
        assert_eq!(super::event_time(xml).unwrap().to_rfc3339(), "2026-10-30T02:00:01.123456700+00:00");
        assert_eq!(super::event_time("<Event/>"), None);
        assert_eq!(super::filetime(0), None);
        // 2026-11-01T00:00:00Z
        assert_eq!(super::filetime(134_379_648_000_000_000).unwrap().to_rfc3339(), "2026-11-01T00:00:00+00:00");
    }
}

#[cfg(windows)]
pub(crate) mod win {
    use khandaq_core::CheckError;
    use serde::de::DeserializeOwned;
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};

    pub const CIMV2: &str = r"ROOT\CIMV2";
    pub const DEFENDER: &str = r"ROOT\Microsoft\Windows\Defender";
    pub const SECURITY_CENTER: &str = r"ROOT\SecurityCenter2";

    /// Runs a WQL query on its own connection. Connections are thread-affine
    /// and checks run on worker threads, so each probe opens its own.
    pub fn query<T: DeserializeOwned>(namespace: &str, wql: &str) -> Result<Vec<T>, CheckError> {
        let con = wmi::WMIConnection::with_namespace_path(namespace).map_err(|e| CheckError::Wmi(format!("{namespace}: {e}")))?;
        con.raw_query(wql).map_err(|e| CheckError::Wmi(format!("{wql}: {e}")))
    }

    pub fn hklm() -> RegKey {
        RegKey::predef(HKEY_LOCAL_MACHINE)
    }

    pub fn open(root: &RegKey, path: &str) -> Option<RegKey> {
        root.open_subkey_with_flags(path, KEY_READ).ok()
    }

    /// A DWORD value, or `None` when the key or value is missing.
    pub fn dword(root: &RegKey, path: &str, name: &str) -> Option<u32> {
        open(root, path)?.get_value::<u32, _>(name).ok()
    }

    /// A string value, or `None` when the key or value is missing.
    pub fn string(root: &RegKey, path: &str, name: &str) -> Option<String> {
        open(root, path)?.get_value::<String, _>(name).ok()
    }

    /// Like [`dword`], but only a missing key or value is `Ok(None)`; any other
    /// failure (access denied, wrong type) is an error, so callers never read
    /// "unreadable" as "unset, so the Windows default".
    pub fn dword_checked(root: &RegKey, path: &str, name: &str) -> Result<Option<u32>, CheckError> {
        checked(root, path, name, |k| k.get_value::<u32, _>(name))
    }

    /// [`string`] with the same error handling as [`dword_checked`].
    pub fn string_checked(root: &RegKey, path: &str, name: &str) -> Result<Option<String>, CheckError> {
        checked(root, path, name, |k| k.get_value::<String, _>(name))
    }

    /// A QWORD value, or `None` when the key or value is missing.
    pub fn qword(root: &RegKey, path: &str, name: &str) -> Option<u64> {
        open(root, path)?.get_value::<u64, _>(name).ok()
    }

    /// Whether a service is running (`Win32_Service.State`); `Some(false)`
    /// when it is not installed, `None` when WMI could not be read.
    pub fn service_running(name: &str) -> Option<bool> {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Service {
            state: Option<String>,
        }
        let rows: Vec<Service> = query(CIMV2, &format!("SELECT State FROM Win32_Service WHERE Name='{name}'")).ok()?;
        match rows.into_iter().next() {
            None => Some(false),
            Some(s) => s.state.map(|s| s.eq_ignore_ascii_case("Running")),
        }
    }

    /// Install path of a program registered under `App Paths`, when the file exists.
    pub fn app_path(exe: &str) -> Option<std::path::PathBuf> {
        let path = string(&hklm(), &format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{exe}"), "")?;
        let path = std::path::PathBuf::from(path.trim().trim_matches('"'));
        path.is_file().then_some(path)
    }

    /// How long [`optional_features`] answers are reused.
    const OPTIONAL_FEATURES_TTL: std::time::Duration = std::time::Duration::from_secs(6 * 60 * 60);

    /// `Win32_OptionalFeature.InstallState` per feature name (1 enabled,
    /// 2 disabled, 3 absent); a name missing from the result is not part of
    /// this Windows image.
    pub fn optional_features(names: &[&str]) -> Result<Vec<(String, u32)>, CheckError> {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct OptionalFeature {
            name: String,
            install_state: Option<u32>,
        }
        // Win32_OptionalFeature enumerates every feature through a slow WMI
        // provider (5 s and more); a feature's state changes only when
        // somebody installs one, so the answer is kept for six hours.
        let key = format!("optional-features-{}", names.join("+"));
        if let Some((rows, _)) = khandaq_core::lastgood::load::<Vec<(String, u32)>>(&key, OPTIONAL_FEATURES_TTL) {
            return Ok(rows);
        }
        let filter: Vec<String> = names.iter().map(|n| format!("Name='{n}'")).collect();
        let rows: Vec<OptionalFeature> =
            query(CIMV2, &format!("SELECT Name, InstallState FROM Win32_OptionalFeature WHERE {}", filter.join(" OR ")))?;
        let rows: Vec<(String, u32)> = rows.into_iter().map(|r| (r.name, r.install_state.unwrap_or(0))).collect();
        khandaq_core::lastgood::save(&key, &rows);
        Ok(rows)
    }

    /// Time of the newest event in `channel` with one of `ids`, read with
    /// the Event Log API. `Ok(None)` when there is none; an error when the
    /// log is missing or not readable by this account.
    pub fn latest_event(channel: &str, ids: &[u32]) -> Result<Option<khandaq_time::UtcTimestamp>, CheckError> {
        let filter: Vec<String> = ids.iter().map(|id| format!("EventID={id}")).collect();
        let xpath = format!("*[System[({})]]", filter.join(" or "));
        Ok(events(channel, &xpath, 1)?.first().and_then(|xml| super::event_time(xml)))
    }

    /// Time of the newest event in `channel` matching an XPath event query.
    pub fn latest_event_matching(channel: &str, xpath: &str) -> Result<Option<khandaq_time::UtcTimestamp>, CheckError> {
        Ok(events(channel, xpath, 1)?.first().and_then(|xml| super::event_time(xml)))
    }

    /// Up to `max` events matching `xpath` in `channel`, newest first, as
    /// rendered XML. Empty when there is none; an error when the log is
    /// missing or not readable by this account.
    pub fn events(channel: &str, xpath: &str, max: usize) -> Result<Vec<String>, CheckError> {
        use windows::Win32::System::EventLog::{
            EVT_HANDLE, EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender, EvtRenderEventXml,
        };
        use windows::core::HSTRING;

        let err = |e: windows::core::Error| CheckError::Win32(format!("{channel}: {e}"));
        let mut out = Vec::new();
        unsafe {
            let query = EvtQuery(None, &HSTRING::from(channel), &HSTRING::from(xpath), EvtQueryChannelPath.0 | EvtQueryReverseDirection.0)
                .map_err(err)?;
            let mut buf = vec![0u16; 16384];
            while out.len() < max {
                let mut handles = [0isize; 1];
                let mut returned = 0u32;
                // ERROR_NO_MORE_ITEMS (or a timeout) ends the list.
                if EvtNext(query, &mut handles, 2000, 0, &mut returned).is_err() || returned == 0 {
                    break;
                }
                let event = EVT_HANDLE(handles[0]);
                let (mut used, mut count) = (0u32, 0u32);
                let mut render = |buf: &mut Vec<u16>, used: &mut u32| {
                    EvtRender(None, event, EvtRenderEventXml.0, (buf.len() * 2) as u32, Some(buf.as_mut_ptr().cast()), used, &mut count)
                };
                let mut rendered = render(&mut buf, &mut used);
                if rendered.is_err() && used as usize > buf.len() * 2 {
                    // A larger event: `used` says how many bytes it needs.
                    buf.resize(used as usize / 2 + 1, 0);
                    rendered = render(&mut buf, &mut used);
                }
                let _ = EvtClose(event);
                if rendered.is_err() {
                    // One unreadable event does not make the rest unreadable.
                    continue;
                }
                out.push(String::from_utf16_lossy(&buf[..(used as usize / 2).min(buf.len())]).trim_end_matches('\0').to_string());
            }
            let _ = EvtClose(query);
        }
        Ok(out)
    }

    fn checked<T>(root: &RegKey, path: &str, name: &str, get: impl Fn(&RegKey) -> std::io::Result<T>) -> Result<Option<T>, CheckError> {
        use std::io::ErrorKind::NotFound;
        let key = match root.open_subkey_with_flags(path, KEY_READ) {
            Ok(k) => k,
            Err(e) if e.kind() == NotFound => return Ok(None),
            Err(e) => return Err(CheckError::Registry(format!(r"{path}: {e}"))),
        };
        match get(&key) {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.kind() == NotFound => Ok(None),
            Err(e) => Err(CheckError::Registry(format!(r"{path}\{name}: {e}"))),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Review 2.1 (P1): an access-denied read was "unset", i.e. the Windows default.
        #[test]
        fn denied_is_an_error_not_unset() {
            let hklm = hklm();
            assert!(matches!(dword_checked(&hklm, r"SOFTWARE\Khandaq\NoSuchKey", "x"), Ok(None)));
            assert!(matches!(dword_checked(&hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "NoSuchValue"), Ok(None)));
            assert!(matches!(string_checked(&hklm, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuild"), Ok(Some(_))));
            // HKLM\SECURITY is readable by SYSTEM only; tests never run as SYSTEM.
            assert!(dword_checked(&hklm, r"SECURITY\Policy", "x").is_err());
            assert_eq!(dword(&hklm, r"SECURITY\Policy", "x"), None, "the old helper hides the denial");
        }
    }
}
