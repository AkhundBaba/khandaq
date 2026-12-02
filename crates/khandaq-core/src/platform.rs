//! Platform detection and small OS helpers shared across domain crates.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OsFamily {
    Windows,
    Linux,
    MacOS,
    Other,
}

impl OsFamily {
    /// The family this binary was built for.
    pub const CURRENT: Self = if cfg!(windows) {
        Self::Windows
    } else if cfg!(target_os = "macos") {
        Self::MacOS
    } else if cfg!(target_os = "linux") {
        Self::Linux
    } else {
        Self::Other
    };
}

/// What role the machine plays. Drives which checks apply and how severe some
/// findings are (e.g. RDP listening is normal on a server, not on a laptop).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Edition {
    /// Windows client editions, Ubuntu Desktop, every Mac.
    Workstation,
    /// Windows Server, Ubuntu Server (no graphical session installed).
    Server,
    /// Windows Server acting as an Active Directory domain controller.
    DomainController,
}

impl Edition {
    pub fn is_server(self) -> bool {
        matches!(self, Edition::Server | Edition::DomainController)
    }
}

/// Description of the running OS, detected once per process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformInfo {
    pub family: OsFamily,
    pub edition: Edition,
    /// Human-readable name, e.g. "Windows 11 Pro", "Ubuntu 24.04.3 LTS" or "macOS 26.6.2".
    pub name: String,
    /// Windows `DisplayVersion` (e.g. "24H2"), Linux `VERSION_ID` (e.g. "24.04")
    /// or the macOS product version (e.g. "26.6.2").
    pub version: String,
    /// Windows build number (e.g. 26100); `None` on Linux and macOS.
    pub build: Option<u32>,
    /// Linux `/etc/os-release` `ID` (e.g. "ubuntu"); `None` on Windows.
    pub distro: Option<String>,
    /// Running under Windows Subsystem for Linux: no real firmware, TPM or Wi-Fi.
    pub wsl: bool,
}

impl PlatformInfo {
    /// Detects the platform of the running machine.
    pub fn detect() -> Self {
        imp::detect()
    }

    pub fn is_windows(&self) -> bool {
        self.family == OsFamily::Windows
    }

    pub fn is_linux(&self) -> bool {
        self.family == OsFamily::Linux
    }

    pub fn is_macos(&self) -> bool {
        self.family == OsFamily::MacOS
    }
}

/// Reads `pmset -g ps`: "Now drawing from 'Battery Power'" or "'AC Power'"
/// (pmset prints these in English whatever the system language). `None`
/// when it says neither (a UPS, or unreadable output).
pub fn parse_pmset_source(text: &str) -> Option<bool> {
    let line = text.lines().find(|l| l.contains("drawing from"))?;
    if line.contains("'Battery Power'") {
        Some(true)
    } else if line.contains("'AC Power'") {
        Some(false)
    } else {
        None
    }
}

/// macOS runs on battery right now; false when unknown or off macOS.
pub fn macos_on_battery() -> bool {
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("/usr/bin/pmset")
            .args(["-g", "ps"])
            .output()
            .ok()
            .and_then(|o| parse_pmset_source(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Set of platforms a check applies to. The runner skips checks whose targets
/// do not include the current platform, so they never show up in reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Targets(u8);

impl Targets {
    pub const WINDOWS_WORKSTATION: Self = Self(1 << 0);
    pub const WINDOWS_SERVER: Self = Self(1 << 1);
    pub const LINUX_DESKTOP: Self = Self(1 << 2);
    pub const LINUX_SERVER: Self = Self(1 << 3);
    pub const MACOS: Self = Self(1 << 4);

    pub const WINDOWS: Self = Self::WINDOWS_WORKSTATION.with(Self::WINDOWS_SERVER);
    pub const LINUX: Self = Self::LINUX_DESKTOP.with(Self::LINUX_SERVER);
    pub const WORKSTATIONS: Self = Self::WINDOWS_WORKSTATION.with(Self::LINUX_DESKTOP);
    pub const SERVERS: Self = Self::WINDOWS_SERVER.with(Self::LINUX_SERVER);
    /// Windows and Linux. Not macOS: checks written before macOS support have
    /// no macOS probes, so macOS checks opt in with [`Targets::MACOS`].
    pub const ALL: Self = Self::WINDOWS.with(Self::LINUX);
    /// Every supported OS, macOS included. Shared checks and events use this
    /// when their implementation supports all three OS families.
    pub const EVERYWHERE: Self = Self::ALL.with(Self::MACOS);

    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub fn includes(self, platform: &PlatformInfo) -> bool {
        let bit = match (platform.family, platform.edition.is_server()) {
            (OsFamily::Windows, false) => Self::WINDOWS_WORKSTATION,
            (OsFamily::Windows, true) => Self::WINDOWS_SERVER,
            (OsFamily::Linux, false) => Self::LINUX_DESKTOP,
            (OsFamily::Linux, true) => Self::LINUX_SERVER,
            (OsFamily::MacOS, _) => Self::MACOS,
            (OsFamily::Other, _) => return false,
        };
        self.0 & bit.0 != 0
    }
}

/// Whether the current process runs elevated (administrator on Windows, root on Linux and macOS).
pub fn is_elevated() -> bool {
    imp::is_elevated()
}

/// Maps the Windows `ProductType` registry value to an edition.
pub fn windows_edition(product_type: &str) -> Edition {
    match product_type {
        "LanmanNT" => Edition::DomainController,
        "ServerNT" => Edition::Server,
        _ => Edition::Workstation,
    }
}

/// `ProductName` still says "Windows 10" on Windows 11; build 22000+ is 11.
pub fn windows_name(product_name: &str, build: Option<u32>) -> String {
    match build {
        Some(b) if b >= 22000 && product_name.starts_with("Windows 10") => product_name.replacen("Windows 10", "Windows 11", 1),
        _ => product_name.to_string(),
    }
}

/// Parses `/etc/os-release` into (ID, VERSION_ID, PRETTY_NAME).
pub fn parse_os_release(text: &str) -> (Option<String>, Option<String>, Option<String>) {
    let (mut id, mut version, mut pretty) = (None, None, None);
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else { continue };
        let value = value.trim().trim_matches('"').trim_matches('\'').to_string();
        match key.trim() {
            "ID" => id = Some(value),
            "VERSION_ID" => version = Some(value),
            "PRETTY_NAME" => pretty = Some(value),
            _ => {}
        }
    }
    (id, version, pretty)
}

#[cfg(windows)]
mod imp {
    use super::{Edition, OsFamily, PlatformInfo, windows_edition, windows_name};

    pub fn detect() -> PlatformInfo {
        use winreg::RegKey;
        use winreg::enums::HKEY_LOCAL_MACHINE;

        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let edition = hklm
            .open_subkey(r"SYSTEM\CurrentControlSet\Control\ProductOptions")
            .and_then(|k| k.get_value::<String, _>("ProductType"))
            .map(|t| windows_edition(&t))
            .unwrap_or(Edition::Workstation);

        let cv = hklm.open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion").ok();
        let get = |name: &str| cv.as_ref().and_then(|k| k.get_value::<String, _>(name).ok());
        let build = get("CurrentBuildNumber").and_then(|b| b.parse().ok());
        let name = windows_name(&get("ProductName").unwrap_or_else(|| "Windows".into()), build);

        PlatformInfo {
            family: OsFamily::Windows,
            edition,
            name,
            version: get("DisplayVersion").unwrap_or_default(),
            build,
            distro: None,
            wsl: false,
        }
    }

    pub fn is_elevated() -> bool {
        use windows::Win32::Foundation::{CloseHandle, HANDLE};
        use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut token = HANDLE::default();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION::default();
            let mut returned = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                Some(&mut elevation as *mut _ as *mut _),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut returned,
            )
            .is_ok();
            let _ = CloseHandle(token);
            ok && elevation.TokenIsElevated != 0
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::Path;

    use super::{Edition, OsFamily, PlatformInfo, parse_os_release};

    pub fn detect() -> PlatformInfo {
        if cfg!(target_os = "macos") {
            return detect_macos();
        }
        if !cfg!(target_os = "linux") {
            return PlatformInfo {
                family: OsFamily::Other,
                edition: Edition::Workstation,
                name: std::env::consts::OS.to_string(),
                version: String::new(),
                build: None,
                distro: None,
                wsl: false,
            };
        }
        let text = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
        let (id, version, pretty) = parse_os_release(&text);
        let wsl =
            std::fs::read_to_string("/proc/sys/kernel/osrelease").map(|r| r.to_ascii_lowercase().contains("microsoft")).unwrap_or(false);

        PlatformInfo {
            family: OsFamily::Linux,
            edition: if has_desktop_session() { Edition::Workstation } else { Edition::Server },
            name: pretty.unwrap_or_else(|| "Linux".into()),
            version: version.unwrap_or_default(),
            build: None,
            distro: id,
            wsl,
        }
    }

    /// Reads the product version from `sw_vers`, e.g. "26.6.2".
    fn detect_macos() -> PlatformInfo {
        let version = std::process::Command::new("/usr/bin/sw_vers")
            .arg("-productVersion")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        PlatformInfo {
            family: OsFamily::MacOS,
            edition: Edition::Workstation,
            name: if version.is_empty() { "macOS".into() } else { format!("macOS {version}") },
            version,
            build: None,
            distro: None,
            wsl: false,
        }
    }

    /// A machine with an installed X11 or Wayland session is treated as a desktop.
    fn has_desktop_session() -> bool {
        ["/usr/share/xsessions", "/usr/share/wayland-sessions"]
            .iter()
            .any(|dir| std::fs::read_dir(Path::new(dir)).map(|mut d| d.next().is_some()).unwrap_or(false))
    }

    pub fn is_elevated() -> bool {
        unsafe extern "C" {
            fn geteuid() -> u32;
        }
        // SAFETY: geteuid has no preconditions.
        unsafe { geteuid() == 0 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn platform(family: OsFamily, edition: Edition) -> PlatformInfo {
        PlatformInfo { family, edition, name: String::new(), version: String::new(), build: None, distro: None, wsl: false }
    }

    #[test]
    fn targets_match_family_and_role() {
        let laptop = platform(OsFamily::Windows, Edition::Workstation);
        let dc = platform(OsFamily::Windows, Edition::DomainController);
        let ubuntu_server = platform(OsFamily::Linux, Edition::Server);

        assert!(Targets::WINDOWS.includes(&laptop) && Targets::WINDOWS.includes(&dc));
        assert!(!Targets::WINDOWS_WORKSTATION.includes(&dc));
        assert!(Targets::SERVERS.includes(&ubuntu_server) && !Targets::LINUX_DESKTOP.includes(&ubuntu_server));
        assert!(Targets::ALL.includes(&ubuntu_server));
        assert!(!Targets::ALL.includes(&platform(OsFamily::Other, Edition::Workstation)));

        let mac = platform(OsFamily::MacOS, Edition::Workstation);
        assert!(Targets::MACOS.includes(&mac));
        assert!(!Targets::ALL.includes(&mac) && !Targets::WORKSTATIONS.includes(&mac));
        assert!(!Targets::MACOS.includes(&laptop));
        assert!(Targets::EVERYWHERE.includes(&mac) && Targets::EVERYWHERE.includes(&laptop));
    }

    #[test]
    fn pmset_power_source() {
        let battery = "Now drawing from 'Battery Power'
 -InternalBattery-0 (id=4653155)	87%; discharging; 6:02 remaining present: true
";
        assert_eq!(parse_pmset_source(battery), Some(true));
        assert_eq!(
            parse_pmset_source(
                "Now drawing from 'AC Power'
 -InternalBattery-0 (id=1)	100%; charged; 0:00 remaining
"
            ),
            Some(false)
        );
        assert_eq!(
            parse_pmset_source(
                "Now drawing from 'UPS Power'
"
            ),
            None
        );
        assert_eq!(parse_pmset_source(""), None);
    }

    #[test]
    fn windows_naming() {
        assert_eq!(windows_edition("ServerNT"), Edition::Server);
        assert_eq!(windows_edition("LanmanNT"), Edition::DomainController);
        assert_eq!(windows_edition("WinNT"), Edition::Workstation);
        assert_eq!(windows_name("Windows 10 Pro", Some(26100)), "Windows 11 Pro");
        assert_eq!(windows_name("Windows 10 Pro", Some(19045)), "Windows 10 Pro");
        assert_eq!(windows_name("Windows Server 2022 Datacenter", Some(20348)), "Windows Server 2022 Datacenter");
    }

    #[test]
    fn os_release_parsing() {
        let text = "PRETTY_NAME=\"Ubuntu 24.04.3 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nID_LIKE=debian\n";
        assert_eq!(parse_os_release(text), (Some("ubuntu".into()), Some("24.04".into()), Some("Ubuntu 24.04.3 LTS".into())));
    }
}
