//! What we observed on the machine, in a platform-neutral shape.
//!
//! The platform modules fill a [`Snapshot`]; [`crate::detect`] matches it
//! against the catalogue. Keeping the two apart lets the tests run the real
//! matcher on fixture snapshots from either OS.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Snapshot {
    pub installed: Vec<Installed>,
    pub services: Vec<Service>,
    pub processes: Vec<Process>,
    pub autostart: Vec<Autostart>,
    pub connections: Vec<Connection>,
    /// Names from the DNS cache and the addresses they resolved to.
    pub resolved: Vec<Resolved>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallSource {
    /// Windows Uninstall key (machine-wide, 32-bit view, or one user's hive).
    Registry,
    Dpkg,
    Snap,
    Flatpak,
}

/// One installed program or package.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Installed {
    /// Display name (Windows) or package name (Linux).
    pub name: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub publisher: Option<String>,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub uninstall: Option<String>,
    /// Set by vendors whose uninstaller supports running without prompts.
    #[serde(default)]
    pub quiet_uninstall: Option<String>,
    pub source: InstallSource,
    /// Registry key path or package id, for the audit trail.
    #[serde(default)]
    pub key: String,
    /// MSI product code (`{GUID}`) when Windows Installer owns the entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_code: Option<String>,
    /// Set when the install belongs to one user rather than the machine: the
    /// user's SID (Windows `HKU` hive) or home folder (Linux per-user flatpak).
    /// Such entries are user-controlled and never run as SYSTEM or root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_user: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartType {
    /// Starts with the OS (Windows Automatic / Boot / System, systemd enabled).
    Auto,
    /// Starts on demand (Windows Manual, systemd static or disabled-but-not-masked).
    Manual,
    /// Cannot start (Windows Disabled, systemd masked).
    Disabled,
    Unknown,
}

impl StartType {
    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "starts automatically",
            Self::Manual => "starts on demand",
            Self::Disabled => "disabled",
            Self::Unknown => "start type unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceKind {
    Windows,
    Systemd,
}

/// A Windows service or a systemd unit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Service {
    /// Service name, or unit name without `.service`.
    pub name: String,
    #[serde(default)]
    pub display_name: String,
    /// Binary the service runs (Windows ImagePath, systemd ExecStart).
    #[serde(default)]
    pub image_path: Option<String>,
    pub start: StartType,
    pub running: bool,
    pub kind: ServiceKind,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Process {
    pub pid: u32,
    pub name: String,
    /// Full image path; `None` when we may not read it (other users' processes).
    #[serde(default)]
    pub exe: Option<String>,
    /// Who signed the image, filled in later and only for matched processes.
    #[serde(default)]
    pub signer: Option<String>,
}

/// A Run key value, startup-folder shortcut, or XDG autostart entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Autostart {
    pub name: String,
    pub command: String,
    pub location: String,
}

impl Autostart {
    /// The program the command starts: the first (possibly quoted) token.
    pub fn program(&self) -> &str {
        command_program(&self.command)
    }
}

/// First token of a command line, without quotes.
pub fn command_program(command: &str) -> &str {
    let command = command.trim();
    if let Some(rest) = command.strip_prefix('"') {
        return rest.split('"').next().unwrap_or(rest);
    }
    // Unquoted Windows paths may contain spaces; cut after the first ".exe".
    let lower = command.to_ascii_lowercase();
    if let Some(i) = lower.find(".exe") {
        return &command[..i + 4];
    }
    command.split_whitespace().next().unwrap_or(command)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnState {
    Listen,
    Established,
    Other,
}

/// A TCP socket from the OS connection table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Connection {
    pub local_addr: IpAddr,
    pub local_port: u16,
    #[serde(default)]
    pub remote_addr: Option<IpAddr>,
    #[serde(default)]
    pub remote_port: u16,
    pub state: ConnState,
    /// Owning process; `None` when the OS would not tell us.
    #[serde(default)]
    pub pid: Option<u32>,
}

impl Connection {
    /// Remote end of an established connection to somewhere other than this machine.
    pub fn remote(&self) -> Option<IpAddr> {
        match (self.state, self.remote_addr) {
            (ConnState::Established, Some(ip)) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
            _ => None,
        }
    }

    pub fn is_external_listener(&self) -> bool {
        self.state == ConnState::Listen && !self.local_addr.is_loopback()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Resolved {
    pub name: String,
    pub addrs: Vec<IpAddr>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_of_command_lines() {
        assert_eq!(command_program(r#""C:\Program Files\AnyDesk\AnyDesk.exe" --tray"#), r"C:\Program Files\AnyDesk\AnyDesk.exe");
        assert_eq!(command_program(r"C:\Program Files\TeamViewer\TeamViewer.exe -minimize"), r"C:\Program Files\TeamViewer\TeamViewer.exe");
        assert_eq!(command_program("/usr/bin/anydesk --tray"), "/usr/bin/anydesk");
        assert_eq!(command_program("MsiExec.exe /X{1234}"), "MsiExec.exe");
    }
}
