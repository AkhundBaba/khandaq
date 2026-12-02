//! Remote access exposure: RDP and NLA (`net.remote.rdp`), remote management
//! services (`net.remote.services`), Remote Assistance (`net.remote.assistance`)
//! and SMB shares (`net.remote.smb_shares`).

use std::time::Duration;

use khandaq_core::{CheckMeta, Domain, Edition, Finding, Severity, Status};

use crate::{NetCheck, WithSeverity, ctx_probe, probe};

fn meta(id: &'static str, title: &'static str, severity: Severity, description: &'static str) -> CheckMeta {
    CheckMeta {
        id,
        title,
        domain: Domain::Network,
        targets: khandaq_core::Targets::WINDOWS,
        severity,
        description,
        requires_admin: false,
        interval: Duration::from_secs(60 * 60),
    }
}

pub(crate) fn rdp() -> NetCheck {
    NetCheck::with_context(
        meta(
            "net.remote.rdp",
            "Remote Desktop",
            Severity::High,
            "Remote Desktop lets other machines log on interactively; without Network Level Authentication the logon screen is exposed before any credentials are checked.",
        ),
        ctx_probe!(sys::run_rdp),
    )
}

pub(crate) fn services() -> NetCheck {
    NetCheck::with_context(
        meta(
            "net.remote.services",
            "Remote management services",
            Severity::Medium,
            "WinRM, Remote Registry, SSH, Telnet and SNMP services allow remote administration of the machine.",
        ),
        ctx_probe!(sys::run_services),
    )
}

pub(crate) fn assistance() -> NetCheck {
    NetCheck::new(
        meta(
            "net.remote.assistance",
            "Remote Assistance",
            Severity::Low,
            "Remote Assistance invitations let someone else view and control the desktop.",
        ),
        probe!(sys::run_assistance),
    )
}

pub(crate) fn smb_shares() -> NetCheck {
    NetCheck::with_context(
        meta(
            "net.remote.smb_shares",
            "Network file shares",
            Severity::Low,
            "Folders shared over SMB can be read by other devices on the network.",
        ),
        ctx_probe!(sys::run_shares),
    )
}

/// Raw RDP registry values; `policy_*` come from Group Policy and win over the local ones.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RdpConfig {
    pub deny: Option<u32>,
    pub policy_deny: Option<u32>,
    pub nla: Option<u32>,
    pub policy_nla: Option<u32>,
    pub port: Option<u32>,
}

/// `open_on_public`: whether an enabled Remote Desktop firewall rule reaches
/// the Public profile (`None` when the rules could not be read). On servers
/// RDP is how they are administered, so only missing NLA or Public exposure fail.
pub(crate) fn assess_rdp(meta: &CheckMeta, edition: Edition, c: &RdpConfig, open_on_public: Option<bool>) -> Finding {
    // Windows defaults: connections denied, NLA required.
    let enabled = c.policy_deny.or(c.deny).unwrap_or(1) == 0;
    let nla = c.policy_nla.or(c.nla).unwrap_or(1) != 0;
    let port = c.port.unwrap_or(3389);
    let f = if !enabled {
        meta.pass("Remote Desktop is disabled").key("sum.net.remote.rdp.off", &[])
    } else if !nla {
        meta.fail("Remote Desktop is enabled without Network Level Authentication").key("sum.net.remote.rdp.no_nla", &[])
            .remediation("Require NLA (System Properties > Remote > 'Allow connections only from computers running Remote Desktop with Network Level Authentication'), or turn Remote Desktop off.")
    } else if edition.is_server() && open_on_public == Some(true) {
        meta.fail("Remote Desktop is allowed through the firewall on the Public profile").key("sum.net.remote.rdp.public", &[])
            .remediation("Restrict the 'Remote Desktop' inbound rules to the Domain/Private profiles and to management subnets (wf.msc > Inbound Rules > Properties > Advanced/Scope).")
    } else if edition.is_server() {
        meta.pass("Remote Desktop is enabled with Network Level Authentication (expected on a server)")
            .key("sum.net.remote.rdp.server", &[])
            .with_severity(Severity::Info)
    } else {
        meta.warn("Remote Desktop is enabled (Network Level Authentication required)")
            .key("sum.net.remote.rdp.on", &[])
            .with_severity(Severity::Medium)
            .remediation("If you do not use Remote Desktop, turn it off in Settings > System > Remote Desktop.")
    };
    let f = f
        .evidence("enabled", enabled)
        .evidence("nla_required", nla)
        .evidence("port", port)
        .evidence("set_by_policy", c.policy_deny.is_some() || c.policy_nla.is_some());
    if edition.is_server() && enabled {
        f.evidence("open_on_public_profile", open_on_public.map_or("unknown".to_string(), |p| p.to_string()))
    } else {
        f
    }
}

/// Remote-management services worth reporting when running: (service, display name, status, severity).
pub(crate) const REMOTE_SERVICES: &[(&str, &str, Status, Severity)] = &[
    ("TlntSvr", "Telnet server", Status::Fail, Severity::High),
    ("WinRM", "Windows Remote Management (WinRM)", Status::Warn, Severity::Medium),
    ("RemoteRegistry", "Remote Registry", Status::Warn, Severity::Medium),
    ("SNMP", "SNMP service", Status::Warn, Severity::Medium),
    ("sshd", "OpenSSH server", Status::Warn, Severity::Low),
];

/// Services that run on every Windows Server by default (WinRM for Server
/// Manager, Remote Registry trigger-started); informational there.
const SERVER_DEFAULT_SERVICES: &[&str] = &["WinRM", "RemoteRegistry"];

/// `running` holds (service name, start type) for each installed service found running.
pub(crate) fn assess_services(meta: &CheckMeta, edition: Edition, running: &[(&str, Option<u32>)]) -> Vec<Finding> {
    let out: Vec<Finding> = REMOTE_SERVICES
        .iter()
        .filter_map(|&(name, display, status, severity)| {
            let (_, start) = running.iter().find(|(n, _)| n.eq_ignore_ascii_case(name))?;
            let expected = edition.is_server() && SERVER_DEFAULT_SERVICES.iter().any(|s| s.eq_ignore_ascii_case(name));
            if expected {
                return Some(
                    meta.pass(format!("{display} is running (normal on servers)"))
                        .key("sum.net.remote.services.server", &[("service", display)])
                        .with_severity(Severity::Info)
                        .evidence("service", name)
                        .evidence("start_type", start_type_name(*start)),
                );
            }
            Some(
                meta.finding(status, format!("{display} is running"))
                    .key("sum.net.remote.services.running", &[("service", display)])
                    .with_severity(severity)
                    .evidence("service", name)
                    .evidence("start_type", start_type_name(*start))
                    .remediation(format!("If you do not use it, stop the '{name}' service and set it to Disabled (services.msc).")),
            )
        })
        .collect();
    if out.is_empty() {
        vec![
            meta.pass("No remote management services (WinRM, Remote Registry, SSH, Telnet, SNMP) are running")
                .key("sum.net.remote.services.none", &[]),
        ]
    } else {
        out
    }
}

fn start_type_name(start: Option<u32>) -> &'static str {
    match start {
        Some(0) => "boot",
        Some(1) => "system",
        Some(2) => "automatic",
        Some(3) => "manual",
        Some(4) => "disabled",
        _ => "unknown",
    }
}

pub(crate) fn assess_assistance(meta: &CheckMeta, allow: Option<u32>, policy_allow: Option<u32>) -> Finding {
    if policy_allow.or(allow) == Some(1) {
        meta.warn("Remote Assistance invitations are allowed")
            .key("sum.net.remote.assistance.on", &[])
            .evidence("set_by_policy", policy_allow.is_some())
            .remediation("Turn off 'Allow Remote Assistance connections' in System Properties > Remote if you do not use it.")
    } else {
        meta.pass("Remote Assistance is not allowed").key("sum.net.remote.assistance.off", &[])
    }
}

/// One share from `LanmanServer\Shares`: (name, REG_MULTI_SZ lines).
/// Serving files is a server's job, so there each share is listed as Info
/// for review; SYSVOL and NETLOGON are part of every domain controller.
pub(crate) fn assess_shares(meta: &CheckMeta, edition: Edition, shares: &[(String, Vec<String>)]) -> Vec<Finding> {
    let out: Vec<Finding> = shares
        .iter()
        // Administrative shares (C$, ADMIN$, IPC$) end in '$' and are expected.
        .filter(|(name, _)| !name.ends_with('$'))
        .map(|(name, lines)| {
            let path = lines.iter().find_map(|l| l.strip_prefix("Path=")).unwrap_or("?");
            if edition.is_server() {
                let dc_share =
                    edition == Edition::DomainController && (name.eq_ignore_ascii_case("SYSVOL") || name.eq_ignore_ascii_case("NETLOGON"));
                let note = if dc_share { "domain controller share" } else { "review its permissions" };
                let key = if dc_share { "sum.net.remote.smb_shares.dc" } else { "sum.net.remote.smb_shares.server" };
                return meta
                    .pass(format!("Folder '{path}' is shared on the network as '{name}' ({note})"))
                    .key(key, &[("path", path), ("name", name)])
                    .with_severity(Severity::Info)
                    .evidence("share", name)
                    .evidence("path", path);
            }
            meta.warn(format!("Folder '{path}' is shared on the network as '{name}'"))
                .key("sum.net.remote.smb_shares.shared", &[("path", path), ("name", name)])
                .evidence("share", name)
                .evidence("path", path)
                .remediation("Stop sharing the folder if other devices do not need it (Computer Management > Shared Folders).")
        })
        .collect();
    if out.is_empty() { vec![meta.pass("No folders are shared on the network").key("sum.net.remote.smb_shares.none", &[])] } else { out }
}

#[cfg(windows)]
mod sys {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
        SERVICE_STATUS,
    };
    use windows::core::{PCWSTR, w};
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};

    use super::{REMOTE_SERVICES, RdpConfig, assess_assistance, assess_rdp, assess_services, assess_shares};
    use crate::win::wide;

    fn dword(path: &str, name: &str) -> Option<u32> {
        RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(path, KEY_READ).ok()?.get_value(name).ok()
    }

    const TS: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
    const TS_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";

    pub fn run_rdp(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let edition = ctx.platform.edition;
        let rdp_tcp = format!(r"{TS}\WinStations\RDP-Tcp");
        let config = RdpConfig {
            deny: dword(TS, "fDenyTSConnections"),
            policy_deny: dword(TS_POLICY, "fDenyTSConnections"),
            nla: dword(&rdp_tcp, "UserAuthentication"),
            policy_nla: dword(TS_POLICY, "UserAuthentication"),
            port: dword(&rdp_tcp, "PortNumber"),
        };
        let enabled = config.policy_deny.or(config.deny) == Some(0);
        let open_on_public = (edition.is_server() && enabled)
            .then(|| crate::firewall::inbound_allow_rules().ok().map(|r| crate::firewall::rdp_open_on_public(&r)))
            .flatten();
        Ok(vec![assess_rdp(meta, edition, &config, open_on_public)])
    }

    pub fn run_assistance(meta: &CheckMeta) -> Result<Vec<Finding>, CheckError> {
        let allow = dword(r"SYSTEM\CurrentControlSet\Control\Remote Assistance", "fAllowToGetHelp");
        let policy = dword(TS_POLICY, "fAllowToGetHelp");
        Ok(vec![assess_assistance(meta, allow, policy)])
    }

    pub fn run_services(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let scm = unsafe { OpenSCManagerW(PCWSTR::null(), w!("ServicesActive"), SC_MANAGER_CONNECT) }
            .map_err(|e| CheckError::Win32(format!("OpenSCManager: {e}")))?;
        let mut running = Vec::new();
        for &(name, ..) in REMOTE_SERVICES {
            let wname = wide(name);
            // Not installed is the common case and simply means not running.
            let Ok(svc) = (unsafe { OpenServiceW(scm, PCWSTR(wname.as_ptr()), SERVICE_QUERY_STATUS) }) else {
                continue;
            };
            let mut status = SERVICE_STATUS::default();
            let ok = unsafe { QueryServiceStatus(svc, &mut status) }.is_ok();
            let _ = unsafe { CloseServiceHandle(svc) };
            if ok && status.dwCurrentState == SERVICE_RUNNING {
                running.push((name, dword(&format!(r"SYSTEM\CurrentControlSet\Services\{name}"), "Start")));
            }
        }
        let _ = unsafe { CloseServiceHandle(scm) };
        Ok(assess_services(meta, ctx.platform.edition, &running))
    }

    pub fn run_shares(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let edition = ctx.platform.edition;
        let key = match RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(r"SYSTEM\CurrentControlSet\Services\LanmanServer\Shares", KEY_READ)
        {
            Ok(key) => key,
            // No Shares key means the Server service never had a share configured.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(assess_shares(meta, edition, &[])),
            Err(e) => return Err(CheckError::Registry(format!("LanmanServer\\Shares: {e}"))),
        };
        let shares: Vec<(String, Vec<String>)> = key
            .enum_values()
            .filter_map(Result::ok)
            .map(|(name, _)| {
                let lines: Vec<String> = key.get_value(&name).unwrap_or_default();
                (name, lines)
            })
            .collect();
        Ok(assess_shares(meta, edition, &shares))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{test_meta, test_platform};

    const WS: Edition = Edition::Workstation;

    fn assess_rdp(m: &CheckMeta, c: &RdpConfig) -> Finding {
        super::assess_rdp(m, WS, c, None)
    }

    #[test]
    fn rdp_states() {
        let m = test_meta(Severity::High);
        assert_eq!(assess_rdp(&m, &RdpConfig::default()).status, Status::Pass);

        let on_nla = RdpConfig { deny: Some(0), nla: Some(1), ..Default::default() };
        let f = assess_rdp(&m, &on_nla);
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Medium));

        let on_no_nla = RdpConfig { deny: Some(0), nla: Some(0), ..Default::default() };
        let f = assess_rdp(&m, &on_no_nla);
        assert_eq!((f.status, f.severity), (Status::Fail, Severity::High));

        // Policy wins over the local value.
        let policy_off = RdpConfig { deny: Some(0), policy_deny: Some(1), nla: Some(0), ..Default::default() };
        assert_eq!(assess_rdp(&m, &policy_off).status, Status::Pass);
    }

    #[test]
    fn rdp_on_servers() {
        let m = test_meta(Severity::High);
        let on_nla = RdpConfig { deny: Some(0), nla: Some(1), ..Default::default() };
        let on_no_nla = RdpConfig { deny: Some(0), nla: Some(0), ..Default::default() };

        // Workstation: unchanged, and Public exposure is left to the firewall check.
        let ws = super::assess_rdp(&m, test_platform(WS).edition, &on_nla, Some(true));
        assert_eq!((ws.status, ws.severity), (Status::Warn, Severity::Medium));

        for edition in [Edition::Server, Edition::DomainController] {
            let e = test_platform(edition).edition;
            let ok = super::assess_rdp(&m, e, &on_nla, Some(false));
            assert_eq!((ok.status, ok.severity), (Status::Pass, Severity::Info));
            assert_eq!(ok.evidence["open_on_public_profile"], "false");
            let unknown = super::assess_rdp(&m, e, &on_nla, None);
            assert_eq!(unknown.status, Status::Pass);
            assert_eq!(unknown.evidence["open_on_public_profile"], "unknown");
            let public = super::assess_rdp(&m, e, &on_nla, Some(true));
            assert_eq!((public.status, public.severity), (Status::Fail, Severity::High));
            let no_nla = super::assess_rdp(&m, e, &on_no_nla, Some(false));
            assert_eq!((no_nla.status, no_nla.severity), (Status::Fail, Severity::High));
            assert_eq!(super::assess_rdp(&m, e, &RdpConfig::default(), None).status, Status::Pass);
        }
    }

    #[test]
    fn services() {
        let m = test_meta(Severity::Medium);
        assert_eq!(assess_services(&m, WS, &[])[0].status, Status::Pass);
        let f = assess_services(&m, WS, &[("winrm", Some(2)), ("TlntSvr", Some(3))]);
        assert_eq!(f.len(), 2);
        assert_eq!((f[0].status, f[0].severity), (Status::Fail, Severity::High));
        assert_eq!(f[1].evidence["start_type"], "automatic");
        assert_eq!(f[1].status, Status::Warn);
    }

    #[test]
    fn services_on_servers() {
        let m = test_meta(Severity::Medium);
        let running = [("WinRM", Some(2)), ("RemoteRegistry", Some(3)), ("TlntSvr", Some(3)), ("sshd", Some(2))];
        for edition in [Edition::Server, Edition::DomainController] {
            let f = assess_services(&m, test_platform(edition).edition, &running);
            let by = |s: &str| f.iter().find(|f| f.evidence["service"] == s).unwrap().clone();
            assert_eq!((by("WinRM").status, by("WinRM").severity), (Status::Pass, Severity::Info));
            assert_eq!((by("RemoteRegistry").status, by("RemoteRegistry").severity), (Status::Pass, Severity::Info));
            assert_eq!(by("TlntSvr").status, Status::Fail);
            assert_eq!(by("sshd").status, Status::Warn);
        }
        let ws = assess_services(&m, test_platform(WS).edition, &running[..1]);
        assert_eq!(ws[0].status, Status::Warn);
    }

    #[test]
    fn assistance() {
        let m = test_meta(Severity::Low);
        assert_eq!(assess_assistance(&m, Some(1), None).status, Status::Warn);
        assert_eq!(assess_assistance(&m, Some(1), Some(0)).status, Status::Pass);
        assert_eq!(assess_assistance(&m, None, None).status, Status::Pass);
    }

    #[test]
    fn shares_skip_admin() {
        let m = test_meta(Severity::Low);
        let shares = vec![
            ("C$".to_string(), vec!["Path=C:\\".to_string()]),
            ("Public".to_string(), vec!["CSCFlags=0".to_string(), "Path=C:\\Users\\Public".to_string()]),
        ];
        let f = assess_shares(&m, WS, &shares);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].evidence["path"], "C:\\Users\\Public");
        assert_eq!(f[0].status, Status::Warn);
        assert_eq!(assess_shares(&m, WS, &shares[..1])[0].status, Status::Pass);
    }

    #[test]
    fn shares_on_servers() {
        let m = test_meta(Severity::Low);
        let shares = vec![
            ("SYSVOL".to_string(), vec!["Path=C:\\Windows\\SYSVOL\\sysvol".to_string()]),
            ("Data".to_string(), vec!["Path=D:\\Data".to_string()]),
        ];
        let dc = assess_shares(&m, test_platform(Edition::DomainController).edition, &shares);
        assert!(dc.iter().all(|f| (f.status, f.severity) == (Status::Pass, Severity::Info)));
        assert!(dc[0].summary.contains("domain controller share"));
        let server = assess_shares(&m, test_platform(Edition::Server).edition, &shares);
        assert!(server.iter().all(|f| f.status == Status::Pass));
        assert!(server[1].summary.contains("review its permissions"));
    }
}
