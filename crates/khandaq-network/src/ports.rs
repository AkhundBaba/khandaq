//! `net.ports.listening`: listening TCP/UDP sockets, their owning process,
//! and whether risky services are reachable from the network.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use khandaq_core::{CheckMeta, Domain, Edition, Finding, Severity, Status};

use crate::{NetCheck, WithSeverity, ctx_probe};

pub(crate) fn listening() -> NetCheck {
    NetCheck::with_context(
        CheckMeta {
            id: "net.ports.listening",
            title: "Listening network services",
            domain: Domain::Network,
            targets: khandaq_core::Targets::WINDOWS,
            severity: Severity::Medium,
            description: "Services listening on all or LAN interfaces can be reached by other devices if the firewall lets them through.",
            requires_admin: false,
            interval: Duration::from_secs(15 * 60),
        },
        ctx_probe!(sys::run),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Proto {
    Tcp,
    Udp,
}

impl fmt::Display for Proto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Loopback,
    AllInterfaces,
    /// Bound to one specific (LAN/VPN) address.
    Specific,
}

pub fn bind_scope(addr: IpAddr) -> Scope {
    if addr.is_loopback() {
        Scope::Loopback
    } else if addr.is_unspecified() {
        Scope::AllInterfaces
    } else {
        Scope::Specific
    }
}

#[derive(Debug, Clone)]
pub struct Listener {
    pub proto: Proto,
    pub addr: IpAddr,
    pub port: u16,
    pub pid: u32,
    pub process: String,
}

/// A well-known service that should not be reachable from the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RiskyService {
    pub name: &'static str,
    pub status: Status,
    pub severity: Severity,
}

const fn risky(name: &'static str, status: Status, severity: Severity) -> Option<RiskyService> {
    Some(RiskyService { name, status, severity })
}

pub(crate) fn risky_service(proto: Proto, port: u16) -> Option<RiskyService> {
    use Severity::*;
    use Status::*;
    match (proto, port) {
        (Proto::Tcp, 23) => risky("Telnet", Fail, High),
        (Proto::Tcp, 5900..=5903) => risky("VNC", Fail, High),
        (Proto::Tcp, 2375) => risky("Docker API (unencrypted)", Fail, High),
        (Proto::Tcp, 21) => risky("FTP", Warn, Medium),
        (_, 3389) => risky("Remote Desktop (RDP)", Warn, Medium),
        (Proto::Tcp, 5985) => risky("WinRM (HTTP)", Warn, Medium),
        (Proto::Tcp, 5986) => risky("WinRM (HTTPS)", Warn, Medium),
        (Proto::Tcp, 5800) => risky("VNC (web)", Warn, Medium),
        (Proto::Tcp, 5555) => risky("Android Debug Bridge", Warn, Medium),
        (Proto::Udp, 161) => risky("SNMP", Warn, Medium),
        (Proto::Tcp, 1433) | (Proto::Udp, 1434) => risky("Microsoft SQL Server", Warn, Medium),
        (Proto::Tcp, 1521) => risky("Oracle Database", Warn, Medium),
        (Proto::Tcp, 3306) => risky("MySQL/MariaDB", Warn, Medium),
        (Proto::Tcp, 5432) => risky("PostgreSQL", Warn, Medium),
        (Proto::Tcp, 5984) => risky("CouchDB", Warn, Medium),
        (Proto::Tcp, 6379) => risky("Redis", Warn, Medium),
        (_, 11211) => risky("Memcached", Warn, Medium),
        (Proto::Tcp, 9200) => risky("Elasticsearch", Warn, Medium),
        (Proto::Tcp, 27017) => risky("MongoDB", Warn, Medium),
        (Proto::Tcp, 22) => risky("SSH", Warn, Low),
        (Proto::Tcp, 2376) => risky("Docker API (TLS)", Warn, Low),
        // SMB/NetBIOS listen on every Windows machine by default; the firewall is what protects them.
        (Proto::Tcp, 445) => risky("SMB file sharing", Warn, Low),
        (Proto::Tcp, 139) => risky("NetBIOS session (SMB)", Warn, Low),
        _ => None,
    }
}

/// Remote management and file serving listen on every server by design
/// (and SMB on every domain controller); the firewall checks cover exposure.
pub(crate) fn expected_on_server(proto: Proto, port: u16) -> bool {
    matches!((proto, port), (_, 3389) | (Proto::Tcp, 5985 | 5986 | 445 | 139))
}

/// `smb_opening`: see [`crate::firewall::smb_opening`]; it is named in the evidence of an open port.
pub(crate) fn assess(meta: &CheckMeta, edition: Edition, smb_opening: Option<&str>, listeners: &[Listener]) -> Vec<Finding> {
    let expected = |proto, port| edition.is_server() && expected_on_server(proto, port);
    let smb = |proto, port| proto == Proto::Tcp && matches!(port, 445 | 139);
    let blocked = |proto, port| smb_opening.is_none() && smb(proto, port);
    let mut out = assess_with(meta, listeners, risky_service, &expected, &blocked, |name| {
        // Windows itself serves SMB: it cannot be stopped like a program or bound to 127.0.0.1.
        if name.contains("SMB") {
            return "Turn off 'File and printer sharing' for Public networks (Settings > Network & internet > Advanced network settings > Advanced sharing settings), and keep the firewall on.".into();
        }
        format!(
            "If you do not need {name} reachable from other devices, stop the service or bind it to 127.0.0.1, and keep the firewall blocking it on Public networks."
        )
    });
    if let Some(why) = smb_opening {
        let smb_ports = [445, 139].map(|p| format!("{}/{p}", Proto::Tcp));
        for f in out.iter_mut().filter(|f| f.is_problem() && f.evidence.get("port").is_some_and(|p| smb_ports.contains(p))) {
            f.evidence.insert("reachable_because".into(), why.to_owned());
        }
    }
    out
}

/// [`assess`] with a platform-specific risk table, the services expected on
/// this machine's role, those the firewall is known to block, and remediation text.
pub(crate) fn assess_with(
    meta: &CheckMeta,
    listeners: &[Listener],
    classify: fn(Proto, u16) -> Option<RiskyService>,
    expected_here: &dyn Fn(Proto, u16) -> bool,
    blocked_here: &dyn Fn(Proto, u16) -> bool,
    remediation: fn(&str) -> String,
) -> Vec<Finding> {
    let exposed: Vec<&Listener> = listeners.iter().filter(|l| bind_scope(l.addr) != Scope::Loopback).collect();

    // Group IPv4/IPv6 and duplicate sockets of the same service.
    let mut risky_groups: BTreeMap<(Proto, u16), (RiskyService, Vec<&Listener>)> = BTreeMap::new();
    for l in &exposed {
        if let Some(svc) = classify(l.proto, l.port) {
            risky_groups.entry((l.proto, l.port)).or_insert((svc, Vec::new())).1.push(l);
        }
    }

    let mut out: Vec<Finding> = risky_groups
        .into_iter()
        .map(|((proto, port), (svc, ls))| {
            let mut processes: Vec<&str> = ls.iter().map(|l| l.process.as_str()).collect();
            processes.dedup();
            let mut addrs: Vec<String> = ls.iter().map(|l| l.addr.to_string()).collect();
            addrs.dedup();
            let all = ls.iter().any(|l| bind_scope(l.addr) == Scope::AllInterfaces);
            let expected = expected_here(proto, port);
            let blocked = !expected && blocked_here(proto, port);
            let (status, severity, note) = match (expected, blocked) {
                (true, _) => (Status::Pass, Severity::Info, " (expected on a server)"),
                (_, true) => (Status::Pass, Severity::Info, "; Windows Firewall blocks other devices from it"),
                _ => (svc.status, svc.severity, ""),
            };
            let key = match (expected, all) {
                _ if blocked => "sum.net.ports.listening.blocked",
                (false, true) => "sum.net.ports.listening.all",
                (false, false) => "sum.net.ports.listening.iface",
                (true, true) => "sum.net.ports.listening.all.expected",
                (true, false) => "sum.net.ports.listening.iface.expected",
            };
            let (proto_s, port_s) = (proto.to_string(), port.to_string());
            let f = meta
                .finding(
                    status,
                    format!(
                        "{} is listening on {}/{} ({}){note}",
                        svc.name,
                        proto,
                        port,
                        if all { "all interfaces" } else { "a network interface" }
                    ),
                )
                .key(key, &[("service", svc.name), ("proto", &proto_s), ("port", &port_s)])
                .with_severity(severity)
                .evidence("service", svc.name)
                .evidence("port", format!("{proto}/{port}"))
                .evidence("process", processes.join(", "))
                .evidence("pids", ls.iter().map(|l| l.pid.to_string()).collect::<Vec<_>>().join(", "))
                .evidence("addresses", addrs.join(", "));
            if status == Status::Pass { f } else { f.remediation(remediation(svc.name)) }
        })
        .collect();

    // Inventory of everything reachable, so the user can see the check ran and what is open.
    let mut tcp_groups: BTreeMap<(u16, &str), Vec<String>> = BTreeMap::new();
    for l in exposed.iter().filter(|l| l.proto == Proto::Tcp) {
        tcp_groups.entry((l.port, l.process.as_str())).or_default().push(l.addr.to_string());
    }
    let tcp: Vec<String> =
        tcp_groups.into_iter().map(|((port, process), addrs)| format!("{port} {process} ({})", addrs.join(", "))).collect();
    let udp_exposed = exposed.iter().filter(|l| l.proto == Proto::Udp).count();
    let loopback = listeners.len() - exposed.len();
    let (summary, key) = if out.is_empty() {
        (
            format!("{} sockets reachable from the network, none of them a risky service", exposed.len()),
            "sum.net.ports.listening.summary.none",
        )
    } else {
        (format!("{} sockets reachable from the network", exposed.len()), "sum.net.ports.listening.summary")
    };
    out.push(
        meta.pass(summary)
            .key(key, &[("n", &exposed.len().to_string())])
            .with_severity(Severity::Info)
            .evidence("tcp_exposed", tcp.join("; "))
            .evidence("udp_exposed_count", udp_exposed)
            .evidence("loopback_only_count", loopback),
    );
    out
}

#[cfg(windows)]
pub(crate) mod sys {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID,
        TCP_TABLE_OWNER_PID_LISTENER, UDP_TABLE_OWNER_PID,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    use super::{Listener, Proto, assess};
    use crate::firewall;
    use crate::win::process_name;

    const NO_ERROR: u32 = 0;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    /// Calls a GetExtended*Table function with a growing, 8-byte aligned buffer.
    fn table(fetch: impl Fn(*mut core::ffi::c_void, &mut u32) -> u32) -> Result<Vec<u64>, CheckError> {
        let mut size = 0u32;
        let mut buf: Vec<u64> = Vec::new();
        for _ in 0..5 {
            buf.resize((size as usize).div_ceil(8).max(1), 0);
            size = (buf.len() * 8) as u32;
            match fetch(buf.as_mut_ptr().cast(), &mut size) {
                NO_ERROR => return Ok(buf),
                ERROR_INSUFFICIENT_BUFFER => continue,
                code => return Err(CheckError::Win32(format!("GetExtended*Table failed: {code}"))),
            }
        }
        Err(CheckError::Win32("socket table kept growing".into()))
    }

    /// Rows that follow the leading `dwNumEntries` (padded to the row's alignment).
    unsafe fn rows<T: Copy>(buf: &[u64]) -> Vec<T> {
        unsafe {
            let base = buf.as_ptr().cast::<u8>();
            let count = *(base as *const u32) as usize;
            let first = base.add(std::mem::align_of::<T>().max(4)) as *const T;
            (0..count).map(|i| *first.add(i)).collect()
        }
    }

    fn port(raw: u32) -> u16 {
        u16::from_be(raw as u16)
    }

    pub fn run(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        // Unreadable firewall state counts as open.
        let smb_opening = match (firewall::profile_states(), firewall::inbound_allow_rules()) {
            (Ok(profiles), Ok(rules)) => firewall::smb_opening(&profiles, &rules),
            _ => Some("the firewall state could not be read".into()),
        };
        Ok(assess(meta, ctx.platform.edition, smb_opening.as_deref(), &listeners()?))
    }

    pub fn listeners() -> Result<Vec<Listener>, CheckError> {
        let tcp4 = table(|p, s| unsafe { GetExtendedTcpTable(Some(p), s, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_LISTENER, 0) })?;
        let tcp6 = table(|p, s| unsafe { GetExtendedTcpTable(Some(p), s, false, AF_INET6.0 as u32, TCP_TABLE_OWNER_PID_LISTENER, 0) })?;
        let udp4 = table(|p, s| unsafe { GetExtendedUdpTable(Some(p), s, false, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0) })?;
        let udp6 = table(|p, s| unsafe { GetExtendedUdpTable(Some(p), s, false, AF_INET6.0 as u32, UDP_TABLE_OWNER_PID, 0) })?;

        let mut raw: Vec<(Proto, IpAddr, u16, u32)> = Vec::new();
        for r in unsafe { rows::<MIB_TCPROW_OWNER_PID>(&tcp4) } {
            raw.push((Proto::Tcp, Ipv4Addr::from(u32::from_be(r.dwLocalAddr)).into(), port(r.dwLocalPort), r.dwOwningPid));
        }
        for r in unsafe { rows::<MIB_TCP6ROW_OWNER_PID>(&tcp6) } {
            raw.push((Proto::Tcp, Ipv6Addr::from(r.ucLocalAddr).into(), port(r.dwLocalPort), r.dwOwningPid));
        }
        for r in unsafe { rows::<MIB_UDPROW_OWNER_PID>(&udp4) } {
            raw.push((Proto::Udp, Ipv4Addr::from(u32::from_be(r.dwLocalAddr)).into(), port(r.dwLocalPort), r.dwOwningPid));
        }
        for r in unsafe { rows::<MIB_UDP6ROW_OWNER_PID>(&udp6) } {
            raw.push((Proto::Udp, Ipv6Addr::from(r.ucLocalAddr).into(), port(r.dwLocalPort), r.dwOwningPid));
        }

        let mut names: HashMap<u32, String> = HashMap::new();
        Ok(raw
            .into_iter()
            .map(|(proto, addr, port, pid)| Listener {
                proto,
                addr,
                port,
                pid,
                process: names.entry(pid).or_insert_with(|| process_name(pid)).clone(),
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::test_meta;

    fn l(proto: Proto, addr: IpAddr, port: u16, process: &str) -> Listener {
        Listener { proto, addr, port, pid: 1234, process: process.into() }
    }

    #[test]
    fn scopes() {
        assert_eq!(bind_scope(Ipv4Addr::LOCALHOST.into()), Scope::Loopback);
        assert_eq!(bind_scope(Ipv6Addr::LOCALHOST.into()), Scope::Loopback);
        assert_eq!(bind_scope(Ipv4Addr::UNSPECIFIED.into()), Scope::AllInterfaces);
        assert_eq!(bind_scope(Ipv6Addr::UNSPECIFIED.into()), Scope::AllInterfaces);
        assert_eq!(bind_scope(Ipv4Addr::new(192, 168, 1, 20).into()), Scope::Specific);
    }

    #[test]
    fn port_risk() {
        assert_eq!(risky_service(Proto::Tcp, 23).unwrap().status, Status::Fail);
        assert_eq!(risky_service(Proto::Tcp, 5901).unwrap().name, "VNC");
        assert_eq!(risky_service(Proto::Udp, 3389).unwrap().name, "Remote Desktop (RDP)");
        assert_eq!(risky_service(Proto::Tcp, 445).unwrap().severity, Severity::Low);
        assert_eq!(risky_service(Proto::Tcp, 5985).unwrap().severity, Severity::Medium);
        assert_eq!(risky_service(Proto::Tcp, 6379).unwrap().name, "Redis");
        assert!(risky_service(Proto::Udp, 445).is_none());
        assert!(risky_service(Proto::Tcp, 443).is_none());
        assert!(risky_service(Proto::Tcp, 7680).is_none());
    }

    /// Launch audit S7: a line break inside the literal put 14 spaces in the advice.
    #[test]
    fn exposed_service_advice_has_no_stray_spaces() {
        let m = test_meta(Severity::Medium);
        let f = assess(&m, Edition::Workstation, Some("rule"), &[l(Proto::Tcp, Ipv4Addr::UNSPECIFIED.into(), 6379, "redis-server.exe")]);
        let fix = f.iter().find_map(|f| f.remediation.as_deref()).expect("a remediation");
        assert!(fix.contains("127.0.0.1, and keep the firewall") && !fix.contains("  "), "{fix}");
    }

    #[test]
    fn smb_behind_the_firewall_is_not_a_problem() {
        let m = test_meta(Severity::Medium);
        let any = |port, process| l(Proto::Tcp, Ipv4Addr::UNSPECIFIED.into(), port, process);
        let listeners = [any(445, "System"), any(6379, "redis-server.exe")];
        let f = assess(&m, Edition::Workstation, None, &listeners);
        assert_eq!(f[0].summary_key.as_ref().unwrap().key, "sum.net.ports.listening.blocked");
        assert_eq!((f[0].status, f[0].severity), (Status::Pass, Severity::Info));
        assert_eq!(f[1].status, Status::Warn, "only SMB is known to be blocked");
        let open = assess(&m, Edition::Workstation, Some("rule"), &listeners);
        assert_eq!((open[0].status, open[0].severity), (Status::Warn, Severity::Low));
        assert_eq!(open[0].evidence["reachable_because"], "rule");
        assert!(!open[1].evidence.contains_key("reachable_because"));
        assert!(!open[0].remediation.as_ref().unwrap().contains("127.0.0.1"), "Windows' own SMB cannot be bound elsewhere");
    }

    #[test]
    fn loopback_risky_service_is_fine() {
        let m = test_meta(Severity::Medium);
        let f = assess(&m, Edition::Workstation, Some("rule"), &[l(Proto::Tcp, Ipv4Addr::LOCALHOST.into(), 6379, "redis-server.exe")]);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].status, Status::Pass);
        assert_eq!(f[0].evidence["loopback_only_count"], "1");
    }

    #[test]
    fn exposed_services_grouped_across_ip_versions() {
        let m = test_meta(Severity::Medium);
        let f = assess(
            &m,
            Edition::Workstation,
            Some("rule"),
            &[
                l(Proto::Tcp, Ipv4Addr::UNSPECIFIED.into(), 445, "System"),
                l(Proto::Tcp, Ipv6Addr::UNSPECIFIED.into(), 445, "System"),
                l(Proto::Tcp, Ipv4Addr::UNSPECIFIED.into(), 23, "tlntsvr.exe"),
                l(Proto::Tcp, Ipv4Addr::UNSPECIFIED.into(), 7680, "svchost.exe"),
            ],
        );
        // telnet + smb + inventory
        assert_eq!(f.len(), 3);
        let smb = f.iter().find(|f| f.evidence.get("port").is_some_and(|p| p == "tcp/445")).unwrap();
        assert_eq!(smb.evidence["process"], "System");
        assert_eq!(smb.evidence["addresses"], "0.0.0.0, ::");
        assert!(f.iter().any(|f| f.status == Status::Fail && f.severity == Severity::High));
        assert_eq!(
            f.last().unwrap().evidence["tcp_exposed"],
            "23 tlntsvr.exe (0.0.0.0); 445 System (0.0.0.0, ::); 7680 svchost.exe (0.0.0.0)"
        );
    }

    #[test]
    fn server_management_ports_are_informational() {
        use crate::test_platform;
        let m = test_meta(Severity::Medium);
        let listeners = [
            l(Proto::Tcp, Ipv4Addr::UNSPECIFIED.into(), 3389, "svchost.exe"),
            l(Proto::Tcp, Ipv4Addr::UNSPECIFIED.into(), 5985, "System"),
            l(Proto::Tcp, Ipv4Addr::UNSPECIFIED.into(), 445, "System"),
            l(Proto::Tcp, Ipv4Addr::UNSPECIFIED.into(), 23, "tlntsvr.exe"),
        ];
        let port = |f: &[Finding], p: &str| f.iter().find(|f| f.evidence.get("port").is_some_and(|x| x == p)).unwrap().clone();

        let ws = assess(&m, test_platform(Edition::Workstation).edition, Some("rule"), &listeners);
        assert_eq!((port(&ws, "tcp/3389").status, port(&ws, "tcp/3389").severity), (Status::Warn, Severity::Medium));
        assert_eq!(port(&ws, "tcp/445").status, Status::Warn);

        for edition in [Edition::Server, Edition::DomainController] {
            let f = assess(&m, test_platform(edition).edition, Some("rule"), &listeners);
            for p in ["tcp/3389", "tcp/5985", "tcp/445"] {
                assert_eq!((port(&f, p).status, port(&f, p).severity), (Status::Pass, Severity::Info), "{p}");
            }
            assert_eq!(port(&f, "tcp/23").status, Status::Fail);
        }
    }
}
