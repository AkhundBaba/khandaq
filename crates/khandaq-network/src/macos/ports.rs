//! `net.ports.listening` on macOS: listening sockets from `netstat -anv`,
//! which lists every process's sockets (with `process:pid`) without root.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use khandaq_core::{CheckMeta, Finding, Severity, Status};

use super::{MacCheck, check, probe};
use crate::ports::{Listener, Proto, RiskyService, assess_with, risky_service};

pub(crate) fn listening() -> MacCheck {
    check(
        "net.ports.listening",
        "Listening network ports",
        Severity::Medium,
        "Programs accepting connections from the network are the first thing an attacker on the same network tries.",
        15,
        probe!(live::run),
    )
}

/// Risk table on macOS: the shared table plus Apple's own remote services.
/// SSH is left to `net.remote.ssh`.
pub(crate) fn mac_risky_service(proto: Proto, port: u16) -> Option<RiskyService> {
    let risky = |name, status, severity| Some(RiskyService { name, status, severity });
    match (proto, port) {
        (Proto::Tcp, 22) => None,
        (Proto::Tcp, 548) => risky("AFP file sharing", Status::Warn, Severity::Medium),
        (Proto::Tcp | Proto::Udp, 3283) => risky("Apple Remote Desktop", Status::Warn, Severity::Medium),
        _ => risky_service(proto, port),
    }
}

fn mac_remediation(name: &str) -> String {
    format!(
        "If you do not need {name} reachable from other devices, quit or reconfigure the program (or turn the service off \
         in System Settings > General > Sharing), and turn on the firewall."
    )
}

pub(crate) fn assess(meta: &CheckMeta, listeners: &[Listener]) -> Vec<Finding> {
    assess_with(meta, listeners, mac_risky_service, &|_, _| false, mac_remediation)
}

/// `127.0.0.1.5000` -> 127.0.0.1:5000, `*.5000` -> unspecified, `fe80::1%lo0.53` -> fe80::1:53.
pub(crate) fn parse_endpoint(text: &str, v6: bool) -> Option<(IpAddr, u16)> {
    let (host, port) = text.rsplit_once('.')?;
    let port = port.parse().ok()?;
    let addr = if host == "*" {
        if v6 { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) }
    } else {
        host.split('%').next()?.parse().ok()?
    };
    Some((addr, port))
}

/// Columns after `process:pid`: state, options, gencnt, flags, flags1, usecnt, rtncnt, fltrs.
const TRAILING: usize = 8;

/// Parses `netstat -anv -p tcp` / `-p udp`. TCP sockets count when in
/// `LISTEN`; UDP sockets when they have no peer (`*.*`). Process names may
/// contain spaces ("Google Chrome He") and the header does not line up with
/// the rows, so `process:pid` is everything between the fixed leading
/// columns (10 for TCP, which has a state column, 9 for UDP) and the last 8.
pub(crate) fn parse_netstat(text: &str) -> Vec<Listener> {
    let mut out = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(kind) = fields.first() else { continue };
        let proto = if kind.starts_with("tcp") {
            Proto::Tcp
        } else if kind.starts_with("udp") {
            Proto::Udp
        } else {
            continue;
        };
        let leading = if proto == Proto::Tcp { 10 } else { 9 };
        if fields.len() < leading + 1 + TRAILING {
            continue;
        }
        let listening = match proto {
            Proto::Tcp => fields[5] == "LISTEN",
            Proto::Udp => fields[4] == "*.*",
        };
        let Some((addr, port)) = listening.then(|| parse_endpoint(fields[3], kind.contains('6'))).flatten() else { continue };
        let owner = fields[leading..fields.len() - TRAILING].join(" ");
        let (process, pid) = owner.rsplit_once(':').map_or((owner.as_str(), 0), |(name, pid)| (name, pid.parse().unwrap_or(0)));
        out.push(Listener { proto, addr, port, pid, process: process.to_string() });
    }
    out
}

#[cfg(target_os = "macos")]
pub(crate) mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::{Listener, assess, parse_netstat};
    use crate::macos::run_tool;

    /// Listening sockets from `netstat`, or the finding that says why not.
    #[allow(clippy::result_large_err)] // A finding is what callers return anyway.
    pub(crate) fn listeners(meta: &CheckMeta) -> Result<Vec<Listener>, Finding> {
        let mut listeners = Vec::new();
        for proto in ["tcp", "udp"] {
            listeners.extend(parse_netstat(&run_tool(meta, "netstat", &["-anv", "-p", proto])?));
        }
        Ok(listeners)
    }

    pub(crate) fn run(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(match listeners(meta) {
            Ok(l) => assess(meta, &l),
            Err(finding) => vec![finding],
        })
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::{Check, Status};

    use super::*;

    // Trimmed from a Mac (macOS 26): AirPlay Receiver on 5000, Redis on loopback, a connected socket.
    const TCP: &str = "Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address                                 Foreign Address                               (state)          rxbytes      txbytes  rhiwat  shiwat          process:pid    state  options           gencnt    flags   flags1 usecnt rtncnt fltrs
tcp4       0      0  127.0.0.1.51280        127.0.0.1.51303        ESTABLISHED         8736         3852  404736  146988 mongod-arm64-dar:45679  00002 0000000c 0000000000ad1781 00000081 01000800      2      0 000000
tcp6       0      0  *.5000                 *.*                    LISTEN                 0            0  131072  131072    ControlCenter:613    00000 00000006 0000000000000d0f 00000000 00000800      1      0 000002
tcp4       0      0  127.0.0.1.6379         *.*                    LISTEN                 0            0  131072  131072     redis-server:702    00000 00000006 0000000000000a2a 00000000 00000800      1      0 000000
tcp4       0      0  *.27017                *.*                    LISTEN                 0            0  131072  131072           mongod:20796  00000 00000006 0000000000000b1c 00000000 00000800      1      0 000000
";

    const UDP: &str = "Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address                                 Foreign Address                               (state)          rxbytes      txbytes  rhiwat  shiwat          process:pid    state  options           gencnt    flags   flags1 usecnt rtncnt fltrs
udp46      0      0  *.58597                *.*                                           0            0  786896    9216         sharingd:682    00100 00000204 0000000000acc7ba 00000000 00080800      1      0 000000
udp4       0      0  192.168.1.20.53000     17.253.1.1.123                                0            0  786896    9216    Claude Helper:9001 00100 00000204 0000000000acc7bb 00000000 00080800      1      0 000000
udp4       0      0  *.5353                 *.*                                           0            0  786896    9216 Google Chrome He:56802 00100 00000204 0000000000acc7bc 00000000 00080800      1      0 000000
";

    #[test]
    fn netstat_parsing() {
        let tcp = parse_netstat(TCP);
        assert_eq!(tcp.len(), 3, "the established socket is skipped");
        assert_eq!((tcp[0].process.as_str(), tcp[0].pid, tcp[0].port), ("ControlCenter", 613, 5000));
        assert!(tcp[0].addr.is_unspecified() && tcp[0].addr.is_ipv6());
        assert!(tcp[1].addr.is_loopback());

        let udp = parse_netstat(UDP);
        assert_eq!(udp.len(), 2, "the connected socket is skipped");
        assert_eq!(udp[0].process, "sharingd");
        assert_eq!((udp[1].process.as_str(), udp[1].pid), ("Google Chrome He", 56802));
        assert_eq!(parse_endpoint("fe80::1%lo0.53", true), Some(("fe80::1".parse().unwrap(), 53)));
    }

    #[test]
    fn mongodb_on_all_interfaces_is_flagged() {
        let check = listening();
        let f = assess(check.meta(), &parse_netstat(TCP));
        let mongo = f.iter().find(|f| f.evidence.get("service").map(String::as_str) == Some("MongoDB")).unwrap();
        assert_eq!(mongo.status, Status::Warn);
        assert!(f.iter().all(|f| f.evidence.get("service").map(String::as_str) != Some("Redis")), "loopback Redis is fine");
    }
}
