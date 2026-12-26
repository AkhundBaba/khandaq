//! `net.ports.listening` and `net.remote.ssh` on Linux: listening sockets from
//! `/proc/net/{tcp,tcp6,udp,udp6}`, mapped to processes through `/proc/*/fd`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use khandaq_core::{CheckMeta, Finding, Severity, Status, Targets};

use super::{LinuxCheck, check, probe};
use crate::WithSeverity;
use crate::ports::{Listener, Proto, RiskyService, Scope, assess_with, bind_scope, risky_service};

pub(crate) fn listening() -> LinuxCheck {
    check(
        "net.ports.listening",
        "Listening network services",
        Targets::LINUX,
        Severity::Medium,
        "Services listening on all or LAN interfaces can be reached by other devices if the firewall lets them through.",
        15,
        probe!(sys::run_listening),
    )
}

pub(crate) fn ssh() -> LinuxCheck {
    check(
        "net.remote.ssh",
        "SSH server exposure",
        Targets::LINUX,
        Severity::Medium,
        "An SSH server reachable from the network is expected on servers but widens the attack surface of a desktop.",
        15,
        probe!(sys::run_ssh),
    )
}

/// One socket row from `/proc/net/*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Socket {
    pub proto: Proto,
    pub addr: IpAddr,
    pub port: u16,
    pub inode: u64,
}

const TCP_LISTEN: &str = "0A";
const UDP_UNCONNECTED: &str = "07";

/// Parses `ADDR:PORT` as printed by the kernel: each 32-bit word of the
/// address in host byte order, the port in plain hex.
pub(crate) fn parse_endpoint(s: &str) -> Option<(IpAddr, u16)> {
    let (addr, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let mut bytes = Vec::with_capacity(16);
    for i in (0..addr.len()).step_by(8) {
        let word = u32::from_str_radix(addr.get(i..i + 8)?, 16).ok()?;
        bytes.extend_from_slice(&word.to_ne_bytes());
    }
    let ip: IpAddr = match bytes.len() {
        4 => Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?).into(),
        16 => {
            let v6 = Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?);
            // Dual-stack sockets bound to an IPv4 address show up as ::ffff:a.b.c.d.
            v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6))
        }
        _ => return None,
    };
    Some((ip, port))
}

/// Listening rows of one `/proc/net/{tcp,tcp6,udp,udp6}` file.
pub(crate) fn parse_proc_net(text: &str, proto: Proto) -> Vec<Socket> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (local, remote, state, inode) = (f.get(1)?, f.get(2)?, f.get(3)?, f.get(9)?);
            let listening = match proto {
                Proto::Tcp => *state == TCP_LISTEN,
                // Unconnected UDP sockets with no peer are the ones receiving from anyone.
                Proto::Udp => *state == UDP_UNCONNECTED && parse_endpoint(remote).is_some_and(|(_, p)| p == 0),
            };
            if !listening {
                return None;
            }
            let (addr, port) = parse_endpoint(local)?;
            Some(Socket { proto, addr, port, inode: inode.parse().ok()? })
        })
        .collect()
}

/// Inode of a `/proc/<pid>/fd/<n>` link target such as `socket:[12345]`.
pub(crate) fn socket_inode(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
}

/// Risk table on Linux: the shared table plus services common on Ubuntu.
/// SSH is left to `net.remote.ssh`.
pub(crate) fn linux_risky_service(proto: Proto, port: u16) -> Option<RiskyService> {
    use Severity::*;
    use Status::*;
    let risky = |name, status, severity| Some(RiskyService { name, status, severity });
    match (proto, port) {
        (Proto::Tcp, 22) => None,
        (Proto::Tcp, 2379 | 2380) => risky("etcd", Warn, High),
        (Proto::Tcp, 6443) => risky("Kubernetes API server", Warn, Medium),
        (Proto::Tcp, 10250) => risky("Kubelet API", Warn, Medium),
        (_, 111) => risky("rpcbind (portmapper)", Warn, Medium),
        (_, 2049) => risky("NFS", Warn, Medium),
        (Proto::Tcp, 445) => risky("Samba (SMB)", Warn, Medium),
        (Proto::Tcp, 139) => risky("Samba (NetBIOS session)", Warn, Medium),
        (Proto::Udp, 137 | 138) => risky("Samba (NetBIOS name/datagram)", Warn, Low),
        (Proto::Tcp, 33060) => risky("MySQL X Protocol", Warn, Medium),
        (Proto::Tcp, 631) => risky("CUPS printing", Warn, Low),
        // cups-browsed on udp/631 was the entry point of CVE-2024-47176.
        (Proto::Udp, 631) => risky("cups-browsed", Warn, Medium),
        _ => risky_service(proto, port),
    }
}

fn linux_remediation(name: &str) -> String {
    format!(
        "If you do not need {name} reachable from other devices, stop the service or bind it to 127.0.0.1, \
         and make sure the host firewall (ufw) blocks the port."
    )
}

pub(crate) fn assess_listening(meta: &CheckMeta, listeners: &[Listener]) -> Vec<Finding> {
    assess_with(meta, listeners, linux_risky_service, &|_, _| false, &|_, _| false, linux_remediation)
}

fn is_ssh(l: &Listener) -> bool {
    l.proto == Proto::Tcp && (l.port == 22 || l.process == "sshd")
}

pub(crate) fn assess_ssh(meta: &CheckMeta, listeners: &[Listener], server: bool) -> Vec<Finding> {
    let ssh: Vec<&Listener> = listeners.iter().filter(|l| is_ssh(l)).collect();
    if ssh.is_empty() {
        return vec![meta.pass("No SSH server is listening").key("sum.net.remote.ssh.none", &[])];
    }
    let mut addrs: Vec<String> = ssh.iter().map(|l| format!("{}:{}", l.addr, l.port)).collect();
    addrs.dedup();
    let mut processes: Vec<&str> = ssh.iter().map(|l| l.process.as_str()).collect();
    processes.dedup();
    let exposed: Vec<&&Listener> = ssh.iter().filter(|l| bind_scope(l.addr) != Scope::Loopback).collect();
    let f = if exposed.is_empty() {
        meta.pass("SSH server listens on loopback only").key("sum.net.remote.ssh.loopback", &[])
    } else {
        let all = exposed.iter().any(|l| bind_scope(l.addr) == Scope::AllInterfaces);
        let summary = format!("SSH server is listening on {}", if all { "all interfaces" } else { "a network interface" });
        if server {
            let key = if all { "sum.net.remote.ssh.all.expected" } else { "sum.net.remote.ssh.iface.expected" };
            meta.warn(format!("{summary} (expected on a server)"))
                .key(key, &[])
                .with_severity(Severity::Info)
                .remediation("Keep SSH key-only (PasswordAuthentication no, PermitRootLogin prohibit-password) and limit source addresses with the firewall.")
        } else {
            let key = if all { "sum.net.remote.ssh.all" } else { "sum.net.remote.ssh.iface" };
            meta.warn(summary).key(key, &[]).remediation(
                "If you do not log in to this machine remotely, turn it off: sudo systemctl disable --now ssh ssh.socket. \
                 Otherwise use key-only authentication and allow it only from trusted networks.",
            )
        }
    };
    vec![f.evidence("addresses", addrs.join(", ")).evidence("process", processes.join(", "))]
}

#[cfg(target_os = "linux")]
pub(crate) mod sys {
    use std::collections::HashMap;

    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::{Socket, assess_listening, assess_ssh, parse_proc_net, socket_inode};
    use crate::ports::{Listener, Proto};

    /// Maps socket inodes to (pid, command name). Without root only our own
    /// processes' fd tables are readable.
    fn socket_owners() -> HashMap<u64, (u32, String)> {
        let mut owners = HashMap::new();
        let Ok(procs) = std::fs::read_dir("/proc") else { return owners };
        for entry in procs.flatten() {
            let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
            let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else { continue };
            let comm = std::fs::read_to_string(entry.path().join("comm")).map(|c| c.trim().to_string()).unwrap_or_default();
            for fd in fds.flatten() {
                if let Some(inode) = std::fs::read_link(fd.path()).ok().and_then(|t| t.to_str().and_then(socket_inode)) {
                    owners.entry(inode).or_insert_with(|| (pid, comm.clone()));
                }
            }
        }
        owners
    }

    /// Listeners plus how many of them have no known owner.
    pub(crate) fn listeners() -> Result<(Vec<Listener>, usize), CheckError> {
        let mut sockets: Vec<Socket> = Vec::new();
        for (file, proto) in [("tcp", Proto::Tcp), ("tcp6", Proto::Tcp), ("udp", Proto::Udp), ("udp6", Proto::Udp)] {
            match std::fs::read_to_string(format!("/proc/net/{file}")) {
                Ok(text) => sockets.extend(parse_proc_net(&text, proto)),
                // IPv6 disabled at boot removes tcp6/udp6.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(CheckError::Io(e)),
            }
        }
        let owners = socket_owners();
        let mut unknown = 0;
        let listeners = sockets
            .into_iter()
            .map(|s| {
                let (pid, process) = owners.get(&s.inode).cloned().unwrap_or_else(|| {
                    unknown += 1;
                    (0, "unknown".into())
                });
                Listener { proto: s.proto, addr: s.addr, port: s.port, pid, process }
            })
            .collect();
        Ok((listeners, unknown))
    }

    pub fn run_listening(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let (listeners, unknown) = listeners()?;
        let mut out = assess_listening(meta, &listeners);
        if let Some(summary) = out.pop() {
            out.push(summary.evidence("owner_unknown_count", unknown));
        }
        Ok(out)
    }

    pub fn run_ssh(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let (listeners, _) = listeners()?;
        Ok(assess_ssh(meta, &listeners, ctx.platform.edition.is_server()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_meta;

    // Little-endian kernel output (x86_64).
    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 3500007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   101        0 21412 1 0000000000000000 100 0 0 10 5
   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 23001 1 0000000000000000 100 0 0 10 0
   2: 0100007F:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000   120        0 30311 1 0000000000000000 100 0 0 10 0
   3: 0F02000A:0016 0202000A:C8E4 01 00000000:00000000 02:0009B5D2 00000000     0        0 41234 4 0000000000000000 20 4 30 10 -1
";

    const TCP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 23003 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 25000 1 0000000000000000 100 0 0 10 0
   2: 0000000000000000FFFF00000100A8C0:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 26000 1 0000000000000000 100 0 0 10 0
";

    const UDP: &str = "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  1003: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 21411 2 0000000000000000 0
  1150: 00000000:0277 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 27000 2 0000000000000000 0
  2000: 0F02000A:D431 08080808:0035 01 00000000:00000000 00:00000000 00000000  1000        0 28000 2 0000000000000000 0
";

    #[test]
    #[cfg(target_endian = "little")]
    fn endpoints() {
        assert_eq!(parse_endpoint("0100007F:0016"), Some((Ipv4Addr::LOCALHOST.into(), 22)));
        assert_eq!(parse_endpoint("00000000000000000000000001000000:0277"), Some((Ipv6Addr::LOCALHOST.into(), 631)));
        assert_eq!(parse_endpoint("0000000000000000FFFF00000100A8C0:1F90"), Some((Ipv4Addr::new(192, 168, 0, 1).into(), 8080)));
        assert_eq!(parse_endpoint("garbage"), None);
        assert_eq!(parse_endpoint("0100007:0016"), None);
    }

    #[test]
    #[cfg(target_endian = "little")]
    fn proc_net() {
        let tcp = parse_proc_net(TCP, Proto::Tcp);
        assert_eq!(tcp.len(), 3, "the established row is dropped");
        assert_eq!(tcp[0], Socket { proto: Proto::Tcp, addr: Ipv4Addr::new(127, 0, 0, 53).into(), port: 53, inode: 21412 });
        assert_eq!(tcp[1].addr, IpAddr::from(Ipv4Addr::UNSPECIFIED));
        assert_eq!(tcp[1].port, 22);
        assert_eq!(parse_proc_net(TCP6, Proto::Tcp).len(), 3);
        let udp = parse_proc_net(UDP, Proto::Udp);
        assert_eq!(udp.iter().map(|s| s.port).collect::<Vec<_>>(), vec![53, 631], "the connected socket is dropped");
    }

    #[test]
    fn inodes() {
        assert_eq!(socket_inode("socket:[23001]"), Some(23001));
        assert_eq!(socket_inode("pipe:[23001]"), None);
        assert_eq!(socket_inode("/dev/null"), None);
    }

    #[test]
    fn linux_table() {
        assert!(linux_risky_service(Proto::Tcp, 22).is_none());
        assert_eq!(linux_risky_service(Proto::Udp, 111).unwrap().name, "rpcbind (portmapper)");
        assert_eq!(linux_risky_service(Proto::Tcp, 2049).unwrap().name, "NFS");
        assert_eq!(linux_risky_service(Proto::Tcp, 445).unwrap().severity, Severity::Medium);
        assert_eq!(linux_risky_service(Proto::Tcp, 2379).unwrap().severity, Severity::High);
        assert_eq!(linux_risky_service(Proto::Tcp, 6443).unwrap().name, "Kubernetes API server");
        // Falls through to the shared table.
        assert_eq!(linux_risky_service(Proto::Tcp, 2375).unwrap().status, Status::Fail);
        assert_eq!(linux_risky_service(Proto::Tcp, 6379).unwrap().name, "Redis");
        assert_eq!(linux_risky_service(Proto::Tcp, 5432).unwrap().name, "PostgreSQL");
        assert!(linux_risky_service(Proto::Tcp, 443).is_none());
    }

    fn l(addr: IpAddr, port: u16, process: &str) -> Listener {
        Listener { proto: Proto::Tcp, addr, port, pid: 1, process: process.into() }
    }

    #[test]
    fn listening_findings() {
        let m = test_meta(Severity::Medium);
        let f = assess_listening(
            &m,
            &[
                l(Ipv4Addr::UNSPECIFIED.into(), 22, "sshd"),
                l(Ipv4Addr::UNSPECIFIED.into(), 6379, "redis-server"),
                l(Ipv4Addr::LOCALHOST.into(), 5432, "postgres"),
            ],
        );
        // redis + inventory; ssh belongs to net.remote.ssh, postgres is loopback-only.
        assert_eq!(f.len(), 2);
        assert!(f[0].remediation.as_deref().unwrap().contains("ufw"));
        assert_eq!(f[1].evidence["loopback_only_count"], "1");
    }

    #[test]
    fn ssh_findings() {
        let m = test_meta(Severity::Medium);
        let exposed = [l(Ipv4Addr::UNSPECIFIED.into(), 22, "sshd"), l(Ipv6Addr::UNSPECIFIED.into(), 22, "sshd")];

        let desktop = &assess_ssh(&m, &exposed, false)[0];
        assert_eq!((desktop.status, desktop.severity), (Status::Warn, Severity::Medium));
        assert_eq!(desktop.evidence["addresses"], "0.0.0.0:22, :::22");

        let server = &assess_ssh(&m, &exposed, true)[0];
        assert_eq!((server.status, server.severity), (Status::Warn, Severity::Info));

        // Socket-activated ssh (Ubuntu 22.10+) is owned by systemd but still on port 22.
        let socket_activated = &assess_ssh(&m, &[l(Ipv4Addr::UNSPECIFIED.into(), 22, "systemd")], false)[0];
        assert_eq!(socket_activated.status, Status::Warn);

        let other_port = &assess_ssh(&m, &[l(Ipv4Addr::UNSPECIFIED.into(), 2222, "sshd")], false)[0];
        assert_eq!(other_port.status, Status::Warn);

        assert_eq!(assess_ssh(&m, &[l(Ipv4Addr::LOCALHOST.into(), 22, "sshd")], false)[0].status, Status::Pass);
        assert_eq!(assess_ssh(&m, &[], false)[0].status, Status::Pass);
    }
}
