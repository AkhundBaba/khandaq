//! `net.dns.servers`: DNS resolvers per adapter and DNS-over-HTTPS state.
//! A resolver outside the local network and the well-known public services
//! is only reported as Info; it is often a VPN or ISP resolver.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use khandaq_core::finding::{Watch, Watched, watch_all};
use khandaq_core::{CheckMeta, Domain, Finding, Severity};

use crate::{NetCheck, WithSeverity, probe};

pub(crate) fn servers() -> NetCheck {
    NetCheck::new(
        CheckMeta {
            id: "net.dns.servers",
            title: "DNS resolvers",
            domain: Domain::Network,
            targets: khandaq_core::Targets::WINDOWS,
            severity: Severity::Info,
            description: "Malware and rogue networks change DNS servers to redirect traffic; unexpected resolvers are worth a look.",
            requires_admin: false,
            interval: Duration::from_secs(15 * 60),
        },
        probe!(sys::run),
    )
}

pub(crate) fn dhcp() -> NetCheck {
    NetCheck::new(
        CheckMeta {
            id: "net.dns.dhcp",
            title: "DNS handed out by your network",
            domain: Domain::Network,
            targets: khandaq_core::Targets::WINDOWS_WORKSTATION,
            severity: Severity::Info,
            description: "A hijacked router hands its devices the attacker's DNS server. Compares the DNS servers this network gave out with the local network and well-known services. An unrecognised server is usually your internet provider's, and what a router does with queries it forwards cannot be seen from here.",
            requires_admin: false,
            interval: Duration::from_secs(60 * 60),
        },
        probe!(sys::run_dhcp),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Resolver {
    Loopback,
    /// RFC 1918, CGNAT/Tailscale, ULA or link-local: the router, a VPN or corporate DNS.
    Local,
    KnownPublic(&'static str),
    OtherPublic,
    /// `fec0:0:0:ffff::1-3`, Windows' placeholder IPv6 resolvers when none are configured.
    Placeholder,
}

const KNOWN_V4: &[(&str, [u8; 4], u8)] = &[
    ("Google Public DNS", [8, 8, 8, 8], 32),
    ("Google Public DNS", [8, 8, 4, 4], 32),
    ("Cloudflare", [1, 1, 1, 0], 29),
    ("Cloudflare", [1, 0, 0, 0], 29),
    ("Quad9", [9, 9, 9, 0], 24),
    ("Quad9", [149, 112, 112, 0], 24),
    ("OpenDNS", [208, 67, 216, 0], 21),
    ("AdGuard DNS", [94, 140, 14, 0], 23),
    ("NextDNS", [45, 90, 28, 0], 22),
    ("Control D", [76, 76, 2, 0], 24),
    ("CleanBrowsing", [185, 228, 168, 0], 23),
];

const KNOWN_V6: &[(&str, u16, u16)] = &[
    ("Google Public DNS", 0x2001, 0x4860),
    ("Cloudflare", 0x2606, 0x4700),
    ("Quad9", 0x2620, 0x00fe),
    ("OpenDNS", 0x2620, 0x0119),
    ("AdGuard DNS", 0x2a10, 0x50c0),
    ("NextDNS", 0x2a07, 0xa8c0),
];

fn v4_in(addr: Ipv4Addr, net: [u8; 4], bits: u8) -> bool {
    let mask = u32::MAX.checked_shl(32 - bits as u32).unwrap_or(0);
    u32::from(addr) & mask == u32::from(Ipv4Addr::from(net)) & mask
}

pub(crate) fn classify(ip: IpAddr) -> Resolver {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                Resolver::Loopback
            } else if v4.is_private() || v4.is_link_local() || v4_in(v4, [100, 64, 0, 0], 10) {
                Resolver::Local
            } else if let Some((name, ..)) = KNOWN_V4.iter().find(|(_, net, bits)| v4_in(v4, *net, *bits)) {
                Resolver::KnownPublic(name)
            } else {
                Resolver::OtherPublic
            }
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            if let Some(v4) = v6.to_ipv4_mapped() {
                classify(v4.into())
            } else if v6.is_loopback() {
                Resolver::Loopback
            } else if s[0] == 0xfec0 && s[3] == 0xffff {
                Resolver::Placeholder
            } else if (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80 {
                Resolver::Local
            } else if let Some((name, ..)) = KNOWN_V6.iter().find(|(_, a, b)| s[0] == *a && s[1] == *b) {
                Resolver::KnownPublic(name)
            } else {
                Resolver::OtherPublic
            }
        }
    }
}

/// DNS configuration of one connected adapter.
#[derive(Debug, Clone)]
pub(crate) struct Adapter {
    pub name: String,
    pub servers: Vec<IpAddr>,
    /// Server addresses that have a DoH template configured on this adapter.
    pub doh: Vec<String>,
    /// The servers were typed in (or set by a program), not handed out by the network.
    pub manual: bool,
}

/// The adapter for the drift baseline. Adapters come and go, and another
/// network hands out other servers; servers set by hand are a person's or a program's doing.
pub(crate) fn watched(name: &str, servers: &[IpAddr], manual: bool) -> Watched {
    let mut list: Vec<String> = servers.iter().map(IpAddr::to_string).collect();
    list.sort();
    Watched::new(name, name).state("servers", list.join(", ")).as_a(Watch::Setting).routine(!manual)
}

pub(crate) fn assess(meta: &CheckMeta, adapters: &[Adapter], doh_policy: Option<u32>) -> Vec<Finding> {
    let policy = match doh_policy {
        None => "not set",
        Some(0) => "default",
        Some(1) => "prohibited",
        Some(2) => "allowed",
        Some(3) => "required",
        Some(_) => "unknown",
    };
    let mut out: Vec<Finding> = adapters
        .iter()
        .filter(|a| a.servers.iter().any(|s| classify(*s) != Resolver::Placeholder))
        .map(|a| {
            let servers: Vec<IpAddr> = a.servers.iter().copied().filter(|s| classify(*s) != Resolver::Placeholder).collect();
            let described: Vec<String> = servers
                .iter()
                .map(|s| match classify(*s) {
                    Resolver::KnownPublic(name) => format!("{s} ({name})"),
                    Resolver::OtherPublic => format!("{s} (public, unrecognised)"),
                    _ => s.to_string(),
                })
                .collect();
            let unknown: Vec<String> = servers.iter().filter(|s| classify(**s) == Resolver::OtherPublic).map(|s| s.to_string()).collect();
            let f = if unknown.is_empty() {
                meta.pass(format!("'{}' uses expected DNS resolvers", a.name)).key("sum.net.dns.servers.ok", &[("adapter", &a.name)])
            } else {
                meta.warn(format!(
                    "'{}' uses public DNS {} {} that {} not on the known list",
                    a.name,
                    khandaq_core::plural(unknown.len(), "resolver", "resolvers"),
                    unknown.join(", "),
                    khandaq_core::plural(unknown.len(), "is", "are")
                ))
                .key("sum.net.dns.servers.unknown", &[("adapter", &a.name), ("list", &unknown.join(", "))])
                .remediation("Confirm this resolver belongs to your ISP, VPN or employer; otherwise reset the adapter's DNS to automatic.")
            };
            f.with_severity(Severity::Info)
                .evidence("adapter", &a.name)
                .evidence("servers", described.join(", "))
                .watch(watched(&a.name, &servers, a.manual))
                .evidence("doh", if a.doh.is_empty() { "off".to_string() } else { format!("on for {}", a.doh.join(", ")) })
                .evidence("doh_policy", policy)
        })
        .collect();
    watch_all(&mut out, [Watched::new("DoHPolicy", "DNS over HTTPS policy").state("value", policy).as_a(Watch::Setting)]);
    if out.is_empty() {
        out.push(meta.not_applicable("No connected adapter has DNS servers configured").key("sum.net.dns.servers.none", &[]));
    }
    out
}

/// What the local network told one adapter to use.
#[derive(Debug, Clone)]
pub(crate) struct DhcpDns {
    pub name: String,
    pub servers: Vec<IpAddr>,
    /// DNS was typed in by hand, so what DHCP offers is not used.
    pub manual: bool,
}

/// `value` as `DhcpNameServer` holds it: separated by spaces or commas.
pub(crate) fn parse_servers(value: &str) -> Vec<IpAddr> {
    value.split([' ', ',']).filter_map(|s| s.trim().parse().ok()).collect()
}

pub(crate) fn assess_dhcp(meta: &CheckMeta, adapters: &[DhcpDns]) -> Vec<Finding> {
    const LIMIT: &str = "what a router does with the queries it forwards cannot be seen from this computer";
    let used = || adapters.iter().filter(|a| !a.manual && !a.servers.is_empty());
    if used().next().is_none() {
        return vec![meta.not_applicable("No connected adapter gets its DNS servers from the network").key("sum.net.dns.dhcp.none", &[])];
    }
    used()
        .map(|a| {
            let unknown: Vec<String> = a.servers.iter().filter(|s| classify(**s) == Resolver::OtherPublic).map(IpAddr::to_string).collect();
            let list = unknown.join(", ");
            let f = if unknown.is_empty() {
                meta.pass(format!("The network gave '{}' DNS servers on the local network or from a well-known service", a.name)).key("sum.net.dns.dhcp.ok", &[("adapter", &a.name)])
            } else {
                meta.warn(format!("The network gave '{}' a DNS server this check does not recognise ({list}). It is usually your internet provider's", a.name))
                    .key("sum.net.dns.dhcp.unrecognised", &[("adapter", &a.name), ("list", &list)])
                    .remediation("Compare it with the DNS server your internet provider publishes. If it is not theirs, sign in to your router, check its DNS settings, change its password and update its firmware.")
            };
            f.with_severity(Severity::Info)
                .evidence("adapter", &a.name)
                .evidence("dhcp_dns", a.servers.iter().map(IpAddr::to_string).collect::<Vec<_>>().join(", "))
                .evidence("limit", LIMIT)
        })
        .collect()
}

#[cfg(windows)]
mod sys {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use khandaq_core::{CheckError, CheckMeta, Finding};
    use windows::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6};
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};

    use super::{Adapter, DhcpDns, assess, assess_dhcp, parse_servers};
    use crate::win::pwstr;

    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

    unsafe fn sockaddr_ip(sa: *const SOCKADDR) -> Option<IpAddr> {
        unsafe {
            if sa.is_null() {
                return None;
            }
            match (*sa).sa_family {
                AF_INET => {
                    let sin = &*(sa as *const SOCKADDR_IN);
                    Some(Ipv4Addr::from(sin.sin_addr.S_un.S_addr.to_ne_bytes()).into())
                }
                AF_INET6 => {
                    let sin6 = &*(sa as *const SOCKADDR_IN6);
                    Some(Ipv6Addr::from(sin6.sin6_addr.u.Byte).into())
                }
                _ => None,
            }
        }
    }

    /// Server IPs with a DoH template under the adapter's Dnscache settings.
    fn doh_servers(adapter_guid: &str) -> Vec<String> {
        let base = format!(r"SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\{adapter_guid}\DohInterfaceSettings");
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        ["Doh", "Doh6"]
            .iter()
            .filter_map(|sub| hklm.open_subkey_with_flags(format!(r"{base}\{sub}"), KEY_READ).ok())
            .flat_map(|key| {
                key.enum_keys()
                    .filter_map(Result::ok)
                    .filter(|ip| {
                        key.open_subkey(ip).ok().and_then(|k| k.get_value::<u64, _>("DohFlags").ok()).is_some_and(|flags| flags != 0)
                    })
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// Connected adapters: (GUID, friendly name, DNS servers in use).
    fn connected() -> Result<Vec<(String, String, Vec<IpAddr>)>, CheckError> {
        let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
        let mut size = 16 * 1024u32;
        let mut buf: Vec<u64>;
        let mut attempts = 0;
        loop {
            buf = vec![0u64; (size as usize).div_ceil(8)];
            let code = unsafe { GetAdaptersAddresses(AF_UNSPEC.0 as u32, flags, None, Some(buf.as_mut_ptr().cast()), &mut size) };
            match code {
                0 => break,
                ERROR_BUFFER_OVERFLOW if attempts < 3 => attempts += 1,
                code => return Err(CheckError::Win32(format!("GetAdaptersAddresses failed: {code}"))),
            }
        }

        let mut adapters = Vec::new();
        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            let a = unsafe { &*cur };
            cur = a.Next;
            if a.OperStatus != IfOperStatusUp || a.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
                continue;
            }
            let mut servers = Vec::new();
            let mut dns = a.FirstDnsServerAddress;
            while !dns.is_null() {
                let d = unsafe { &*dns };
                if let Some(ip) = unsafe { sockaddr_ip(d.Address.lpSockaddr) } {
                    servers.push(ip);
                }
                dns = d.Next;
            }
            let guid = unsafe { a.AdapterName.to_string() }.unwrap_or_default();
            adapters.push((guid, pwstr(a.FriendlyName), servers));
        }
        Ok(adapters)
    }

    pub fn run_dhcp(meta: &CheckMeta) -> Result<Vec<Finding>, CheckError> {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let adapters: Vec<DhcpDns> = connected()?
            .into_iter()
            .filter_map(|(guid, name, _)| {
                let key = hklm
                    .open_subkey_with_flags(format!(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid}"), KEY_READ)
                    .ok()?;
                let text = |value: &str| key.get_value::<String, _>(value).unwrap_or_default();
                Some(DhcpDns { name, servers: parse_servers(&text("DhcpNameServer")), manual: !text("NameServer").trim().is_empty() })
            })
            .collect();
        Ok(assess_dhcp(meta, &adapters))
    }

    pub fn run(meta: &CheckMeta) -> Result<Vec<Finding>, CheckError> {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let typed_in = |guid: &str| {
            ["Tcpip", "Tcpip6"].iter().any(|ip| {
                hklm.open_subkey_with_flags(format!(r"SYSTEM\CurrentControlSet\Services\{ip}\Parameters\Interfaces\{guid}"), KEY_READ)
                    .and_then(|k| k.get_value::<String, _>("NameServer"))
                    .is_ok_and(|s| !s.trim().is_empty())
            })
        };
        let adapters: Vec<Adapter> = connected()?
            .into_iter()
            .map(|(guid, name, servers)| Adapter { name, servers, doh: doh_servers(&guid), manual: typed_in(&guid) })
            .collect();
        let doh_policy = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", KEY_READ)
            .ok()
            .and_then(|k| k.get_value::<u32, _>("DoHPolicy").ok());
        Ok(assess(meta, &adapters, doh_policy))
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;
    use crate::test_meta;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn resolver_classes() {
        assert_eq!(classify(ip("192.168.1.1")), Resolver::Local);
        assert_eq!(classify(ip("10.0.0.53")), Resolver::Local);
        assert_eq!(classify(ip("100.100.100.100")), Resolver::Local);
        assert_eq!(classify(ip("fe80::1")), Resolver::Local);
        assert_eq!(classify(ip("fd00::1")), Resolver::Local);
        assert_eq!(classify(ip("127.0.0.1")), Resolver::Loopback);
        assert_eq!(classify(ip("1.1.1.1")), Resolver::KnownPublic("Cloudflare"));
        assert_eq!(classify(ip("1.0.0.3")), Resolver::KnownPublic("Cloudflare"));
        assert_eq!(classify(ip("8.8.4.4")), Resolver::KnownPublic("Google Public DNS"));
        assert_eq!(classify(ip("208.67.222.222")), Resolver::KnownPublic("OpenDNS"));
        assert_eq!(classify(ip("2620:fe::fe")), Resolver::KnownPublic("Quad9"));
        assert_eq!(classify(ip("fec0:0:0:ffff::1")), Resolver::Placeholder);
        assert_eq!(classify(ip("::ffff:8.8.8.8")), Resolver::KnownPublic("Google Public DNS"));
        assert_eq!(classify(ip("8.8.8.9")), Resolver::OtherPublic);
        assert_eq!(classify(ip("203.0.113.7")), Resolver::OtherPublic);
    }

    #[test]
    fn dhcp_dns_stays_conservative() {
        let m = test_meta(Severity::Info);
        let a = |name: &str, list: &str, manual| DhcpDns { name: name.into(), servers: parse_servers(list), manual };
        assert_eq!(parse_servers("192.168.1.1 8.8.8.8,1.1.1.1 x").len(), 3);
        assert_eq!(assess_dhcp(&m, &[])[0].status, Status::NotApplicable);
        assert_eq!(
            assess_dhcp(&m, &[a("Static", "203.0.113.7", true), a("Empty", "", false)])[0].status,
            Status::NotApplicable,
            "typed in by hand: DHCP is not used"
        );
        let f = assess_dhcp(&m, &[a("Wi-Fi", "192.168.1.1 1.1.1.1", false)]);
        assert_eq!(f[0].status, Status::Pass);
        assert!(f[0].evidence["limit"].contains("cannot be seen"));
        let f = assess_dhcp(&m, &[a("Wi-Fi", "203.0.113.7", false)]);
        assert_eq!((f[0].status, f[0].severity), (Status::Warn, Severity::Info), "usually the provider's: costs no points");
        assert!(f[0].summary.contains("usually your internet provider"), "{}", f[0].summary);
        assert!(!f[0].summary.to_lowercase().contains("hijack"), "never an accusation");
    }

    #[test]
    fn findings() {
        let m = test_meta(Severity::Info);
        let adapters = vec![
            Adapter { name: "Wi-Fi".into(), servers: vec![ip("192.168.1.1"), ip("1.1.1.1")], doh: vec!["1.1.1.1".into()], manual: false },
            Adapter { name: "VPN".into(), servers: vec![ip("203.0.113.7")], doh: vec![], manual: true },
            Adapter { name: "Ethernet 2".into(), servers: vec![ip("fec0:0:0:ffff::1")], doh: vec![], manual: false },
        ];
        let f = assess(&m, &adapters, Some(2));
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].status, Status::Pass);
        assert_eq!(f[0].evidence["doh"], "on for 1.1.1.1");
        assert_eq!((f[1].status, f[1].severity), (Status::Warn, Severity::Info));
        assert_eq!(f[1].evidence["doh_policy"], "allowed");
        assert_eq!((f[0].watched[0].routine, f[1].watched[0].routine), (true, false), "only the network's own are routine");

        assert_eq!(assess(&m, &[], None)[0].status, Status::NotApplicable);
    }
}
