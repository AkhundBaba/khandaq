//! `net.dns.servers` on Linux: resolvers from `resolvectl status`
//! (systemd-resolved) or `/etc/resolv.conf`, plus DNS-over-TLS state.

use std::net::IpAddr;

use khandaq_core::{CheckMeta, Finding, Severity, Targets};

use super::{LinuxCheck, check, probe};
use crate::WithSeverity;
use crate::dns::{Resolver, classify};

pub(crate) fn servers() -> LinuxCheck {
    check(
        "net.dns.servers",
        "DNS resolvers",
        Targets::LINUX,
        Severity::Info,
        "Unexpected DNS resolvers can redirect any site you visit; malware and rogue routers change them.",
        15,
        probe!(sys::run),
    )
}

/// DNS configuration of one systemd-resolved scope (`Global` or a link).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DnsScope {
    pub name: String,
    pub servers: Vec<IpAddr>,
    /// DNS-over-TLS mode ("yes", "no", "opportunistic"), when reported.
    pub dot: Option<String>,
}

/// Parses a resolver entry such as `1.1.1.1#cloudflare-dns.com`, `[2606:4700::1111]:853`,
/// `fe80::1%2` or `9.9.9.9:853`.
pub(crate) fn parse_server(token: &str) -> Option<IpAddr> {
    let token = token.split('#').next()?.trim();
    if let Some(rest) = token.strip_prefix('[') {
        return rest.split(']').next()?.split('%').next()?.parse().ok();
    }
    let token = token.split('%').next()?;
    token.parse().ok().or_else(|| token.rsplit_once(':').and_then(|(ip, _)| ip.parse::<std::net::Ipv4Addr>().ok()).map(IpAddr::V4))
}

fn dot_from_protocols(value: &str) -> Option<String> {
    value.split_whitespace().find_map(|t| match t {
        "+DNSOverTLS" => Some("yes".to_string()),
        "-DNSOverTLS" => Some("no".to_string()),
        _ => t.strip_prefix("DNSOverTLS=").map(str::to_string),
    })
}

/// Parses `resolvectl status` in both the systemd 245 (Ubuntu 20.04) and the
/// newer `Protocols:` layout.
pub(crate) fn parse_resolvectl(text: &str) -> Vec<DnsScope> {
    let mut scopes: Vec<DnsScope> = Vec::new();
    let mut key = String::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        // Long keys ("MulticastDNS setting: no") start in column 0 too; headers have no ": ".
        if !line.starts_with(char::is_whitespace) && !line.contains(": ") {
            // "Global" or "Link 2 (eth0)"
            let header = line.trim();
            let name = match (header.find('('), header.rfind(')')) {
                (Some(a), Some(b)) if a < b => &header[a + 1..b],
                _ => header,
            };
            scopes.push(DnsScope { name: name.to_string(), ..Default::default() });
            key.clear();
            continue;
        }
        let Some(scope) = scopes.last_mut() else { continue };
        // IPv6 addresses contain ':' but never ": ", so this tells keys from continuation lines.
        let value = match line.split_once(": ") {
            Some((k, v)) => {
                key = k.trim().to_string();
                v.trim()
            }
            None => line.trim(),
        };
        match key.as_str() {
            "DNS Servers" => scope.servers.extend(value.split_whitespace().filter_map(parse_server)),
            "Protocols" => scope.dot = dot_from_protocols(value).or(scope.dot.take()),
            "DNSOverTLS setting" => scope.dot = Some(value.to_string()),
            _ => {}
        }
    }
    scopes
}

/// Parses `nameserver` lines of `/etc/resolv.conf`.
pub(crate) fn parse_resolv_conf(text: &str) -> DnsScope {
    let servers = text
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            (f.next() == Some("nameserver")).then(|| f.next().and_then(parse_server)).flatten()
        })
        .collect();
    DnsScope { name: "/etc/resolv.conf".into(), servers, dot: None }
}

fn describe(s: IpAddr) -> String {
    match classify(s) {
        Resolver::KnownPublic(name) => format!("{s} ({name})"),
        Resolver::OtherPublic => format!("{s} (public, unrecognised)"),
        Resolver::Loopback => format!("{s} (local resolver)"),
        _ => s.to_string(),
    }
}

pub(crate) fn assess(meta: &CheckMeta, scopes: &[DnsScope], source: &str) -> Vec<Finding> {
    let global_dot = scopes.iter().find(|s| s.name == "Global").and_then(|s| s.dot.clone());
    let mut out: Vec<Finding> = scopes
        .iter()
        .filter(|s| !s.servers.is_empty())
        .map(|s| {
            let unknown: Vec<String> =
                s.servers.iter().filter(|ip| classify(**ip) == Resolver::OtherPublic).map(|ip| ip.to_string()).collect();
            let f = if unknown.is_empty() {
                meta.pass(format!("'{}' uses expected DNS resolvers", s.name)).key("sum.net.dns.servers.ok", &[("adapter", &s.name)])
            } else {
                meta.warn(format!(
                    "'{}' uses public DNS {} {} that {} not on the known list",
                    s.name,
                    khandaq_core::plural(unknown.len(), "resolver", "resolvers"),
                    unknown.join(", "),
                    khandaq_core::plural(unknown.len(), "is", "are")
                ))
                .key("sum.net.dns.servers.unknown", &[("adapter", &s.name), ("list", &unknown.join(", "))])
                .remediation(
                    "Confirm this resolver belongs to your ISP, VPN or employer; otherwise reset the connection's DNS to automatic.",
                )
            };
            let dot = s.dot.clone().or(global_dot.clone()).unwrap_or_else(|| "unknown".into());
            f.with_severity(Severity::Info)
                .evidence("scope", &s.name)
                .evidence("servers", s.servers.iter().map(|ip| describe(*ip)).collect::<Vec<_>>().join(", "))
                .evidence("dns_over_tls", dot)
                .evidence("source", source)
                .watch(crate::dns::watched(&s.name, &s.servers, false))
        })
        .collect();
    if out.is_empty() {
        out.push(meta.not_applicable("No DNS servers are configured").key("sum.net.dns.servers.none_linux", &[]));
    }
    out
}

#[cfg(target_os = "linux")]
mod sys {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::{assess, parse_resolv_conf, parse_resolvectl};
    use crate::linux::{cmd, read_optional};

    pub fn run(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if let Ok(out) = cmd::run("resolvectl", &["status", "--no-pager"]) {
            let scopes = parse_resolvectl(&out);
            if scopes.iter().any(|s| !s.servers.is_empty()) {
                return Ok(assess(meta, &scopes, "resolvectl status"));
            }
        }
        let text = read_optional("/etc/resolv.conf")?;
        let mut out = assess(meta, &[parse_resolv_conf(&text)], "/etc/resolv.conf");
        if ctx.platform.wsl && text.contains("generated by WSL") {
            out = out
                .into_iter()
                .map(|f| f.evidence("note", "Generated by WSL; the resolver is the Windows host, whose DNS is checked on Windows."))
                .collect();
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use khandaq_core::Status;

    use super::*;
    use crate::test_meta;

    // systemd 255 (Ubuntu 24.04).
    const NEW: &str = "Global
         Protocols: -LLMNR -mDNS +DNSOverTLS DNSSEC=no/unsupported
  resolv.conf mode: stub
Current DNS Server: 1.1.1.1#cloudflare-dns.com
       DNS Servers: 1.1.1.1#cloudflare-dns.com
                    2606:4700:4700::1111#cloudflare-dns.com

Link 2 (wlp2s0)
    Current Scopes: DNS
         Protocols: +DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
Current DNS Server: 192.168.1.1
       DNS Servers: 192.168.1.1 fe80::1%2 203.0.113.53
        DNS Domain: lan

Link 3 (docker0)
    Current Scopes: none
         Protocols: -DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
";

    // systemd 245 (Ubuntu 20.04).
    const OLD: &str = "Global
       LLMNR setting: no
MulticastDNS setting: no
  DNSOverTLS setting: opportunistic
      DNSSEC setting: no
    DNSSEC supported: no
          DNSSEC NTA: 10.in-addr.arpa
                      local

Link 2 (eth0)
      Current Scopes: DNS
DefaultRoute setting: yes
       LLMNR setting: yes
MulticastDNS setting: no
  DNSOverTLS setting: no
      DNSSEC setting: no
    DNSSEC supported: no
  Current DNS Server: 10.0.0.2
         DNS Servers: 10.0.0.2
                      8.8.8.8
          DNS Domain: ec2.internal
";

    #[test]
    fn servers() {
        assert_eq!(parse_server("1.1.1.1#cloudflare-dns.com"), Some(Ipv4Addr::new(1, 1, 1, 1).into()));
        assert_eq!(parse_server("[2606:4700::1111]:853#one.one.one.one"), Some("2606:4700::1111".parse().unwrap()));
        assert_eq!(parse_server("fe80::1%2"), Some("fe80::1".parse().unwrap()));
        assert_eq!(parse_server("9.9.9.9:853"), Some(Ipv4Addr::new(9, 9, 9, 9).into()));
        assert_eq!(parse_server("::1"), Some(Ipv6Addr::LOCALHOST.into()));
        assert_eq!(parse_server("nonsense"), None);
    }

    #[test]
    fn resolvectl_new() {
        let s = parse_resolvectl(NEW);
        assert_eq!(s.len(), 3);
        assert_eq!(s[0].name, "Global");
        assert_eq!(s[0].servers.len(), 2);
        assert_eq!(s[0].dot.as_deref(), Some("yes"));
        assert_eq!(s[1].name, "wlp2s0");
        assert_eq!(s[1].servers.len(), 3);
        assert_eq!(s[1].dot.as_deref(), Some("no"));
        assert!(s[2].servers.is_empty());
    }

    #[test]
    fn resolvectl_old() {
        let s = parse_resolvectl(OLD);
        assert_eq!(s[0].dot.as_deref(), Some("opportunistic"));
        assert!(s[0].servers.is_empty(), "DNSSEC NTA continuation lines are not servers");
        assert_eq!(s[1].servers, vec![IpAddr::from(Ipv4Addr::new(10, 0, 0, 2)), Ipv4Addr::new(8, 8, 8, 8).into()]);
    }

    #[test]
    fn resolv_conf() {
        let s = parse_resolv_conf(
            "# This is /run/systemd/resolve/stub-resolv.conf\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch lan\n",
        );
        assert_eq!(s.servers, vec![IpAddr::from(Ipv4Addr::new(127, 0, 0, 53))]);
    }

    #[test]
    fn findings() {
        let m = test_meta(Severity::Info);
        let f = assess(&m, &parse_resolvectl(NEW), "resolvectl status");
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].status, Status::Pass);
        assert!(f[0].evidence["servers"].contains("Cloudflare"));
        assert_eq!(f[0].evidence["dns_over_tls"], "yes");
        assert_eq!(f[1].status, Status::Warn);
        assert_eq!(f[1].severity, Severity::Info);
        assert!(f[1].summary.contains("203.0.113.53"));
        assert_eq!(f[1].evidence["dns_over_tls"], "no");

        let old = assess(&m, &parse_resolvectl(OLD), "resolvectl status");
        assert_eq!(old[0].evidence["dns_over_tls"], "no");

        assert_eq!(assess(&m, &[], "x")[0].status, Status::NotApplicable);
    }
}
