//! `net.dns.servers` on macOS: resolvers from `scutil --dns`, assessed by the
//! Linux rules (known public resolvers, local resolvers, unrecognised public ones).

use khandaq_core::Severity;

use super::{MacCheck, check, probe};
#[cfg(any(target_os = "macos", test))]
use crate::linux::dns::assess;
use crate::linux::dns::{DnsScope, parse_server};

pub(crate) fn servers() -> MacCheck {
    check(
        "net.dns.servers",
        "DNS servers",
        Severity::Info,
        "Lists DNS resolvers so a hijacked resolver (common in router and adware attacks) stands out.",
        15,
        probe!(live::run),
    )
}

/// Resolvers from the first ("DNS configuration") section of `scutil --dns`.
/// Multicast DNS resolvers (`options : mdns`) have no servers to judge and
/// are skipped; a resolver with a `domain` only answers for that domain
/// (split DNS, e.g. a VPN) and is named after it.
pub(crate) fn parse_scutil_dns(text: &str) -> Vec<DnsScope> {
    #[derive(Default)]
    struct Block {
        servers: Vec<std::net::IpAddr>,
        domain: Option<String>,
        interface: Option<String>,
        mdns: bool,
    }
    let finish = |b: Block, out: &mut Vec<DnsScope>| {
        if b.mdns || b.servers.is_empty() {
            return;
        }
        let name = match (&b.domain, &b.interface) {
            (Some(d), _) => format!("Domain {d}"),
            (None, Some(i)) => format!("Default ({i})"),
            (None, None) => "Default".to_string(),
        };
        out.push(DnsScope { name, servers: b.servers, dot: None });
    };

    let mut out = Vec::new();
    let mut block: Option<Block> = None;
    for line in text.lines() {
        if line.starts_with("DNS configuration (for scoped queries)") {
            break;
        }
        let line = line.trim();
        if line.starts_with("resolver #") {
            if let Some(b) = block.take() {
                finish(b, &mut out);
            }
            block = Some(Block::default());
            continue;
        }
        let (Some(b), Some((key, value))) = (block.as_mut(), line.split_once(" : ")) else { continue };
        let (key, value) = (key.trim(), value.trim());
        if key.starts_with("nameserver[") {
            b.servers.extend(parse_server(value));
        } else if key == "domain" {
            b.domain = Some(value.to_string());
        } else if key == "if_index" {
            // "11 (en0)"
            b.interface = value.split_once('(').map(|(_, i)| i.trim_end_matches(')').to_string());
        } else if key == "options" && value.split_whitespace().any(|o| o == "mdns") {
            b.mdns = true;
        }
    }
    if let Some(b) = block {
        finish(b, &mut out);
    }
    out
}

#[cfg(target_os = "macos")]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::{assess, parse_scutil_dns};
    use crate::macos::run_tool;

    pub(crate) fn run(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(match run_tool(meta, "scutil", &["--dns"]) {
            Ok(out) => assess(meta, &parse_scutil_dns(&out), "scutil --dns"),
            Err(finding) => vec![finding],
        })
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::{Check, Status};

    use super::*;

    // Trimmed from a Mac on home Wi-Fi, plus a VPN split-DNS resolver.
    const SCUTIL: &str = "DNS configuration

resolver #1
  nameserver[0] : 192.168.1.1
  nameserver[1] : 8.8.8.8
  if_index : 11 (en0)
  flags    : Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

resolver #2
  domain   : local
  options  : mdns
  timeout  : 5
  order    : 300000

resolver #3
  domain   : corp.example
  nameserver[0] : 10.8.0.1
  order    : 1

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 192.168.1.1
  if_index : 11 (en0)
  flags    : Scoped, Request A records
";

    #[test]
    fn scutil_parsing() {
        let scopes = parse_scutil_dns(SCUTIL);
        let names: Vec<&str> = scopes.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["Default (en0)", "Domain corp.example"]);
        assert_eq!(scopes[0].servers.len(), 2);

        let check = servers();
        let f = assess(check.meta(), &scopes, "scutil --dns");
        assert_eq!(f.len(), 2);
        assert!(f.iter().all(|f| f.status == Status::Pass), "router, Google and a private VPN resolver are all expected");
        assert_eq!(assess(check.meta(), &parse_scutil_dns(""), "scutil --dns")[0].status, Status::NotApplicable);
    }
}
