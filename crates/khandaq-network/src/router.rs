//! `net.router.upnp`: does the router on this network let any program open
//! ports to the internet (UPnP Internet Gateway Device), and which ports are
//! open now?
//!
//! Local network only and read-only: one SSDP search on the local segment,
//! the gateway's device description, and `GetGenericPortMappingEntry`, which
//! lists mappings without changing them. Only answers from private (RFC 1918,
//! link-local or ULA) addresses whose description URL points back at the
//! same address are used, so nothing outside the local network is contacted.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};

use crate::WithSeverity;

pub(crate) struct Upnp {
    meta: CheckMeta,
}

pub(crate) fn upnp() -> Upnp {
    Upnp {
        meta: CheckMeta {
            id: "net.router.upnp",
            title: "Router UPnP port opening",
            domain: Domain::Network,
            targets: Targets::WORKSTATIONS,
            severity: Severity::Medium,
            description: "With UPnP on the router, any program or device on your network can open a port from the internet to itself without asking you.",
            requires_admin: false,
            interval: Duration::from_secs(24 * 3600),
        },
    }
}

impl Check for Upnp {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(vec![evaluate(&self.meta, live::probe().as_ref())])
    }
}

/// Most mappings read; a router listing more is reported as "at least".
pub const MAX_MAPPINGS: u32 = 64;

/// What the gateway said, if one answered.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Gateway {
    pub address: String,
    pub name: String,
    /// `None` when the mapping list could not be read.
    pub mappings: Option<Vec<Mapping>>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Mapping {
    pub external_port: String,
    pub protocol: String,
    pub internal_client: String,
    pub internal_port: String,
    pub description: String,
}

impl Mapping {
    fn describe(&self) -> String {
        let d = if self.description.is_empty() { String::new() } else { format!(" ({})", self.description) };
        format!("{}/{} -> {}:{}{d}", self.external_port, self.protocol, self.internal_client, self.internal_port)
    }
}

pub fn evaluate(meta: &CheckMeta, gw: Option<&Gateway>) -> Finding {
    let Some(g) = gw else {
        return meta
            .pass("No router on this network offers UPnP port opening")
            .key("sum.net.router.upnp.none", &[])
            .evidence("note", "no answer to a local UPnP search; the router may have UPnP off");
    };
    let f = match &g.mappings {
        Some(m) if !m.is_empty() => {
            let list = m.iter().map(Mapping::describe).collect::<Vec<_>>().join("; ");
            let n = m.len().to_string();
            meta.warn(format!("The router ({}) has {n} ports opened to the internet by UPnP: {list}", g.name))
                .key("sum.net.router.upnp.mapped", &[("n", &n), ("router", &g.name)])
                .evidence("mappings", list)
                .evidence("variant", "mapped")
        }
        Some(_) => meta
            .warn(format!("The router ({}) lets programs open ports with UPnP; none are open now", g.name))
            .key("sum.net.router.upnp.enabled", &[("router", &g.name)])
            .with_severity(Severity::Low)
            .evidence("variant", "enabled"),
        None => meta
            .warn(format!("The router ({}) offers UPnP port opening; its open ports could not be listed", g.name))
            .key("sum.net.router.upnp.unlisted", &[("router", &g.name)])
            .with_severity(Severity::Low)
            .evidence("variant", "enabled"),
    };
    f.evidence("router", &g.address).evidence("router_name", &g.name)
}

/// Private and link-local addresses: the only ones this check will talk to.
pub fn is_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// `LOCATION:` of an SSDP answer.
pub fn ssdp_location(response: &str) -> Option<String> {
    response.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case("location").then(|| v.trim().to_string())
    })
}

/// `http://host:port/path` into its parts; nothing else is accepted.
pub fn parse_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (hostport, path) = rest.split_once('/').map_or((rest, "/".to_string()), |(h, p)| (h, format!("/{p}")));
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') || h.ends_with(']') => (h.trim_matches(['[', ']']).to_string(), p.parse().ok()?),
        _ => (hostport.trim_matches(['[', ']']).to_string(), 80),
    };
    Some((host, port, path))
}

fn tag<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&format!("</{name}>"))? + start;
    Some(xml[start..end].trim())
}

/// Friendly name and the control URL and service type of the WAN
/// connection service, from the device description.
pub fn parse_description(xml: &str) -> (String, Option<(String, String)>) {
    let name = tag(xml, "friendlyName").or_else(|| tag(xml, "modelName")).unwrap_or("router").to_string();
    let mut rest = xml;
    while let Some(i) = rest.find("<service>") {
        let block_end = rest[i..].find("</service>").map_or(rest.len(), |e| i + e);
        let block = &rest[i..block_end];
        if let (Some(t), Some(c)) = (tag(block, "serviceType"), tag(block, "controlURL"))
            && (t.contains(":WANIPConnection:") || t.contains(":WANPPPConnection:"))
        {
            return (name, Some((t.to_string(), c.to_string())));
        }
        rest = &rest[block_end..];
    }
    (name, None)
}

pub fn parse_mapping(xml: &str) -> Option<Mapping> {
    Some(Mapping {
        external_port: tag(xml, "NewExternalPort")?.to_string(),
        protocol: tag(xml, "NewProtocol").unwrap_or("").to_string(),
        internal_client: tag(xml, "NewInternalClient").unwrap_or("").to_string(),
        internal_port: tag(xml, "NewInternalPort").unwrap_or("").to_string(),
        description: tag(xml, "NewPortMappingDescription").unwrap_or("").to_string(),
    })
}

mod live {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream, UdpSocket};

    use super::*;

    const SSDP: &str = "239.255.255.250:1900";
    const SEARCH: &str = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    const TIMEOUT: Duration = Duration::from_secs(3);
    const MAX_BODY: usize = 256 * 1024;

    /// A plain HTTP/1.0 request to a local address; the body of a 200 answer.
    fn http(addr: SocketAddr, request: &str) -> Option<String> {
        let mut s = TcpStream::connect_timeout(&addr, TIMEOUT).ok()?;
        s.set_read_timeout(Some(TIMEOUT)).ok()?;
        s.set_write_timeout(Some(TIMEOUT)).ok()?;
        s.write_all(request.as_bytes()).ok()?;
        let mut buf = Vec::new();
        s.take(MAX_BODY as u64).read_to_end(&mut buf).ok()?;
        let text = String::from_utf8_lossy(&buf).into_owned();
        let (head, body) = text.split_once("\r\n\r\n")?;
        head.lines().next()?.contains(" 200 ").then(|| body.to_string())
    }

    pub fn probe() -> Option<Gateway> {
        let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
        sock.set_read_timeout(Some(TIMEOUT)).ok()?;
        sock.set_multicast_ttl_v4(2).ok()?;
        sock.send_to(SEARCH.as_bytes(), SSDP).ok()?;
        let mut buf = [0u8; 2048];
        let deadline = std::time::Instant::now() + TIMEOUT;
        while std::time::Instant::now() < deadline {
            let Ok((n, from)) = sock.recv_from(&mut buf) else { break };
            if !is_local(&from.ip()) {
                continue;
            }
            let text = String::from_utf8_lossy(&buf[..n]);
            let Some(location) = ssdp_location(&text) else { continue };
            let Some((host, port, path)) = parse_url(&location) else { continue };
            // The description must live on the device that answered.
            if host.parse::<IpAddr>().ok() != Some(from.ip()) {
                continue;
            }
            let addr = SocketAddr::new(from.ip(), port);
            let desc = http(addr, &format!("GET {path} HTTP/1.0\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"));
            let (name, service) = desc.as_deref().map(parse_description).unwrap_or_else(|| ("router".into(), None));
            let mappings = service.and_then(|(stype, control)| {
                let control = if control.starts_with('/') { control } else { parse_url(&control).filter(|(h, ..)| *h == host).map(|(.., p)| p)? };
                let mut out = Vec::new();
                for i in 0..MAX_MAPPINGS {
                    let body = format!(
                        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:GetGenericPortMappingEntry xmlns:u=\"{stype}\"><NewPortMappingIndex>{i}</NewPortMappingIndex></u:GetGenericPortMappingEntry></s:Body></s:Envelope>"
                    );
                    let req = format!(
                        "POST {control} HTTP/1.0\r\nHost: {host}:{port}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{stype}#GetGenericPortMappingEntry\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    // Past the last entry the router answers 500 (SpecifiedArrayIndexInvalid).
                    match http(addr, &req).as_deref().and_then(parse_mapping) {
                        Some(m) => out.push(m),
                        None if i == 0 => return Some(out),
                        None => break,
                    }
                }
                Some(out)
            });
            return Some(Gateway { address: from.ip().to_string(), name, mappings });
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;

    #[test]
    fn parsing() {
        let r = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nLocation: http://192.168.1.1:5000/rootDesc.xml\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
        let loc = ssdp_location(r).unwrap();
        assert_eq!(parse_url(&loc), Some(("192.168.1.1".into(), 5000, "/rootDesc.xml".into())));
        assert_eq!(parse_url("http://10.0.0.1/desc"), Some(("10.0.0.1".into(), 80, "/desc".into())));
        assert_eq!(parse_url("https://x/"), None);
        let desc = "<root><device><friendlyName>FRITZ!Box 7590</friendlyName><serviceList><service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType><controlURL>/l3</controlURL></service><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL></service></serviceList></device></root>";
        let (name, svc) = parse_description(desc);
        assert_eq!(name, "FRITZ!Box 7590");
        assert_eq!(svc, Some(("urn:schemas-upnp-org:service:WANIPConnection:1".into(), "/ctl/IPConn".into())));
        let m = parse_mapping("<u:R><NewRemoteHost></NewRemoteHost><NewExternalPort>3074</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>3074</NewInternalPort><NewInternalClient>192.168.1.20</NewInternalClient><NewPortMappingDescription>Xbox</NewPortMappingDescription></u:R>").unwrap();
        assert_eq!(m.describe(), "3074/UDP -> 192.168.1.20:3074 (Xbox)");
        assert!(parse_mapping("<s:Fault/>").is_none());
    }

    #[test]
    fn local_only() {
        for ok in ["192.168.1.1", "10.0.0.1", "172.16.0.1", "169.254.1.1", "fe80::1", "fd00::1"] {
            assert!(is_local(&ok.parse().unwrap()), "{ok}");
        }
        for no in ["8.8.8.8", "2001:db8::1", "100.64.0.1"] {
            assert!(!is_local(&no.parse().unwrap()), "{no}");
        }
    }

    #[test]
    fn verdicts() {
        let m = upnp().meta;
        assert_eq!(evaluate(&m, None).status, Status::Pass);
        let g = Gateway { address: "192.168.1.1".into(), name: "R".into(), mappings: Some(vec![]) };
        assert_eq!((evaluate(&m, Some(&g)).status, evaluate(&m, Some(&g)).severity), (Status::Warn, Severity::Low));
        let mapped = Gateway {
            mappings: Some(vec![Mapping {
                external_port: "80".into(),
                protocol: "TCP".into(),
                internal_client: "192.168.1.9".into(),
                internal_port: "80".into(),
                description: String::new(),
            }]),
            ..g
        };
        let f = evaluate(&m, Some(&mapped));
        assert_eq!((f.status, f.severity, f.evidence["variant"].as_str()), (Status::Warn, Severity::Medium, "mapped"));
    }
}
