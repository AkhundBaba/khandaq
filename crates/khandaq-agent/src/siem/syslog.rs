//! RFC 5424 syslog over UDP (RFC 5426), TCP (RFC 6587 octet counting) or
//! TLS (RFC 5425).
//!
//! One message per event:
//!
//! ```text
//! <PRI>1 2026-11-04T10:00:00.000Z HOST khandaq-agent PID finding.new_fail [khandaq@32473 id="2100" check_id="os.uac" ...] BOM New failure: ...
//! ```
//!
//! `32473` is the example enterprise number from RFC 5612; the SD-ID is
//! stable whatever number Akhund Baba registers later.
//! TLS verifies the server against the operating system's roots, or against
//! a pinned SHA-256 certificate fingerprint (`syslog.fingerprint`) for
//! collectors with a self-signed certificate.

use std::io::Write;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use khandaq_time::SecondsFormat;

use super::{Event, Sink};
use crate::config::{SyslogConfig, SyslogTransport};

pub const SD_ID: &str = "khandaq@32473";
const APP_NAME: &str = "khandaq-agent";
const TIMEOUT: Duration = Duration::from_secs(10);
/// UDP messages are cut to fit one datagram on any network.
const UDP_MAX: usize = 2048;

/// `host[:port]` with the transport's default port.
pub fn parse_server(server: &str, transport: SyslogTransport) -> Result<(String, u16), String> {
    let s = server.trim();
    if s.is_empty() {
        return Err("empty".into());
    }
    let default = if transport == SyslogTransport::Tls { 6514 } else { 514 };
    // [v6]:port, host:port, host, v6 without port.
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (h, tail) = rest.split_once(']').ok_or("unclosed [")?;
        (h.to_owned(), tail.strip_prefix(':').map(str::to_owned))
    } else if s.matches(':').count() == 1 {
        let (h, p) = s.split_once(':').unwrap_or((s, ""));
        (h.to_owned(), Some(p.to_owned()))
    } else {
        (s.to_owned(), None)
    };
    let port = match port {
        None => default,
        Some(p) => p.parse::<u16>().ok().filter(|&p| p > 0).ok_or_else(|| format!("bad port {p:?}"))?,
    };
    if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c == '/') {
        return Err(format!("bad host {host:?}"));
    }
    Ok((host, port))
}

pub fn parse_fingerprint(hex: &str) -> Option<[u8; 32]> {
    let clean: String = hex.chars().filter(|c| *c != ':' && !c.is_whitespace()).collect();
    if clean.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// PARAM-VALUE escaping (RFC 5424 6.3.3): `"`, `\` and `]`.
fn sd_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '"' | '\\' | ']') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// SD-NAME: printable US-ASCII except `=`, space, `]`, `"`; at most 32.
fn sd_name(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_graphic() && !matches!(c, '=' | ']' | '"')).take(32).collect()
}

fn header_field(s: &str, max: usize) -> String {
    let v: String = s.chars().filter(|c| c.is_ascii_graphic()).take(max).collect();
    if v.is_empty() { "-".into() } else { v }
}

/// The RFC 5424 message for `event` (without transport framing).
pub fn format(event: &Event, facility: u8) -> String {
    let pri = u32::from(facility.min(23)) * 8 + u32::from(event.level.syslog_severity());
    let mut sd = format!("[{SD_ID} id=\"{}\"", event.id);
    for (k, v) in &event.data {
        sd.push_str(&format!(" {}=\"{}\"", sd_name(k), sd_escape(v)));
    }
    sd.push(']');
    format!(
        "<{pri}>1 {} {} {APP_NAME} {} {} {sd} \u{feff}{}",
        event.timestamp.to_rfc3339_opts(SecondsFormat::Millis, true),
        header_field(&event.host, 255),
        std::process::id(),
        header_field(event.name, 32),
        event.message.replace(['\r', '\n'], " ")
    )
}

enum Conn {
    Udp(UdpSocket, SocketAddr),
    Tcp(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

pub struct SyslogSink {
    host: String,
    port: u16,
    transport: SyslogTransport,
    facility: u8,
    tls: Option<Arc<rustls::ClientConfig>>,
    conn: Option<Conn>,
}

impl SyslogSink {
    pub fn new(c: &SyslogConfig) -> Result<Self, String> {
        let (host, port) = parse_server(&c.server, c.transport)?;
        let tls = match c.transport {
            SyslogTransport::Tls => Some(tls_config(c.fingerprint.as_deref().and_then(parse_fingerprint))?),
            _ => None,
        };
        Ok(Self { host, port, transport: c.transport, facility: c.facility, tls, conn: None })
    }

    fn connect(&self) -> Result<Conn, String> {
        let addrs: Vec<SocketAddr> =
            (self.host.as_str(), self.port).to_socket_addrs().map_err(|e| format!("{}:{}: {e}", self.host, self.port))?.collect();
        let addr = *addrs.first().ok_or_else(|| format!("{} has no address", self.host))?;
        match self.transport {
            SyslogTransport::Udp => {
                let local: SocketAddr = if addr.is_ipv4() { "0.0.0.0:0".parse().expect("addr") } else { "[::]:0".parse().expect("addr") };
                let sock = UdpSocket::bind(local).map_err(|e| e.to_string())?;
                Ok(Conn::Udp(sock, addr))
            }
            SyslogTransport::Tcp | SyslogTransport::Tls => {
                // Every address in turn: "localhost" may be ::1 first with the collector on 127.0.0.1.
                let mut last = String::new();
                let mut tcp = None;
                for a in &addrs {
                    match TcpStream::connect_timeout(a, TIMEOUT) {
                        Ok(t) => {
                            tcp = Some(t);
                            break;
                        }
                        Err(e) => last = format!("connect {a}: {e}"),
                    }
                }
                let tcp = tcp.ok_or(last)?;
                tcp.set_write_timeout(Some(TIMEOUT)).ok();
                tcp.set_read_timeout(Some(TIMEOUT)).ok();
                let Some(cfg) = &self.tls else { return Ok(Conn::Tcp(tcp)) };
                let name = rustls::pki_types::ServerName::try_from(self.host.clone()).map_err(|e| e.to_string())?;
                let conn = rustls::ClientConnection::new(cfg.clone(), name).map_err(|e| e.to_string())?;
                let mut stream = rustls::StreamOwned::new(conn, tcp);
                // Finish the handshake now so a bad certificate shows up here.
                while stream.conn.is_handshaking() {
                    stream.conn.complete_io(&mut stream.sock).map_err(|e| format!("TLS handshake with {}: {e}", self.host))?;
                }
                Ok(Conn::Tls(Box::new(stream)))
            }
        }
    }

    fn write(conn: &mut Conn, msg: &str) -> std::io::Result<()> {
        match conn {
            Conn::Udp(sock, addr) => {
                let mut bytes = msg.as_bytes();
                if bytes.len() > UDP_MAX {
                    let mut cut = UDP_MAX;
                    while !msg.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    bytes = &bytes[..cut];
                }
                sock.send_to(bytes, *addr).map(drop)
            }
            Conn::Tcp(s) => {
                s.write_all(format!("{} {msg}", msg.len()).as_bytes())?;
                s.flush()
            }
            Conn::Tls(s) => {
                s.write_all(format!("{} {msg}", msg.len()).as_bytes())?;
                s.flush()
            }
        }
    }
}

impl Sink for SyslogSink {
    fn name(&self) -> &'static str {
        "syslog"
    }

    fn send(&mut self, event: &Event) -> Result<(), String> {
        let msg = format(event, self.facility);
        // One reconnect per event: a collector restart costs nothing.
        for attempt in 0..2 {
            if self.conn.is_none() {
                self.conn = Some(self.connect()?);
            }
            let conn = self.conn.as_mut().expect("connected above");
            match Self::write(conn, &msg) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    self.conn = None;
                    if attempt == 1 {
                        return Err(e.to_string());
                    }
                }
            }
        }
        unreachable!("the loop returns")
    }
}

fn tls_config(pin: Option<[u8; 32]>) -> Result<Arc<rustls::ClientConfig>, String> {
    // ring has no post-quantum key exchange; moving to aws-lc-rs is tracked separately (planned change)
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let platform = rustls_platform_verifier::Verifier::new(provider.clone()).map_err(|e| e.to_string())?;
    let verifier = Arc::new(PinnedOrPlatform { pin, platform, provider: provider.clone() });
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// The OS roots, or a pinned leaf certificate.
#[derive(Debug)]
struct PinnedOrPlatform {
    pin: Option<[u8; 32]>,
    platform: rustls_platform_verifier::Verifier,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

impl ServerCertVerifier for PinnedOrPlatform {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Some(pin) = self.pin {
            let got = ring::digest::digest(&ring::digest::SHA256, end_entity.as_ref());
            if got.as_ref() == pin {
                return Ok(ServerCertVerified::assertion());
            }
        }
        self.platform.verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::super::{EventId, Level};
    use super::*;
    use std::io::{BufRead, BufReader};

    fn event() -> Event {
        Event::new(EventId::NewFailure, Level::Error, "New failure: UAC is off\nsecond line")
            .with("check_id", "os.uac")
            .with("path", r#"C:\a "b" ]c"#)
    }

    #[test]
    fn rfc5424_shape() {
        let m = format(&event(), 13);
        // facility 13 * 8 + severity 3
        assert!(m.starts_with("<107>1 "), "{m}");
        let parts: Vec<&str> = m.splitn(8, ' ').collect();
        assert!(parts[1].ends_with('Z') && parts[1].contains('T'), "{m}");
        assert_eq!(parts[3], "khandaq-agent");
        assert_eq!(parts[5], "finding.new_fail");
        assert!(m.contains(r#"[khandaq@32473 id="2100" check_id="os.uac" path="C:\\a \"b\" \]c"]"#), "{m}");
        assert!(m.ends_with("\u{feff}New failure: UAC is off second line"), "{m}");
    }

    #[test]
    fn server_parsing() {
        assert_eq!(parse_server("siem", SyslogTransport::Udp).unwrap(), ("siem".into(), 514));
        assert_eq!(parse_server("siem", SyslogTransport::Tls).unwrap(), ("siem".into(), 6514));
        assert_eq!(parse_server("10.0.0.5:1514", SyslogTransport::Tcp).unwrap(), ("10.0.0.5".into(), 1514));
        assert_eq!(parse_server("[::1]:6514", SyslogTransport::Tls).unwrap(), ("::1".into(), 6514));
        assert_eq!(parse_server("::1", SyslogTransport::Udp).unwrap(), ("::1".into(), 514));
        assert!(parse_server("h:0", SyslogTransport::Udp).is_err());
        assert!(parse_server("h:x", SyslogTransport::Udp).is_err());
        assert!(parse_server("a b", SyslogTransport::Udp).is_err());
        assert!(parse_fingerprint(&"ab:".repeat(32)).is_some());
        assert!(parse_fingerprint("abc").is_none());
    }

    fn sink(server: String, transport: SyslogTransport, fingerprint: Option<String>) -> SyslogSink {
        SyslogSink::new(&SyslogConfig { server, transport, facility: 13, fingerprint }).unwrap()
    }

    #[test]
    fn udp_to_a_local_listener() {
        let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
        listener.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut s = sink(listener.local_addr().unwrap().to_string(), SyslogTransport::Udp, None);
        s.send(&event()).unwrap();
        let mut buf = [0u8; 4096];
        let n = listener.recv(&mut buf).unwrap();
        let got = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(got.starts_with("<107>1 ") && got.contains("os.uac"), "{got}");
    }

    /// Reads one octet-counted frame.
    fn read_frame(r: &mut impl BufRead) -> String {
        let mut len = Vec::new();
        r.read_until(b' ', &mut len).unwrap();
        let n: usize = std::str::from_utf8(&len[..len.len() - 1]).unwrap().parse().unwrap();
        let mut body = vec![0; n];
        r.read_exact(&mut body).unwrap();
        String::from_utf8(body).unwrap()
    }

    #[test]
    fn tcp_octet_counting_and_reconnect() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let server = std::thread::spawn(move || {
            let mut frames = Vec::new();
            // First connection takes one frame then drops; the sink reconnects.
            for _ in 0..2 {
                let (stream, _) = listener.accept().unwrap();
                let mut r = BufReader::new(stream);
                frames.push(read_frame(&mut r));
            }
            frames
        });
        let mut s = sink(addr, SyslogTransport::Tcp, None);
        s.send(&event()).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        // The server closed the first connection: the write (or the next one) fails and the sink reconnects.
        let mut sent = false;
        for _ in 0..3 {
            if s.send(&Event::new(EventId::FixApplied, Level::Info, "second")).is_ok() && sent {
                break;
            }
            sent = true;
            std::thread::sleep(Duration::from_millis(100));
        }
        let frames = server.join().unwrap();
        assert!(frames[0].contains("finding.new_fail"));
        assert!(frames[1].contains("fix.applied") && frames[1].ends_with("second"), "{:?}", frames[1]);
    }

    #[test]
    fn tls_with_a_pinned_self_signed_certificate() {
        // ring has no post-quantum key exchange; moving to aws-lc-rs is tracked separately (planned change)
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = cert.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
        let fp: String = ring::digest::digest(&ring::digest::SHA256, der.as_ref()).as_ref().iter().map(|b| format!("{b:02x}")).collect();
        // ring has no post-quantum key exchange; moving to aws-lc-rs is tracked separately (planned change)
        #[allow(deprecated)]
        let server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![der], key)
                .unwrap(),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(server_cfg).unwrap();
            let mut tls = BufReader::new(rustls::StreamOwned::new(conn, tcp));
            read_frame(&mut tls)
        });
        let mut s = sink(format!("localhost:{port}"), SyslogTransport::Tls, Some(fp));
        s.send(&event()).unwrap();
        let got = server.join().unwrap();
        assert!(got.starts_with("<107>1 ") && got.contains("[khandaq@32473 id=\"2100\""), "{got}");

        // Without the pin the self-signed certificate is refused.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let _ = listener.accept();
        });
        let mut unpinned = sink(format!("localhost:{port}"), SyslogTransport::Tls, None);
        assert!(unpinned.send(&event()).is_err());
    }
}
