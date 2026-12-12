//! HTTPS client shared by the feed downloads: rustls + ring, trusting the OS
//! certificate store (rustls-platform-verifier) rather than bundled roots.
//!
//! HTTPS only: a plain `http://` URL is refused, and so is every redirect
//! hop to one (`https_only` is checked on each hop), so a feed server or a
//! network in between cannot downgrade a download to cleartext.
//!
//! ureq reads `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY` by default, which the
//! agent sets from `[network] proxy`: `http://`, `https://`, `socks4://`,
//! `socks5://` or `socks5h://` (the `socks-proxy` feature).

use std::sync::Arc;
use std::time::Duration;

/// Redirects followed at most; feed hosts use one or two (GitHub releases).
const MAX_REDIRECTS: u32 = 5;

fn config(timeout: Duration, status_as_error: bool, roots: ureq::tls::RootCerts) -> ureq::Agent {
    // ring has no post-quantum key exchange; moving to aws-lc-rs is tracked separately (planned change)
    #[allow(deprecated)]
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(roots)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(timeout))
        .http_status_as_error(status_as_error)
        .https_only(true)
        .max_redirects(MAX_REDIRECTS)
        .user_agent(concat!("khandaq/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

pub fn agent(timeout: Duration) -> ureq::Agent {
    config(timeout, true, ureq::tls::RootCerts::PlatformVerifier)
}

/// Like [`agent`], but HTTP error statuses are returned as responses.
pub fn agent_with_status(timeout: Duration) -> ureq::Agent {
    config(timeout, false, ureq::tls::RootCerts::PlatformVerifier)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    /// A one-certificate HTTPS server on 127.0.0.1 that answers each request
    /// with `reply(path)`; returns its port and the certificate to trust.
    fn https_server(reply: impl Fn(&str) -> String + Send + 'static) -> (u16, ureq::tls::Certificate<'static>) {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let der = cert.cert.der().clone();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
        // ring has no post-quantum key exchange; moving to aws-lc-rs is tracked separately (planned change)
        #[allow(deprecated)]
        let server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![der.clone()], key)
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for tcp in listener.incoming().flatten() {
                let conn = rustls::ServerConnection::new(server_cfg.clone()).unwrap();
                let mut tls = BufReader::new(rustls::StreamOwned::new(conn, tcp));
                let mut line = String::new();
                if tls.read_line(&mut line).is_err() {
                    continue;
                }
                let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
                loop {
                    let mut h = String::new();
                    if tls.read_line(&mut h).map_or(true, |n| n == 0) || h == "\r\n" {
                        break;
                    }
                }
                let _ = tls.get_mut().write_all(reply(&path).as_bytes());
                let _ = tls.get_mut().flush();
            }
        });
        (port, ureq::tls::Certificate::from_der(der.as_ref()).to_owned())
    }

    fn redirect(to: &str) -> String {
        format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    }

    fn trusting(cert: ureq::tls::Certificate<'static>) -> ureq::Agent {
        config(Duration::from_secs(10), true, ureq::tls::RootCerts::Specific(Arc::new(vec![cert])))
    }

    #[test]
    fn https_redirects_are_followed_but_a_redirect_to_http_is_refused() {
        // A plain HTTP server the downgrade would land on: it must never be asked.
        let plain = TcpListener::bind("127.0.0.1:0").unwrap();
        let plain_port = plain.local_addr().unwrap().port();
        plain.set_nonblocking(true).unwrap();

        let (port, cert) = https_server(move |path| match path {
            "/same" => redirect("/ok"),
            "/downgrade" => redirect(&format!("http://127.0.0.1:{plain_port}/feed.json")),
            _ => "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".into(),
        });
        let agent = trusting(cert);

        // The test server works, and an https -> https redirect is followed.
        let mut ok = agent.get(&format!("https://127.0.0.1:{port}/same")).call().expect("https redirect followed");
        assert_eq!(ok.body_mut().read_to_string().unwrap(), "ok");

        let err = agent.get(&format!("https://127.0.0.1:{port}/downgrade")).call().unwrap_err();
        assert!(matches!(err, ureq::Error::RequireHttpsOnly(_)), "{err:?}");
        assert!(plain.accept().is_err(), "the cleartext server was contacted");
    }

    #[test]
    fn plain_http_urls_are_refused() {
        let err = agent(Duration::from_secs(5)).get("http://127.0.0.1:9/feed.json").call().unwrap_err();
        assert!(matches!(err, ureq::Error::RequireHttpsOnly(_)), "{err:?}");
    }

    /// `[network] proxy = "socks5://..."` (documented in the admin guide)
    /// really goes through the SOCKS server: without ureq's `socks-proxy`
    /// feature the URL parses but every request fails before connecting.
    #[test]
    fn a_socks5_proxy_is_used() {
        use std::io::Read;
        let socks = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = socks.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (mut tcp, _) = socks.accept().unwrap();
            // Greeting: version 5, n methods, methods. Accept "no auth", then
            // read the CONNECT request and refuse it (general failure).
            let mut hello = [0u8; 2];
            tcp.read_exact(&mut hello).unwrap();
            let mut methods = vec![0u8; hello[1] as usize];
            tcp.read_exact(&mut methods).unwrap();
            tcp.write_all(&[5, 0]).unwrap();
            let mut req = [0u8; 4];
            tcp.read_exact(&mut req).unwrap();
            let _ = tx.send((hello[0], req[1]));
            let _ = tcp.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
        });
        let proxy = ureq::Proxy::new(&format!("socks5h://127.0.0.1:{port}")).unwrap();
        // ring has no post-quantum key exchange; moving to aws-lc-rs is tracked separately (planned change)
        #[allow(deprecated)]
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .build();
        let agent: ureq::Agent =
            ureq::Agent::config_builder().tls_config(tls).proxy(Some(proxy)).timeout_global(Some(Duration::from_secs(10))).build().into();
        assert!(agent.get("https://feeds.example.invalid/kev.json").call().is_err());
        let (version, command) = rx.recv_timeout(Duration::from_secs(10)).expect("the SOCKS server was used");
        assert_eq!((version, command), (5, 1), "SOCKS5 CONNECT");
    }
}
