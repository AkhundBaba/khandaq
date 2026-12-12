//! TLS trust for the fleet connection.
//!
//! - [`Trust::System`]: the OS certificate store (rustls-platform-verifier).
//! - [`Trust::CaFile`]: only the CA certificates in a PEM file.
//! - [`Trust::Fingerprint`]: exactly one server certificate, named by the
//!   SHA-256 of its DER encoding (what `khandaq-fleet` prints at start-up).
//!   The client makes one handshake that accepts only a certificate with
//!   that hash, then trusts that certificate as the sole root for real
//!   requests, so normal signature, validity and host name checks still run.

use std::path::PathBuf;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};

use crate::FleetError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trust {
    System,
    CaFile(PathBuf),
    /// Hex SHA-256 of the server certificate; `:` separators and case are ignored.
    Fingerprint(String),
}

/// Normalises a fingerprint to 64 lowercase hex characters.
pub fn normalize_fingerprint(fp: &str) -> Result<String, FleetError> {
    let hex: String = fp.chars().filter(|c| *c != ':' && !c.is_whitespace()).collect::<String>().to_ascii_lowercase();
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(hex)
    } else {
        Err(FleetError::Config("certificate fingerprint must be 64 hex characters (SHA-256)".into()))
    }
}

pub fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der).iter().map(|b| format!("{b:02x}")).collect()
}

// ring has no post-quantum key exchange; moving to aws-lc-rs is tracked separately (planned change)
#[allow(deprecated)]
pub(crate) fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Builds the ureq agent for `trust`. For a fingerprint this connects once to
/// `host:port` to fetch and check the certificate.
pub(crate) fn agent(trust: &Trust, host: &str, port: u16, timeout: std::time::Duration) -> Result<ureq::Agent, FleetError> {
    let roots = match trust {
        Trust::System => ureq::tls::RootCerts::PlatformVerifier,
        Trust::CaFile(path) => {
            let pem = std::fs::read(path).map_err(|e| FleetError::Config(format!("reading {}: {e}", path.display())))?;
            let certs: Vec<ureq::tls::Certificate<'static>> = ureq::tls::parse_pem(&pem)
                .filter_map(|item| match item {
                    Ok(ureq::tls::PemItem::Certificate(c)) => Some(c),
                    _ => None,
                })
                .collect();
            if certs.is_empty() {
                return Err(FleetError::Config(format!("{} has no PEM certificates", path.display())));
            }
            ureq::tls::RootCerts::new_with_certs(&certs)
        }
        Trust::Fingerprint(fp) => {
            let der = fetch_pinned_cert(host, port, &normalize_fingerprint(fp)?, timeout)?;
            ureq::tls::RootCerts::new_with_certs(&[ureq::tls::Certificate::from_der(&der).to_owned()])
        }
    };
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(roots)
        .unversioned_rustls_crypto_provider(provider())
        .build();
    Ok(ureq::Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(timeout))
        .max_redirects(0)
        .http_status_as_error(false)
        .https_only(true)
        .user_agent(concat!("khandaq-fleet-client/", env!("CARGO_PKG_VERSION")))
        .build()
        .into())
}

#[derive(Debug)]
struct PinVerifier {
    want: String,
    provider: Arc<rustls::crypto::CryptoProvider>,
    seen: std::sync::Mutex<Option<Vec<u8>>>,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if fingerprint(end_entity.as_ref()) == self.want {
            *self.seen.lock().unwrap_or_else(|p| p.into_inner()) = Some(end_entity.to_vec());
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("server certificate does not match the pinned fingerprint".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

fn fetch_pinned_cert(host: &str, port: u16, want: &str, timeout: std::time::Duration) -> Result<Vec<u8>, FleetError> {
    use std::io::Write;
    use std::net::{TcpStream, ToSocketAddrs};

    let provider = provider();
    let verifier = Arc::new(PinVerifier { want: want.to_owned(), provider: provider.clone(), seen: Default::default() });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| FleetError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_owned()).map_err(|e| FleetError::Config(format!("server host: {e}")))?;
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name).map_err(|e| FleetError::Tls(e.to_string()))?;

    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| FleetError::Transport(format!("resolving {host}: {e}")))?
        .next()
        .ok_or_else(|| FleetError::Transport(format!("{host} has no address")))?;
    let mut sock = TcpStream::connect_timeout(&addr, timeout).map_err(|e| FleetError::Transport(e.to_string()))?;
    sock.set_read_timeout(Some(timeout)).ok();
    sock.set_write_timeout(Some(timeout)).ok();
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).map_err(|e| FleetError::Tls(e.to_string()))?;
    }
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    let _ = sock.flush();
    let seen = verifier.seen.lock().unwrap_or_else(|p| p.into_inner()).take();
    seen.ok_or_else(|| FleetError::Tls("server presented no certificate".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_normalization() {
        let colon = "AB:".repeat(31) + "AB";
        assert_eq!(normalize_fingerprint(&colon).unwrap(), "ab".repeat(32));
        assert!(normalize_fingerprint("abcd").is_err());
        assert!(normalize_fingerprint(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn fingerprint_is_sha256_hex() {
        assert_eq!(fingerprint(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
}
