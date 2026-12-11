//! Server TLS: a configured certificate and key, or with `--dev` a
//! self-signed certificate for localhost kept in the data folder (so its
//! fingerprint stays the same across restarts and agents can pin it).

use std::fs;
use std::path::Path;
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};

use crate::util;

pub struct TlsMaterial {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
}

impl TlsMaterial {
    pub fn from_files(cert: &Path, key: &Path) -> Result<Self, String> {
        let cert_pem = fs::read(cert).map_err(|e| format!("reading {}: {e}", cert.display()))?;
        let key_pem = fs::read(key).map_err(|e| format!("reading {}: {e}", key.display()))?;
        Ok(Self { cert_pem, key_pem })
    }

    /// Loads `dev-cert.pem`/`dev-key.pem` from `dir`, creating them first if needed.
    pub fn dev(dir: &Path) -> Result<Self, String> {
        let (cert, key) = (dir.join("dev-cert.pem"), dir.join("dev-key.pem"));
        if cert.exists() && key.exists() {
            return Self::from_files(&cert, &key);
        }
        let mut names = vec!["localhost".to_owned(), "127.0.0.1".to_owned(), "::1".to_owned()];
        if let Some(h) = host_name() {
            names.push(h);
        }
        let ck = rcgen::generate_simple_self_signed(names).map_err(|e| format!("generating dev certificate: {e}"))?;
        let m = Self { cert_pem: ck.cert.pem().into_bytes(), key_pem: ck.signing_key.serialize_pem().into_bytes() };
        write_private(&key, &m.key_pem).map_err(|e| format!("writing {}: {e}", key.display()))?;
        fs::write(&cert, &m.cert_pem).map_err(|e| format!("writing {}: {e}", cert.display()))?;
        Ok(m)
    }

    pub fn certs(&self) -> Result<Vec<CertificateDer<'static>>, String> {
        let certs: Vec<_> =
            CertificateDer::pem_slice_iter(&self.cert_pem).collect::<Result<_, _>>().map_err(|e| format!("certificate PEM: {e}"))?;
        if certs.is_empty() {
            return Err("certificate file has no certificates".into());
        }
        Ok(certs)
    }

    /// SHA-256 of the leaf certificate, lowercase hex: what agents pin.
    pub fn fingerprint(&self) -> Result<String, String> {
        Ok(util::hex(&Sha256::digest(self.certs()?[0].as_ref())))
    }

    pub fn server_config(&self) -> Result<Arc<rustls::ServerConfig>, String> {
        let key = PrivateKeyDer::from_pem_slice(&self.key_pem).map_err(|e| format!("private key PEM: {e}"))?;
        // ring has no post-quantum key exchange; moving to aws-lc-rs is tracked separately (planned change)
        #[allow(deprecated)]
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(self.certs()?, key)
            .map_err(|e| format!("certificate and key: {e}"))?;
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Arc::new(config))
    }
}

fn host_name() -> Option<String> {
    #[cfg(windows)]
    let name = std::env::var("COMPUTERNAME").ok();
    #[cfg(not(windows))]
    let name = fs::read_to_string("/proc/sys/kernel/hostname").ok().map(|s| s.trim().to_owned());
    name.map(|n| n.to_ascii_lowercase()).filter(|n| khandaq_fleet_proto::valid_hostname(n))
}

#[cfg(unix)]
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    f.write_all(bytes)
}

#[cfg(not(unix))]
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    fs::write(path, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_cert_is_created_once_and_loads() {
        let dir = tempfile::tempdir().unwrap();
        let a = TlsMaterial::dev(dir.path()).unwrap();
        let b = TlsMaterial::dev(dir.path()).unwrap();
        assert_eq!(a.fingerprint().unwrap(), b.fingerprint().unwrap());
        assert_eq!(a.fingerprint().unwrap().len(), 64);
        a.server_config().unwrap();
    }
}
