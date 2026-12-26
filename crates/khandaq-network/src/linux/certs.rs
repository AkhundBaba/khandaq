//! `net.certs.roots` on Linux: CA certificates added locally under
//! `/usr/local/share/ca-certificates` on top of the distribution's Mozilla bundle.

use khandaq_core::finding::Watched;
use khandaq_core::{CheckMeta, Finding, Severity, Targets};

use super::{LinuxCheck, check, probe};
use crate::WithSeverity;
use crate::certs::interception_tool;

pub(crate) fn roots() -> LinuxCheck {
    check(
        "net.certs.roots",
        "Locally added root certificates",
        Targets::LINUX,
        Severity::Low,
        "An extra trusted root CA lets whoever holds its key impersonate any HTTPS site to this machine.",
        60,
        probe!(sys::run),
    )
}

pub(crate) const LOCAL_CA_DIR: &str = "/usr/local/share/ca-certificates";

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes().filter(|c| !c.is_ascii_whitespace() && *c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// DER bytes of the first certificate in a PEM file.
pub(crate) fn pem_der(text: &str) -> Option<Vec<u8>> {
    let start = text.find("-----BEGIN CERTIFICATE-----")? + "-----BEGIN CERTIFICATE-----".len();
    let end = text[start..].find("-----END CERTIFICATE-----")? + start;
    base64_decode(&text[start..end])
}

/// Best-effort subject common name: the CN attribute values in DER order are
/// issuer then subject, so the last one before extensions is the subject's.
pub(crate) fn common_name(der: &[u8]) -> Option<String> {
    const CN_OID: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];
    let mut names = Vec::new();
    let mut i = 0;
    while let Some(pos) = der.get(i..).and_then(|d| d.windows(5).position(|w| w == CN_OID)) {
        let at = i + pos + 5;
        let (tag, len) = (*der.get(at)?, *der.get(at + 1)? as usize);
        if len < 0x80
            && matches!(tag, 0x0c | 0x13 | 0x14 | 0x16)
            && let Some(value) = der.get(at + 2..at + 2 + len)
        {
            names.push(String::from_utf8_lossy(value).into_owned());
        }
        i = at;
    }
    // Issuer and subject both carry a CN on nearly every CA; a lone one is the subject.
    names.get(1).or(names.first()).cloned()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalCa {
    pub file: String,
    /// Subject CN when the file is a parseable PEM certificate.
    pub name: Option<String>,
}

pub(crate) fn assess(meta: &CheckMeta, cas: &[LocalCa]) -> Vec<Finding> {
    let mut out: Vec<Finding> = cas
        .iter()
        .map(|ca| {
            let label = ca.name.as_deref().unwrap_or(&ca.file);
            let f = if interception_tool(label) || interception_tool(&ca.file) {
                meta.warn(format!("Locally trusted root '{label}' belongs to an HTTPS interception tool"))
                    .key("sum.net.certs.roots.local_interception", &[("subject", label)])
                    .with_severity(Severity::Medium)
                    .remediation(format!(
                        "If you are not actively debugging HTTPS traffic, remove {} and run sudo update-ca-certificates --fresh.",
                        ca.file
                    ))
            } else {
                meta.warn(format!("Root certificate '{label}' was added to the system trust store"))
                    .key("sum.net.certs.roots.local_added", &[("subject", label)])
                    .with_severity(Severity::Info)
                    .remediation(format!(
                        "Confirm you or your employer installed this CA; otherwise remove {} and run sudo update-ca-certificates --fresh.",
                        ca.file
                    ))
            };
            f.watch(Watched::new(format!("{}|{label}", ca.file), label))
                .evidence("file", &ca.file)
                .evidence("subject_cn", ca.name.as_deref().unwrap_or("unknown"))
        })
        .collect();
    if out.is_empty() {
        out.push(
            meta.pass(format!("No CA certificates added under {LOCAL_CA_DIR}"))
                .key("sum.net.certs.roots.local_none", &[("path", LOCAL_CA_DIR)]),
        );
    }
    out
}

#[cfg(target_os = "linux")]
mod sys {
    use std::path::Path;

    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::{LOCAL_CA_DIR, LocalCa, assess, common_name, pem_der};

    /// `update-ca-certificates` picks up `*.crt` files, including in subdirectories.
    fn collect(dir: &Path, out: &mut Vec<LocalCa>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect(&path, out);
            } else if path.extension().is_some_and(|e| e == "crt") {
                let name = std::fs::read_to_string(&path).ok().and_then(|t| pem_der(&t)).and_then(|d| common_name(&d));
                out.push(LocalCa { file: path.to_string_lossy().into_owned(), name });
            }
        }
    }

    pub fn run(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let mut cas = Vec::new();
        collect(Path::new(LOCAL_CA_DIR), &mut cas);
        cas.sort_by(|a, b| a.file.cmp(&b.file));
        Ok(assess(meta, &cas))
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;
    use crate::test_meta;

    // Self-signed (openssl req -x509), subject O=mitmproxy, CN=mitmproxy.
    const SELF_SIGNED: &str = "-----BEGIN CERTIFICATE-----
MIIBkzCCATigAwIBAgIBATAKBggqhkjOPQQDAjAoMRIwEAYDVQQKDAltaXRtcHJv
eHkxEjAQBgNVBAMMCW1pdG1wcm94eTAeFw0yNjEwMzEwNTI2MDdaFw0zNjEwMjgw
NTI2MDdaMCgxEjAQBgNVBAoMCW1pdG1wcm94eTESMBAGA1UEAwwJbWl0bXByb3h5
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEurURdjSO/sdIjoQ8fM6QSTeMQb2J
Bamb/b/0Zz0RfAQksaRaTToO8csD5liQ9wtEiy4ZO9Fvz3RXf56OrtO9D6NTMFEw
HQYDVR0OBBYEFE1DvESD4/Ee1ajU9edoYcMbWa1FMB8GA1UdIwQYMBaAFE1DvESD
4/Ee1ajU9edoYcMbWa1FMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSQAw
RgIhAIoRv/8pXkxCKYmouLSmJ9RFCuM4JXr/GmzqhYq6gNWYAiEA7hdJH7/USdMV
btW74IoEcBcGQV8ARZWuJ5TeU8EgO/M=
-----END CERTIFICATE-----
";

    // Subject CN=Sub CA, issued by CN=Corp Issuing CA.
    const ISSUED: &str = "-----BEGIN CERTIFICATE-----
MIIBXDCCAQKgAwIBAgIBAjAKBggqhkjOPQQDAjAaMRgwFgYDVQQDDA9Db3JwIElz
c3VpbmcgQ0EwHhcNMjYxMDMxMDUyNjE2WhcNMzYxMDI4MDUyNjE2WjARMQ8wDQYD
VQQDDAZTdWIgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASa2GJ4DxuGkaf5
rn1UdcK9YNe8X3xG3OdlVa0QcJ7IBFZ8ySfJhgLAVNlHCNRpwbl4ZaZ5s4qSmDkT
0GpDbnyPo0IwQDAdBgNVHQ4EFgQUe9v/xYkaCQxCiqM3mwvMEc9shIEwHwYDVR0j
BBgwFoAUSFnR8AWeQ9OaUxBxk0doh47RpXIwCgYIKoZIzj0EAwIDSAAwRQIhANai
lITvdrn0SLIId/qCUL47E34H9doUbwJPPDgyQt95AiBPBUkCtKoHkDGqNvJZ8dK9
7dhsOWWWWXcNvKv5LT5s4A==
-----END CERTIFICATE-----
";

    #[test]
    fn base64() {
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(base64_decode("aGk=\n").unwrap(), b"hi");
        assert!(base64_decode("not*base64").is_none());
    }

    #[test]
    fn cn_from_pem() {
        assert_eq!(common_name(&pem_der(SELF_SIGNED).unwrap()).as_deref(), Some("mitmproxy"));
        assert_eq!(common_name(&pem_der(ISSUED).unwrap()).as_deref(), Some("Sub CA"));
        assert!(pem_der("garbage").is_none());
    }

    #[test]
    fn findings() {
        let m = test_meta(Severity::Low);
        assert_eq!(assess(&m, &[])[0].status, Status::Pass);

        let cas = [
            LocalCa { file: format!("{LOCAL_CA_DIR}/mitm.crt"), name: Some("mitmproxy".into()) },
            LocalCa { file: format!("{LOCAL_CA_DIR}/corp/Corp_Root_CA.crt"), name: Some("Corp Root CA".into()) },
            LocalCa { file: format!("{LOCAL_CA_DIR}/broken.crt"), name: None },
        ];
        let f = assess(&m, &cas);
        assert_eq!(f.len(), 3);
        assert_eq!((f[0].status, f[0].severity), (Status::Warn, Severity::Medium));
        assert_eq!((f[1].status, f[1].severity), (Status::Warn, Severity::Info));
        assert!(f[2].summary.contains("broken.crt"));
    }
}
