//! Users' own SSH keys (`~/.ssh`, `%USERPROFILE%\.ssh`) on every OS:
//! DSA keys, RSA keys under 2048 bits, private keys without a passphrase and,
//! on Linux and macOS, private keys other users can read.
//!
//! Only a key file's header and its public half are parsed: the algorithm,
//! the RSA modulus size and whether the private part is encrypted. Nothing
//! secret is kept, logged or reported; evidence is the path, type and size.

use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};

use crate::util::with_severity;

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![Box::new(UserKeys {
        meta: CheckMeta {
            id: "os.ssh.user_keys",
            title: "Users' SSH keys",
            domain: Domain::Os,
            targets: Targets::EVERYWHERE,
            severity: Severity::Medium,
            description: "SSH keys in users' .ssh folders should be Ed25519, ECDSA or RSA of 2048 bits or more (3072 recommended), protected by a passphrase and readable only by their owner.",
            requires_admin: false,
            interval: Duration::from_secs(24 * 60 * 60),
        },
    })]
}

struct UserKeys {
    meta: CheckMeta,
}

impl Check for UserKeys {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let (keys, all_users) = live::scan(ctx.is_elevated);
        Ok(evaluate(&self.meta, &keys, all_users))
    }
}

/// What a private key file says about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    /// `ssh-rsa`, `ssh-dss`, `ssh-ed25519`, `ecdsa-sha2-nistp256`, ... or `unknown`.
    pub algorithm: String,
    /// RSA modulus size, when known.
    pub bits: Option<u32>,
    /// Whether the private part is encrypted with a passphrase.
    pub encrypted: bool,
}

/// One private key found on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyFile {
    pub path: String,
    pub info: KeyInfo,
    /// Unix permission bits; `None` on Windows.
    pub mode: Option<u32>,
}

/// Decodes standard base64, ignoring whitespace; stops at `=` or after `max` output bytes.
fn base64(text: &str, max: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut nbits) = (0u32, 0u32);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            c if c.is_ascii_whitespace() => continue,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((acc >> nbits) as u8);
            acc &= (1 << nbits) - 1;
            if out.len() >= max {
                break;
            }
        }
    }
    Some(out)
}

/// Reads SSH wire-format strings (`u32` length, bytes).
struct Wire<'a>(&'a [u8]);

impl<'a> Wire<'a> {
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = u32::from_be_bytes(self.0.get(..4)?.try_into().ok()?) as usize;
        let out = self.0.get(4..4 + len)?;
        self.0 = &self.0[4 + len..];
        Some(out)
    }

    fn text(&mut self) -> Option<String> {
        self.bytes().map(|b| String::from_utf8_lossy(b).into_owned())
    }
}

/// Algorithm and RSA size from a public key blob (`string algo, ...`).
fn public_blob(blob: &[u8]) -> Option<(String, Option<u32>)> {
    let mut w = Wire(blob);
    let algorithm = w.text()?;
    let bits = if algorithm == "ssh-rsa" {
        let _e = w.bytes()?;
        let n = w.bytes()?;
        let n: &[u8] = &n[n.iter().position(|b| *b != 0)?..];
        Some((n.len() as u32 - 1) * 8 + (8 - n[0].leading_zeros()))
    } else {
        None
    };
    Some((algorithm, bits))
}

/// A `.pub` line: `ssh-rsa AAAA... comment`.
pub fn parse_public_key(line: &str) -> Option<(String, Option<u32>)> {
    let b64 = line.split_whitespace().nth(1)?;
    public_blob(&base64(b64, 4096)?)
}

/// Recognises a private key file and reads its header. `None` for anything
/// that is not a PEM or OpenSSH private key.
pub fn parse_private_key(text: &str) -> Option<KeyInfo> {
    let start = text.find("-----BEGIN ")?;
    let rest = &text[start + "-----BEGIN ".len()..];
    let label = &rest[..rest.find("-----")?];
    let body = &rest[label.len() + 5..];
    let body = &body[..body.find("-----END").unwrap_or(body.len())];
    let pem = |algorithm: &str| KeyInfo { algorithm: algorithm.into(), bits: None, encrypted: body.contains("Proc-Type: 4,ENCRYPTED") };
    match label {
        "OPENSSH PRIVATE KEY" => {
            // The public key sits before the private section; 3 KiB covers RSA 16384.
            let data = base64(body, 3 * 1024)?;
            let mut w = Wire(data.strip_prefix(b"openssh-key-v1\0")?);
            let cipher = w.text()?;
            let _kdf = w.bytes()?;
            let _kdf_options = w.bytes()?;
            let _count = w.0.get(..4)?;
            w.0 = &w.0[4..];
            let (algorithm, bits) = public_blob(w.bytes()?)?;
            Some(KeyInfo { algorithm, bits, encrypted: cipher != "none" })
        }
        "RSA PRIVATE KEY" => Some(pem("ssh-rsa")),
        "DSA PRIVATE KEY" => Some(pem("ssh-dss")),
        "EC PRIVATE KEY" => Some(pem("ecdsa")),
        "ENCRYPTED PRIVATE KEY" => Some(KeyInfo { algorithm: "unknown".into(), bits: None, encrypted: true }),
        "PRIVATE KEY" => Some(KeyInfo { algorithm: "unknown".into(), bits: None, encrypted: false }),
        _ => None,
    }
}

/// File names in `.ssh` that are never private keys.
pub fn skip_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.ends_with(".pub") || n.starts_with("known_hosts") || n.starts_with("authorized_keys") || n == "config" || n == "environment"
}

pub fn evaluate(meta: &CheckMeta, keys: &[KeyFile], all_users: bool) -> Vec<Finding> {
    let scope = if all_users { "all users" } else { "current user only" };
    let mut out = Vec::new();
    for k in keys {
        let path = k.path.as_str();
        let with = |f: Finding| {
            let f = f.evidence("path", path).evidence("algorithm", &k.info.algorithm).evidence("scope", scope);
            match k.info.bits {
                Some(b) => f.evidence("bits", b),
                None => f,
            }
        };
        if k.info.algorithm == "ssh-dss" {
            out.push(with(
                meta.fail(format!("DSA SSH key: {path}"))
                    .key("sum.os.ssh.user_keys.dsa", &[("path", path)])
                    .remediation("DSA keys are obsolete and OpenSSH no longer accepts them. Make a new key with `ssh-keygen -t ed25519`, install it where this one is used, then delete the old one."),
            ));
        }
        if let Some(bits) = k.info.bits.filter(|b| k.info.algorithm == "ssh-rsa" && *b < 2048) {
            let n = bits.to_string();
            out.push(with(
                meta.fail(format!("RSA SSH key of only {bits} bits: {path}"))
                    .key("sum.os.ssh.user_keys.rsa_short", &[("path", path), ("bits", &n)])
                    .remediation("Make a new key with `ssh-keygen -t ed25519` (or RSA with `-b 3072` or more), install it where this one is used, then delete the old one."),
            ));
        }
        if !k.info.encrypted {
            out.push(with(with_severity(
                meta.warn(format!("SSH private key without a passphrase: {path}"))
                    .key("sum.os.ssh.user_keys.no_passphrase", &[("path", path)])
                    .remediation("Add a passphrase with `ssh-keygen -p -f <key file>`; an SSH agent saves typing it every time."),
                Severity::Low,
            )));
        }
        if let Some(mode) = k.mode.filter(|m| m & 0o077 != 0) {
            let m = format!("{:o}", mode & 0o777);
            out.push(with(
                meta.fail(format!("SSH private key readable by other users ({m}): {path}"))
                    .key("sum.os.ssh.user_keys.loose", &[("path", path), ("mode", &m)])
                    .remediation("Run `chmod 600` on the key file (and `chmod 700 ~/.ssh`)."),
            ));
        }
    }
    if out.is_empty() {
        let n = keys.len();
        let f = if n == 0 {
            meta.pass("No SSH private keys found").key("sum.os.ssh.user_keys.none", &[])
        } else {
            meta.pass(format!("{n} SSH private {} checked; none is weak", khandaq_core::plural(n, "key", "keys")))
                .key("sum.os.ssh.user_keys.ok", &[("n", &n.to_string())])
        };
        out.push(f.evidence("scope", scope));
    }
    out
}

/// Reads one `.ssh` folder. Files over 64 KiB are not keys.
fn read_dir(dir: &std::path::Path, out: &mut Vec<KeyFile>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Ok(meta) = e.metadata() else { continue };
        if skip_name(&name) || !meta.is_file() || meta.len() > 64 * 1024 {
            continue;
        }
        let path = e.path();
        let Ok(bytes) = std::fs::read(&path) else { continue };
        let Some(mut info) = parse_private_key(&String::from_utf8_lossy(&bytes)) else { continue };
        if info.bits.is_none() || info.algorithm == "unknown" {
            let public = std::fs::read_to_string(dir.join(format!("{name}.pub"))).ok();
            if let Some((algorithm, bits)) = public.as_deref().and_then(parse_public_key) {
                info.algorithm = algorithm;
                info.bits = bits;
            }
        }
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            Some(meta.permissions().mode())
        };
        #[cfg(not(unix))]
        let mode = None;
        out.push(KeyFile { path: path.display().to_string(), info, mode });
    }
}

#[cfg(windows)]
mod live {
    use std::path::PathBuf;

    use super::{KeyFile, read_dir};
    use crate::users::is_user_sid;
    use crate::util::win;

    const PROFILE_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

    /// Every user profile when elevated, else the current user's.
    pub fn scan(elevated: bool) -> (Vec<KeyFile>, bool) {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let profiles: Vec<PathBuf> = win::open(&win::hklm(), PROFILE_LIST)
            .filter(|_| elevated)
            .map(|list| {
                list.enum_keys()
                    .filter_map(Result::ok)
                    .filter(|sid| is_user_sid(sid))
                    .filter_map(|sid| list.open_subkey(&sid).ok()?.get_value::<String, _>("ProfileImagePath").ok())
                    .map(|p| PathBuf::from(p.replace("%SystemDrive%", &drive).replace("%systemdrive%", &drive)))
                    .collect()
            })
            .unwrap_or_default();
        let all_users = !profiles.is_empty();
        let homes = if all_users { profiles } else { std::env::var_os("USERPROFILE").map(PathBuf::from).into_iter().collect() };
        let mut out = Vec::new();
        for home in homes {
            read_dir(&home.join(".ssh"), &mut out);
        }
        (out, all_users)
    }
}

#[cfg(unix)]
mod live {
    use std::path::PathBuf;

    use super::{KeyFile, read_dir};

    /// Home folders of root and login users (Linux: `/etc/passwd`; macOS: `/Users`).
    fn homes() -> Vec<PathBuf> {
        if cfg!(target_os = "macos") {
            let mut out = vec![PathBuf::from("/var/root")];
            if let Ok(entries) = std::fs::read_dir("/Users") {
                out.extend(
                    entries
                        .flatten()
                        .filter(|e| {
                            let n = e.file_name();
                            let n = n.to_string_lossy();
                            !n.starts_with('.') && n != "Shared"
                        })
                        .map(|e| e.path()),
                );
            }
            return out;
        }
        let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
        passwd
            .lines()
            .filter_map(|line| {
                let f: Vec<&str> = line.split(':').collect();
                let uid: u32 = f.get(2)?.parse().ok()?;
                (uid == 0 || (1000..65534).contains(&uid)).then(|| PathBuf::from(f.get(5)?))
            })
            .collect()
    }

    /// Every home whose `.ssh` this account can read; all of them when elevated.
    pub fn scan(elevated: bool) -> (Vec<KeyFile>, bool) {
        let mut out = Vec::new();
        let homes = if elevated { homes() } else { std::env::var_os("HOME").map(PathBuf::from).into_iter().collect() };
        for home in homes {
            read_dir(&home.join(".ssh"), &mut out);
        }
        (out, elevated)
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;

    fn meta() -> CheckMeta {
        checks()[0].meta().clone()
    }

    /// Builds an OpenSSH private key file around a public blob (private section is filler).
    fn openssh_key(cipher: &str, public: &[u8]) -> String {
        fn s(out: &mut Vec<u8>, b: &[u8]) {
            out.extend((b.len() as u32).to_be_bytes());
            out.extend(b);
        }
        let mut d = b"openssh-key-v1\0".to_vec();
        s(&mut d, cipher.as_bytes());
        s(&mut d, if cipher == "none" { b"none" } else { b"bcrypt" });
        s(&mut d, b"");
        d.extend(1u32.to_be_bytes());
        s(&mut d, public);
        s(&mut d, &[0u8; 64]);
        format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n", encode(&d))
    }

    fn encode(d: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in d.chunks(3) {
            let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
            for i in 0..4 {
                out.push(if i <= c.len() { T[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
            }
        }
        out
    }

    fn rsa_blob(bits: usize) -> Vec<u8> {
        let mut b = Vec::new();
        for part in [&b"ssh-rsa"[..], &[1, 0, 1][..], &[&[0u8][..], &[0x80], &vec![0u8; bits / 8 - 1][..]].concat()[..]] {
            b.extend((part.len() as u32).to_be_bytes());
            b.extend(part);
        }
        b
    }

    fn named_blob(name: &str) -> Vec<u8> {
        let mut b = (name.len() as u32).to_be_bytes().to_vec();
        b.extend(name.as_bytes());
        b.extend([0, 0, 0, 1, 7]);
        b
    }

    #[test]
    fn reads_openssh_and_pem_headers() {
        let k = parse_private_key(&openssh_key("none", &rsa_blob(1024))).unwrap();
        assert_eq!(k, KeyInfo { algorithm: "ssh-rsa".into(), bits: Some(1024), encrypted: false });
        let k = parse_private_key(&openssh_key("aes256-ctr", &rsa_blob(3072))).unwrap();
        assert_eq!((k.bits, k.encrypted), (Some(3072), true));
        let k = parse_private_key(&openssh_key("none", &named_blob("ssh-ed25519"))).unwrap();
        assert_eq!((k.algorithm.as_str(), k.bits), ("ssh-ed25519", None));

        let pem =
            "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n";
        assert_eq!(parse_private_key(pem).unwrap(), KeyInfo { algorithm: "ssh-rsa".into(), bits: None, encrypted: true });
        let dsa = "-----BEGIN DSA PRIVATE KEY-----\nAAAA\n-----END DSA PRIVATE KEY-----\n";
        assert_eq!(parse_private_key(dsa).unwrap().algorithm, "ssh-dss");
        assert!(!parse_private_key(dsa).unwrap().encrypted);
        assert!(parse_private_key("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n").is_none());
        assert!(parse_private_key("Host example\n  User alice\n").is_none());

        let public = format!("ssh-rsa {} alice@example", encode(&rsa_blob(2048)));
        assert_eq!(parse_public_key(&public), Some(("ssh-rsa".into(), Some(2048))));
        assert!(skip_name("id_ed25519.pub") && skip_name("known_hosts.old") && !skip_name("id_rsa"));
    }

    #[test]
    fn decisions() {
        let m = meta();
        let key = |algorithm: &str, bits, encrypted, mode| KeyFile {
            path: "/home/alice/.ssh/id_x".into(),
            info: KeyInfo { algorithm: algorithm.into(), bits, encrypted },
            mode,
        };
        let f = evaluate(&m, &[], true);
        assert_eq!((f.len(), f[0].status), (1, Status::Pass));
        let f = evaluate(&m, &[key("ssh-ed25519", None, true, Some(0o600)), key("ssh-rsa", Some(2048), true, None)], true);
        assert_eq!((f.len(), f[0].status, f[0].summary.as_str()), (1, Status::Pass, "2 SSH private keys checked; none is weak"));

        let f = evaluate(&m, &[key("ssh-dss", None, true, None)], false);
        assert_eq!((f[0].status, f[0].severity), (Status::Fail, Severity::Medium));
        assert_eq!(f[0].evidence["scope"], "current user only");

        let f = evaluate(&m, &[key("ssh-rsa", Some(1024), false, Some(0o644))], true);
        let statuses: Vec<_> = f.iter().map(|f| (f.status, f.severity)).collect();
        assert_eq!(statuses, [(Status::Fail, Severity::Medium), (Status::Warn, Severity::Low), (Status::Fail, Severity::Medium)]);
        assert_eq!(f[0].summary, "RSA SSH key of only 1024 bits: /home/alice/.ssh/id_x");
        assert_eq!(f[2].summary, "SSH private key readable by other users (644): /home/alice/.ssh/id_x");
    }
}
