//! Users' own SSH keys (`~/.ssh`, `%USERPROFILE%\.ssh`) on every OS: DSA
//! keys and RSA keys under 2048 bits, in key pairs (`*.pub`) and in
//! `authorized_keys`, and on Linux and macOS private keys other users can read.
//!
//! Only public files are read. A private key file is never opened: its
//! permissions come from file metadata. Whether a private key has a
//! passphrase would mean reading it, which waits for the secrets-at-rest
//! decision and its Privacy switch. Evidence is the path, type and size.

use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![Box::new(UserKeys {
        meta: CheckMeta {
            id: "os.ssh.user_keys",
            title: "Users' SSH keys",
            domain: Domain::Os,
            targets: Targets::EVERYWHERE,
            severity: Severity::Medium,
            description: "SSH keys in users' .ssh folders and authorized_keys should be Ed25519, ECDSA or RSA of 2048 bits or more (3072 recommended), and private keys readable only by their owner.",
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
        // Profiles reached through a link are said to be unchecked, never a silent pass.
        Ok(khandaq_core::safe::userfile::report_linked(&self.meta, evaluate(&self.meta, &keys, all_users)))
    }
}

/// One public key found on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyFile {
    /// The `.pub` file, or `authorized_keys:<line>`.
    pub path: String,
    /// `ssh-rsa`, `ssh-dss`, `ssh-ed25519`, `sk-ssh-ed25519@openssh.com`, ...
    pub algorithm: String,
    /// RSA modulus size.
    pub bits: Option<u32>,
    /// Unix permission bits of the matching private key file, from metadata only.
    pub private_mode: Option<u32>,
}

/// Decodes standard base64, ignoring whitespace; stops at `=`.
fn base64(text: &str) -> Option<Vec<u8>> {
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
        }
    }
    Some(out)
}

/// Reads one SSH wire-format string (`u32` length, bytes).
fn wire<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = u32::from_be_bytes(data.get(..4)?.try_into().ok()?) as usize;
    let out = data.get(4..4 + len)?;
    *data = &data[4 + len..];
    Some(out)
}

/// Algorithm and RSA size from a public key blob.
fn public_blob(mut blob: &[u8]) -> Option<(String, Option<u32>)> {
    let algorithm = String::from_utf8_lossy(wire(&mut blob)?).into_owned();
    let bits = if algorithm == "ssh-rsa" {
        let _e = wire(&mut blob)?;
        let n = wire(&mut blob)?;
        let n: &[u8] = &n[n.iter().position(|b| *b != 0)?..];
        Some((n.len() as u32 - 1) * 8 + (8 - n[0].leading_zeros()))
    } else {
        None
    };
    Some((algorithm, bits))
}

/// A public key line, `.pub` or `authorized_keys` (which may start with
/// options such as `from="..."`): the first word that names a key type,
/// then its base64 blob. Comments and blank lines are `None`.
pub fn parse_public_key(line: &str) -> Option<(String, Option<u32>)> {
    let line = line.trim();
    if line.starts_with('#') {
        return None;
    }
    let words: Vec<&str> = line.split_whitespace().collect();
    let at = words.iter().position(|w| w.starts_with("ssh-") || w.starts_with("ecdsa-") || w.starts_with("sk-"))?;
    public_blob(&base64(words.get(at + 1)?)?)
}

/// `authorized_keys` files, whose keys may log in to this account.
pub fn is_authorized_keys(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == "authorized_keys" || n == "authorized_keys2" || n == "administrators_authorized_keys"
}

pub fn evaluate(meta: &CheckMeta, keys: &[KeyFile], all_users: bool) -> Vec<Finding> {
    let scope = if all_users { "all users" } else { "current user only" };
    let mut out = Vec::new();
    for k in keys {
        let path = k.path.as_str();
        let with = |f: Finding| {
            let f = f.evidence("path", path).evidence("algorithm", &k.algorithm).evidence("scope", scope);
            match k.bits {
                Some(b) => f.evidence("bits", b),
                None => f,
            }
        };
        if k.algorithm == "ssh-dss" {
            out.push(with(
                meta.fail(format!("DSA SSH key: {path}"))
                    .key("sum.os.ssh.user_keys.dsa", &[("path", path)])
                    .remediation("DSA keys are obsolete and OpenSSH no longer accepts them. Make a new key with `ssh-keygen -t ed25519`, install it where this one is used, then delete the old one."),
            ));
        }
        if let Some(bits) = k.bits.filter(|b| k.algorithm == "ssh-rsa" && *b < 2048) {
            let n = bits.to_string();
            out.push(with(
                meta.fail(format!("RSA SSH key of only {bits} bits: {path}"))
                    .key("sum.os.ssh.user_keys.rsa_short", &[("path", path), ("bits", &n)])
                    .remediation("Make a new key with `ssh-keygen -t ed25519` (or RSA with `-b 3072` or more), install it where this one is used, then delete the old one."),
            ));
        }
        if let Some(mode) = k.private_mode.filter(|m| m & 0o077 != 0) {
            let m = format!("{:o}", mode & 0o777);
            out.push(with(
                meta.fail(format!("SSH private key readable by other users ({m}): {path}"))
                    .key("sum.os.ssh.user_keys.loose", &[("path", path), ("mode", &m)])
                    .remediation("Run `chmod 600` on the private key file (and `chmod 700 ~/.ssh`)."),
            ));
        }
    }
    if out.is_empty() {
        let n = keys.len();
        let f = if n == 0 {
            meta.pass("No SSH keys found").key("sum.os.ssh.user_keys.none", &[])
        } else {
            meta.pass(format!("{n} SSH {} checked; none is weak", khandaq_core::plural(n, "key", "keys")))
                .key("sum.os.ssh.user_keys.ok", &[("n", &n.to_string())])
        };
        out.push(f.evidence("scope", scope));
    }
    out
}

/// Reads the public files of one `.ssh` folder. Files over 256 KiB are skipped.
fn read_ssh_dir(dir: &std::path::Path, out: &mut Vec<KeyFile>) {
    // Listed without following links (on Windows through handles, never past one partway).
    let Some(entries) = khandaq_core::safe::userfile::list(dir) else { return };
    for (name, _) in entries {
        let path = dir.join(&name);
        let name = name.to_string_lossy().into_owned();
        if name.to_ascii_lowercase().ends_with(".pub") {
            read_public(&path, false, out);
        } else if is_authorized_keys(&name) {
            read_public(&path, true, out);
        }
    }
}

/// A regular file, not a symlink: the agent runs as root or SYSTEM, so a
/// user's `x.pub` linked to a root-only file must not be followed.
fn regular_file(path: &std::path::Path) -> Option<std::fs::Metadata> {
    // path-ok: after `userfile::kind` (see `read_public`); the size and Unix mode bits.
    std::fs::symlink_metadata(path).ok().filter(|m| m.file_type().is_file())
}

/// One `.pub` or `authorized_keys` file. Never opens the private key: only
/// its metadata, for the permission bits.
fn read_public(path: &std::path::Path, authorized: bool, out: &mut Vec<KeyFile>) {
    // shortcut: checked then opened, so a link swapped in between is followed; upgrade to O_NOFOLLOW opens if that matters.
    // `kind` first: on Windows it refuses a link partway, which `symlink_metadata` would follow.
    if khandaq_core::safe::userfile::kind(path) != Some(khandaq_core::safe::userfile::Kind::File)
        || regular_file(path).is_none_or(|m| m.len() > 256 * 1024)
    {
        return;
    }
    // path-ok: the shortcut above.
    let Ok(text) = std::fs::read_to_string(path) else { return };
    let private_mode = if authorized { None } else { private_mode(&path.with_extension("")) };
    for (i, line) in text.lines().enumerate() {
        let Some((algorithm, bits)) = parse_public_key(line) else { continue };
        let path = if authorized { format!("{}:{}", path.display(), i + 1) } else { path.display().to_string() };
        out.push(KeyFile { path, algorithm, bits, private_mode });
        if !authorized {
            break;
        }
    }
}

#[cfg(unix)]
fn private_mode(path: &std::path::Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    regular_file(path).map(|m| m.permissions().mode())
}

#[cfg(not(unix))]
fn private_mode(_path: &std::path::Path) -> Option<u32> {
    None
}

#[cfg(windows)]
mod live {
    use std::path::PathBuf;

    use super::{KeyFile, read_public, read_ssh_dir};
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
            read_ssh_dir(&home.join(".ssh"), &mut out);
        }
        // OpenSSH Server's keys for members of Administrators.
        if all_users {
            let data = std::env::var("ProgramData").unwrap_or_else(|_| format!(r"{drive}\ProgramData"));
            read_public(&PathBuf::from(data).join(r"ssh\administrators_authorized_keys"), true, &mut out);
        }
        (out, all_users)
    }
}

#[cfg(unix)]
mod live {
    use std::path::PathBuf;

    use super::{KeyFile, read_ssh_dir};

    /// Home folders of root and login users (Linux: `/etc/passwd`; macOS: `/Users`).
    fn homes() -> Vec<PathBuf> {
        if cfg!(target_os = "macos") {
            let mut out = vec![PathBuf::from("/var/root")];
            // path-ok: the profiles root is machine-wide.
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
        // path-ok: root's own file.
        let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
        passwd
            .lines()
            .filter_map(|line| {
                let f: Vec<&str> = line.split(':').collect();
                let uid: u32 = f.get(2)?.parse().ok()?;
                (uid == 0 || (1000..65534).contains(&uid)).then_some(PathBuf::from(f.get(5)?))
            })
            .collect()
    }

    /// Every home whose `.ssh` this account can read; all of them when elevated.
    pub fn scan(elevated: bool) -> (Vec<KeyFile>, bool) {
        let mut out = Vec::new();
        let homes = if elevated { homes() } else { std::env::var_os("HOME").map(PathBuf::from).into_iter().collect() };
        for home in homes {
            read_ssh_dir(&home.join(".ssh"), &mut out);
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

    fn string(b: &mut Vec<u8>, part: &[u8]) {
        b.extend((part.len() as u32).to_be_bytes());
        b.extend(part);
    }

    fn rsa_blob(bits: usize) -> Vec<u8> {
        let mut b = Vec::new();
        string(&mut b, b"ssh-rsa");
        string(&mut b, &[1, 0, 1]);
        let mut n = vec![0u8, 0x80];
        n.extend(vec![0u8; bits / 8 - 1]);
        string(&mut b, &n);
        b
    }

    fn named_blob(name: &str) -> Vec<u8> {
        let mut b = Vec::new();
        string(&mut b, name.as_bytes());
        string(&mut b, &[7; 32]);
        b
    }

    #[test]
    fn reads_public_key_lines() {
        let rsa = |bits| format!("ssh-rsa {} alice@example", encode(&rsa_blob(bits)));
        assert_eq!(parse_public_key(&rsa(2048)), Some(("ssh-rsa".into(), Some(2048))));
        assert_eq!(parse_public_key(&rsa(1024)), Some(("ssh-rsa".into(), Some(1024))));
        // authorized_keys options before the key type.
        let opts = format!("from=\"10.0.0.0/8\",no-pty {}", rsa(3072));
        assert_eq!(parse_public_key(&opts), Some(("ssh-rsa".into(), Some(3072))));
        let sk = format!("sk-ssh-ed25519@openssh.com {} yubikey", encode(&named_blob("sk-ssh-ed25519@openssh.com")));
        assert_eq!(parse_public_key(&sk), Some(("sk-ssh-ed25519@openssh.com".into(), None)));
        assert_eq!(parse_public_key("# comment"), None);
        assert_eq!(parse_public_key(""), None);
        assert_eq!(parse_public_key("ssh-rsa not*base64"), None);
        assert!(is_authorized_keys("authorized_keys") && is_authorized_keys("administrators_authorized_keys"));
        assert!(!is_authorized_keys("known_hosts"));
    }

    /// A junction at `link` to `target` (any user can make one).
    #[cfg(windows)]
    fn junction(target: &std::path::Path, link: &std::path::Path) {
        std::fs::create_dir(link).unwrap();
        khandaq_core::safe::windows::set_mount_point(link, target).unwrap();
    }

    /// Windows: a `.ssh` folder reached through a junction partway is not read.
    #[cfg(windows)]
    #[test]
    fn never_reads_past_a_junction_partway() {
        let dir = std::env::temp_dir().join(format!("khandaq-sshkeys-partway-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("real").join(".ssh")).unwrap();
        std::fs::write(dir.join("real").join(".ssh").join("id_rsa.pub"), format!("ssh-rsa {} a@example\n", encode(&rsa_blob(1024))))
            .unwrap();
        junction(&dir.join("real"), &dir.join("link"));
        let (mut direct, mut via) = (Vec::new(), Vec::new());
        read_ssh_dir(&dir.join("real").join(".ssh"), &mut direct);
        read_ssh_dir(&dir.join("link").join(".ssh"), &mut via);
        assert!(dir.join("link").join(".ssh").join("id_rsa.pub").exists(), "the junction works");
        let mut one = Vec::new();
        read_public(&dir.join("link").join(".ssh").join("id_rsa.pub"), false, &mut one);
        let _ = std::fs::remove_dir(dir.join("link"));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(direct.len(), 1);
        assert!(via.is_empty() && one.is_empty());
    }

    /// Re-review: the root/SYSTEM agent must not follow a user's symlinks.
    #[test]
    fn reads_regular_files_only() {
        let dir = std::env::temp_dir().join(format!("khandaq-sshkeys-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("folder.pub")).unwrap();
        let line = format!("ssh-rsa {} alice@example\n", encode(&rsa_blob(1024)));
        std::fs::write(dir.join("id_rsa.pub"), &line).unwrap();
        #[cfg(unix)]
        {
            let outside = dir.join("outside");
            std::fs::create_dir(&outside).unwrap();
            std::fs::write(outside.join("secret"), &line).unwrap();
            std::os::unix::fs::symlink(outside.join("secret"), dir.join("linked.pub")).unwrap();
            std::os::unix::fs::symlink(outside.join("secret"), dir.join("authorized_keys")).unwrap();
            std::os::unix::fs::symlink(outside.join("secret"), dir.join("id_rsa")).unwrap();
        }
        let mut out = Vec::new();
        read_ssh_dir(&dir, &mut out);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(out.len(), 1, "{out:?}");
        assert!(out[0].path.ends_with("id_rsa.pub"));
        assert_eq!(out[0].bits, Some(1024));
        assert_eq!(out[0].private_mode, None, "a symlinked private key is not stat'ed through the link");
    }

    #[test]
    fn decisions() {
        let m = meta();
        let key = |algorithm: &str, bits, private_mode| KeyFile {
            path: "/home/alice/.ssh/id_x.pub".into(),
            algorithm: algorithm.into(),
            bits,
            private_mode,
        };
        let f = evaluate(&m, &[], true);
        assert_eq!((f.len(), f[0].status), (1, Status::Pass));
        let good = [
            key("ssh-ed25519", None, Some(0o100600)),
            key("ssh-rsa", Some(2048), None),
            // FIDO keys are hardware handles: nothing to flag.
            key("sk-ssh-ed25519@openssh.com", None, Some(0o600)),
        ];
        let f = evaluate(&m, &good, true);
        assert_eq!((f.len(), f[0].status, f[0].summary.as_str()), (1, Status::Pass, "3 SSH keys checked; none is weak"));

        let f = evaluate(&m, &[key("ssh-dss", None, None)], false);
        assert_eq!((f[0].status, f[0].severity), (Status::Fail, Severity::Medium));
        assert_eq!(f[0].evidence["scope"], "current user only");

        let f = evaluate(&m, &[key("ssh-rsa", Some(1024), Some(0o100644))], true);
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].summary, "RSA SSH key of only 1024 bits: /home/alice/.ssh/id_x.pub");
        assert_eq!(f[1].summary, "SSH private key readable by other users (644): /home/alice/.ssh/id_x.pub");
        assert_eq!(f[0].evidence["bits"], "1024");
    }
}
