//! The agent's own binaries against their installed manifest.
//!
//! The packages install `khandaq-binaries.sha256` (`sha256sum` format:
//! `<hex>  <file name>`) next to `khandaq-agent` — in the install folder on
//! Windows, `/usr/lib/khandaq/` on Linux, `/usr/local/libexec/al-khandaq/`
//! on macOS — and, for signed releases,
//! `khandaq-binaries.sha256.sig`, a release-key signature
//! (`khandaq_licence::files`). At start the agent checks the signature,
//! then hashes every file the manifest lists.
//!
//! This detects a binary replaced or patched on disk after installation
//! (by malware, a careless copy, a half-finished update). It is not
//! prevention: whoever can replace the agent can also run it with a
//! different manifest, which is why a signature that does not verify with
//! the release key counts as a failure, and why the result also goes into
//! the audit trail. An unsigned manifest (development and internal builds)
//! is checked but reported as a warning.

use std::path::{Path, PathBuf};

use khandaq_core::{CheckMeta, Finding, Severity, Status};
use serde::Serialize;

pub const MANIFEST: &str = "khandaq-binaries.sha256";

/// What [`verify`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Report {
    /// Where the manifest was looked for (and found, if `found`).
    pub manifest: Option<PathBuf>,
    pub found: bool,
    /// `Some(true)` signed by a trusted key, `Some(false)` a signature that does not verify, `None` unsigned.
    pub signed: Option<bool>,
    /// Files hashed and matching.
    pub verified: Vec<String>,
    /// Tampering or damage: a hash that does not match, a bad signature, an unreadable file or manifest.
    pub problems: Vec<String>,
    /// Listed files found in none of the install folders (not tampering: an
    /// optional component may be absent, or the layout differs).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing: Vec<String>,
    /// Who besides SYSTEM/Administrators (root) could replace the programs:
    /// write access to the install folder or a program in it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub writable_by_others: Vec<String>,
}

impl Report {
    /// Nothing wrong (a missing manifest is not "wrong", see [`finding`]).
    pub fn ok(&self) -> bool {
        self.problems.is_empty() && self.signed != Some(false) && self.writable_by_others.is_empty()
    }
}

/// Folders the manifest may be in, nearest first.
fn candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf)) {
        out.push(dir);
    }
    if cfg!(target_os = "linux") {
        out.push(PathBuf::from("/usr/lib/khandaq"));
    }
    if cfg!(target_os = "macos") {
        // The agent may run through its /usr/local/bin link.
        out.push(PathBuf::from(MACOS_LIBEXEC));
    }
    out
}

/// Where the macOS package installs the agent.
pub const MACOS_LIBEXEC: &str = "/usr/local/libexec/al-khandaq";

/// Checks the manifest installed for this binary, and who can write to the programs.
pub fn verify_installed() -> Report {
    let mut r = verify_manifest();
    r.writable_by_others = program_acl::writable_by_others();
    #[cfg(target_os = "macos")]
    if let Some(problem) = macos_code_signature() {
        r.problems.push(problem);
    }
    r
}

/// macOS: the agent's own code signature still verifies (`codesign
/// --verify --strict`). Every macOS binary is signed, at least ad hoc by the
/// linker, so a failure means the file changed after it was built.
#[cfg(target_os = "macos")]
fn macos_code_signature() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    let out = std::process::Command::new("/usr/bin/codesign").args(["--verify", "--strict", "--"]).arg(&exe).output().ok()?;
    (!out.status.success())
        .then(|| format!("{}: code signature does not verify ({})", exe.display(), String::from_utf8_lossy(&out.stderr).trim()))
}

/// Where a package puts the programs; see `packaging/` (build-linux.sh,
/// build-macos.sh, windows/AlKhandaq.iss and Product.wxs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    Windows,
    Linux,
    MacOs,
}

/// Folders searched for the files the manifest lists by bare name, `dir`
/// (the manifest's folder) first.
///
/// - Windows: `{app}` (agent, scan worker, app, tray) and `{app}\bin` (the CLI, alone there so only it is on PATH).
/// - Linux: `/usr/bin` (agent, CLI, tray) and `/usr/lib/khandaq` (scan worker).
/// - macOS: `/usr/local/libexec/al-khandaq` (agent, scan worker, approve helper) and `/usr/local/bin` (the CLI).
pub fn program_dirs(layout: Layout, dir: &Path) -> Vec<PathBuf> {
    let mut out = vec![dir.to_path_buf()];
    match layout {
        Layout::Windows => out.push(dir.join("bin")),
        Layout::Linux => out.extend([PathBuf::from("/usr/bin"), PathBuf::from("/usr/lib/khandaq")]),
        Layout::MacOs => out.extend([PathBuf::from(MACOS_LIBEXEC), PathBuf::from("/usr/local/bin")]),
    }
    out
}

fn verify_manifest() -> Report {
    for dir in candidates() {
        if dir.join(MANIFEST).is_file() {
            let layout = if cfg!(target_os = "linux") {
                Layout::Linux
            } else if cfg!(target_os = "macos") {
                Layout::MacOs
            } else {
                Layout::Windows
            };
            return verify(&dir.join(MANIFEST), &program_dirs(layout, &dir), &release_file_keys());
        }
    }
    Report { manifest: candidates().first().map(|d| d.join(MANIFEST)), ..Default::default() }
}

fn release_file_keys() -> Vec<khandaq_licence::PublicKey> {
    khandaq_licence::files::parse_keys(include_str!("../../../packaging/keys/release-files.pub"))
}

/// Parses `sha256sum` lines: `<64 hex> <space><space or *><name>`.
pub fn parse(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (hash, rest) = line.split_at_checked(64).ok_or_else(|| format!("line {}: too short", n + 1))?;
        let name =
            rest.strip_prefix("  ").or_else(|| rest.strip_prefix(" *")).ok_or_else(|| format!("line {}: not `hash  name`", n + 1))?;
        if !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("line {}: not a SHA-256", n + 1));
        }
        // Plain names only: the manifest must not point outside the install folders.
        if name.is_empty() || name.contains(['/', '\\']) || name == "." || name == ".." {
            return Err(format!("line {}: {name:?} is not a plain file name", n + 1));
        }
        out.push((hash.to_ascii_lowercase(), name.to_string()));
    }
    if out.is_empty() {
        return Err("the manifest lists no files".into());
    }
    Ok(out)
}

/// Checks `manifest` (and its `.sig`, against `keys`), finding each listed
/// file in the first of `dirs` that has it.
pub fn verify(manifest: &Path, dirs: &[PathBuf], keys: &[khandaq_licence::PublicKey]) -> Report {
    let mut r = Report { manifest: Some(manifest.to_path_buf()), found: true, ..Default::default() };
    let text = match std::fs::read(manifest) {
        Ok(t) => t,
        Err(e) => {
            r.problems.push(format!("cannot read the manifest: {e}"));
            return r;
        }
    };
    let sig_path = manifest.with_file_name(format!("{MANIFEST}.sig"));
    if let Ok(sig) = std::fs::read_to_string(&sig_path) {
        let ok = khandaq_licence::files::verify(keys, MANIFEST, &text, &sig).is_ok();
        r.signed = Some(ok);
        if !ok {
            r.problems.push("the manifest's signature is not from Akhund Baba's release key".into());
        }
    }
    let entries = match parse(&String::from_utf8_lossy(&text)) {
        Ok(e) => e,
        Err(e) => {
            r.problems.push(format!("the manifest is damaged: {e}"));
            return r;
        }
    };
    for (expected, name) in entries {
        let Some(path) = dirs.iter().map(|d| d.join(&name)).find(|p| p.is_file()) else {
            // Not found is not tampering: optional components (tray, app) may not be installed.
            r.missing.push(name);
            continue;
        };
        match khandaq_av::engine::sha256_file(&path) {
            Ok(actual) if actual == expected => r.verified.push(name),
            Ok(actual) => r.problems.push(format!("{name} does not match its manifest (SHA-256 {actual})")),
            Err(e) => r.problems.push(format!("{name} cannot be read: {e}")),
        }
    }
    r
}

/// Whether the install folder and its programs can be written by anyone but
/// SYSTEM/Administrators (Windows, only for an install under Program Files:
/// a development build elsewhere is the developer's business) or root (Linux).
mod program_acl {
    #[cfg(windows)]
    pub fn writable_by_others() -> Vec<String> {
        let Ok(exe) = std::env::current_exe() else { return Vec::new() };
        let Some(pf) = std::env::var_os("ProgramFiles") else { return Vec::new() };
        if !exe.starts_with(&pf) {
            return Vec::new();
        }
        let dir = exe.parent().map(std::path::Path::to_path_buf).unwrap_or_default();
        let mut paths = vec![dir.clone()];
        if let Ok(rd) = std::fs::read_dir(&dir) {
            paths.extend(rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("exe"))));
        }
        let mut out = Vec::new();
        for p in paths {
            match sddl(&p) {
                Some(sd) => {
                    for ace in weak_file_aces(&sd) {
                        out.push(format!("{} {ace}", p.display()));
                    }
                }
                None => out.push(format!("{}: permissions could not be read", p.display())),
            }
        }
        out
    }

    #[cfg(windows)]
    fn sddl(path: &std::path::Path) -> Option<String> {
        use windows::Win32::Foundation::{HLOCAL, LocalFree};
        use windows::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
        };
        use windows::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
        use windows::core::{HSTRING, PWSTR};
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let rc = unsafe {
            GetNamedSecurityInfoW(
                &HSTRING::from(path.as_os_str()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                None,
                &mut sd,
            )
        };
        if rc.is_err() {
            return None;
        }
        let mut s = PWSTR::null();
        let ok =
            unsafe { ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &mut s, None) }
                .is_ok();
        let text = ok.then(|| unsafe { s.to_string() }.unwrap_or_default());
        unsafe {
            let _ = LocalFree(Some(HLOCAL(s.0.cast())));
            let _ = LocalFree(Some(HLOCAL(sd.0)));
        }
        text
    }

    /// Allow ACEs granting write, delete or re-permissioning to anyone but
    /// SYSTEM, Administrators, TrustedInstaller or CREATOR OWNER (inherit-only).
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn weak_file_aces(sddl: &str) -> Vec<String> {
        const TRUSTED: [&str; 6] =
            ["SY", "BA", "S-1-5-18", "S-1-5-32-544", "CO", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"];
        // FILE_WRITE_DATA|APPEND|WRITE_EA|WRITE_ATTRIBUTES, DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_ALL/WRITE.
        const MASK: u32 = 0x2 | 0x4 | 0x10 | 0x100 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x1000_0000 | 0x4000_0000;
        const CODES: [&str; 9] = ["FA", "FW", "GA", "GW", "WD", "WO", "SD", "WP", "DC"];
        let dacl = sddl.find("D:").map_or(sddl, |i| &sddl[i + 2..]);
        let mut out = Vec::new();
        for ace in dacl.split('(').skip(1) {
            let ace = ace.trim_end_matches(')');
            let parts: Vec<&str> = ace.split(';').collect();
            if parts.len() < 6 || parts[0] != "A" || parts[1].contains("IO") {
                continue;
            }
            let (rights, sid) = (parts[2], parts[5]);
            if TRUSTED.iter().any(|t| t.eq_ignore_ascii_case(sid)) {
                continue;
            }
            let bad = match rights.strip_prefix("0x") {
                Some(hex) => u32::from_str_radix(hex, 16).is_ok_and(|m| m & MASK != 0),
                None => rights.as_bytes().chunks(2).filter_map(|c| std::str::from_utf8(c).ok()).any(|c| CODES.contains(&c)),
            };
            if bad {
                out.push(format!("({ace})"));
            }
        }
        out
    }

    #[cfg(unix)]
    pub fn writable_by_others() -> Vec<String> {
        use std::os::unix::fs::MetadataExt;
        let Ok(exe) = std::env::current_exe() else { return Vec::new() };
        let mut out = Vec::new();
        for p in exe.ancestors() {
            match std::fs::metadata(p) {
                Ok(m) if m.uid() == 0 && m.mode() & 0o022 == 0 => {}
                Ok(m) if m.mode() & 0o1000 != 0 && m.uid() == 0 && p != exe => {
                    out.push(format!("{} is a shared (sticky, world-writable) folder", p.display()))
                }
                Ok(m) => out.push(format!("{} (owner uid {}, mode {:o})", p.display(), m.uid(), m.mode() & 0o7777)),
                Err(_) => {}
            }
        }
        // A development build under a user's home: not an installation.
        if !exe.starts_with("/usr") && !exe.starts_with("/opt") {
            return Vec::new();
        }
        out
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn program_files_defaults_are_not_weak() {
            // Program Files' own inherited ACL (Windows 11).
            let pf = "D:PAI(A;OICIIO;GA;;;CO)(A;OICIIO;GA;;;SY)(A;;0x1301bf;;;SY)(A;OICIIO;GA;;;BA)(A;;0x1301bf;;;BA)(A;OICIIO;GXGR;;;BU)(A;;0x1200a9;;;BU)(A;CIIO;GA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)(A;;FA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)(A;;0x1200a9;;;AC)(A;OICIIO;GXGR;;;AC)";
            assert!(super::weak_file_aces(pf).is_empty(), "{:?}", super::weak_file_aces(pf));
            // C:\Program Files\Al-Khandaq as the 1.0.0-rc.1 MSI left it (read on this PC).
            let installed = "O:SYG:SYD:AI(A;ID;FA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)(A;CIIOID;GA;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)(A;ID;FA;;;SY)(A;OICIIOID;GA;;;SY)(A;ID;FA;;;BA)(A;OICIIOID;GA;;;BA)(A;ID;0x1200a9;;;BU)(A;OICIIOID;GXGR;;;BU)(A;OICIIOID;GA;;;CO)(A;ID;0x1200a9;;;AC)(A;OICIIOID;GXGR;;;AC)(A;ID;0x1200a9;;;S-1-15-2-2)(A;OICIIOID;GXGR;;;S-1-15-2-2)";
            assert!(super::weak_file_aces(installed).is_empty());
            assert_eq!(super::weak_file_aces("D:(A;OICI;0x1301bf;;;BU)").len(), 1, "users can modify");
            assert_eq!(super::weak_file_aces("D:(A;;FA;;;WD)").len(), 1);
        }
    }
}

/// `agent.self.integrity`.
pub fn finding(meta: &CheckMeta, r: &Report) -> Finding {
    let at = r.manifest.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
    if !r.writable_by_others.is_empty() {
        let mut f = meta
            .fail("Accounts other than administrators can replace Al-Khandaq's programs")
            .evidence("writable_by", r.writable_by_others.join("; "))
            .remediation("Reinstall Al-Khandaq into Program Files (Windows) or from its package (Linux), and remove the extra write permissions shown.");
        f.severity = Severity::Critical;
        return f;
    }
    let mut f = if !r.found {
        let mut f = meta
            .warn("No manifest of the agent's program hashes is installed, so its programs cannot be checked")
            .evidence("looked_in", at);
        f.severity = Severity::Low;
        f.remediation("Development and hand-copied builds have none. Install Al-Khandaq from its signed package.")
    } else if !r.ok() {
        let mut f = meta
            .fail("Al-Khandaq's own programs were changed after installation")
            .evidence("problems", r.problems.join("; "))
            .evidence("manifest", at)
            .remediation("Reinstall Al-Khandaq from its signed package, then scan the computer: something replaced or patched the agent.");
        f.severity = Severity::Critical;
        f
    } else if !r.missing.is_empty() {
        let mut f = meta
            .warn(format!(
                "{} of the agent's programs listed in its manifest were not found (the {} found are unchanged)",
                r.missing.len(),
                r.verified.len()
            ))
            .evidence("not_found", r.missing.join(", "))
            .evidence("manifest", at)
            .remediation("Fine if you did not install every component. Otherwise repair or reinstall Al-Khandaq from its signed package.");
        f.severity = Severity::Low;
        f
    } else if r.signed.is_none() {
        let mut f = meta
            .warn(format!("The agent's {} programs match their manifest, but the manifest is not signed", r.verified.len()))
            .evidence("verified", r.verified.join(", "))
            .evidence("manifest", at);
        f.severity = Severity::Low;
        f
    } else {
        meta.pass(format!("The agent's {} programs match their signed manifest", r.verified.len()))
            .evidence("verified", r.verified.join(", "))
    };
    if f.status == Status::Pass {
        f.severity = Severity::Info;
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installed_manifest_uses_release_file_trust() {
        let text = include_str!("../../../packaging/keys/release-files.pub");
        let lines: Vec<_> = text.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#')).collect();
        let keys = release_file_keys();
        let licence_keys = khandaq_licence::keys::trusted();
        assert_eq!(keys.len(), lines.len());
        assert!(keys.iter().all(|key| lines.contains(&key.to_base64().as_str())));
        assert!(keys.iter().all(|key| licence_keys.iter().all(|licence| key.to_base64() != licence.to_base64())));
    }

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("kq-selfcheck-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn parse_takes_sha256sum_lines_and_refuses_paths() {
        let h = "a".repeat(64);
        assert_eq!(parse(&format!("{h}  khandaq-agent.exe\n{h} *khandaq.exe\n")).unwrap().len(), 2);
        assert!(parse(&format!("{h}  ../evil.exe")).is_err());
        assert!(parse(&format!("{h}  C:\\x.exe")).is_err());
        assert!(parse("").is_err());
        assert!(parse(&format!("{}  x", "z".repeat(64))).is_err());
    }

    #[test]
    fn a_changed_binary_and_a_bad_signature_fail() {
        let d = temp("verify");
        std::fs::write(d.join("a.exe"), b"agent").unwrap();
        std::fs::write(d.join("b.exe"), b"cli").unwrap();
        let line = |name: &str, bytes: &[u8]| format!("{}  {name}\n", khandaq_av::engine::sha256_hex(bytes));
        let manifest = d.join(MANIFEST);
        std::fs::write(&manifest, line("a.exe", b"agent") + &line("b.exe", b"cli")).unwrap();
        let signer = khandaq_licence::development_signer();
        let keys = vec![signer.public()];

        let r = verify(&manifest, std::slice::from_ref(&d), &keys);
        assert!(r.ok() && r.signed.is_none(), "{r:?}");
        assert_eq!(finding(&IntegrityMeta::meta(), &r).status, Status::Warn, "unsigned");

        let sig = khandaq_licence::files::sign(&signer, MANIFEST, &std::fs::read(&manifest).unwrap());
        std::fs::write(d.join(format!("{MANIFEST}.sig")), sig).unwrap();
        let r = verify(&manifest, std::slice::from_ref(&d), &keys);
        assert_eq!((r.ok(), r.signed), (true, Some(true)));
        assert_eq!(finding(&IntegrityMeta::meta(), &r).status, Status::Pass);

        std::fs::write(d.join("b.exe"), b"patched").unwrap();
        let r = verify(&manifest, std::slice::from_ref(&d), &keys);
        assert!(!r.ok());
        let f = finding(&IntegrityMeta::meta(), &r);
        assert_eq!((f.status, f.severity), (Status::Fail, Severity::Critical));

        // A manifest edited to match, without re-signing.
        std::fs::write(&manifest, line("a.exe", b"agent") + &line("b.exe", b"patched")).unwrap();
        let r = verify(&manifest, std::slice::from_ref(&d), &keys);
        assert_eq!(r.signed, Some(false));
        assert!(!r.ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    fn hex(bytes: &[u8]) -> String {
        khandaq_av::engine::sha256_hex(bytes)
    }

    fn manifest_of(d: &Path, entries: &[(&str, &[u8])]) -> PathBuf {
        let m = d.join(MANIFEST);
        std::fs::write(&m, entries.iter().map(|(n, b)| format!("{}  {n}\n", hex(b))).collect::<String>()).unwrap();
        m
    }

    #[test]
    fn windows_cli_in_the_bin_subfolder_is_found() {
        let d = temp("winbin");
        std::fs::create_dir_all(d.join("bin")).unwrap();
        std::fs::write(d.join("khandaq-agent.exe"), b"agent").unwrap();
        std::fs::write(d.join("bin").join("khandaq.exe"), b"cli").unwrap();
        let m = manifest_of(&d, &[("khandaq-agent.exe", b"agent"), ("khandaq.exe", b"cli")]);
        let r = verify(&m, &program_dirs(Layout::Windows, &d), &[]);
        assert!(r.ok() && r.missing.is_empty(), "{r:?}");
        assert_eq!(r.verified, ["khandaq-agent.exe", "khandaq.exe"]);
        // Searching only the manifest's own folder (the old behaviour) loses it.
        let r = verify(&m, std::slice::from_ref(&d), &[]);
        assert_eq!(r.missing, ["khandaq.exe"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_missing_file_is_low_and_a_mismatch_is_critical() {
        let d = temp("missing");
        std::fs::write(d.join("a.exe"), b"agent").unwrap();
        let m = manifest_of(&d, &[("a.exe", b"agent"), ("tray.exe", b"tray")]);
        let r = verify(&m, std::slice::from_ref(&d), &[]);
        assert_eq!((r.missing.clone(), r.problems.is_empty(), r.ok()), (vec!["tray.exe".to_string()], true, true));
        let f = finding(&IntegrityMeta::meta(), &r);
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Low));

        std::fs::write(d.join("a.exe"), b"patched").unwrap();
        let r = verify(&m, std::slice::from_ref(&d), &[]);
        assert!(!r.ok() && r.problems.iter().any(|p| p.contains("does not match")), "{r:?}");
        let f = finding(&IntegrityMeta::meta(), &r);
        assert_eq!((f.status, f.severity), (Status::Fail, Severity::Critical));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn layouts_search_where_the_packages_install() {
        let d = Path::new("/inst");
        let w = program_dirs(Layout::Windows, d);
        assert_eq!(w, [d.to_path_buf(), d.join("bin")]);
        let l = program_dirs(Layout::Linux, d);
        assert!(l.contains(&PathBuf::from("/usr/bin")) && l.contains(&PathBuf::from("/usr/lib/khandaq")));
        let m = program_dirs(Layout::MacOs, d);
        assert!(m.contains(&PathBuf::from(MACOS_LIBEXEC)) && m.contains(&PathBuf::from("/usr/local/bin")));
    }

    /// The build scripts' own file lists against what the agent searches.
    fn packaging(file: &str) -> String {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging").join(file);
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
    }

    /// Parent folders of the files named after `for f in` in a shell manifest step.
    fn shell_manifest_dirs(script: &str, subst: &[(&str, &str)]) -> Vec<(String, String)> {
        // The loop over installed paths; an earlier one lists bare binary names.
        let line = script
            .lines()
            .find(|l| l.split("for f in ").nth(1).is_some_and(|rest| rest.split(';').next().unwrap_or("").contains('/')))
            .expect("manifest loop");
        let list = line.split("for f in ").nth(1).unwrap().split(';').next().unwrap();
        list.split_whitespace()
            .map(|t| {
                let mut t = t.replace('"', "");
                for (k, v) in subst {
                    t = t.replace(k, v);
                }
                let t = if t.starts_with('/') { t } else { format!("/{t}") };
                let (dir, name) = t.rsplit_once('/').unwrap();
                (dir.to_string(), name.to_string())
            })
            .collect()
    }

    #[test]
    fn linux_and_macos_manifest_files_are_in_searched_folders() {
        let linux = shell_manifest_dirs(&packaging("build-linux.sh"), &[]);
        assert!(linux.len() >= 4, "{linux:?}");
        let dirs = program_dirs(Layout::Linux, Path::new("/usr/lib/khandaq"));
        for (dir, name) in &linux {
            assert!(dirs.contains(&PathBuf::from(dir)), "{name} is installed in {dir}, not searched");
        }
        let mac = shell_manifest_dirs(&packaging("build-macos.sh"), &[("$LIBEXEC", MACOS_LIBEXEC), ("$PKGROOT", "")]);
        assert!(mac.len() >= 3, "{mac:?}");
        let dirs = program_dirs(Layout::MacOs, Path::new(MACOS_LIBEXEC));
        for (dir, name) in &mac {
            assert!(dirs.contains(&PathBuf::from(dir)), "{name} is installed in {dir}, not searched");
        }
        // khandaq-approve is added on a separate line.
        assert!(packaging("build-macos.sh").contains("\"$LIBEXEC/khandaq-approve\""));
    }

    #[test]
    fn windows_manifest_files_are_installed_where_the_agent_looks() {
        let ps = packaging("build-windows.ps1");
        let list = ps.lines().find(|l| l.starts_with("$Exes = @(")).expect("$Exes");
        let exes: Vec<&str> = list.split('\'').skip(1).step_by(2).collect();
        assert!(exes.contains(&"khandaq.exe") && exes.len() >= 5, "{exes:?}");
        let iss = packaging("windows/AlKhandaq.iss");
        let wxs = packaging("windows/Product.wxs");
        for exe in exes {
            let src = format!("{{#BinDir}}\\{exe}\"");
            let line = iss.lines().find(|l| l.contains(&src)).unwrap_or_else(|| panic!("{exe} not in AlKhandaq.iss"));
            let dest = line.split("DestDir: \"").nth(1).and_then(|s| s.split('"').next()).unwrap();
            assert!(dest == "{app}" || dest == "{app}\\bin", "{exe} goes to {dest}");
            // The MSI must agree with the Inno setup about the CLI's folder.
            if exe == "khandaq.exe" {
                assert_eq!(dest, "{app}\\bin");
                assert!(wxs.contains("CliExe") && wxs.contains("alone in bin"));
            }
        }
    }

    struct IntegrityMeta;
    impl IntegrityMeta {
        fn meta() -> CheckMeta {
            use khandaq_core::Check as _;
            CheckMeta { id: crate::lifecycle::SELF_INTEGRITY_FINDING, ..crate::lifecycle::IntegrityCheck::new().meta().clone() }
        }
    }
}
