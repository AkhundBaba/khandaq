//! Known-good programs: a verified Authenticode signature (embedded or
//! through a system catalog) from Microsoft or a publisher the settings
//! trust. Uses WinVerifyTrust through `khandaq_core::safe::authenticode`,
//! without revocation checks, so nothing goes to the network.
//!
//! On macOS the same role is played by the code signature of Mach-O
//! programs: `codesign --verify --strict` must pass, and `codesign -d`
//! names the signer (`Authority=` lines and `TeamIdentifier=`). Apple's own
//! binaries ("Software Signing", no team) count as the OS vendor, like
//! Microsoft on Windows; a Developer ID is trusted when the settings name its
//! "Developer ID Application: …" subject or its team id. Notarization is not
//! checked here (Gatekeeper does that on first open of a quarantined file).
//!
//! Hash lookups against NSRL / CIRCL hashlookup are opt-in and online; see
//! `known_good_online` in the settings and [`circl_known`].

use std::path::Path;
use std::time::Duration;

/// A verified signer (Windows, macOS); `None` elsewhere or when unsigned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signer {
    pub subject: String,
    /// Signed by the OS vendor: Microsoft on Windows, Apple on macOS.
    pub microsoft: bool,
    pub catalog: bool,
    /// The Apple Developer team id (macOS), e.g. `UBF8T346G9`.
    pub team: Option<String>,
}

impl Signer {
    pub fn label(&self) -> String {
        if self.catalog { format!("{} (catalog)", self.subject) } else { self.subject.clone() }
    }
}

/// The signer of the file as it is now, never a remembered answer: that one
/// is keyed by size and time, which whoever replaced the file can restore.
pub fn signer_now(path: &Path) -> Option<Signer> {
    #[cfg(windows)]
    {
        khandaq_core::safe::authenticode::signer(path).map(|s| Signer {
            microsoft: s.is_microsoft(),
            subject: s.subject,
            catalog: s.catalog,
            team: None,
        })
    }
    #[cfg(not(windows))]
    signer(path)
}

/// The name its publisher gave the program (`OriginalFilename` of the version
/// resource, covered by the signature): a renamed `powershell.exe` still says so.
pub fn original_name(path: &Path) -> Option<String> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};
        use windows::core::{PCWSTR, w};
        let wide = |s: &std::ffi::OsStr| s.encode_wide().chain(Some(0)).collect::<Vec<u16>>();
        let file = wide(path.as_os_str());
        // SAFETY: the buffer has the size Windows asked for and outlives every pointer into it.
        unsafe {
            let size = GetFileVersionInfoSizeW(PCWSTR(file.as_ptr()), None);
            if size == 0 {
                return None;
            }
            let mut data = vec![0u8; size as usize];
            GetFileVersionInfoW(PCWSTR(file.as_ptr()), None, size, data.as_mut_ptr().cast()).ok()?;
            let (mut at, mut len) = (std::ptr::null_mut(), 0u32);
            let block = data.as_ptr().cast();
            if !VerQueryValueW(block, w!("\\VarFileInfo\\Translation"), &mut at, &mut len).as_bool() || len < 4 {
                return None;
            }
            let [lang, page] = at.cast::<[u16; 2]>().read_unaligned();
            let key = wide(format!("\\StringFileInfo\\{lang:04x}{page:04x}\\OriginalFilename").as_ref());
            if !VerQueryValueW(block, PCWSTR(key.as_ptr()), &mut at, &mut len).as_bool() || len == 0 {
                return None;
            }
            let name = String::from_utf16_lossy(std::slice::from_raw_parts(at.cast::<u16>(), len as usize));
            Some(name.trim_end_matches('\0').to_string()).filter(|n| !n.is_empty())
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

#[cfg(windows)]
pub fn signer(path: &Path) -> Option<Signer> {
    khandaq_core::safe::authenticode::signer_cached(path).map(|s| Signer {
        microsoft: s.is_microsoft(),
        subject: s.subject,
        catalog: s.catalog,
        team: None,
    })
}

#[cfg(target_os = "macos")]
pub fn signer(path: &Path) -> Option<Signer> {
    use std::process::{Command, Stdio};
    const CODESIGN: &str = "/usr/bin/codesign";
    let verified = Command::new(CODESIGN)
        .args(["--verify", "--strict", "--"])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !verified {
        return None;
    }
    // The details go to stderr.
    let shown = Command::new(CODESIGN).args(["-d", "--verbose=2", "--"]).arg(path).stdin(Stdio::null()).output().ok()?;
    parse_codesign(&String::from_utf8_lossy(&shown.stderr))
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn signer(_path: &Path) -> Option<Signer> {
    None
}

/// Reads `codesign -d --verbose=2` (its stderr): the first `Authority=` is
/// the signing certificate; Apple's own code has `Authority=Software
/// Signing` and no team. Ad-hoc signatures (`Signature=adhoc`) name nobody.
pub fn parse_codesign(text: &str) -> Option<Signer> {
    let value = |key: &str| text.lines().find_map(|l| l.trim().strip_prefix(key)).map(str::trim);
    if value("Signature=").is_some_and(|v| v.eq_ignore_ascii_case("adhoc")) {
        return None;
    }
    let authorities: Vec<&str> = text.lines().filter_map(|l| l.trim().strip_prefix("Authority=")).map(str::trim).collect();
    let subject = authorities.first()?.to_string();
    let team = value("TeamIdentifier=").filter(|t| !t.is_empty() && *t != "not set").map(str::to_string);
    let apple = team.is_none() && subject == "Software Signing" && authorities.last() == Some(&"Apple Root CA");
    Some(Signer { subject, microsoft: apple, catalog: false, team })
}

/// The OS vendor, or a publisher named (case-insensitively) in the
/// settings, by its subject or (macOS) its team id.
pub fn is_trusted(s: &Signer, trusted_publishers: &[String]) -> bool {
    s.microsoft
        || s.subject.eq_ignore_ascii_case(OWN_PUBLISHER)
        || trusted_publishers.iter().any(|p| {
            let p = p.trim();
            p.eq_ignore_ascii_case(&s.subject) || s.team.as_deref().is_some_and(|t| p.eq_ignore_ascii_case(t))
        })
}

/// The publisher on Al-Khandaq's own signed programs and installers.
pub const OWN_PUBLISHER: &str = "Akhund Baba";

/// The hash list the packages install next to the agent (`sha256sum`
/// format), also read by the agent's self-check.
const OWN_MANIFEST: &str = "khandaq-binaries.sha256";

/// Whether `sha256` is one of Al-Khandaq's own installed programs, so the
/// scanner never flags or quarantines itself (also inside an installer of
/// the same build). Read once from the hash list next to this program (on
/// Linux also /usr/lib/khandaq), plus this program's own hash.
pub fn is_own_binary(sha256: &str) -> bool {
    static OWN: std::sync::OnceLock<std::collections::HashSet<String>> = std::sync::OnceLock::new();
    OWN.get_or_init(|| {
        let exe = std::env::current_exe().ok();
        let mut lists: Vec<std::path::PathBuf> = exe.iter().filter_map(|e| e.parent()).map(|d| d.join(OWN_MANIFEST)).collect();
        if cfg!(target_os = "linux") {
            lists.push(std::path::PathBuf::from("/usr/lib/khandaq").join(OWN_MANIFEST));
        }
        let mut set: std::collections::HashSet<String> =
            lists.iter().filter_map(|p| std::fs::read_to_string(p).ok()).flat_map(|t| parse_manifest(&t)).collect();
        if let Some(own) = exe.and_then(|e| std::fs::read(e).ok()) {
            set.insert(crate::engine::sha256_hex(&own));
        }
        set
    })
    .contains(&sha256.to_ascii_lowercase())
}

/// The hashes in a `sha256sum`-style list ("<64 hex>  <name>" per line).
fn parse_manifest(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase)
        .collect()
}

/// A Mach-O program or library: thin 32/64-bit in either byte order, or a
/// universal ("fat") file. A fat header shares its magic with Java class
/// files, which have a large version number where fat files count a handful
/// of architectures.
pub fn is_macho(data: &[u8]) -> bool {
    let Some(magic) = data.get(..4) else { return false };
    match magic {
        [0xfe, 0xed, 0xfa, 0xce | 0xcf] | [0xce | 0xcf, 0xfa, 0xed, 0xfe] => true,
        [0xca, 0xfe, 0xba, 0xbe] => data.get(4..8).is_some_and(|n| u32::from_be_bytes([n[0], n[1], n[2], n[3]]) < 30),
        _ => false,
    }
}

/// CIRCL hashlookup (https://hashlookup.circl.lu), which serves NSRL and
/// other known-good sets: whether a SHA-256 is a known, published file.
/// Online, so only used when `known_good_online` is on, and only for files
/// that already have a Suspicious or PUA detection. `None` when the lookup
/// failed.
pub fn circl_known(sha256: &str) -> Option<bool> {
    if sha256.len() != 64 || !sha256.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let agent = crate::updater::agent(Duration::from_secs(10));
    match agent.get(&format!("{}{sha256}", khandaq_core::privacy::connections::HASHLOOKUP.url)).call() {
        Ok(_) => Some(true),
        Err(ureq::Error::StatusCode(404)) => Some(false),
        Err(e) => {
            tracing::debug!("hashlookup: {e}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(windows)]
    fn the_version_resource_names_a_program_whatever_its_file_is_called() {
        let dir = tempfile::tempdir().unwrap();
        let renamed = dir.path().join("browser.exe");
        let root = std::env::var_os("SystemRoot").unwrap();
        std::fs::copy(Path::new(&root).join(r"System32\cmd.exe"), &renamed).unwrap();
        let name = original_name(&renamed).expect("Windows' own programs have one");
        assert!(crate::procs::runs_others_code(&name), "{name}");
        assert_eq!(original_name(&dir.path().join("none.exe")), None);
    }

    #[test]
    fn own_binary_list() {
        let text = format!(
            "{}  khandaq-agent.exe
{}  khandaq.exe
not a line
",
            "A".repeat(64),
            "b".repeat(64)
        );
        assert_eq!(parse_manifest(&text), vec!["a".repeat(64), "b".repeat(64)]);
        let me = crate::engine::sha256_hex(&std::fs::read(std::env::current_exe().unwrap()).unwrap());
        assert!(is_own_binary(&me.to_ascii_uppercase()), "the running program is its own");
        assert!(!is_own_binary(&"0".repeat(64)));
    }

    #[test]
    fn trust_rules() {
        let s = |subject: &str, microsoft| Signer { subject: subject.into(), microsoft, catalog: false, team: None };
        assert!(is_trusted(&s("Microsoft Windows", true), &[]));
        assert!(!is_trusted(&s("Contoso Ltd", false), &[]));
        assert!(is_trusted(&s("Contoso Ltd", false), &["contoso ltd".into()]));
    }

    #[test]
    fn codesign_display() {
        let apple = "Executable=/bin/ls\nIdentifier=com.apple.ls\nFormat=Mach-O universal (x86_64 arm64e)\nCodeDirectory v=20400 size=1234 flags=0x0(none) hashes=33+2 location=embedded\n\
Platform identifier=15\nSignature size=4442\nAuthority=Software Signing\nAuthority=Apple Code Signing Certification Authority\nAuthority=Apple Root CA\n\
Signed Time=Aug 3, 2024 at 10:00:00\nInfo.plist=not bound\nTeamIdentifier=not set\nSealed Resources=none\nInternal requirements count=1 size=64\n";
        let s = parse_codesign(apple).unwrap();
        assert!(s.microsoft && s.team.is_none() && is_trusted(&s, &[]));

        let dev = "Executable=/Applications/Firefox.app/Contents/MacOS/firefox\nIdentifier=org.mozilla.firefox\n\
Authority=Developer ID Application: Mozilla Corporation (43AQ936H96)\nAuthority=Developer ID Certification Authority\nAuthority=Apple Root CA\n\
Timestamp=Oct 1, 2024\nTeamIdentifier=43AQ936H96\nRuntime Version=14.0.0\n";
        let s = parse_codesign(dev).unwrap();
        assert!(!s.microsoft);
        assert_eq!(s.team.as_deref(), Some("43AQ936H96"));
        assert!(!is_trusted(&s, &[]));
        assert!(is_trusted(&s, &["43aq936h96".into()]));
        assert!(is_trusted(&s, &["Developer ID Application: Mozilla Corporation (43AQ936H96)".into()]));

        // A look-alike "Software Signing" without Apple's root is not Apple.
        let fake = "Authority=Software Signing\nAuthority=Evil Root\nTeamIdentifier=not set\n";
        assert!(!parse_codesign(fake).unwrap().microsoft);
        assert!(parse_codesign("Executable=/tmp/a\nSignature=adhoc\nTeamIdentifier=not set\n").is_none());
        assert!(parse_codesign("code object is not signed at all\n").is_none());
    }

    #[test]
    fn mach_o_magic() {
        assert!(is_macho(&[0xcf, 0xfa, 0xed, 0xfe, 7, 0, 0, 1]));
        assert!(is_macho(&[0xfe, 0xed, 0xfa, 0xce, 0, 0, 0, 0]));
        assert!(is_macho(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2]));
        assert!(!is_macho(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52]), "a Java class file");
        assert!(!is_macho(b"MZ\x90\0"));
        assert!(!is_macho(&[0xcf]));
    }

    #[test]
    #[cfg(windows)]
    fn notepad_is_trusted() {
        let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
        let s = signer(&Path::new(&windir).join(r"System32\notepad.exe")).expect("signed");
        assert!(s.microsoft && is_trusted(&s, &[]));
    }
}
