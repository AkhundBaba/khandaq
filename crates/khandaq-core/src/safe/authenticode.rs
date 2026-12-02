//! Who signed a file: the embedded Authenticode signature first, then the
//! system catalogs (most in-box Windows binaries are catalog-signed). Uses
//! WinVerifyTrust without revocation checks, so it never goes to the
//! network. The antivirus uses it to skip programs from trusted publishers
//! and to record the signer of what it scans.

use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use windows::Win32::Foundation::{CERT_E_UNTRUSTEDROOT, CloseHandle, GENERIC_READ, HANDLE, HWND};
use windows::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2, CryptCATAdminEnumCatalogFromHash,
    CryptCATAdminReleaseCatalogContext, CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_DATA_UNION_CHOICE,
    WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WinVerifyTrust,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::core::{PCWSTR, w};

/// A verified signer.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Signer {
    /// Leaf certificate's common name, e.g. "Microsoft Windows".
    pub subject: String,
    /// Leaf certificate's organisation (O=), often equal to the subject.
    pub organization: String,
    /// Root certificate's common name.
    pub root: String,
    /// Signed through a system catalog rather than an embedded signature.
    pub catalog: bool,
}

impl Signer {
    /// Signed by Microsoft and chained to a Microsoft root. Catalog leaves
    /// are "Microsoft Windows" (O=Microsoft Corporation).
    pub fn is_microsoft(&self) -> bool {
        self.organization == "Microsoft Corporation"
            && (self.subject.starts_with("Microsoft ") || self.subject == "Microsoft Corporation")
            && self.root.starts_with("Microsoft ")
            && self.root.contains("Root")
    }

    /// "Microsoft Windows (catalog)", "Contoso Ltd".
    pub fn label(&self) -> String {
        if self.catalog { format!("{} (catalog)", self.subject) } else { self.subject.clone() }
    }
}

fn wide(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain(Some(0)).collect()
}

/// [`signer`] remembered by path, size and modification time ([`crate::sigcache`]).
pub fn signer_cached(path: &Path) -> Option<Signer> {
    crate::sigcache::cached("authenticode", path, || signer(path))
}

/// The file's verified signer, or `None` when it is unsigned or the signature does not verify.
pub fn signer(path: &Path) -> Option<Signer> {
    let path_w = wide(path);
    unsafe {
        let mut file = WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: PCWSTR(path_w.as_ptr()),
            ..Default::default()
        };
        if let Some(mut s) = verify(WTD_CHOICE_FILE, WINTRUST_DATA_0 { pFile: &mut file }) {
            s.catalog = false;
            return Some(s);
        }
        catalog_signer(&path_w)
    }
}

/// An embedded signature whose digest and certificate verified.
#[derive(Debug, Clone)]
pub struct EmbeddedSignature {
    pub signer: Signer,
    /// DER bytes of the leaf certificate, for pinning a publisher by certificate.
    pub leaf_der: Vec<u8>,
    /// The chain ends in a root Windows trusts. `false` only when that is the
    /// one thing wrong (CERT_E_UNTRUSTEDROOT): a self-signed certificate,
    /// which callers may accept only when they pin `leaf_der` exactly.
    pub trusted_root: bool,
}

/// The file's embedded (not catalog) signature, for pinning a publisher by
/// certificate rather than by name. `None` when unsigned, when the file was
/// changed after signing, or when the certificate fails for any reason other
/// than an untrusted root (expired, wrong usage, revoked in the local cache).
pub fn embedded_signature(path: &Path) -> Option<EmbeddedSignature> {
    let path_w = wide(path);
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(path_w.as_ptr()),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    unsafe {
        let status = WinVerifyTrust(HWND(-1isize as _), &mut action, (&mut data as *mut WINTRUST_DATA).cast());
        let out = if status == 0 || status == CERT_E_UNTRUSTEDROOT.0 {
            match (super::windows::signer_names(data.hWVTStateData), super::windows::signer_leaf_der(data.hWVTStateData)) {
                (Some((subject, organization, root)), Some(leaf_der)) => Some(EmbeddedSignature {
                    signer: Signer { subject, organization, root, catalog: false },
                    leaf_der,
                    trusted_root: status == 0,
                }),
                _ => None,
            }
        } else {
            None
        };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(HWND(-1isize as _), &mut action, (&mut data as *mut WINTRUST_DATA).cast());
        out
    }
}

/// Runs WinVerifyTrust for one union choice, reads the signer, and always closes its state.
unsafe fn verify(choice: WINTRUST_DATA_UNION_CHOICE, union: WINTRUST_DATA_0) -> Option<Signer> {
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: choice,
        Anonymous: union,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    unsafe {
        let status = WinVerifyTrust(HWND(-1isize as _), &mut action, (&mut data as *mut WINTRUST_DATA).cast());
        let names = if status == 0 { super::windows::signer_names(data.hWVTStateData) } else { None };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(HWND(-1isize as _), &mut action, (&mut data as *mut WINTRUST_DATA).cast());
        names.map(|(subject, organization, root)| Signer { subject, organization, root, catalog: choice == WTD_CHOICE_CATALOG })
    }
}

unsafe fn catalog_signer(path_w: &[u16]) -> Option<Signer> {
    unsafe {
        let file = CreateFileW(
            PCWSTR(path_w.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        .ok()?;
        let out = catalog_signer_handle(path_w, file);
        let _ = CloseHandle(file);
        out
    }
}

unsafe fn catalog_signer_handle(path_w: &[u16], file: HANDLE) -> Option<Signer> {
    unsafe {
        with_catalog(file, &CATALOG_HASHES, |admin, hash, info| {
            let tag: Vec<u16> = hash.iter().map(|b| format!("{b:02X}")).collect::<String>().encode_utf16().chain(Some(0)).collect();
            let mut catalog = WINTRUST_CATALOG_INFO {
                cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
                pcwszCatalogFilePath: PCWSTR(info.wszCatalogFile.as_ptr()),
                pcwszMemberTag: PCWSTR(tag.as_ptr()),
                pcwszMemberFilePath: PCWSTR(path_w.as_ptr()),
                hMemberFile: file,
                pbCalculatedFileHash: hash.as_mut_ptr(),
                cbCalculatedFileHash: hash.len() as u32,
                hCatAdmin: admin,
                ..Default::default()
            };
            verify(WTD_CHOICE_CATALOG, WINTRUST_DATA_0 { pCatalog: &mut catalog })
        })
        .flatten()
    }
}

/// Catalog hash algorithms, newest first. Windows' own catalogs list
/// SHA-256 member hashes, but older third-party driver packages (e.g. the
/// EPSON print monitor E_YLMBYWE.DLL) were catalogued with SHA-1 only.
pub(crate) const CATALOG_HASHES: [PCWSTR; 2] = [w!("SHA256"), w!("SHA1")];

/// Finds the system catalog that lists `file`, trying each hash algorithm
/// in `algorithms` in turn, and calls `f` with the catalog admin context,
/// the file's hash (as the catalog knows it) and the catalog's info. Returns
/// `None` when no catalog lists the file under any algorithm.
pub(crate) unsafe fn with_catalog<R>(
    file: HANDLE,
    algorithms: &[PCWSTR],
    mut f: impl FnMut(isize, &mut Vec<u8>, &CATALOG_INFO) -> R,
) -> Option<R> {
    for &alg in algorithms {
        let mut admin = 0isize;
        unsafe {
            if CryptCATAdminAcquireContext2(&mut admin, None, alg, None, None).is_err() {
                continue;
            }
            let mut out = None;
            let mut len = 0u32;
            let _ = CryptCATAdminCalcHashFromFileHandle2(admin, file, &mut len, None, None);
            let mut hash = vec![0u8; len as usize];
            if len > 0 && CryptCATAdminCalcHashFromFileHandle2(admin, file, &mut len, Some(hash.as_mut_ptr()), None).is_ok() {
                hash.truncate(len as usize);
                let cat = CryptCATAdminEnumCatalogFromHash(admin, &hash, None, None);
                if cat != 0 {
                    let mut info = CATALOG_INFO { cbStruct: size_of::<CATALOG_INFO>() as u32, ..Default::default() };
                    if CryptCATCatalogInfoFromContext(cat, &mut info, 0).is_ok() {
                        out = Some(f(admin, &mut hash, &info));
                    }
                    let _ = CryptCATAdminReleaseCatalogContext(admin, cat, 0);
                }
            }
            let _ = CryptCATAdminReleaseContext(admin, 0);
            if out.is_some() {
                return out;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_binaries_have_microsoft_signers() {
        let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
        let explorer = signer(&Path::new(&windir).join("explorer.exe")).expect("explorer.exe is signed");
        assert!(explorer.is_microsoft(), "{explorer:?}");
        let notepad = signer(&Path::new(&windir).join(r"System32\notepad.exe")).expect("notepad.exe is signed");
        assert!(notepad.is_microsoft(), "{notepad:?}");

        let dir = tempfile_dir();
        let p = dir.join("unsigned.exe");
        std::fs::write(&p, b"MZ not really a program").unwrap();
        assert_eq!(signer(&p), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sha1_only_catalog_files_are_found() {
        // E_YLMBYWE.DLL (EPSON print monitor, shipped in-box) is listed in a
        // SHA-1-only catalog: a SHA-256 lookup misses it, the fallback finds it.
        let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
        let dll = Path::new(&windir).join(r"System32\E_YLMBYWE.DLL");
        if !dll.exists() {
            eprintln!("skipped: {} not present", dll.display());
            return;
        }
        let w: Vec<u16> = dll.as_os_str().encode_wide().chain(Some(0)).collect();
        unsafe {
            let file =
                CreateFileW(PCWSTR(w.as_ptr()), GENERIC_READ.0, FILE_SHARE_READ, None, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, None).unwrap();
            assert!(with_catalog(file, &CATALOG_HASHES[..1], |_, _, _| ()).is_none(), "SHA-256 lookup unexpectedly found it");
            assert!(with_catalog(file, &CATALOG_HASHES, |_, _, _| ()).is_some());
            let _ = CloseHandle(file);
        }
        let s = signer(&dll).expect("E_YLMBYWE.DLL is catalog-signed");
        assert!(s.catalog, "{s:?}");
        assert_eq!(s.organization, "Microsoft Corporation", "{s:?}");
    }

    /// A file signed with a self-signed certificate (sign-windows.sh):
    /// KHANDAQ_SELF_SIGNED_FILE, the certificate (DER, codesign.cer) in
    /// KHANDAQ_SELF_SIGNED_CER, and optionally KHANDAQ_TAMPERED_FILE, a copy changed after signing.
    #[test]
    #[ignore = "needs a file signed by sign-windows.sh"]
    fn self_signed_signature_reports_an_untrusted_root() {
        let file = std::env::var("KHANDAQ_SELF_SIGNED_FILE").expect("KHANDAQ_SELF_SIGNED_FILE");
        let cer = std::fs::read(std::env::var("KHANDAQ_SELF_SIGNED_CER").expect("KHANDAQ_SELF_SIGNED_CER")).unwrap();
        let e = embedded_signature(Path::new(&file)).expect("the signature verifies apart from its root");
        assert!(!e.trusted_root, "{:?}", e.signer);
        assert!(e.leaf_der == cer, "the leaf is not the certificate in KHANDAQ_SELF_SIGNED_CER");
        assert_eq!(e.signer.subject, "Akhund Baba");
        if let Ok(t) = std::env::var("KHANDAQ_TAMPERED_FILE") {
            assert!(embedded_signature(Path::new(&t)).is_none(), "a changed file must not verify");
        }
    }

    #[test]
    fn microsoft_signer_rules() {
        let s = |subject: &str, org: &str, root: &str| Signer {
            subject: subject.into(),
            organization: org.into(),
            root: root.into(),
            catalog: true,
        };
        assert!(s("Microsoft Windows", "Microsoft Corporation", "Microsoft Root Certificate Authority 2010").is_microsoft());
        assert!(!s("Microsoft Windows", "Evil Ltd", "Microsoft Root Certificate Authority 2010").is_microsoft());
        assert!(!s("Microsoft Windows", "Microsoft Corporation", "Evil Root").is_microsoft());
        assert_eq!(s("Microsoft Windows", "", "").label(), "Microsoft Windows (catalog)");
    }

    fn tempfile_dir() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("khandaq-core-authenticode-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }
}
