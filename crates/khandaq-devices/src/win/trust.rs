//! Authenticode verification with WinVerifyTrust: the embedded signature
//! first, then the system catalogs (most in-box Windows binaries are
//! catalog-signed, not embedded-signed). Revocation is not checked so the
//! probe never goes to the network.

use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, HANDLE, HWND};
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

use crate::privacy::Signature;

fn wide(s: &str) -> Vec<u16> {
    Path::new(s).as_os_str().encode_wide().chain(Some(0)).collect()
}

/// Signature state of the executable at `path`.
pub(crate) fn signature(path: &str) -> Signature {
    if !Path::new(path).is_file() {
        return Signature::Missing;
    }
    let path_w = wide(path);
    if verify_embedded(&path_w) || verify_catalog(&path_w) { Signature::Signed } else { Signature::Unsigned }
}

/// Runs WinVerifyTrust for one union choice and always closes its state.
unsafe fn verify(choice: WINTRUST_DATA_UNION_CHOICE, union: WINTRUST_DATA_0) -> bool {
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
        let status = WinVerifyTrust(HWND(-1isize as _), &mut action, &mut data as *mut _ as *mut _);
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(HWND(-1isize as _), &mut action, &mut data as *mut _ as *mut _);
        status == 0
    }
}

fn verify_embedded(path_w: &[u16]) -> bool {
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(path_w.as_ptr()),
        ..Default::default()
    };
    unsafe { verify(WTD_CHOICE_FILE, WINTRUST_DATA_0 { pFile: &mut file }) }
}

fn verify_catalog(path_w: &[u16]) -> bool {
    unsafe {
        let Ok(file) = CreateFileW(
            PCWSTR(path_w.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        ) else {
            return false;
        };
        let ok = verify_catalog_handle(path_w, file);
        let _ = CloseHandle(file);
        ok
    }
}

unsafe fn verify_catalog_handle(path_w: &[u16], file: HANDLE) -> bool {
    let mut admin = 0isize;
    unsafe {
        if CryptCATAdminAcquireContext2(&mut admin, None, w!("SHA256"), None, None).is_err() {
            return false;
        }
        let mut len = 0u32;
        let _ = CryptCATAdminCalcHashFromFileHandle2(admin, file, &mut len, None, None);
        let mut hash = vec![0u8; len as usize];
        let ok = len > 0 && CryptCATAdminCalcHashFromFileHandle2(admin, file, &mut len, Some(hash.as_mut_ptr()), None).is_ok() && {
            hash.truncate(len as usize);
            let cat = CryptCATAdminEnumCatalogFromHash(admin, &hash, None, None);
            if cat == 0 {
                false
            } else {
                let mut info = CATALOG_INFO { cbStruct: size_of::<CATALOG_INFO>() as u32, ..Default::default() };
                let ok = CryptCATCatalogInfoFromContext(cat, &mut info, 0).is_ok() && {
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
                };
                let _ = CryptCATAdminReleaseCatalogContext(admin, cat, 0);
                ok
            }
        };
        let _ = CryptCATAdminReleaseContext(admin, 0);
        ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_binaries_are_signed_and_missing_files_are_reported() {
        let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
        // notepad.exe is catalog-signed on current builds; explorer.exe embedded.
        assert_eq!(signature(&format!(r"{windir}\explorer.exe")), Signature::Signed);
        assert_eq!(signature(&format!(r"{windir}\System32\notepad.exe")), Signature::Signed);
        assert_eq!(signature(r"C:\definitely\not\here.exe"), Signature::Missing);
    }

    #[test]
    fn unsigned_file_is_unsigned() {
        let dir = std::env::temp_dir().join(format!("khandaq-devices-trust-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("unsigned.exe");
        std::fs::write(&p, b"MZ not really a program").unwrap();
        assert_eq!(signature(p.to_str().unwrap()), Signature::Unsigned);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
