//! Windows: this installation's random 256-bit id, which proves that a data
//! folder is one the agent created itself (see `paths`).
//!
//! It is the default value of `HKLM\SOFTWARE\Akhund Baba\Al-Khandaq\InstallId`,
//! a key of its own so it can carry its own security: owner SYSTEM and a
//! protected DACL that grants SYSTEM alone. (Registry permissions belong to
//! keys, not values.) An elevated administrator who is not SYSTEM reaches it
//! through SeBackup/SeRestore (`REG_OPTION_BACKUP_RESTORE`), which `paths`
//! enables while it works on the data folder.

use std::io;

use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, HLOCAL, LocalFree, WIN32_ERROR};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetSecurityDescriptorOwner, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_READ, KEY_WOW64_64KEY, REG_OPTION_BACKUP_RESTORE, REG_OPTION_NON_VOLATILE, REG_SZ,
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyExW, RegDeleteTreeW, RegGetKeySecurity, RegOpenKeyExW, RegQueryValueExW, RegSetKeySecurity,
    RegSetValueExW,
};
use windows::core::{PCWSTR, PWSTR, w};

use khandaq_core::safe::windows as safe;

const VENDOR: PCWSTR = w!(r"SOFTWARE\Akhund Baba");
const PRODUCT: PCWSTR = w!("Al-Khandaq");
const PARENT: PCWSTR = w!(r"SOFTWARE\Akhund Baba\Al-Khandaq");
const NAME: PCWSTR = w!("InstallId");
/// Owner SYSTEM; SYSTEM alone may do anything, and nothing is inherited.
const KEY_SDDL: PCWSTR = w!("O:SYD:P(A;;KA;;;SY)");

fn check(rc: WIN32_ERROR) -> io::Result<()> {
    if rc.is_ok() { Ok(()) } else { Err(io::Error::from_raw_os_error(rc.0 as i32)) }
}

struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

/// Opens (creating if needed) the id's key with backup/restore access, and
/// checks it is owned by SYSTEM or Administrators: only they can write
/// under `HKLM\SOFTWARE`, so anyone else as owner means it was tampered with.
fn open_key() -> io::Result<Key> {
    let mut parent = HKEY::default();
    check(unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            PARENT,
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_READ | KEY_WOW64_64KEY,
            None,
            &mut parent,
            None,
        )
    })?;
    let parent = Key(parent);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(KEY_SDDL, SDDL_REVISION_1, &mut sd, None) }.map_err(io::Error::other)?;
    let sa =
        SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0, bInheritHandle: false.into() };
    let mut key = HKEY::default();
    // REG_OPTION_BACKUP_RESTORE ignores the requested access and uses the
    // caller's SeBackup/SeRestore privileges instead of the key's DACL.
    let rc =
        unsafe { RegCreateKeyExW(parent.0, NAME, None, PCWSTR::null(), REG_OPTION_BACKUP_RESTORE, KEY_READ, Some(&sa), &mut key, None) };
    unsafe { LocalFree(Some(HLOCAL(sd.0))) };
    check(rc)?;
    let key = Key(key);
    let owner = key_owner(&key)?;
    if owner != safe::SYSTEM_SID && owner != safe::ADMINISTRATORS_SID {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("the InstallId registry key is owned by {owner}, not SYSTEM")));
    }
    Ok(key)
}

fn key_owner(key: &Key) -> io::Result<String> {
    let mut len = 0u32;
    let rc = unsafe { RegGetKeySecurity(key.0, OWNER_SECURITY_INFORMATION, None, &mut len) };
    if rc != ERROR_INSUFFICIENT_BUFFER {
        check(rc)?;
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    let sd = PSECURITY_DESCRIPTOR(buf.as_mut_ptr().cast());
    check(unsafe { RegGetKeySecurity(key.0, OWNER_SECURITY_INFORMATION, Some(sd), &mut len) })?;
    let mut owner = PSID::default();
    let mut defaulted = false.into();
    unsafe { GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted) }.map_err(io::Error::other)?;
    let mut s = PWSTR::null();
    unsafe { ConvertSidToStringSidW(owner, &mut s) }.map_err(io::Error::other)?;
    let out = unsafe { s.to_string() }.unwrap_or_default();
    unsafe { LocalFree(Some(HLOCAL(s.0.cast()))) };
    Ok(out)
}

fn valid(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn read_value(key: &Key) -> io::Result<Option<String>> {
    let mut buf = [0u16; 128];
    let mut len = (buf.len() * 2) as u32;
    let mut kind = REG_SZ;
    let rc = unsafe { RegQueryValueExW(key.0, PCWSTR::null(), None, Some(&mut kind), Some(buf.as_mut_ptr().cast()), Some(&mut len)) };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    check(rc)?;
    let s = String::from_utf16_lossy(&buf[..(len as usize / 2).min(buf.len())]);
    let s = s.trim_end_matches('\0').to_string();
    Ok((kind == REG_SZ && valid(&s)).then_some(s))
}

/// The id, if this installation has one.
pub fn read() -> io::Result<Option<String>> {
    read_value(&open_key()?)
}

/// The id, created (32 bytes from the OS's random generator) on first use.
pub fn get_or_create() -> io::Result<String> {
    let key = open_key()?;
    if let Some(id) = read_value(&key)? {
        return Ok(id);
    }
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
    let id: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let data: Vec<u8> = id.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
    check(unsafe { RegSetValueExW(key.0, PCWSTR::null(), None, REG_SZ, Some(&data)) })?;
    Ok(id)
}

/// Deletes `HKLM\SOFTWARE\Akhund Baba\Al-Khandaq` with everything under it:
/// the id (so a later install trusts no data folder left behind) and the
/// values setup records (`FleetUrl`, `LicenceKeyProvided`, ...). The licence
/// ledger, `...\Akhund Baba\Al-Khandaq Licence`, is a sibling and stays, by
/// design. Returns false when there was nothing to delete.
///
/// SYSTEM may delete the id's key as it is. An administrator first takes it
/// over with SeRestore (backup/restore open, then a DACL that also grants
/// Administrators), as `open_key` does to read it.
pub fn remove_all() -> io::Result<bool> {
    let mut vendor = HKEY::default();
    let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, VENDOR, None, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &mut vendor) };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(false);
    }
    check(rc)?;
    let vendor = Key(vendor);
    let mut product = HKEY::default();
    let rc = unsafe { RegOpenKeyExW(vendor.0, PRODUCT, None, KEY_READ, &mut product) };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(false);
    }
    check(rc)?;
    let product = Key(product);
    let _privileges = crate::paths::Privileges::enable();
    let mut id = HKEY::default();
    // Opens only an existing key: the backup/restore open would otherwise create it.
    let rc = unsafe { RegOpenKeyExW(product.0, NAME, None, KEY_READ, &mut id) };
    let exists = rc.is_ok() || rc == ERROR_ACCESS_DENIED; // there, but not ours to read
    if rc.is_ok() {
        drop(Key(id));
    }
    if exists {
        let mut id = HKEY::default();
        check(unsafe { RegCreateKeyExW(product.0, NAME, None, PCWSTR::null(), REG_OPTION_BACKUP_RESTORE, KEY_READ, None, &mut id, None) })?;
        let id = Key(id);
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(w!("D:P(A;;KA;;;SY)(A;;KA;;;BA)"), SDDL_REVISION_1, &mut sd, None) }
            .map_err(io::Error::other)?;
        let rc = unsafe { RegSetKeySecurity(id.0, DACL_SECURITY_INFORMATION, sd) };
        unsafe { LocalFree(Some(HLOCAL(sd.0))) };
        check(rc)?;
    }
    drop(product);
    check(unsafe { RegDeleteTreeW(vendor.0, PRODUCT) })?;
    // Leaves the vendor key while anything (the licence ledger) is under it.
    let _ = unsafe { RegDeleteKeyExW(HKEY_LOCAL_MACHINE, VENDOR, KEY_WOW64_64KEY.0, None) };
    Ok(true)
}

/// Equal in constant time, so a timing difference never leaks the id.
pub fn matches(id: &str, candidate: &[u8]) -> bool {
    let candidate = candidate.trim_ascii();
    candidate.len() == id.len() && candidate.iter().zip(id.as_bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_well_formed_id_matches() {
        let id = "ab".repeat(32);
        assert!(valid(&id) && !valid("ab") && !valid(&"zz".repeat(32)));
        assert!(matches(&id, id.as_bytes()));
        assert!(matches(&id, format!("{id}\r\n").as_bytes()));
        assert!(!matches(&id, &id.as_bytes()[..63]));
        assert!(!matches(&id, "cd".repeat(32).as_bytes()));
        assert!(!matches(&id, b""));
    }
}
