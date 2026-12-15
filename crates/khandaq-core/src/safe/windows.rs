//! Windows: file handles that never follow junctions or symbolic links, who
//! may change a path (owner and DACL), LocalSystem detection, Authenticode
//! checks, and the signature-checked path of `winget.exe`.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Component, Path, PathBuf, Prefix};

use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_IF,
    FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, FileRenameInformation, FileRenameInformationEx, NTCREATEFILE_CREATE_DISPOSITION,
    NTCREATEFILE_CREATE_OPTIONS, NtCreateFile, NtSetInformationFile,
};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_NO_MORE_FILES, GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL, HWND, LocalFree, OBJ_CASE_INSENSITIVE,
    RtlNtStatusToDosError, STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED, UNICODE_STRING,
};
use windows::Win32::Security::Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT};
use windows::Win32::Security::Cryptography::{
    CERT_CONTEXT, CERT_NAME_ATTR_TYPE, CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW, szOID_ORGANIZATION_NAME,
};
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvSignerFromChain,
    WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation, DACL_SECURITY_INFORMATION, GetAce, GetAclInformation,
    GetTokenInformation, INHERIT_ONLY_ACE, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_ACCESS_RIGHTS, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_CREATION_DISPOSITION, FILE_DELETE_CHILD, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO,
    FILE_DISPOSITION_INFO_EX, FILE_DISPOSITION_INFO_EX_FLAGS, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FLAGS_AND_ATTRIBUTES, FILE_ID_BOTH_DIR_INFO, FILE_LIST_DIRECTORY, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_RENAME_INFO,
    FILE_SHARE_DELETE, FILE_SHARE_MODE, FILE_SHARE_NONE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO, FILE_TRAVERSE,
    FILE_TYPE_DISK, FILE_WRITE_DATA, FILE_WRITE_EA, FileAttributeTagInfo, FileDispositionInfo, FileDispositionInfoEx,
    FileIdBothDirectoryInfo, FileIdBothDirectoryRestartInfo, FileRenameInfo, FileRenameInfoEx, FileStandardInfo,
    GetFileInformationByHandleEx, GetFileType, GetFinalPathNameByHandleW, OPEN_EXISTING, READ_CONTROL, ReOpenFile, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT, SetFileInformationByHandle, WRITE_DAC, WRITE_OWNER,
};
use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{HSTRING, PCWSTR, PWSTR};
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};

pub const SYSTEM_SID: &str = "S-1-5-18";
pub const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
pub const TRUSTED_INSTALLER_SID: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 9;
const GENERIC_ALL_BIT: u32 = 0x1000_0000;
const GENERIC_WRITE_BIT: u32 = 0x4000_0000;
/// Rights that let someone change a file, or add or replace files in a folder.
const WRITE_RIGHTS: u32 = FILE_WRITE_DATA.0
    | FILE_APPEND_DATA.0
    | FILE_WRITE_EA.0
    | FILE_DELETE_CHILD.0
    | DELETE.0
    | WRITE_DAC.0
    | WRITE_OWNER.0
    | GENERIC_ALL_BIT
    | GENERIC_WRITE_BIT;
/// Rights on a folder higher up that let someone rename or swap what is below.
const REPLACE_RIGHTS: u32 = FILE_DELETE_CHILD.0 | DELETE.0 | WRITE_DAC.0 | WRITE_OWNER.0 | GENERIC_ALL_BIT;

/// SYSTEM, Administrators or TrustedInstaller.
pub fn is_admin_sid(sid: &str) -> bool {
    matches!(sid, SYSTEM_SID | ADMINISTRATORS_SID | TRUSTED_INSTALLER_SID)
}

/// The SID of the local or domain account whose profile folder is `home`,
/// from `ProfileList` (`ProfileImagePath`). Only an account SID ([`account_sid`])
/// counts, so a profile can never stand for SYSTEM or a built-in group.
pub fn profile_sid(home: &Path) -> Option<String> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
    const PROFILE_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    let list = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(PROFILE_LIST, KEY_READ).ok()?;
    let want = profile_path_key(&home.to_string_lossy());
    list.enum_keys().filter_map(Result::ok).find(|sid| {
        account_sid(sid)
            && list
                .open_subkey_with_flags(sid, KEY_READ)
                .and_then(|k| k.get_value::<String, _>("ProfileImagePath"))
                // REG_EXPAND_SZ values may say `%SystemDrive%\Users\x`.
                .is_ok_and(|p| profile_path_key(&expand_machine_vars(&p).unwrap_or(p)) == want)
    })
}

/// A local or domain account (`S-1-5-21-<domain>-<rid>`) or a Microsoft Entra
/// account (`S-1-12-1-…`), not a well-known or admin SID.
pub fn account_sid(sid: &str) -> bool {
    (sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-")) && sid.split('-').count() == 8 && !is_admin_sid(sid)
}

/// A profile path compared without case, separator style or trailing separator.
fn profile_path_key(p: &str) -> String {
    p.trim().replace('/', "\\").trim_end_matches('\\').to_lowercase()
}

fn win_err(e: windows::core::Error) -> io::Error {
    // HRESULT_FROM_WIN32 keeps the Win32 code in the low 16 bits.
    io::Error::from_raw_os_error(e.code().0 & 0xFFFF)
}

fn handle(f: &File) -> HANDLE {
    HANDLE(f.as_raw_handle())
}

/// Opens `path` itself: a junction or symbolic link is opened as the link, not followed.
/// Impersonation is limited to identification, so if the path still reaches a
/// named pipe its server cannot act as this (SYSTEM) process.
fn open(path: &Path, access: u32, share: FILE_SHARE_MODE, disposition: FILE_CREATION_DISPOSITION) -> io::Result<File> {
    let h = unsafe {
        CreateFileW(
            &HSTRING::from(path.as_os_str()),
            access,
            share,
            None,
            disposition,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            None,
        )
    }
    .map_err(win_err)?;
    // SAFETY: CreateFileW returned a fresh handle that nothing else owns.
    Ok(unsafe { File::from_raw_handle(h.0) })
}

/// Attributes and reparse tag (0 when it is no reparse point).
fn attributes_tag(f: &File) -> io::Result<(u32, u32)> {
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    unsafe {
        GetFileInformationByHandleEx(
            handle(f),
            FileAttributeTagInfo,
            (&mut info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    }
    .map_err(win_err)?;
    let tag = if info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 { info.ReparseTag } else { 0 };
    Ok((info.FileAttributes, tag))
}

// Reparse tags from winnt.h.
const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
const IO_REPARSE_TAG_DEDUP: u32 = 0x8000_0013;
const IO_REPARSE_TAG_WOF: u32 = 0x8000_0017;
/// `IO_REPARSE_TAG_CLOUD` and its variants `IO_REPARSE_TAG_CLOUD_1..F` (0x9000_X01A).
const IO_REPARSE_TAG_CLOUD: u32 = 0x9000_001A;
const IO_REPARSE_TAG_CLOUD_MASK: u32 = 0x0000_F000;
/// Data of a cloud placeholder that is not on the disk yet.
const NOT_LOCAL: u32 = FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0 | FILE_ATTRIBUTE_RECALL_ON_OPEN.0 | FILE_ATTRIBUTE_OFFLINE.0;

/// `IsReparseTagNameSurrogate`: the reparse point names another file or folder.
pub fn is_name_surrogate(tag: u32) -> bool {
    tag & 0x2000_0000 != 0
}

/// What a reparse tag means for code that must not be redirected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reparse {
    /// Not a reparse point.
    None,
    /// A junction, symbolic link or any other name surrogate: it leads elsewhere.
    Link,
    /// OneDrive (cloud files), deduplication or WOF compression: a filter
    /// supplies the data, but the name stays where it is.
    Data,
    /// A tag we do not know; refused.
    Unknown,
}

pub fn classify_reparse(tag: u32) -> Reparse {
    match tag {
        0 => Reparse::None,
        IO_REPARSE_TAG_MOUNT_POINT | IO_REPARSE_TAG_SYMLINK => Reparse::Link,
        t if is_name_surrogate(t) => Reparse::Link,
        IO_REPARSE_TAG_DEDUP | IO_REPARSE_TAG_WOF => Reparse::Data,
        t if t & !IO_REPARSE_TAG_CLOUD_MASK == IO_REPARSE_TAG_CLOUD => Reparse::Data,
        _ => Reparse::Unknown,
    }
}

/// Refuses links and unknown reparse points; allows plain objects and the
/// data-only kinds of [`Reparse::Data`].
fn refuse_redirect(path: &Path, tag: u32) -> io::Result<Reparse> {
    match classify_reparse(tag) {
        Reparse::Link => Err(link_error(path)),
        Reparse::Unknown => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is a reparse point of an unsupported kind (tag 0x{tag:08X}); refusing", path.display()),
        )),
        kind => Ok(kind),
    }
}

/// The path the open handle really refers to, without the `\\?\` prefix.
pub fn final_path(f: &File) -> io::Result<PathBuf> {
    let mut buf = vec![0u16; 512];
    loop {
        let n = unsafe { GetFinalPathNameByHandleW(handle(f), &mut buf, FILE_NAME_NORMALIZED) } as usize;
        if n == 0 {
            return Err(io::Error::last_os_error());
        }
        if n < buf.len() {
            let s = String::from_utf16_lossy(&buf[..n]);
            let s = match s.strip_prefix(r"\\?\UNC\") {
                Some(rest) => format!(r"\\{rest}"),
                None => s.strip_prefix(r"\\?\").map(str::to_string).unwrap_or(s),
            };
            return Ok(PathBuf::from(s));
        }
        buf.resize(n + 1, 0);
    }
}

fn same_path(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| p.to_string_lossy().trim_end_matches('\\').to_lowercase();
    norm(a) == norm(b)
}

/// `path` with every 8.3 short name spelled out (`RUNNER~1` becomes
/// `runneradmin`). It only reads directory entries' names, so a junction in
/// the path stays a junction and its target never appears.
fn long_path(path: &Path) -> Option<PathBuf> {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut buf = vec![0u16; 512];
    loop {
        // SAFETY: `wide` is NUL-terminated and outlives the call; the buffer is ours.
        let n = unsafe { windows::Win32::Storage::FileSystem::GetLongPathNameW(PCWSTR(wide.as_ptr()), Some(&mut buf)) } as usize;
        if n == 0 {
            return None;
        }
        if n < buf.len() {
            return Some(PathBuf::from(OsString::from_wide(&buf[..n])));
        }
        buf.resize(n + 1, 0);
    }
}

fn is_inside(path: &Path, root: &Path) -> bool {
    let root = root.to_string_lossy().trim_end_matches('\\').to_lowercase();
    path.to_string_lossy().to_lowercase().starts_with(&format!("{root}\\"))
}

/// A name partway along `path` is a file (or a link to one), not a folder.
/// Refused like a link: nothing past it is opened.
fn not_a_folder_error(path: &Path, name: &OsStr) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        LinkRefused(format!("{} in {} is a file or a link, not a folder; refusing to go past it", name.to_string_lossy(), path.display())),
    )
}

fn link_error(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        LinkRefused(format!("{} is a link (junction or symbolic link); refusing to follow it", path.display())),
    )
}

/// The error inside an `io::Error` that refused a link (see [`is_link_refused`]).
#[derive(Debug)]
struct LinkRefused(String);

impl std::fmt::Display for LinkRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LinkRefused {}

/// Whether `e` was refused because a junction or link was in the way.
pub fn is_link_refused(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<LinkRefused>())
}

fn require_plain_absolute(path: &Path) -> io::Result<()> {
    let disk = matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)));
    if !disk || !path.has_root() || path.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not an absolute path on a local drive", path.display())));
    }
    Ok(())
}

/// Checks that an opened handle is the object at `path`: not a link itself,
/// and no junction or link anywhere above it (the final path would differ).
fn verify_real(f: &File, path: &Path, want_dir: bool) -> io::Result<()> {
    // A pipe, console or device is never a file or folder on a disk.
    if unsafe { GetFileType(handle(f)) } != FILE_TYPE_DISK {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a file on a disk", path.display())));
    }
    let (attrs, tag) = attributes_tag(f)?;
    refuse_redirect(path, tag)?;
    if (attrs & FILE_ATTRIBUTE_DIRECTORY.0 != 0) != want_dir {
        let what = if want_dir { "not a folder" } else { "not a regular file" };
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is {what}", path.display())));
    }
    let real = final_path(f)?;
    // A path with short names (as %TEMP% often has) differs from the final
    // path in spelling only.
    if !same_path(&real, path) && !long_path(path).is_some_and(|l| same_path(&real, &l)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} leads to {} through a junction or link; refusing", path.display(), real.display()),
        ));
    }
    Ok(())
}

/// Opens a regular file for reading and deleting, without following links
/// anywhere on the path. Others may read it meanwhile but not change, rename
/// or delete it.
///
/// OneDrive, dedup and WOF-compressed files are reparse points whose data a
/// filter supplies; they are opened again through the same file object
/// without `FILE_FLAG_OPEN_REPARSE_POINT` so the real bytes are read. A cloud
/// placeholder whose data is not on the disk is refused with a message.
pub fn open_file_for_removal(path: &Path) -> io::Result<File> {
    require_plain_absolute(path)?;
    let access = GENERIC_READ.0 | DELETE.0 | READ_CONTROL.0;
    let probe = open(path, FILE_READ_ATTRIBUTES.0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, OPEN_EXISTING)?;
    let (attrs, tag) = attributes_tag(&probe)?;
    let kind = refuse_redirect(path, tag)?;
    // Checked whatever the tag says: cloud filters hide placeholders' tags
    // from most processes but keep these attributes.
    if attrs & NOT_LOCAL != 0 {
        return Err(io::Error::other(format!(
            "{} is online-only (its data is in OneDrive or another cloud store); open it once so it downloads, then quarantine it",
            path.display()
        )));
    }
    let f = match kind {
        Reparse::Data => {
            // Relative to the open file object, so no part of the path is parsed again.
            let h = unsafe { ReOpenFile(handle(&probe), access, FILE_SHARE_READ, FILE_FLAGS_AND_ATTRIBUTES(0)) }.map_err(win_err)?;
            // SAFETY: ReOpenFile returned a fresh handle that nothing else owns.
            unsafe { File::from_raw_handle(h.0) }
        }
        _ => {
            drop(probe);
            open(path, access, FILE_SHARE_READ, OPEN_EXISTING)?
        }
    };
    verify_real(&f, path, false)?;
    Ok(f)
}

/// Opens a folder without following links, and keeps it from being renamed
/// or deleted (no `FILE_SHARE_DELETE`) while the handle is open.
pub fn open_dir_locked(path: &Path) -> io::Result<File> {
    require_plain_absolute(path)?;
    let access = FILE_LIST_DIRECTORY.0 | FILE_TRAVERSE.0 | FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0;
    let f = open(path, access, FILE_SHARE_READ | FILE_SHARE_WRITE, OPEN_EXISTING)?;
    verify_real(&f, path, true)?;
    Ok(f)
}

/// Checks that a folder held by [`open_dir_locked`] is still a real folder at
/// `path`. Holding it stops renames, not its owner turning it into a
/// junction, so check again after anything is created in it.
pub fn verify_dir(f: &File, path: &Path) -> io::Result<()> {
    verify_real(f, path, true)
}

/// Checks that an open file is the regular file at `path`, with no link on the way.
pub fn verify_file(f: &File, path: &Path) -> io::Result<()> {
    verify_real(f, path, false)
}

/// One path component: no separators, no stream (`:`), not `.` or `..`.
fn single_name(name: &OsStr) -> io::Result<Vec<u16>> {
    let wide: Vec<u16> = name.encode_wide().collect();
    let bad = wide.is_empty()
        || wide.len() > 255
        || name == "."
        || name == ".."
        || wide.iter().any(|&c| c == 0 || c == u16::from(b'\\') || c == u16::from(b'/') || c == u16::from(b':'));
    if bad {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a plain file name", name.to_string_lossy())));
    }
    Ok(wide)
}

const SYNCHRONIZE: u32 = 0x0010_0000;

/// `NtCreateFile` of `name` relative to the open folder `dir`
/// (`OBJECT_ATTRIBUTES.RootDirectory`): only `name` is parsed, never the path
/// of `dir`, so turning `dir` or anything above it into a junction afterwards
/// changes nothing. A reparse point at `name` itself is opened, not followed.
fn open_relative(
    dir: &File,
    name: &OsStr,
    access: u32,
    share: FILE_SHARE_MODE,
    disposition: NTCREATEFILE_CREATE_DISPOSITION,
    options: NTCREATEFILE_CREATE_OPTIONS,
) -> io::Result<File> {
    let wide = single_name(name)?;
    let bytes = (wide.len() * 2) as u16;
    let object_name = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: PWSTR(wide.as_ptr().cast_mut()) };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: handle(dir),
        ObjectName: &object_name,
        Attributes: OBJ_CASE_INSENSITIVE,
        ..Default::default()
    };
    let mut h = HANDLE::default();
    let mut status_block = IO_STATUS_BLOCK::default();
    let status = unsafe {
        NtCreateFile(
            &mut h,
            FILE_ACCESS_RIGHTS(access | SYNCHRONIZE),
            &attributes,
            &mut status_block,
            None,
            FILE_ATTRIBUTE_NORMAL,
            share,
            disposition,
            options | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
            None,
            0,
        )
    };
    if status.is_err() {
        return Err(io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32));
    }
    // SAFETY: NtCreateFile returned a fresh handle that nothing else owns.
    Ok(unsafe { File::from_raw_handle(h.0) })
}

/// What a folder handle needs to open names below it and be listed.
const WALK_ACCESS: u32 = FILE_LIST_DIRECTORY.0 | FILE_TRAVERSE.0 | FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0;

/// Opens `path` one name at a time from the drive root down, each name
/// relative to the handle of the folder above it ([`open_relative`], with
/// `FILE_OPEN_REPARSE_POINT`). A junction, symbolic link or unknown reparse
/// point *above* the last name is refused (see [`is_link_refused`]), never
/// followed, so a link partway along a user's path (even one to a network
/// share) never makes this process parse a name past it. The last name is
/// opened itself, a link included: check it with [`kind`] or [`verify_file`].
/// `dir`: `Some(true)` only a folder, `Some(false)` only a file, `None` either.
pub fn open_beneath(path: &Path, access: u32, dir: Option<bool>) -> io::Result<File> {
    open_beneath_shared(path, access, dir, SHARE_ALL)
}

/// Others may read, write and delete (the default of [`open_beneath`]).
pub const SHARE_ALL: u32 = FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0;
/// Others may only read: while the handle is open no other program writes
/// the file, and one already writing it makes the open fail with 32.
pub const SHARE_READ: u32 = FILE_SHARE_READ.0;

/// [`open_beneath`] with `last_share` for the last name only; the folders
/// above it keep [`SHARE_ALL`].
pub fn open_beneath_shared(path: &Path, access: u32, dir: Option<bool>, last_share: u32) -> io::Result<File> {
    require_plain_absolute(path)?;
    let mut names = path.components().filter_map(|c| if let Component::Normal(n) = c { Some(n) } else { None }).peekable();
    let root: PathBuf = path.components().take_while(|c| !matches!(c, Component::Normal(_))).collect();
    let share = FILE_SHARE_MODE(SHARE_ALL);
    if names.peek().is_none() {
        return open(&root, access, FILE_SHARE_MODE(last_share), OPEN_EXISTING);
    }
    let mut cur = open(&root, WALK_ACCESS, share, OPEN_EXISTING)?;
    while let Some(name) = names.next() {
        let last = names.peek().is_none();
        let options = match dir {
            _ if !last => FILE_DIRECTORY_FILE,
            Some(true) => FILE_DIRECTORY_FILE,
            Some(false) => FILE_NON_DIRECTORY_FILE,
            None => NTCREATEFILE_CREATE_OPTIONS(0),
        };
        let (want, how) = if last { (access, FILE_SHARE_MODE(last_share)) } else { (WALK_ACCESS, share) };
        let next = open_relative(&cur, name, want, how, FILE_OPEN, options | FILE_OPEN_FOR_BACKUP_INTENT).map_err(|e| {
            // A file partway (a file link included), opened as a folder, fails here rather than below.
            if !last && e.raw_os_error() == Some(267) { not_a_folder_error(path, name) } else { e }
        })?;
        if !last && matches!(classify_reparse(attributes_tag(&next)?.1), Reparse::Link | Reparse::Unknown) {
            return Err(link_error(path));
        }
        cur = next;
    }
    Ok(cur)
}

/// [`open_beneath`] for listing a folder (with [`list_entries`]) or opening
/// names below it ([`open_dir_read_in`], [`open_in`]).
pub fn open_dir_beneath(path: &Path) -> io::Result<File> {
    let f = open_beneath(path, WALK_ACCESS, Some(true))?;
    refuse_redirect(path, attributes_tag(&f)?.1)?;
    Ok(f)
}

/// Opens the folder `name` of the open folder `dir` for listing, read-only;
/// a junction or link there is refused, never followed.
pub fn open_dir_read_in(dir: &File, name: &OsStr) -> io::Result<File> {
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let f = open_relative(dir, name, WALK_ACCESS, share, FILE_OPEN, FILE_DIRECTORY_FILE | FILE_OPEN_FOR_BACKUP_INTENT)?;
    refuse_redirect(Path::new(name), attributes_tag(&f)?.1)?;
    Ok(f)
}

/// Creates the regular file `name` inside the open folder `dir`, failing if
/// anything (a file, folder or link) is there. The name is resolved relative
/// to `dir`'s handle, never through its path; see [`open_relative`].
pub fn create_in(dir: &File, name: &OsStr) -> io::Result<File> {
    let access = GENERIC_READ.0 | GENERIC_WRITE.0 | DELETE.0 | READ_CONTROL.0;
    open_relative(dir, name, access, FILE_SHARE_NONE, FILE_CREATE, FILE_NON_DIRECTORY_FILE)
}

/// Opens the existing entry `name` of the open folder `dir` without following
/// it if it is a link, with backup intent (a process holding SeBackup or
/// SeRestore gets in whatever the entry's ACL says).
pub fn open_in(dir: &File, name: &OsStr, access: u32) -> io::Result<File> {
    open_relative(dir, name, access, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, FILE_OPEN_FOR_BACKUP_INTENT)
}

/// What a folder handle from [`create_dir_in`] or [`open_dir_in`] may do:
/// list, add files and subfolders, traverse, and read its attributes and
/// security.
const DIR_HANDLE_ACCESS: u32 =
    FILE_LIST_DIRECTORY.0 | FILE_ADD_FILE.0 | FILE_ADD_SUBDIRECTORY.0 | FILE_TRAVERSE.0 | FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0;

/// Creates the folder `name` inside the open folder `dir`, failing if
/// anything (a file, folder or link) is there. It inherits `dir`'s
/// inheritable ACEs. Returned open for listing and adding entries, and held
/// against renames and deletes (no `FILE_SHARE_DELETE`).
pub fn create_dir_in(dir: &File, name: &OsStr) -> io::Result<File> {
    open_relative(dir, name, DIR_HANDLE_ACCESS, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_CREATE, FILE_DIRECTORY_FILE)
}

/// Opens the existing folder `name` of the open folder `dir` like
/// [`create_dir_in`] returns it. A junction at `name` is opened itself, not
/// followed; check [`kind`] before trusting it.
pub fn open_dir_in(dir: &File, name: &OsStr) -> io::Result<File> {
    open_relative(dir, name, DIR_HANDLE_ACCESS, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, FILE_DIRECTORY_FILE)
}

/// Opens the regular file `name` of the open folder `dir` for appending,
/// creating it if it is missing. A link or any other reparse point at
/// `name` is refused, never written through.
pub fn open_append_in(dir: &File, name: &OsStr) -> io::Result<File> {
    let access = FILE_APPEND_DATA.0 | FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0;
    let f = open_relative(dir, name, access, FILE_SHARE_READ, FILE_OPEN_IF, FILE_NON_DIRECTORY_FILE)?;
    if attributes_tag(&f)?.1 != 0 {
        return Err(link_error(Path::new(name)));
    }
    Ok(f)
}

/// How many names (hard links) the open file has.
pub fn link_count(f: &File) -> io::Result<u32> {
    let mut info = FILE_STANDARD_INFO::default();
    unsafe {
        GetFileInformationByHandleEx(
            handle(f),
            FileStandardInfo,
            (&mut info as *mut FILE_STANDARD_INFO).cast(),
            size_of::<FILE_STANDARD_INFO>() as u32,
        )
    }
    .map_err(win_err)?;
    Ok(info.NumberOfLinks)
}

/// Names in the open folder `dir` (opened with `FILE_LIST_DIRECTORY`),
/// without `.` and `..`. Reads through the handle, never the path.
pub fn list_dir(dir: &File) -> io::Result<Vec<OsString>> {
    Ok(list_entries(dir)?.into_iter().map(|e| e.name).collect())
}

/// One entry of [`list_entries`], as the folder listing gives it (nothing is opened).
#[derive(Debug, Clone)]
pub struct DirEntry {
    pub name: OsString,
    pub attributes: u32,
    /// The reparse tag, 0 when the entry is no reparse point.
    pub tag: u32,
    pub size: u64,
    pub modified: Option<std::time::SystemTime>,
}

impl DirEntry {
    pub fn is_dir(&self) -> bool {
        self.attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0
    }

    /// A junction, symbolic link or unknown reparse point: never to be entered or read.
    pub fn is_link(&self) -> bool {
        matches!(classify_reparse(self.tag), Reparse::Link | Reparse::Unknown)
    }
}

/// [`list_dir`] with each entry's attributes, reparse tag, size and last write.
pub fn list_entries(dir: &File) -> io::Result<Vec<DirEntry>> {
    let mut names = Vec::new();
    let mut buf = vec![0u64; 8 * 1024];
    let mut class = FileIdBothDirectoryRestartInfo;
    loop {
        let read = unsafe { GetFileInformationByHandleEx(handle(dir), class, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32) };
        class = FileIdBothDirectoryInfo;
        if let Err(e) = read {
            let e = win_err(e);
            if e.raw_os_error() == Some(ERROR_NO_MORE_FILES.0 as i32) {
                return Ok(names);
            }
            return Err(e);
        }
        let mut offset = 0usize;
        loop {
            // SAFETY: the system wrote a chain of FILE_ID_BOTH_DIR_INFO records into `buf`.
            let entry = unsafe { &*(buf.as_ptr().cast::<u8>().add(offset) as *const FILE_ID_BOTH_DIR_INFO) };
            let len = entry.FileNameLength as usize / 2;
            let name = unsafe { std::slice::from_raw_parts(entry.FileName.as_ptr(), len) };
            if name != [u16::from(b'.')] && name != [u16::from(b'.'), u16::from(b'.')] {
                let attributes = entry.FileAttributes;
                // The reparse tag is in `EaSize` for reparse points.
                let tag = if attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 { entry.EaSize } else { 0 };
                // 100 ns ticks since 1601; 11_644_473_600 s to 1970.
                let ticks = entry.LastWriteTime as u64;
                let modified = ticks
                    .checked_sub(116_444_736_000_000_000)
                    .map(|t| std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_nanos(t.saturating_mul(100)));
                names.push(DirEntry { name: OsString::from_wide(name), attributes, tag, size: entry.EndOfFile as u64, modified });
            }
            if entry.NextEntryOffset == 0 {
                break;
            }
            offset += entry.NextEntryOffset as usize;
        }
    }
}

/// Reparse kind and whether it is a folder, of an open handle.
pub fn kind(f: &File) -> io::Result<(Reparse, bool)> {
    let (attrs, tag) = attributes_tag(f)?;
    Ok((classify_reparse(tag), attrs & FILE_ATTRIBUTE_DIRECTORY.0 != 0))
}

/// Marks an open file (opened with `DELETE` access) for deletion; it goes when
/// the handle closes. The name that was opened is removed, never a link target.
pub fn delete_by_handle(f: &File) -> io::Result<()> {
    let ex = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_INFO_EX_FLAGS(
            FILE_DISPOSITION_FLAG_DELETE.0 | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS.0 | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE.0,
        ),
    };
    let done = unsafe {
        SetFileInformationByHandle(
            handle(f),
            FileDispositionInfoEx,
            (&ex as *const FILE_DISPOSITION_INFO_EX).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if done.is_ok() {
        return Ok(());
    }
    // Before Windows 10 1809, or on file systems without the extended class.
    let info = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    unsafe {
        SetFileInformationByHandle(
            handle(f),
            FileDispositionInfo,
            (&info as *const FILE_DISPOSITION_INFO).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    }
    .map_err(win_err)
}

/// `FILE_RENAME_FLAG_REPLACE_IF_EXISTS`; also `ReplaceIfExists = TRUE` in
/// the older, non-Ex layout, whose first byte is the same.
const RENAME_REPLACE: u32 = 0x1;

/// Renames with `flags` (0: never replace, no POSIX semantics). With a `root`
/// folder handle the name is resolved relative to it; this goes straight to
/// `NtSetInformationFile`, because `SetFileInformationByHandle` refuses a
/// `RootDirectory` with ERROR_INVALID_PARAMETER.
fn rename(f: &File, root: HANDLE, name: &[u16], flags: u32) -> io::Result<()> {
    let bytes = name.len() * 2;
    let total = size_of::<FILE_RENAME_INFO>() + bytes;
    let mut buf = vec![0u64; total.div_ceil(8)];
    let info = buf.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    unsafe {
        (*info).Anonymous.Flags = flags;
        (*info).RootDirectory = root;
        (*info).FileNameLength = bytes as u32;
        std::ptr::copy_nonoverlapping(name.as_ptr(), (&raw mut (*info).FileName).cast::<u16>(), name.len());
    }
    if root.is_invalid() {
        let ex = unsafe { SetFileInformationByHandle(handle(f), FileRenameInfoEx, info.cast(), total as u32) }.map_err(win_err);
        return match ex {
            // Before Windows 10 1709, or file systems without the extended
            // class; the same bytes mean ReplaceIfExists = false there.
            Err(e) if matches!(e.raw_os_error(), Some(87) | Some(50)) => {
                unsafe { SetFileInformationByHandle(handle(f), FileRenameInfo, info.cast(), total as u32) }.map_err(win_err)
            }
            other => other,
        };
    }
    // FILE_RENAME_INFORMATION has the same layout as FILE_RENAME_INFO.
    let mut status_block = IO_STATUS_BLOCK::default();
    let mut status = unsafe { NtSetInformationFile(handle(f), &mut status_block, info.cast(), total as u32, FileRenameInformationEx) };
    if status == STATUS_INVALID_INFO_CLASS || status == STATUS_NOT_SUPPORTED || status == STATUS_INVALID_PARAMETER {
        status = unsafe { NtSetInformationFile(handle(f), &mut status_block, info.cast(), total as u32, FileRenameInformation) };
    }
    if status.is_err() {
        return Err(io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32));
    }
    Ok(())
}

/// Renames an open file (opened with `DELETE` access) to `name` inside the
/// open folder `dir`, failing if something already exists there. The target
/// is resolved relative to `dir`'s handle (`FILE_RENAME_INFO.RootDirectory`),
/// never through its path.
pub fn rename_in(f: &File, dir: &File, name: &OsStr) -> io::Result<()> {
    rename(f, handle(dir), &single_name(name)?, 0)
}

/// [`rename_in`], replacing a file already at `name`: for writing a file
/// atomically through a temporary one in the same folder.
pub fn rename_in_replace(f: &File, dir: &File, name: &OsStr) -> io::Result<()> {
    rename(f, handle(dir), &single_name(name)?, RENAME_REPLACE)
}

/// Renames an open file or folder (opened with `DELETE` access) to the full
/// path `to`, failing if something already exists there. Only for targets
/// whose folders no one but administrators can change.
pub fn rename_no_replace(f: &File, to: &Path) -> io::Result<()> {
    let name: Vec<u16> = to.as_os_str().encode_wide().collect();
    rename(f, HANDLE::default(), &name, 0)
}

/// Opens `path` itself, never a link's target, with `access`; shared so
/// others can keep reading and writing but not rename or delete it.
pub fn open_no_follow(path: &Path, access: u32) -> io::Result<File> {
    open(path, access, FILE_SHARE_READ | FILE_SHARE_WRITE, OPEN_EXISTING)
}

/// Turns the existing empty folder `dir` into a junction to `target`, as any
/// user may do to a folder they can write. Only for tests that reproduce
/// link races against the code above.
#[doc(hidden)]
pub fn set_mount_point(dir: &Path, target: &Path) -> io::Result<()> {
    let f = open(dir, GENERIC_WRITE.0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, OPEN_EXISTING)?;
    let sub: Vec<u16> = format!(r"\??\{}", target.display()).encode_utf16().collect();
    let print: Vec<u16> = target.as_os_str().encode_wide().collect();
    let mut path_buffer = sub.clone();
    path_buffer.push(0);
    path_buffer.extend(&print);
    path_buffer.push(0);
    let mut data: Vec<u8> = Vec::new();
    data.extend(IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
    data.extend(((8 + path_buffer.len() * 2) as u16).to_le_bytes());
    data.extend(0u16.to_le_bytes());
    for v in [0, sub.len() * 2, sub.len() * 2 + 2, print.len() * 2] {
        data.extend((v as u16).to_le_bytes());
    }
    data.extend(path_buffer.iter().flat_map(|c| c.to_le_bytes()));
    const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
    unsafe { DeviceIoControl(handle(&f), FSCTL_SET_REPARSE_POINT, Some(data.as_ptr().cast()), data.len() as u32, None, 0, None, None) }
        .map_err(win_err)
}

fn sid_string(sid: PSID) -> io::Result<String> {
    let mut s = PWSTR::null();
    unsafe { ConvertSidToStringSidW(sid, &mut s) }.map_err(win_err)?;
    let out = unsafe { s.to_string() }.unwrap_or_default();
    unsafe {
        let _ = LocalFree(Some(HLOCAL(s.0.cast())));
    }
    Ok(out)
}

/// Owner SID and the allow ACEs (SID, mask) that apply to the object itself;
/// `None` for the ACEs when there is no DACL at all (everyone has access).
type Security = (String, Option<Vec<(String, u32)>>);

fn security(f: &File) -> io::Result<Security> {
    let mut owner = PSID::default();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    let err = unsafe {
        GetSecurityInfo(
            handle(f),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            Some(&mut dacl),
            None,
            Some(&mut sd),
        )
    };
    if err.0 != 0 {
        return Err(io::Error::from_raw_os_error(err.0 as i32));
    }
    let result = (|| {
        let owner = sid_string(owner)?;
        if dacl.is_null() {
            return Ok((owner, None));
        }
        let mut info = ACL_SIZE_INFORMATION::default();
        unsafe {
            GetAclInformation(
                dacl,
                (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        }
        .map_err(win_err)?;
        let mut aces = Vec::new();
        for i in 0..info.AceCount {
            let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
            unsafe { GetAce(dacl, i, &mut ace) }.map_err(win_err)?;
            // SAFETY: GetAce points into the DACL, which lives until `sd` is freed.
            let header = unsafe { &*(ace as *const ACE_HEADER) };
            if u32::from(header.AceFlags) & INHERIT_ONLY_ACE.0 != 0
                || !matches!(header.AceType, ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE)
            {
                continue;
            }
            let allowed = unsafe { &*(ace as *const ACCESS_ALLOWED_ACE) };
            let sid = PSID((&allowed.SidStart as *const u32).cast_mut().cast());
            aces.push((sid_string(sid)?, allowed.Mask));
        }
        Ok((owner, Some(aces)))
    })();
    unsafe {
        let _ = LocalFree(Some(HLOCAL(sd.0)));
    }
    result
}

/// Owner SID of an open file or folder (opened with `READ_CONTROL`).
pub fn owner_sid(f: &File) -> io::Result<String> {
    security(f).map(|(owner, _)| owner)
}

/// Who other than SYSTEM, Administrators and TrustedInstaller could use one of
/// `mask`'s rights on this object (as owner, through an ACE, or with no DACL).
fn non_admin_with(f: &File, mask: u32) -> io::Result<Option<String>> {
    let (owner, aces) = security(f)?;
    if !is_admin_sid(&owner) {
        return Ok(Some(format!("its owner {owner}")));
    }
    Ok(match aces {
        None => Some("everyone (it has no access list)".into()),
        Some(aces) => aces.into_iter().find(|(sid, m)| m & mask != 0 && !is_admin_sid(sid)).map(|(sid, _)| sid),
    })
}

/// `%SystemRoot%`, `%ProgramFiles%` and `%ProgramFiles(x86)%`, read from HKLM
/// rather than the environment.
pub fn trusted_roots() -> Vec<PathBuf> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let read = |key: &str, value: &str| {
        hklm.open_subkey_with_flags(key, KEY_READ | KEY_WOW64_64KEY).and_then(|k| k.get_value::<String, _>(value)).ok().map(PathBuf::from)
    };
    let cv = r"SOFTWARE\Microsoft\Windows\CurrentVersion";
    [read(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "SystemRoot"), read(cv, "ProgramFilesDir"), read(cv, "ProgramFilesDir (x86)")]
        .into_iter()
        .flatten()
        .filter(|p| p.is_absolute())
        .collect()
}

/// Accepts `path` only if it is a regular file inside Program Files or the
/// Windows folder that no one but SYSTEM, Administrators and TrustedInstaller
/// can change: no junction or link anywhere on the way, admin owners
/// throughout, no write access for others on the file or its folder, and no
/// rename or delete access for others on any folder above. Returns the real path.
pub fn admin_only_file(path: &Path) -> Result<PathBuf, String> {
    admin_only(path, Some(false))
}

/// [`admin_only_file`] for a file or a folder, as named in an argument.
pub fn admin_only_path(path: &Path) -> Result<PathBuf, String> {
    admin_only(path, None)
}

fn admin_only(path: &Path, want_dir: Option<bool>) -> Result<PathBuf, String> {
    let shown = path.display();
    require_plain_absolute(path).map_err(|e| e.to_string())?;
    if !trusted_roots().iter().any(|r| is_inside(path, r)) {
        return Err(format!("{shown} is not inside Program Files or the Windows folder"));
    }
    let parts: Vec<Component> = path.components().collect();
    let mut current = PathBuf::new();
    let mut last = None;
    for (i, part) in parts.iter().enumerate() {
        current.push(part.as_os_str());
        if matches!(part, Component::Prefix(_)) {
            continue;
        }
        let at = current.display();
        let f =
            open(&current, READ_CONTROL.0 | FILE_READ_ATTRIBUTES.0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, OPEN_EXISTING)
                .map_err(|e| format!("{at}: {e}"))?;
        // WOF-compressed system files (Compact OS) are reparse points too.
        let (_, tag) = attributes_tag(&f).map_err(|e| format!("{at}: {e}"))?;
        refuse_redirect(&current, tag).map_err(|e| e.to_string())?;
        // The file and its own folder must be write-protected; higher up, nobody
        // else may rename or replace what is below.
        let mask = if i + 2 >= parts.len() { WRITE_RIGHTS } else { REPLACE_RIGHTS };
        if let Some(who) = non_admin_with(&f, mask).map_err(|e| format!("{at}: {e}"))? {
            return Err(format!("{at} can be changed by {who}, not only by administrators"));
        }
        last = Some(f);
    }
    let f = last.ok_or_else(|| format!("{shown} is empty"))?;
    let is_dir = attributes_tag(&f).map_err(|e| e.to_string())?.0 & FILE_ATTRIBUTE_DIRECTORY.0 != 0;
    verify_real(&f, path, want_dir.unwrap_or(is_dir)).map_err(|e| e.to_string())?;
    final_path(&f).map_err(|e| e.to_string())
}

/// Variables that name the same machine-wide folders for every account.
const MACHINE_VARS: [&str; 9] = [
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "CommonProgramW6432",
    "SystemRoot",
    "windir",
    "SystemDrive",
];

/// The `%NAME%` references in `s`, or `None` if a `%` is unpaired.
fn env_refs(s: &str) -> Option<Vec<&str>> {
    let parts: Vec<&str> = s.split('%').collect();
    if parts.len().is_multiple_of(2) {
        return None;
    }
    Some(parts.iter().skip(1).step_by(2).copied().collect())
}

/// Expands `%ProgramFiles%` and the other [`MACHINE_VARS`] in an Uninstall
/// command with `ExpandEnvironmentStringsW`, but only as SYSTEM, whose
/// environment comes from HKLM alone (a user can set their own
/// `ProgramFiles` in `HKCU\Environment`). Any other variable is refused.
pub fn expand_machine_vars(s: &str) -> Result<String, String> {
    expand_machine_vars_as(s, is_local_system())
}

fn expand_machine_vars_as(s: &str, system: bool) -> Result<String, String> {
    let refs = env_refs(s).ok_or_else(|| format!("{s} has an unpaired %"))?;
    if refs.is_empty() {
        return Ok(s.to_string());
    }
    if let Some(other) = refs.iter().find(|r| !MACHINE_VARS.iter().any(|m| m.eq_ignore_ascii_case(r))) {
        return Err(format!("{s} uses %{other}%, which can differ between accounts; refusing it"));
    }
    if !system {
        return Err(format!("{s} uses environment variables; only the agent, running as SYSTEM, expands them"));
    }
    let src = HSTRING::from(s);
    let mut buf = vec![0u16; 1024];
    loop {
        let n = unsafe { ExpandEnvironmentStringsW(&src, Some(&mut buf)) } as usize;
        if n == 0 {
            return Err(format!("cannot expand {s}: {}", io::Error::last_os_error()));
        }
        if n <= buf.len() {
            let out = String::from_utf16_lossy(&buf[..n - 1]);
            return if out.contains('%') { Err(format!("{s} did not expand fully: {out}")) } else { Ok(out) };
        }
        buf.resize(n, 0);
    }
}

/// True when this process runs as LocalSystem.
pub fn is_local_system() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut len = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut len);
        let mut buf = vec![0u64; (len as usize).div_ceil(8).max(1)];
        let ok = GetTokenInformation(token, TokenUser, Some(buf.as_mut_ptr().cast()), len, &mut len).is_ok();
        let _ = CloseHandle(token);
        ok && sid_string((*(buf.as_ptr() as *const TOKEN_USER)).User.Sid).is_ok_and(|s| s == SYSTEM_SID)
    }
}

fn cert_name(cert: *const CERT_CONTEXT, kind: u32, para: Option<*const core::ffi::c_void>) -> String {
    let mut buf = [0u16; 256];
    let n = unsafe { CertGetNameStringW(cert, kind, 0, para, Some(&mut buf)) } as usize;
    String::from_utf16_lossy(&buf[..n.saturating_sub(1)])
}

/// Leaf subject CN and O, and the root's CN, of a verified signature.
pub(crate) unsafe fn signer_names(state: HANDLE) -> Option<(String, String, String)> {
    unsafe {
        let prov = WTHelperProvDataFromStateData(state);
        if prov.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
        if signer.is_null() || (*signer).pasCertChain.is_null() || (*signer).csCertChain == 0 {
            return None;
        }
        let chain = std::slice::from_raw_parts((*signer).pasCertChain, (*signer).csCertChain as usize);
        let (leaf, root) = (chain[0].pCert, chain[chain.len() - 1].pCert);
        let org = szOID_ORGANIZATION_NAME.0 as *const core::ffi::c_void;
        Some((
            cert_name(leaf, CERT_NAME_SIMPLE_DISPLAY_TYPE, None),
            cert_name(leaf, CERT_NAME_ATTR_TYPE, Some(org)),
            cert_name(root, CERT_NAME_SIMPLE_DISPLAY_TYPE, None),
        ))
    }
}

/// The DER bytes of a verified signature's leaf certificate.
pub(crate) unsafe fn signer_leaf_der(state: HANDLE) -> Option<Vec<u8>> {
    unsafe {
        let prov = WTHelperProvDataFromStateData(state);
        if prov.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
        if signer.is_null() || (*signer).pasCertChain.is_null() || (*signer).csCertChain == 0 {
            return None;
        }
        let leaf = (*(*signer).pasCertChain).pCert;
        if leaf.is_null() || (*leaf).pbCertEncoded.is_null() {
            return None;
        }
        Some(std::slice::from_raw_parts((*leaf).pbCertEncoded, (*leaf).cbCertEncoded as usize).to_vec())
    }
}

/// Microsoft's code-signing leaf, chained to a Microsoft root.
pub fn is_microsoft_signer(leaf_cn: &str, leaf_org: &str, root_cn: &str) -> bool {
    leaf_cn == "Microsoft Corporation"
        && leaf_org == "Microsoft Corporation"
        && root_cn.starts_with("Microsoft ")
        && root_cn.contains("Root Certificate Authority")
}

/// Verifies the file's embedded Authenticode signature (WinVerifyTrust, no
/// network) and that Microsoft Corporation signed it.
pub fn verify_microsoft_signature(path: &Path) -> Result<(), String> {
    let wide = HSTRING::from(path.as_os_str());
    let mut file =
        WINTRUST_FILE_INFO { cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32, pcwszFilePath: PCWSTR(wide.as_ptr()), ..Default::default() };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe { WinVerifyTrust(HWND::default(), &mut action, (&mut data as *mut WINTRUST_DATA).cast()) };
    let result = if status != 0 {
        Err(format!("{}: the signature does not verify (0x{:08X})", path.display(), status as u32))
    } else {
        match unsafe { signer_names(data.hWVTStateData) } {
            Some((cn, org, root)) if is_microsoft_signer(&cn, &org, &root) => Ok(()),
            Some((cn, org, root)) => Err(format!("{}: signed by {cn} ({org}, root {root}), not Microsoft", path.display())),
            None => Err(format!("{}: could not read the signer", path.display())),
        }
    };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(HWND::default(), &mut action, (&mut data as *mut WINTRUST_DATA).cast());
    }
    result
}

/// What WinVerifyTrust says about one file, for evidence on persistence
/// findings. Read-only, no network (cached revocation data only).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Signature {
    /// A valid signature; `signer` is the leaf certificate's subject name.
    Signed { signer: String, microsoft: bool, catalog: bool },
    /// No embedded signature and no system catalog lists the file.
    Unsigned,
    /// A signature that does not verify (tampered, expired root, revoked...).
    Invalid(u32),
    /// The file does not exist or cannot be opened.
    Missing,
}

impl Signature {
    /// Short evidence value: the signer, `unsigned`, `invalid (0x...)` or `file missing`.
    pub fn label(&self) -> String {
        match self {
            Signature::Signed { signer, catalog: true, .. } => format!("{signer} (catalog)"),
            Signature::Signed { signer, .. } => signer.clone(),
            Signature::Unsigned => "unsigned".into(),
            Signature::Invalid(code) => format!("invalid signature (0x{code:08X})"),
            Signature::Missing => "file missing".into(),
        }
    }

    pub fn is_signed(&self) -> bool {
        matches!(self, Signature::Signed { .. })
    }
}

/// Embedded Authenticode first, then the system catalogs (most Windows
/// files are catalog-signed and carry no signature of their own).
pub fn file_signature(path: &Path) -> Signature {
    if !path.is_file() {
        return Signature::Missing;
    }
    let wide = HSTRING::from(path.as_os_str());
    let mut file =
        WINTRUST_FILE_INFO { cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32, pcwszFilePath: PCWSTR(wide.as_ptr()), ..Default::default() };
    let data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    match unsafe { verify_with(data) } {
        (0, Some(signer)) => Signature::Signed {
            microsoft: signer.1 == "Microsoft Corporation" && signer.2.starts_with("Microsoft "),
            signer: signer.0,
            catalog: false,
        },
        (0, None) => Signature::Signed { signer: "(signer unreadable)".into(), microsoft: false, catalog: false },
        (status, _) if status == TRUST_E_NOSIGNATURE_CODE || status == TRUST_E_SUBJECT_FORM_UNKNOWN_CODE => {
            match unsafe { catalog_signature(path, &wide) } {
                Some(s) => s,
                None => Signature::Unsigned,
            }
        }
        (status, _) => Signature::Invalid(status),
    }
}

/// [`file_signature`] remembered by path, size and modification time
/// ([`crate::sigcache`]); thread-safe, so many files can be asked at once.
/// Call [`crate::sigcache::flush`] after a batch.
pub fn file_signature_cached(path: &Path) -> Signature {
    crate::sigcache::cached("wintrust", path, || file_signature(path))
}

const TRUST_E_NOSIGNATURE_CODE: u32 = 0x800B_0100;
const TRUST_E_SUBJECT_FORM_UNKNOWN_CODE: u32 = 0x800B_0003;

/// Runs WinVerifyTrust on `data`, reads the signer, and closes the state.
unsafe fn verify_with(mut data: WINTRUST_DATA) -> (u32, Option<(String, String, String)>) {
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    unsafe {
        let status = WinVerifyTrust(HWND::default(), &mut action, (&mut data as *mut WINTRUST_DATA).cast()) as u32;
        let names = if status == 0 { signer_names(data.hWVTStateData) } else { None };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(HWND::default(), &mut action, (&mut data as *mut WINTRUST_DATA).cast());
        (status, names)
    }
}

unsafe fn catalog_signature(path: &Path, wide: &HSTRING) -> Option<Signature> {
    use super::authenticode::{CATALOG_HASHES, with_catalog};
    use windows::Win32::Security::WinTrust::{WINTRUST_CATALOG_INFO, WTD_CHOICE_CATALOG};
    let file = File::open(path).ok()?;
    let handle = HANDLE(file.as_raw_handle());
    unsafe {
        with_catalog(handle, &CATALOG_HASHES, |admin, hash, info| {
            let tag = HSTRING::from(hash.iter().map(|b| format!("{b:02X}")).collect::<String>());
            let mut ci = WINTRUST_CATALOG_INFO {
                cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
                pcwszCatalogFilePath: PCWSTR(info.wszCatalogFile.as_ptr()),
                pcwszMemberTag: PCWSTR(tag.as_ptr()),
                pcwszMemberFilePath: PCWSTR(wide.as_ptr()),
                hMemberFile: handle,
                pbCalculatedFileHash: hash.as_mut_ptr(),
                cbCalculatedFileHash: hash.len() as u32,
                hCatAdmin: admin,
                ..Default::default()
            };
            let data = WINTRUST_DATA {
                cbStruct: size_of::<WINTRUST_DATA>() as u32,
                dwUIChoice: WTD_UI_NONE,
                fdwRevocationChecks: WTD_REVOKE_NONE,
                dwUnionChoice: WTD_CHOICE_CATALOG,
                Anonymous: WINTRUST_DATA_0 { pCatalog: &mut ci },
                dwStateAction: WTD_STATEACTION_VERIFY,
                dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
                ..Default::default()
            };
            match verify_with(data) {
                (0, Some((cn, org, root))) => Signature::Signed {
                    microsoft: org == "Microsoft Corporation" && root.starts_with("Microsoft "),
                    signer: cn,
                    catalog: true,
                },
                (0, None) => Signature::Signed { signer: "(signer unreadable)".into(), microsoft: false, catalog: true },
                (status, _) => Signature::Invalid(status),
            }
        })
    }
}

/// Folders ordinary users can write to, where a persistence target is a
/// red flag when it is also unsigned. Compared case-insensitively against
/// an expanded, absolute path.
pub fn in_user_writable_path(path: &str) -> bool {
    let p = path.to_ascii_lowercase().replace('/', "\\");
    const PROTECTED: &[&str] = &["\\windows\\", "\\program files\\", "\\program files (x86)\\"];
    const WRITABLE: &[&str] = &["\\users\\", "\\programdata\\", "\\windows\\temp\\", "\\temp\\", "\\$recycle.bin\\", "\\perflogs\\"];
    if WRITABLE.iter().any(|w| p.contains(w)) {
        return true;
    }
    // A path outside the protected roots on the system drive (C:\Tools\x.dll):
    // Authenticated Users may create folders at the root by default.
    let rest = p.get(2..).unwrap_or("");
    p.get(1..2) == Some(":") && !rest.is_empty() && !PROTECTED.iter().any(|r| rest.starts_with(r))
}

const APP_INSTALLER: &str = "Microsoft.DesktopAppInstaller_";
/// Microsoft's package publisher id; part of every App Installer folder name.
const MICROSOFT_PUBLISHER: &str = "__8wekyb3d8bbwe";

/// Version of an App Installer package folder name such as
/// `Microsoft.DesktopAppInstaller_1.29.380.0_x64__8wekyb3d8bbwe`; `None` for
/// anything else, including resource and neutral bundle folders.
pub fn app_installer_version(folder: &str) -> Option<[u32; 4]> {
    let rest = folder.strip_prefix(APP_INSTALLER)?.strip_suffix(MICROSOFT_PUBLISHER)?;
    let (version, arch) = rest.split_once('_')?;
    if !matches!(arch, "x64" | "arm64" | "x86") {
        return None;
    }
    let parts: Vec<u32> = version.split('.').map(|p| p.parse().ok()).collect::<Option<_>>()?;
    parts.try_into().ok()
}

/// Package folder names to consider: the folder listing (readable by SYSTEM)
/// plus the installed package names in HKLM's capability store (readable by
/// everyone). Names only pick a folder under WindowsApps; the file found there
/// must still pass the link and signature checks.
fn app_installer_folders(apps: &Path) -> Vec<String> {
    let mut names: Vec<String> =
        std::fs::read_dir(apps).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    if let Ok(apps) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(r"SOFTWARE\Microsoft\SecurityManager\CapAuthz\ApplicationsEx") {
        names.extend(apps.enum_keys().flatten().filter(|n| n.starts_with(APP_INSTALLER)));
    }
    names.retain(|n| app_installer_version(n).is_some());
    names.sort_by_key(|n| std::cmp::Reverse(app_installer_version(n)));
    names.dedup();
    names
}

/// `winget.exe` of the newest installed App Installer under
/// `%ProgramFiles%\WindowsApps`, after checking there is no junction or link
/// on the way and that Microsoft signed it. Never searches `PATH`.
/// `Ok(None)` when App Installer is not installed; `Err` when a copy exists
/// but fails the checks (fail closed).
pub fn winget_path() -> Result<Option<PathBuf>, String> {
    let program_files = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(r"SOFTWARE\Microsoft\Windows\CurrentVersion", KEY_READ | KEY_WOW64_64KEY)
        .and_then(|k| k.get_value::<String, _>("ProgramFilesDir"))
        .map_err(|e| format!("cannot find Program Files: {e}"))?;
    let apps = Path::new(&program_files).join("WindowsApps");
    let mut last = None;
    for folder in app_installer_folders(&apps) {
        let exe = apps.join(&folder).join("winget.exe");
        let checked = match open(&exe, FILE_READ_ATTRIBUTES.0, FILE_SHARE_READ | FILE_SHARE_DELETE, OPEN_EXISTING) {
            // A registered package whose folder is gone or holds no winget.exe.
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            opened => opened
                .and_then(|f| verify_real(&f, &exe, false))
                .map_err(|e| format!("{}: {e}", exe.display()))
                .and_then(|()| verify_microsoft_signature(&exe)),
        };
        match checked {
            Ok(()) => return Ok(Some(exe)),
            Err(e) => last = Some(e),
        }
    }
    last.map_or(Ok(None), Err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_name_is_the_same_folder() {
        let dir = std::env::temp_dir().join(format!("khandaq long folder name {}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut buf = vec![0u16; 512];
        // SAFETY: as in long_path.
        let n = unsafe { windows::Win32::Storage::FileSystem::GetShortPathNameW(PCWSTR(wide.as_ptr()), Some(&mut buf)) } as usize;
        let short = PathBuf::from(OsString::from_wide(&buf[..n.min(buf.len())]));
        // Volumes with 8.3 names turned off give the long name back: nothing to test then.
        if n > 0 && !same_path(&short, &dir) {
            drop(open_dir_locked(&short).expect("a short name is not a link"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn system32(file: &str) -> PathBuf {
        PathBuf::from(std::env::var("SystemRoot").unwrap()).join("System32").join(file)
    }

    #[test]
    fn app_installer_folder_names() {
        assert_eq!(app_installer_version("Microsoft.DesktopAppInstaller_1.29.380.0_x64__8wekyb3d8bbwe"), Some([1, 29, 380, 0]));
        assert_eq!(app_installer_version("Microsoft.DesktopAppInstaller_1.29.380.0_arm64__8wekyb3d8bbwe"), Some([1, 29, 380, 0]));
        assert_eq!(app_installer_version("Microsoft.DesktopAppInstaller_2026.917.151.0_neutral_~_8wekyb3d8bbwe"), None);
        assert_eq!(app_installer_version("Microsoft.DesktopAppInstaller_1.29.380.0_x64__evilpublisher"), None);
        assert_eq!(app_installer_version("Evil.DesktopAppInstaller_9.9.9.9_x64__8wekyb3d8bbwe"), None);
        assert!(
            app_installer_version("Microsoft.DesktopAppInstaller_1.30.1.0_x64__8wekyb3d8bbwe")
                > app_installer_version("Microsoft.DesktopAppInstaller_1.29.380.0_x64__8wekyb3d8bbwe")
        );
    }

    #[test]
    fn microsoft_signer_names() {
        assert!(is_microsoft_signer("Microsoft Corporation", "Microsoft Corporation", "Microsoft Root Certificate Authority 2011"));
        assert!(!is_microsoft_signer("Microsoft Corporation", "Evil Ltd", "Microsoft Root Certificate Authority 2011"));
        assert!(!is_microsoft_signer("Microsoft Corporation", "Microsoft Corporation", "Evil Root CA"));
        assert!(!is_microsoft_signer("Microsoft Corp", "Microsoft Corporation", "Microsoft Root Certificate Authority 2011"));
    }

    #[test]
    fn file_signatures() {
        // Catalog-signed system file, embedded-signed system file, a missing one.
        match file_signature(&system32("kernel32.dll")) {
            Signature::Signed { microsoft, .. } => assert!(microsoft),
            other => panic!("kernel32.dll: {other:?}"),
        }
        assert!(file_signature(&system32("notepad.exe")).is_signed() || file_signature(&system32("msiexec.exe")).is_signed());
        assert_eq!(file_signature(Path::new(r"C:\no\such\file.dll")), Signature::Missing);
        let tmp = std::env::temp_dir().join("kq-unsigned-test.dll");
        std::fs::write(&tmp, b"MZ not really a dll").unwrap();
        assert_eq!(file_signature(&tmp), Signature::Unsigned);
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn user_writable_paths() {
        assert!(in_user_writable_path(r"C:\Users\bob\AppData\Roaming\x.dll"));
        assert!(in_user_writable_path(r"C:\ProgramData\Updater\u.dll"));
        assert!(in_user_writable_path(r"C:\Tools\evil.dll"));
        assert!(in_user_writable_path(r"C:\Windows\Temp\a.dll"));
        assert!(!in_user_writable_path(r"C:\Windows\System32\kernel32.dll"));
        assert!(!in_user_writable_path(r"C:\Program Files\Vendor\x.dll"));
        assert!(!in_user_writable_path(r"c:\program files (x86)\x\y.dll"));
        assert!(!in_user_writable_path("kernel32.dll"));
    }

    #[test]
    fn system_binaries_are_admin_only() {
        let msiexec = system32("msiexec.exe");
        let real = admin_only_file(&msiexec).unwrap();
        assert!(same_path(&real, &msiexec));
    }

    #[test]
    fn user_folders_and_relative_paths_are_refused() {
        let dir = std::env::temp_dir().join(format!("kq-safe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("uninstall.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        let err = admin_only_file(&exe).unwrap_err();
        assert!(err.contains("not inside Program Files"), "{err}");
        assert!(admin_only_file(Path::new("msiexec.exe")).is_err());
        assert!(admin_only_file(Path::new(r"C:\Windows\System32\..\..\Users\x.exe")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn handles_refuse_junctions_on_the_way() {
        let dir = std::env::temp_dir().join(format!("kq-safe-j-{}", std::process::id()));
        let real = dir.join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("f.bin"), b"x").unwrap();
        let junction = dir.join("j");
        let ok = std::process::Command::new(system32("cmd.exe"))
            .args(["/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&real)
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "mklink /J works for normal users");
        assert!(open_file_for_removal(&real.join("f.bin")).is_ok());
        let err = open_file_for_removal(&junction.join("f.bin")).unwrap_err();
        assert!(err.to_string().contains("junction"), "{err}");
        assert!(open_dir_locked(&junction).unwrap_err().to_string().contains("link"));
        std::fs::remove_dir(&junction).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Regression for the re-review's restore race (P0-2 bypass): a standard
    /// user turns the empty folder that restore holds open into a junction.
    /// Anything created or renamed by path would land in the junction's
    /// target; relative to the held handle it never does, and the check
    /// afterwards sees the junction.
    #[test]
    fn held_folder_turned_into_a_mount_point_redirects_nothing() {
        let base = std::env::temp_dir().join(format!("kq-safe-mp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let leaf = base.join("t");
        let elsewhere = base.join("system");
        std::fs::create_dir_all(&leaf).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();
        let held = open_dir_locked(&leaf).unwrap();

        // The attack: allowed while the folder is held, as the PoC showed.
        set_mount_point(&leaf, &elsewhere).unwrap();
        std::fs::write(leaf.join("probe"), b"by path").unwrap();
        assert!(elsewhere.join("probe").exists(), "a write by path follows the new junction");
        std::fs::remove_file(elsewhere.join("probe")).unwrap();

        assert!(verify_dir(&held, &leaf).unwrap_err().to_string().contains("link"));
        if let Ok(tmp) = create_in(&held, OsStr::new(".evil.dll.khandaq-restore")) {
            let _ = rename_in(&tmp, &held, OsStr::new("evil.dll"));
            let _ = delete_by_handle(&tmp);
        }
        assert!(std::fs::read_dir(&elsewhere).unwrap().next().is_none(), "nothing may land in the junction's target");

        drop(held);
        std::fs::remove_dir(&leaf).unwrap();
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn relative_create_and_rename_stay_in_the_folder_and_never_replace() {
        let dir = std::env::temp_dir().join(format!("kq-safe-rel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let held = open_dir_locked(&dir).unwrap();
        for bad in ["", ".", "..", r"a\b", "a/b", "x:stream"] {
            assert!(create_in(&held, OsStr::new(bad)).is_err(), "{bad:?}");
        }
        let tmp = create_in(&held, OsStr::new(".a.tmp")).unwrap();
        assert!(create_in(&held, OsStr::new(".a.tmp")).is_err(), "never opens what is there");
        std::fs::write(dir.join("taken"), b"x").unwrap();
        assert_eq!(rename_in(&tmp, &held, OsStr::new("taken")).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        rename_in(&tmp, &held, OsStr::new("a.bin")).unwrap();
        verify_file(&tmp, &dir.join("a.bin")).unwrap();
        drop(tmp);
        let mut names = list_dir(&held).unwrap();
        names.sort();
        assert_eq!(names, [OsString::from("a.bin"), OsString::from("taken")]);
        drop(held);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Regression for the re-review's Medium: a OneDrive-style placeholder
    /// (cloud-files reparse point) is not a link. A hydrated one opens for
    /// quarantine and reads its real bytes; an online-only one is refused
    /// with a message saying what to do, instead of "is a link".
    #[test]
    fn cloud_placeholders_open_for_removal_unless_online_only() {
        use windows::Win32::Storage::CloudFilters::*;
        use windows::core::w;
        let root = std::env::temp_dir().join(format!("kq-safe-cf-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let registration = CF_SYNC_REGISTRATION {
            StructSize: size_of::<CF_SYNC_REGISTRATION>() as u32,
            ProviderName: w!("KhandaqTest"),
            ProviderVersion: w!("1"),
            ..Default::default()
        };
        let policies = CF_SYNC_POLICIES {
            StructSize: size_of::<CF_SYNC_POLICIES>() as u32,
            Hydration: CF_HYDRATION_POLICY { Primary: CF_HYDRATION_POLICY_PARTIAL, Modifier: CF_HYDRATION_POLICY_MODIFIER_NONE },
            Population: CF_POPULATION_POLICY { Primary: CF_POPULATION_POLICY_ALWAYS_FULL, Modifier: CF_POPULATION_POLICY_MODIFIER_NONE },
            InSync: CF_INSYNC_POLICY_NONE,
            HardLink: CF_HARDLINK_POLICY_NONE,
            PlaceholderManagement: CF_PLACEHOLDER_MANAGEMENT_POLICY_DEFAULT,
        };
        let wide_root = HSTRING::from(root.as_os_str());
        unsafe { CfRegisterSyncRoot(&wide_root, &registration, &policies, CF_REGISTER_FLAG_NONE) }.unwrap();
        // Dehydrating needs a connected provider; it never has to answer anything here.
        let none = [CF_CALLBACK_REGISTRATION { Type: CF_CALLBACK_TYPE_NONE, Callback: None }];
        let key = unsafe { CfConnectSyncRoot(&wide_root, none.as_ptr(), None, CF_CONNECT_FLAG_NONE) }.unwrap();
        let placeholder = |name: &str, dehydrate: bool| {
            let path = root.join(name);
            std::fs::write(&path, b"cloud bytes".repeat(1000)).unwrap();
            let f = std::fs::OpenOptions::new().read(true).write(true).open(&path).unwrap();
            let id = name.as_bytes();
            unsafe {
                CfConvertToPlaceholder(handle(&f), Some(id.as_ptr().cast()), id.len() as u32, CF_CONVERT_FLAG_MARK_IN_SYNC, None, None)
            }
            .unwrap();
            if dehydrate {
                unsafe { CfDehydratePlaceholder(handle(&f), 0, -1, CF_DEHYDRATE_FLAG_NONE, None) }.unwrap();
            }
            path
        };
        let local = placeholder("local.exe", false);
        let online = placeholder("online.exe", true);
        let _ = unsafe { CfDisconnectSyncRoot(key) };

        let check = |exposed: bool| {
            let probe = open_no_follow(&local, FILE_READ_ATTRIBUTES.0).unwrap();
            let seen = kind(&probe).unwrap().0;
            assert_eq!(seen, if exposed { Reparse::Data } else { Reparse::None }, "exposed: {exposed}");
            drop(probe);
            let mut f = open_file_for_removal(&local).unwrap();
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(&mut f, &mut bytes).unwrap();
            assert_eq!(bytes, b"cloud bytes".repeat(1000));
            drop(f);
            let err = open_file_for_removal(&online).unwrap_err().to_string();
            assert!(err.contains("online-only") && err.contains("open it once"), "{err}");
        };
        // Processes see placeholders disguised as plain files by default ...
        check(false);
        // ... and as cloud reparse points when they opt in, as some do.
        const PHCM_EXPOSE_PLACEHOLDERS: i8 = 2;
        let before = unsafe { windows::Wdk::Storage::FileSystem::RtlSetThreadPlaceholderCompatibilityMode(PHCM_EXPOSE_PLACEHOLDERS) };
        check(true);
        unsafe { windows::Wdk::Storage::FileSystem::RtlSetThreadPlaceholderCompatibilityMode(before) };

        let _ = unsafe { CfUnregisterSyncRoot(&wide_root) };
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn only_machine_wide_variables_expand_and_only_as_system() {
        assert_eq!(expand_machine_vars_as(r"C:\x\u.exe /S", false).unwrap(), r"C:\x\u.exe /S");
        let err = expand_machine_vars_as(r"%ProgramFiles%\x\u.exe", false).unwrap_err();
        assert!(err.contains("only the agent"), "{err}");
        assert!(expand_machine_vars_as(r"%TEMP%\u.exe", true).unwrap_err().contains("%TEMP%"));
        assert!(expand_machine_vars_as(r"%USERPROFILE%\u.exe", true).is_err());
        assert!(expand_machine_vars_as(r"%ProgramFiles\u.exe", true).unwrap_err().contains("unpaired"));
        // The mechanics, here with this account's environment.
        let pf = std::env::var("ProgramFiles").unwrap();
        assert_eq!(expand_machine_vars_as(r"%programfiles%\x\u.exe /S", true).unwrap(), format!(r"{pf}\x\u.exe /S"));
    }

    #[test]
    fn admin_only_paths_may_be_folders() {
        let root = trusted_roots().into_iter().next().unwrap();
        assert!(admin_only_path(&root.join("System32")).is_ok());
        assert!(admin_only_file(&root.join("System32")).is_err(), "a folder is not a file");
        assert!(admin_only_path(&std::env::temp_dir()).is_err());
    }

    #[test]
    fn only_link_reparse_tags_are_refused() {
        assert_eq!(classify_reparse(0), Reparse::None);
        assert_eq!(classify_reparse(IO_REPARSE_TAG_MOUNT_POINT), Reparse::Link);
        assert_eq!(classify_reparse(IO_REPARSE_TAG_SYMLINK), Reparse::Link);
        assert_eq!(classify_reparse(0xA000_001D), Reparse::Link, "WSL symlink is a name surrogate");
        assert_eq!(classify_reparse(IO_REPARSE_TAG_CLOUD), Reparse::Data);
        assert_eq!(classify_reparse(0x9000_601A), Reparse::Data, "IO_REPARSE_TAG_CLOUD_6 (OneDrive)");
        assert_eq!(classify_reparse(IO_REPARSE_TAG_DEDUP), Reparse::Data);
        assert_eq!(classify_reparse(IO_REPARSE_TAG_WOF), Reparse::Data);
        assert_eq!(classify_reparse(0x8000_001B), Reparse::Unknown, "app execution alias");
    }

    #[test]
    fn sha1_catalog_signed_file_is_signed() {
        // Round 1 bug #4: E_YLMBYWE.DLL is listed only in a SHA-1 catalog.
        let dll = Path::new(&std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into())).join(r"System32\E_YLMBYWE.DLL");
        if !dll.exists() {
            return;
        }
        match file_signature(&dll) {
            Signature::Signed { catalog: true, .. } => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn microsoft_binaries_verify_and_others_do_not() {
        // notepad.exe in System32 is catalog-signed only; winget.exe and
        // msiexec.exe carry embedded signatures on current Windows builds.
        let alias = std::env::var_os("LOCALAPPDATA").map(|l| PathBuf::from(l).join(r"Microsoft\WindowsApps\winget.exe"));
        match winget_path().unwrap() {
            Some(p) => verify_microsoft_signature(&p).unwrap(),
            // Where App Installer is present it must be found without PATH.
            None => assert!(!alias.is_some_and(|a| a.exists())),
        }
        let dir = std::env::temp_dir().join(format!("kq-safe-s-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fake = dir.join("winget.exe");
        std::fs::write(&fake, b"MZ not really").unwrap();
        assert!(verify_microsoft_signature(&fake).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn this_test_process_is_not_system() {
        assert!(!is_local_system() || std::env::var("USERNAME").is_ok_and(|u| u.ends_with('$')));
    }
}
