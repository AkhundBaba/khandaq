//! Windows reads: free space via `GetDiskFreeSpaceExW`, each signed-in
//! user's Storage Sense switch, and the temp, update-download and crash-dump folders.

use std::path::PathBuf;

use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
use windows::core::PCWSTR;

use super::dumps::{Advice, expand_registry_path};
use super::places::{DumpKind, DumpPlace, Roots};
use super::{SenseUser, evaluate_storage_sense, subdirs};
use crate::users;
use crate::util::win;

/// Per-user switch: value `01` = 1 means on (Settings > System > Storage > Storage Sense).
pub const STORAGE_POLICY: &str = r"Software\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy";
const SENSE_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\StorageSense";

pub const CLEAN_ADVICE: &str = "Use Windows' own cleanup: Settings > System > Storage > Temporary files, or Disk Cleanup (cleanmgr). Al-Khandaq does not delete these files itself.";

fn env_dir(name: &str, fallback: &str) -> PathBuf {
    std::env::var_os(name).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(fallback))
}

pub fn system_drive() -> Result<(String, u64, u64), CheckError> {
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let root: Vec<u16> = format!(r"{drive}\").encode_utf16().chain(Some(0)).collect();
    let (mut free, mut total) = (0u64, 0u64);
    // SAFETY: `root` is NUL-terminated and outlives the call; both outputs are valid u64s.
    unsafe { GetDiskFreeSpaceExW(PCWSTR(root.as_ptr()), Some(&mut free), Some(&mut total), None) }
        .map_err(|e| CheckError::Other(format!("{drive}: {e}")))?;
    Ok((drive, free, total))
}

pub fn auto_cleanup(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
    let policy = win::dword(&win::hklm(), SENSE_POLICY, "AllowStorageSenseGlobal");
    let (people, coverage) = users::users(ctx.is_elevated);
    let sense: Vec<SenseUser> = people
        .iter()
        .filter_map(|u| {
            let hive = u.hive.as_ref()?;
            Some(SenseUser { name: u.name.clone(), sid: u.sid.clone(), on: win::dword(hive, STORAGE_POLICY, "01") == Some(1) })
        })
        .collect();
    let f = coverage.annotate(evaluate_storage_sense(meta, policy, &sense));
    Ok(coverage.report_gap(meta, vec![f]))
}

pub const DUMP_ADVICE: Advice = Advice {
    dumps: "Remove them with Windows' own cleanup: Settings > System > Storage > Temporary files (\"System error memory dump files\"), or Disk Cleanup as administrator. Turn on BitLocker so dumps and the page file are encrypted at rest. Al-Khandaq deletes nothing itself.",
    hibernation: "Turn on BitLocker (or Device encryption), which encrypts the hibernation file with the drive. If you never hibernate, an administrator can remove the file with: powercfg /hibernate off",
};

pub fn system_drive_encrypted(_meta: &CheckMeta) -> Option<bool> {
    crate::bitlocker::live::system_drive_encrypted()
}

/// A kernel dump file or a user-mode dump folder moved by policy or by hand.
pub fn extra_dump_places() -> Vec<(PathBuf, DumpPlace)> {
    let roots = Roots::detect();
    let hklm = win::hklm();
    let place = |names: Vec<String>, kind| DumpPlace { path: String::new(), names, kind, depth: 0, os: Vec::new() };
    let mut out = Vec::new();
    let file =
        win::string(&hklm, r"SYSTEM\CurrentControlSet\Control\CrashControl", "DumpFile").and_then(|s| expand_registry_path(&s, &roots));
    if let Some((dir, name)) = file.as_ref().and_then(|f| Some((f.parent()?.to_path_buf(), f.file_name()?.to_string_lossy().into_owned())))
    {
        out.push((dir, place(vec![name], DumpKind::Kernel)));
    }
    // The global folder, then each application's own (`LocalDumps\<app>.exe`).
    const LOCAL_DUMPS: &str = r"SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps";
    let mut keys = vec![LOCAL_DUMPS.to_string()];
    if let Ok(k) = hklm.open_subkey(LOCAL_DUMPS) {
        keys.extend(k.enum_keys().flatten().take(100).map(|app| format!(r"{LOCAL_DUMPS}\{app}")));
    }
    for key in keys {
        if let Some(dir) = win::string(&hklm, &key, "DumpFolder").and_then(|s| expand_registry_path(&s, &roots)) {
            out.push((dir, place(vec!["*.dmp".into()], DumpKind::User)));
        }
    }
    out
}

pub fn cache_places() -> Vec<(&'static str, PathBuf)> {
    let windir = env_dir("SystemRoot", r"C:\Windows");
    let mut places = vec![
        ("windows_temp", windir.join("Temp")),
        ("windows_update_downloads", windir.join(r"SoftwareDistribution\Download")),
        ("error_reports", env_dir("ProgramData", r"C:\ProgramData").join(r"Microsoft\Windows\WER")),
    ];
    let users_dir = PathBuf::from(format!(r"{}\Users", std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into())));
    places.extend(subdirs(&users_dir).into_iter().map(|home| ("user_temp", home.join(r"AppData\Local\Temp"))));
    places
}
