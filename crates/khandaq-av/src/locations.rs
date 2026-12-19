//! Where malware tends to land: the folders a quick scan and the file watch
//! cover, the roots of a full scan, and what a full scan leaves out.
//!
//! [`Layout::detect`] gathers the machine's folders (every user profile, not
//! just the agent's own, since the agent runs as SYSTEM/root); the planning in
//! `scan.rs` works on a [`Layout`] and is tested with fixed ones.

use khandaq_core::safe::userfile::{self, Kind};
use std::path::{Path, PathBuf};

/// The folders and files that matter for a quick scan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Layout {
    /// Per-user folders scanned recursively: Downloads, Desktop, Temp, start-up.
    pub user_folders: Vec<PathBuf>,
    /// Machine-wide temp and start-up folders.
    pub system_folders: Vec<PathBuf>,
    /// Download folders configured in Chrome, Edge, Firefox.
    pub browser_downloads: Vec<PathBuf>,
    /// Executable images of running processes (scanned as single files).
    pub process_images: Vec<PathBuf>,
}

impl Layout {
    pub fn detect() -> Self {
        Self { process_images: existing(process_images()), ..Self::folders() }
    }

    /// Everything but the running programs.
    fn folders() -> Self {
        let homes = home_dirs();
        let mut user_folders = known_user_folders();
        let mut browser_downloads = Vec::new();
        for home in &homes {
            user_folders.extend(user_folders_in(home));
            browser_downloads.extend(browser_download_dirs(home));
        }
        user_folders.sort();
        user_folders.dedup();
        Self {
            user_folders: existing_dirs(user_folders),
            system_folders: existing_dirs(system_folders()),
            browser_downloads: existing_dirs(browser_downloads),
            process_images: Vec::new(),
        }
    }

    /// Folders the real-time file watch covers (no single files).
    pub fn watch_folders(&self) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = self.user_folders.iter().chain(&self.system_folders).chain(&self.browser_downloads).cloned().collect();
        v.sort();
        v.dedup();
        v
    }
}

/// The folders the file watch covers, worked out afresh.
pub fn watch_folders_now() -> Vec<PathBuf> {
    Layout::folders().watch_folders()
}

/// Running programs' images (single files, often machine-wide links on Unix).
fn existing(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    // path-ok: process images are scanned by path anyway; per-user folders use `existing_dirs`.
    paths.into_iter().filter(|p| p.exists()).collect()
}

/// Real folders on a local drive: not a link or junction, and on Windows none
/// anywhere above them (a user's folder, or a download folder a user typed,
/// could otherwise send the SYSTEM scan to a network share).
fn existing_dirs(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    paths.into_iter().filter(|p| userfile::kind(p) == Some(Kind::Dir)).collect()
}

/// Folders inside one user profile.
pub fn user_folders_in(home: &Path) -> Vec<PathBuf> {
    if cfg!(windows) {
        vec![
            home.join("Downloads"),
            home.join("Desktop"),
            home.join(r"AppData\Local\Temp"),
            home.join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"),
        ]
    } else if cfg!(target_os = "macos") {
        vec![home.join("Downloads"), home.join("Desktop"), home.join("Library/LaunchAgents"), home.join("Applications")]
    } else {
        vec![home.join("Downloads"), home.join("Desktop"), home.join(".config/autostart"), home.join(".local/bin")]
    }
}

/// `%USERPROFILE%\Desktop` and the like from a person's registry hive,
/// resolved against `vars` without regard to case. `None` for a network
/// location or anything left unresolved.
pub fn expand_user_path(raw: &str, vars: &[(&str, &str)]) -> Option<PathBuf> {
    let mut s = raw.trim().to_string();
    for (name, value) in vars {
        let token = format!("%{}%", name.to_ascii_lowercase());
        while let Some(at) = s.to_ascii_lowercase().find(&token) {
            s.replace_range(at..at + token.len(), value);
        }
    }
    (!s.is_empty() && !s.contains('%') && !s.starts_with(r"\\")).then(|| PathBuf::from(s))
}

/// Desktop, Downloads and Temp of everyone signed in, where they really
/// are. Windows can move them, and OneDrive moves the Desktop by default, so
/// `<profile>\Desktop` alone misses it. Only signed-in people's registry
/// hives are loaded; everyone else keeps the standard folders.
#[cfg(windows)]
fn known_user_folders() -> Vec<PathBuf> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, HKEY_USERS};

    const DOWNLOADS: &str = "{374DE290-123F-4565-9164-39C4925E467B}";
    let hku = RegKey::predef(HKEY_USERS);
    let profiles = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList").ok();
    let mut out = Vec::new();
    for sid in hku.enum_keys().flatten().filter(|k| k.starts_with("S-1-5-21-") && !k.ends_with("_Classes")) {
        let Some(home) =
            profiles.as_ref().and_then(|p| p.open_subkey(&sid).ok()).and_then(|k| k.get_value::<String, _>("ProfileImagePath").ok())
        else {
            continue;
        };
        let env = hku.open_subkey(format!(r"{sid}\Environment")).ok();
        let env_value = |name: &str| env.as_ref().and_then(|e| e.get_value::<String, _>(name).ok());
        let onedrive = env_value("OneDrive").unwrap_or_default();
        let vars = [("USERPROFILE", home.as_str()), ("OneDrive", onedrive.as_str())];
        let mut raw: Vec<String> = env_value("TEMP").into_iter().collect();
        if let Ok(k) = hku.open_subkey(format!(r"{sid}\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders")) {
            raw.extend(["Desktop", DOWNLOADS].iter().filter_map(|n| k.get_value::<String, _>(*n).ok()));
        }
        out.extend(raw.iter().filter_map(|r| expand_user_path(r, &vars)));
    }
    out
}

#[cfg(not(windows))]
fn known_user_folders() -> Vec<PathBuf> {
    Vec::new()
}

fn home_dirs() -> Vec<PathBuf> {
    let mut homes = Vec::new();
    if cfg!(windows) {
        let users = std::env::var_os("SystemDrive")
            .map_or_else(|| PathBuf::from(r"C:\Users"), |d| PathBuf::from(format!(r"{}\Users", d.to_string_lossy())));
        // path-ok: machine-wide (the profiles root, /proc, /Volumes, drive roots); entries are not followed.
        if let Ok(rd) = std::fs::read_dir(&users) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_lowercase();
                // Skip the template profiles; keep Public (shared Desktop/Downloads).
                if ["default", "default user", "all users"].contains(&name.as_str()) {
                    continue;
                }
                if e.file_type().is_ok_and(|t| t.is_dir()) {
                    homes.push(e.path());
                }
            }
        }
    } else if cfg!(target_os = "macos") {
        // Keeps /Users/Shared, like Public on Windows.
        // path-ok: machine-wide (the profiles root, /proc, /Volumes, drive roots); entries are not followed.
        if let Ok(rd) = std::fs::read_dir("/Users") {
            homes.extend(rd.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path()));
        }
    } else {
        // path-ok: machine-wide (the profiles root, /proc, /Volumes, drive roots); entries are not followed.
        if let Ok(rd) = std::fs::read_dir("/home") {
            homes.extend(rd.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path()));
        }
        homes.push(PathBuf::from("/root"));
    }
    if let Some(h) = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }) {
        homes.push(PathBuf::from(h));
    }
    homes.sort();
    homes.dedup();
    homes
}

fn system_folders() -> Vec<PathBuf> {
    let mut v = vec![std::env::temp_dir()];
    if cfg!(windows) {
        if let Some(root) = std::env::var_os("SystemRoot") {
            v.push(PathBuf::from(root).join("Temp"));
        }
        if let Some(pd) = std::env::var_os("ProgramData") {
            v.push(PathBuf::from(pd).join(r"Microsoft\Windows\Start Menu\Programs\StartUp"));
        }
    } else if cfg!(target_os = "macos") {
        v.extend(
            ["/private/tmp", "/private/var/tmp", "/Library/LaunchAgents", "/Library/LaunchDaemons", "/Applications"].map(PathBuf::from),
        );
    } else {
        v.extend(["/tmp", "/var/tmp", "/dev/shm", "/etc/xdg/autostart"].map(PathBuf::from));
    }
    v
}

/// Download folders configured in Chromium-based browsers and Firefox.
fn browser_download_dirs(home: &Path) -> Vec<PathBuf> {
    let chromium_roots: Vec<PathBuf> = if cfg!(windows) {
        vec![
            home.join(r"AppData\Local\Google\Chrome\User Data"),
            home.join(r"AppData\Local\Microsoft\Edge\User Data"),
            home.join(r"AppData\Local\BraveSoftware\Brave-Browser\User Data"),
        ]
    } else if cfg!(target_os = "macos") {
        let support = home.join("Library/Application Support");
        vec![support.join("Google/Chrome"), support.join("Microsoft Edge"), support.join("BraveSoftware/Brave-Browser")]
    } else {
        vec![home.join(".config/google-chrome"), home.join(".config/chromium"), home.join(".config/microsoft-edge")]
    };
    let firefox_root = if cfg!(windows) {
        home.join(r"AppData\Roaming\Mozilla\Firefox\Profiles")
    } else if cfg!(target_os = "macos") {
        home.join("Library/Application Support/Firefox/Profiles")
    } else {
        home.join(".mozilla/firefox")
    };

    // Read as the home owner's own files, never through a link.
    let owner = userfile::owner_of_home(home);
    let read = |p: PathBuf| userfile::read_text(&p, &owner, 4 * 1024 * 1024);
    let mut dirs = Vec::new();
    for root in chromium_roots {
        for profile in subdirs(&root) {
            if let Some(text) = read(profile.join("Preferences"))
                && let Some(d) = chromium_download_dir(&text)
            {
                dirs.push(d);
            }
        }
    }
    for profile in subdirs(&firefox_root) {
        if let Some(text) = read(profile.join("prefs.js"))
            && let Some(d) = firefox_download_dir(&text)
        {
            dirs.push(d);
        }
    }
    dirs
}

fn subdirs(dir: &Path) -> Vec<PathBuf> {
    userfile::list(dir).unwrap_or_default().into_iter().filter(|(_, k)| *k == Kind::Dir).map(|(n, _)| dir.join(n)).collect()
}

/// `download.default_directory` from a Chromium `Preferences` file.
pub fn chromium_download_dir(preferences_json: &str) -> Option<PathBuf> {
    let v: serde_json::Value = serde_json::from_str(preferences_json).ok()?;
    let d = v.get("download")?.get("default_directory")?.as_str()?;
    (!d.is_empty()).then(|| PathBuf::from(d))
}

/// `user_pref("browser.download.dir", "...")` from Firefox's `prefs.js`.
pub fn firefox_download_dir(prefs_js: &str) -> Option<PathBuf> {
    prefs_js.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("user_pref(\"browser.download.dir\",")?;
        let value = rest.trim().strip_suffix(");")?.trim();
        let inner = value.strip_prefix('"')?.strip_suffix('"')?;
        // prefs.js escapes backslashes in Windows paths.
        Some(PathBuf::from(inner.replace("\\\\", "\\")))
    })
}

/// Image paths of running processes.
fn process_images() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = live::process_images().iter().map(|p| clean_image_path(p)).collect();
    v.sort();
    v.dedup();
    v
}

/// `\\?\C:\x\..\y.exe` -> `C:\y.exe`, so each program is listed once.
pub fn clean_image_path(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    let s = s.strip_prefix(r"\\?\").unwrap_or(&s);
    std::path::absolute(s).unwrap_or_else(|_| PathBuf::from(s))
}

/// Busy folders the file watch also covers, for risky file types only
/// ([`crate::unpack::is_risky_name`]): every profile's `AppData\Roaming`,
/// `ProgramData` and the Public profile on Windows; `/opt`, `/usr/local/bin`
/// and every `~/.local/share` on Linux.
pub fn wide_folders() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if cfg!(windows) {
        for home in home_dirs() {
            v.push(home.join(r"AppData\Roaming"));
        }
        if let Some(pd) = std::env::var_os("ProgramData") {
            v.push(PathBuf::from(pd));
        }
        if let Some(public) = std::env::var_os("PUBLIC") {
            v.push(PathBuf::from(public));
        } else {
            v.push(PathBuf::from(r"C:\Users\Public"));
        }
    } else {
        v.extend(["/opt", "/usr/local/bin"].map(PathBuf::from));
        for home in home_dirs() {
            v.push(home.join(".local/share"));
        }
    }
    existing_dirs(v)
}

/// Roots of mounted removable drives: USB sticks and memory cards.
pub fn removable_roots() -> Vec<PathBuf> {
    live::removable_drives()
}

/// Mount points under `/media` or `/run/media` in `/proc/mounts` text.
pub fn removable_mounts(proc_mounts: &str) -> Vec<PathBuf> {
    proc_mounts
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let dev = f.next()?;
            let mnt = f.next()?.replace("\\040", " ");
            (dev.starts_with("/dev/") && (mnt.starts_with("/media/") || mnt.starts_with("/run/media/"))).then(|| PathBuf::from(mnt))
        })
        .collect()
}

/// Roots of a full scan: fixed drives on Windows, `/` on Linux.
pub fn full_scan_roots() -> Vec<PathBuf> {
    live::fixed_drives()
}

/// What a full scan of a Mac leaves out: the sealed system volume (`/System`
/// also reaches the data volume a second time), devices, external and network
/// volumes, and the swap files.
const MACOS_SCAN_EXCLUDES: &[&str] = &["/System", "/dev", "/Volumes", "/private/var/vm"];

/// Paths a full scan leaves out: pseudo and network filesystems on Linux,
/// folders only the OS can read on Windows, the sealed system on macOS, and
/// our own quarantine.
pub fn full_scan_excludes() -> Vec<PathBuf> {
    let mut v = vec![crate::config::quarantine_dir()];
    if cfg!(windows) {
        for drive in live::fixed_drives() {
            v.push(drive.join("System Volume Information"));
            v.push(drive.join("pagefile.sys"));
            v.push(drive.join("hiberfil.sys"));
            v.push(drive.join("swapfile.sys"));
        }
    } else if cfg!(target_os = "macos") {
        v.extend(MACOS_SCAN_EXCLUDES.iter().map(PathBuf::from));
    // path-ok: machine-wide (the profiles root, /proc, /Volumes, drive roots); entries are not followed.
    } else if let Ok(mounts) = std::fs::read_to_string("/proc/self/mounts") {
        v.extend(excluded_mounts(&mounts));
    }
    v
}

/// Mount points whose filesystem holds no user files (proc, sysfs, ...),
/// network shares, and Windows drives seen from WSL (scanned on Windows).
pub fn excluded_mounts(proc_mounts: &str) -> Vec<PathBuf> {
    const SKIP: &[&str] = &[
        "proc",
        "sysfs",
        "devpts",
        "devtmpfs",
        "cgroup",
        "cgroup2",
        "debugfs",
        "tracefs",
        "securityfs",
        "pstore",
        "bpf",
        "configfs",
        "fusectl",
        "mqueue",
        "hugetlbfs",
        "autofs",
        "binfmt_misc",
        "efivarfs",
        "nsfs",
        "rpc_pipefs",
        "nfs",
        "nfs4",
        "cifs",
        "smb3",
        "9p",
        "drvfs",
        "fuse.sshfs",
        "squashfs",
    ];
    let mut v: Vec<PathBuf> = proc_mounts
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let (_dev, mount, fstype) = (f.next()?, f.next()?, f.next()?);
            SKIP.contains(&fstype).then(|| PathBuf::from(mount.replace("\\040", " ")))
        })
        .filter(|p| p != Path::new("/"))
        .collect();
    v.sort();
    v.dedup();
    v
}

#[cfg(windows)]
mod live {
    use std::path::PathBuf;

    use serde::Deserialize;

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Proc {
        executable_path: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Disk {
        device_id: String,
    }

    fn query<T: serde::de::DeserializeOwned>(q: &str) -> Vec<T> {
        // COM may already be initialised on this thread by the caller.
        let Ok(con) = wmi::WMIConnection::new() else { return Vec::new() };
        con.raw_query(q).unwrap_or_default()
    }

    pub fn process_images() -> Vec<PathBuf> {
        query::<Proc>("SELECT ExecutablePath FROM Win32_Process").into_iter().filter_map(|p| p.executable_path).map(PathBuf::from).collect()
    }

    /// Drive letters whose type is removable (GetDriveTypeW, no WMI: it is polled).
    pub fn removable_drives() -> Vec<PathBuf> {
        use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
        use windows::core::PCWSTR;
        const DRIVE_REMOVABLE: u32 = 2;
        let mask = unsafe { GetLogicalDrives() };
        (0..26u8)
            .filter(|i| mask & (1 << i) != 0)
            .map(|i| format!("{}:\\", char::from(b'A' + i)))
            .filter(|root| {
                let w: Vec<u16> = root.encode_utf16().chain(Some(0)).collect();
                unsafe { GetDriveTypeW(PCWSTR(w.as_ptr())) == DRIVE_REMOVABLE }
            })
            .map(PathBuf::from)
            // path-ok: machine-wide (the profiles root, /proc, /Volumes, drive roots); entries are not followed.
            .filter(|p| p.exists())
            .collect()
    }

    pub fn fixed_drives() -> Vec<PathBuf> {
        let v: Vec<PathBuf> = query::<Disk>("SELECT DeviceID FROM Win32_LogicalDisk WHERE DriveType = 3")
            .into_iter()
            .map(|d| PathBuf::from(format!("{}\\", d.device_id)))
            .collect();
        if v.is_empty() { vec![PathBuf::from(std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into()) + "\\")] } else { v }
    }
}

#[cfg(not(windows))]
mod live {
    use std::path::PathBuf;

    /// macOS has no `/proc`; `ps` lists every process's executable path.
    #[cfg(target_os = "macos")]
    pub fn process_images() -> Vec<PathBuf> {
        std::process::Command::new("/bin/ps")
            .args(["-axo", "comm="])
            .output()
            .map(|o| parse_ps(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default()
    }

    #[cfg(not(target_os = "macos"))]
    pub fn process_images() -> Vec<PathBuf> {
        // path-ok: machine-wide (the profiles root, /proc, /Volumes, drive roots); entries are not followed.
        std::fs::read_dir("/proc")
            .map(|rd| {
                rd.flatten()
                    .filter(|e| e.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit()))
                    // path-ok: /proc, machine-wide.
                    .filter_map(|e| std::fs::read_link(e.path().join("exe")).ok())
                    // Deleted images show as "/path (deleted)"; nothing left to scan.
                    .filter(|p| !p.to_string_lossy().ends_with(" (deleted)"))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn fixed_drives() -> Vec<PathBuf> {
        vec![PathBuf::from("/")]
    }

    #[cfg(not(target_os = "macos"))]
    pub fn removable_drives() -> Vec<PathBuf> {
        // path-ok: machine-wide (the profiles root, /proc, /Volumes, drive roots); entries are not followed.
        std::fs::read_to_string("/proc/self/mounts").map(|m| super::removable_mounts(&m)).unwrap_or_default()
    }

    /// Volumes under `/Volumes` other than the startup disk (which appears
    /// there as a link to `/`): USB sticks, SD cards, disk images.
    #[cfg(target_os = "macos")]
    pub fn removable_drives() -> Vec<PathBuf> {
        // path-ok: machine-wide (the profiles root, /proc, /Volumes, drive roots); entries are not followed.
        std::fs::read_dir("/Volumes")
            .map(|rd| {
                rd.flatten()
                    .filter(|e| e.file_type().is_ok_and(|t| t.is_dir() && !t.is_symlink()))
                    .map(|e| e.path())
                    // path-ok: /Volumes, machine-wide.
                    .filter(|p| std::fs::canonicalize(p).is_ok_and(|c| c != std::path::Path::new("/")))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Absolute paths from `ps -o comm=`; a process that hides its path
    /// (`(launchd)`, a bare name) has nothing to scan.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn parse_ps(text: &str) -> Vec<PathBuf> {
        text.lines().map(str::trim).filter(|l| l.starts_with('/')).map(PathBuf::from).collect()
    }
}

#[cfg(test)]
mod tests {
    /// Windows: a user folder behind a junction (at it or partway) is not scanned or listed.
    #[cfg(windows)]
    #[test]
    fn never_uses_a_folder_past_a_junction() {
        use std::path::PathBuf;
        let dir = std::env::temp_dir().join(format!("khandaq-av-partway-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("real").join("Downloads")).unwrap();
        std::fs::create_dir(dir.join("link")).unwrap();
        khandaq_core::safe::windows::set_mount_point(&dir.join("link"), &dir.join("real")).unwrap();
        assert!(dir.join("link").join("Downloads").exists(), "the junction works");
        let kept = super::existing_dirs(vec![
            dir.join("real"),
            dir.join("link"),
            dir.join("link").join("Downloads"),
            PathBuf::from(r"\\host\share"),
        ]);
        let sub = super::subdirs(&dir.join("link"));
        let _ = std::fs::remove_dir(dir.join("link"));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(kept, vec![dir.join("real")]);
        assert!(sub.is_empty());
    }

    #[test]
    fn redirected_folders_are_resolved() {
        let vars = [("USERPROFILE", r"C:\Users\a"), ("OneDrive", r"C:\Users\a\OneDrive")];
        assert_eq!(expand_user_path(r"%USERPROFILE%\OneDrive\Desktop", &vars), Some(PathBuf::from(r"C:\Users\a\OneDrive\Desktop")));
        assert_eq!(expand_user_path(r"%onedrive%\Desktop", &vars), Some(PathBuf::from(r"C:\Users\a\OneDrive\Desktop")));
        assert_eq!(expand_user_path(r"D:\Mine\Downloads", &vars), Some(PathBuf::from(r"D:\Mine\Downloads")));
        assert_eq!(expand_user_path(r"\\server\share\Desktop", &vars), None, "not a network folder");
        assert_eq!(expand_user_path(r"%HOMESHARE%\Desktop", &vars), None, "unresolved");
    }

    #[cfg(windows)]
    #[test]
    fn signed_in_folders_come_from_the_registry() {
        let found = known_user_folders();
        println!("{found:#?}");
        assert!(found.iter().all(|p| p.is_absolute()), "{found:?}");
    }

    use super::*;

    #[test]
    fn removable_mounts_parse() {
        let m = "/dev/sda1 / ext4 rw 0 0\n/dev/sdb1 /media/amr/USB\\040STICK vfat rw 0 0\n/dev/sdc1 /run/media/a/CARD exfat rw 0 0\ntmpfs /media/x tmpfs rw 0 0\n";
        assert_eq!(removable_mounts(m), [PathBuf::from("/media/amr/USB STICK"), PathBuf::from("/run/media/a/CARD")]);
        let _ = removable_roots();
        let _ = wide_folders();
    }

    #[test]
    fn browser_download_dirs_parse() {
        let chrome = r#"{"download":{"default_directory":"D:\\Incoming","prompt_for_download":false}}"#;
        assert_eq!(chromium_download_dir(chrome), Some(PathBuf::from(r"D:\Incoming")));
        assert_eq!(chromium_download_dir(r#"{"browser":{}}"#), None);
        let ff =
            "user_pref(\"browser.download.useDownloadDir\", true);\nuser_pref(\"browser.download.dir\", \"C:\\\\Users\\\\a\\\\Saved\");\n";
        assert_eq!(firefox_download_dir(ff), Some(PathBuf::from(r"C:\Users\a\Saved")));
        assert_eq!(firefox_download_dir("user_pref(\"x\", 1);"), None);
    }

    #[cfg(unix)]
    #[test]
    fn ps_output_keeps_absolute_paths() {
        let text = "/sbin/launchd\n/Applications/Google Chrome.app/Contents/MacOS/Google Chrome\n(kernel_task)\nzsh\n";
        let paths = live::parse_ps(text);
        assert_eq!(paths.len(), 2);
        assert_eq!(paths[1], PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_folders() {
        let home = Path::new("/Users/a");
        assert!(user_folders_in(home).contains(&home.join("Library/LaunchAgents")));
        let excludes = full_scan_excludes();
        assert!(excludes.contains(&PathBuf::from("/System")) && excludes.contains(&crate::config::quarantine_dir()));
        assert!(system_folders().contains(&PathBuf::from("/Library/LaunchDaemons")));
    }

    #[test]
    fn pseudo_and_windows_mounts_are_excluded() {
        let mounts = "/dev/sdc / ext4 rw 0 0\nproc /proc proc rw 0 0\nsysfs /sys sysfs rw 0 0\n\
C:\\134 /mnt/c 9p rw 0 0\ntmpfs /tmp tmpfs rw 0 0\n/dev/loop0 /snap/core/1 squashfs ro 0 0\n";
        assert_eq!(
            excluded_mounts(mounts),
            ["/mnt/c", "/proc", "/snap/core/1", "/sys"].map(PathBuf::from).to_vec(),
            "tmpfs /tmp stays in: malware lands there"
        );
    }
}
