//! Opens a settings page, console or restart by id, from a fixed table.
//!
//! Findings name places to open by id (`khandaq_core::remedies::OPEN_TARGETS`);
//! the UI passes only that id. Each id maps to one fixed command for this
//! platform: a `ms-settings:` or `windowsdefender://` page, a console in
//! System32, or a restart. Nothing else is opened: there is no way to pass a
//! URI, path or argument through. Restarts need `confirmed`, which the UI
//! sends only after the person said yes; restarting into the firmware setup
//! also asks Windows for administrator rights.

/// How an entry is started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Launch {
    /// Handed to the shell: a settings URI, or a file in System32 (`.msc`, `.cpl`).
    #[cfg_attr(not(windows), allow(dead_code))]
    Shell(&'static str),
    /// A program (in System32 on Windows, an absolute path on Linux) with fixed arguments.
    Exe { exe: &'static str, args: &'static [&'static str], admin: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub id: &'static str,
    pub launch: Launch,
    /// Restarts the computer: refused unless the person confirmed.
    pub confirm: bool,
}

#[cfg_attr(not(windows), allow(dead_code))]
const fn shell(id: &'static str, uri: &'static str) -> Entry {
    Entry { id, launch: Launch::Shell(uri), confirm: false }
}

const fn exe(id: &'static str, exe: &'static str, args: &'static [&'static str]) -> Entry {
    Entry { id, launch: Launch::Exe { exe, args, admin: false }, confirm: false }
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
const fn restart(id: &'static str, exe: &'static str, args: &'static [&'static str], admin: bool) -> Entry {
    Entry { id, launch: Launch::Exe { exe, args, admin }, confirm: true }
}

#[cfg(windows)]
pub static TABLE: &[Entry] = &[
    shell("windows_security", "windowsdefender://"),
    shell("defender_virus", "windowsdefender://threat"),
    shell("defender_settings", "windowsdefender://threatsettings"),
    shell("defender_firewall", "windowsdefender://network"),
    shell("defender_app_browser", "windowsdefender://appbrowser"),
    shell("defender_device_security", "windowsdefender://devicesecurity"),
    shell("defender_core_isolation", "windowsdefender://coreisolation"),
    shell("updates", "ms-settings:windowsupdate"),
    shell("updates_options", "ms-settings:windowsupdate-options"),
    shell("remote_desktop", "ms-settings:remotedesktop"),
    shell("wifi", "ms-settings:network-wifisettings"),
    shell("proxy", "ms-settings:network-proxy"),
    shell("privacy_camera", "ms-settings:privacy-webcam"),
    shell("privacy_microphone", "ms-settings:privacy-microphone"),
    shell("privacy_location", "ms-settings:privacy-location"),
    shell("autoplay", "ms-settings:autoplay"),
    shell("bluetooth", "ms-settings:bluetooth"),
    shell("users", "ms-settings:otherusers"),
    shell("signin_options", "ms-settings:signinoptions"),
    shell("backup", "ms-settings:backup"),
    shell("find_my_device", "ms-settings:findmydevice"),
    shell("startup_apps", "ms-settings:startupapps"),
    shell("apps", "ms-settings:appsfeatures"),
    shell("about", "ms-settings:about"),
    shell("firewall_advanced", "wf.msc"),
    shell("services", "services.msc"),
    shell("local_users", "lusrmgr.msc"),
    shell("tpm", "tpm.msc"),
    shell("certificates_machine", "certlm.msc"),
    shell("certificates_user", "certmgr.msc"),
    shell("group_policy", "gpedit.msc"),
    shell("task_scheduler", "taskschd.msc"),
    shell("event_viewer", "eventvwr.msc"),
    shell("device_manager", "devmgmt.msc"),
    shell("shared_folders", "fsmgmt.msc"),
    exe("uac", "UserAccountControlSettings.exe", &[]),
    exe("bitlocker", "control.exe", &["/name", "Microsoft.BitLockerDriveEncryption"]),
    exe("network_connections", "control.exe", &["ncpa.cpl"]),
    exe("remote_settings", "SystemPropertiesRemote.exe", &[]),
    exe("windows_features", "OptionalFeatures.exe", &[]),
    restart("restart_now", "shutdown.exe", &["/r", "/t", "0"], false),
    restart("restart_10min", "shutdown.exe", &["/r", "/t", "600"], false),
    // Cancelling a pending restart changes nothing else; no confirmation.
    Entry { id: "restart_cancel", launch: Launch::Exe { exe: "shutdown.exe", args: &["/a"], admin: false }, confirm: false },
    restart("firmware", "shutdown.exe", &["/r", "/fw", "/t", "0"], true),
];

const OPEN: &str = "/usr/bin/open";

/// macOS: System Settings panes by their `x-apple.systempreferences:` URL,
/// handed to `/usr/bin/open`. Compiled everywhere so its tests run anywhere.
/// No restarts here: the agent restarts the Mac (it runs as root), after the
/// person agreed in the update flow.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub static MAC_TABLE: &[Entry] = &[
    exe("updates", OPEN, &["x-apple.systempreferences:com.apple.preferences.softwareupdate"]),
    exe("wifi", OPEN, &["x-apple.systempreferences:com.apple.wifi-settings-extension"]),
    exe("bluetooth", OPEN, &["x-apple.systempreferences:com.apple.preferences.Bluetooth"]),
    exe("privacy_camera", OPEN, &["x-apple.systempreferences:com.apple.preference.security?Privacy_Camera"]),
    exe("privacy_microphone", OPEN, &["x-apple.systempreferences:com.apple.preference.security?Privacy_Microphone"]),
    exe("privacy_location", OPEN, &["x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices"]),
    exe("users", OPEN, &["x-apple.systempreferences:com.apple.preferences.users"]),
    exe("proxy", OPEN, &["x-apple.systempreferences:com.apple.preference.network"]),
    exe("startup_apps", OPEN, &["x-apple.systempreferences:com.apple.LoginItems-Settings.extension"]),
    exe("backup", OPEN, &["x-apple.systempreferences:com.apple.prefs.backup"]),
    exe("find_my_device", OPEN, &["x-apple.systempreferences:com.apple.preferences.AppleIDPrefPane"]),
    exe("mac_filevault", OPEN, &["x-apple.systempreferences:com.apple.preference.security?FileVault"]),
    exe("mac_firewall", OPEN, &["x-apple.systempreferences:com.apple.preference.security?Firewall"]),
    exe("mac_privacy_security", OPEN, &["x-apple.systempreferences:com.apple.preference.security?General"]),
    exe("mac_full_disk_access", OPEN, &["x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"]),
    exe("mac_sharing", OPEN, &["x-apple.systempreferences:com.apple.preferences.sharing"]),
    exe("mac_lock_screen", OPEN, &["x-apple.systempreferences:com.apple.Lock-Screen-Settings.extension"]),
    exe("mac_network", OPEN, &["x-apple.systempreferences:com.apple.preference.network"]),
];

#[cfg(target_os = "macos")]
pub static TABLE: &[Entry] = MAC_TABLE;

#[cfg(all(not(windows), not(target_os = "macos")))]
pub static TABLE: &[Entry] = LINUX_TABLE;

/// Linux: GNOME's own programs. Compiled everywhere so its tests run anywhere.
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
pub static LINUX_TABLE: &[Entry] = &[
    exe("updates", "/usr/bin/gnome-software", &["--mode=updates"]),
    exe("wifi", "/usr/bin/gnome-control-center", &["wifi"]),
    exe("bluetooth", "/usr/bin/gnome-control-center", &["bluetooth"]),
    exe("privacy_camera", "/usr/bin/gnome-control-center", &["privacy"]),
    exe("privacy_microphone", "/usr/bin/gnome-control-center", &["privacy"]),
    exe("privacy_location", "/usr/bin/gnome-control-center", &["privacy"]),
    exe("users", "/usr/bin/gnome-control-center", &["user-accounts"]),
    exe("proxy", "/usr/bin/gnome-control-center", &["network"]),
    exe("about", "/usr/bin/gnome-control-center", &["info-overview"]),
    exe("firewall_advanced", "/usr/bin/gufw", &[]),
    restart("restart_now", "/usr/bin/systemctl", &["reboot"], false),
    restart("restart_10min", "/usr/sbin/shutdown", &["-r", "+10"], false),
    Entry { id: "restart_cancel", launch: Launch::Exe { exe: "/usr/sbin/shutdown", args: &["-c"], admin: false }, confirm: false },
    restart("firmware", "/usr/bin/systemctl", &["reboot", "--firmware-setup"], false),
];

pub fn entry(id: &str) -> Option<&'static Entry> {
    TABLE.iter().find(|e| e.id == id)
}

/// Ids this machine can open: on Linux, only programs that are installed.
pub fn available() -> Vec<&'static str> {
    TABLE
        .iter()
        .filter(|e| match e.launch {
            Launch::Exe { exe, .. } if exe.starts_with('/') => std::path::Path::new(exe).exists(),
            _ => true,
        })
        .map(|e| e.id)
        .collect()
}

/// Opens `id`. `confirmed` must be true for restarts.
pub fn open(id: &str, confirmed: bool) -> Result<(), String> {
    let e = entry(id).ok_or_else(|| format!("{id:?} is not something this app opens"))?;
    if e.confirm && !confirmed {
        return Err("restarting needs your confirmation".into());
    }
    launch(e.launch)
}

#[cfg(windows)]
fn system32(name: &str) -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot").map(std::path::PathBuf::from).unwrap_or_else(|| r"C:\Windows".into());
    root.join("System32").join(name)
}

#[cfg(windows)]
fn launch(l: Launch) -> Result<(), String> {
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};
    use windows::core::{HSTRING, w};

    let (file, params, verb, show) = match l {
        // URIs go to the shell as they are; console files by their System32 path.
        Launch::Shell(target) if target.contains(':') => (HSTRING::from(target), None, w!("open"), SW_SHOWNORMAL),
        Launch::Shell(file) => (HSTRING::from(system32(file).as_os_str()), None, w!("open"), SW_SHOWNORMAL),
        Launch::Exe { exe, args, admin } => {
            let show = if exe == "shutdown.exe" { SW_HIDE } else { SW_SHOWNORMAL };
            (
                HSTRING::from(system32(exe).as_os_str()),
                Some(HSTRING::from(args.join(" "))),
                if admin { w!("runas") } else { w!("open") },
                show,
            )
        }
    };
    let result = unsafe {
        ShellExecuteW(
            None,
            verb,
            &file,
            params.as_ref().map(|p| windows::core::PCWSTR(p.as_ptr())).unwrap_or(windows::core::PCWSTR::null()),
            None,
            show,
        )
    };
    // ShellExecute returns a value > 32 on success.
    match result.0 as isize {
        n if n > 32 => Ok(()),
        // SE_ERR_ACCESSDENIED / ERROR_CANCELLED: the person said no to UAC.
        5 | 1223 => Err("declined".into()),
        2 | 3 => Err("this is not available on this edition of Windows".into()),
        n => Err(format!("could not open it (error {n})")),
    }
}

#[cfg(not(windows))]
fn launch(l: Launch) -> Result<(), String> {
    match l {
        Launch::Shell(_) => Err("not available on this system".into()),
        Launch::Exe { exe, args, .. } => {
            std::process::Command::new(exe).args(args).spawn().map(drop).map_err(|e| format!("could not start {exe}: {e}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_covers_every_target_findings_use() {
        // Some targets exist only on one platform; every Windows one must be here on Windows.
        #[cfg(windows)]
        for id in khandaq_core::remedies::OPEN_TARGETS.iter().filter(|id| !khandaq_core::remedies::MAC_OPEN_TARGETS.contains(id)) {
            assert!(entry(id).is_some(), "{id} has no Windows entry");
        }
        for e in TABLE {
            assert!(khandaq_core::remedies::OPEN_TARGETS.contains(&e.id), "{} is not in OPEN_TARGETS", e.id);
        }
    }

    #[test]
    fn table_is_fixed_and_safe() {
        let mut ids = std::collections::HashSet::new();
        for e in TABLE {
            assert!(ids.insert(e.id), "{} twice", e.id);
            match e.launch {
                Launch::Shell(t) => assert!(
                    t.starts_with("ms-settings:")
                        || t.starts_with("windowsdefender://")
                        || (t.ends_with(".msc") && !t.contains(['\\', '/'])),
                    "{t}"
                ),
                Launch::Exe { exe, args, .. } => {
                    assert!(!exe.contains(".."), "{exe}");
                    assert!(cfg!(windows) && !exe.contains(['\\', '/']) || exe.starts_with('/'), "{exe}");
                    assert!(args.iter().all(|a| !a.contains(' ')), "{exe}");
                }
            }
            let restarts = matches!(e.launch, Launch::Exe { args, .. } if args.iter().any(|a| *a == "/r" || *a == "reboot" || *a == "-r"));
            assert_eq!(restarts, e.confirm, "{}: every restart asks first", e.id);
        }
    }

    /// Every summary key a check can emit (`.key("sum.…")` in the check
    /// crates, plus the keys built with `format!`) is in en.json, with the
    /// placeholders the check passes.
    #[test]
    fn every_summary_key_exists() {
        let en: std::collections::HashMap<String, String> = serde_json::from_str(include_str!("../ui/i18n/en.json")).unwrap();
        fn rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    rs_files(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut files = Vec::new();
        for c in ["khandaq-os", "khandaq-network", "khandaq-software", "khandaq-hardware"] {
            rs_files(&root.join(c).join("src"), &mut files);
        }
        let mut missing = Vec::new();
        let mut seen = 0;
        for f in files {
            let text = std::fs::read_to_string(&f).unwrap();
            for (i, _) in text.match_indices(".key(\"sum.") {
                let rest = &text[i + 6..];
                let key = &rest[..rest.find('"').unwrap()];
                seen += 1;
                let args: Vec<&str> = rest[..rest.find(']').unwrap_or(0)]
                    .match_indices("(\"")
                    .map(|(j, _)| {
                        let a = &rest[j + 2..];
                        &a[..a.find('"').unwrap()]
                    })
                    .collect();
                match en.get(key) {
                    None => missing.push(key.to_string()),
                    Some(s) => {
                        for p in s.match_indices('{').filter_map(|(j, _)| s[j + 1..].find('}').map(|k| &s[j + 1..j + 1 + k])) {
                            assert!(args.contains(&p), "{key}: {{{p}}} is not passed in {}", f.display());
                        }
                    }
                }
            }
        }
        assert!(seen > 100, "found only {seen} keys");
        // Keys built at run time.
        for v in ["accessibility", "unsigned_writable", "invalid", "unsigned", "missing", "rare_writable", "rare", "listed"] {
            if !en.contains_key(&format!("sum.persistence.{v}")) {
                missing.push(format!("sum.persistence.{v}"));
            }
        }
        for id in ["ifeo", "appinit_dlls", "winlogon", "com_hijack", "lsa_packages", "netsh_helpers", "print_monitors"] {
            if !en.contains_key(&format!("sum.os.persistence.{id}.none")) {
                missing.push(format!("sum.os.persistence.{id}.none"));
            }
        }
        for v in ["outside", "unowned", "exec"] {
            if !en.contains_key(&format!("sum.os.persistence.pam_modules.{v}")) {
                missing.push(format!("sum.os.persistence.pam_modules.{v}"));
            }
        }
        assert!(missing.is_empty(), "missing in en.json: {missing:?}");
    }

    /// Every string a remedy, opener button or fix button can ask for is in
    /// en.json (format.rs checks the other languages have the same keys).
    #[test]
    fn every_remedy_string_exists() {
        use khandaq_core::{Domain, Finding, Severity, Status, Step};
        let en: std::collections::HashMap<String, String> = serde_json::from_str(include_str!("../ui/i18n/en.json")).unwrap();
        let mut missing = Vec::new();
        let mut need = |k: String| {
            if !en.contains_key(&k) {
                missing.push(k);
            }
        };
        for id in khandaq_core::remedies::OPEN_TARGETS {
            need(format!("open.{id}"));
        }
        for s in khandaq_core::expert::profiles::SETTINGS.iter().filter(|s| s.family != khandaq_core::OsFamily::Linux) {
            need(format!("setting.{}", s.id));
        }
        for k in khandaq_core::remedies::LINUX_SENTENCES {
            need(format!("{k}.linux"));
        }
        // Each check once plain, plus the evidence that picks each variant.
        let variants: &[(&str, &[(&str, &str)])] = &[
            ("os.bitlocker.os_volume", &[("protection_status", "0"), ("conversion_status", "fully encrypted")]),
            ("net.firewall.remote_rules", &[("group", "Custom")]),
            ("net.remote.rdp", &[("nla_required", "true")]),
            ("net.proxy.settings", &[("source", "WinHTTP")]),
            ("net.proxy.settings", &[("pac_url", "http://x/p"), ("sid", "S-1-5-21-1-2-3-1001")]),
            ("net.wifi.open_profiles", &[("profile", "Cafe")]),
            ("net.hosts.redirects", &[("database_path", "x")]),
            ("net.certs.roots", &[("store", r"CurrentUser\Root")]),
            ("os.identity.autologon", &[("variant", "leftover")]),
            ("os.identity.password_policy", &[("variant", "length")]),
            ("os.identity.screen_lock", &[("lock_enabled", "true")]),
            ("os.backup.recent", &[("variant", "sync_only")]),
            ("os.storage.auto_cleanup", &[("policy", "0")]),
            ("net.firewall.profiles", &[("active", "true"), ("backend", "ufw")]),
            ("net.ports.listening", &[("port", "tcp/445")]),
        ];
        let plain = khandaq_core::frameworks::MAPPINGS.iter().map(|m| (m.check_id, &[][..]));
        let mut server = Finding::new(
            "os.bitlocker.os_volume",
            Domain::Os,
            Severity::Medium,
            Status::Fail,
            "The BitLocker feature is not installed, so the system drive is not encrypted",
        );
        server.evidence.clear();
        let mut findings: Vec<Finding> = plain
            .chain(variants.iter().copied())
            .map(|(id, ev)| {
                let mut f = Finding::new(id, Domain::Os, Severity::Medium, Status::Fail, "x");
                for (k, v) in ev {
                    f = f.evidence(*k, *v);
                }
                f
            })
            .collect();
        findings.push(server);
        let families = [khandaq_core::OsFamily::Windows, khandaq_core::OsFamily::MacOS, khandaq_core::OsFamily::Linux];
        for (f, family) in findings.iter().flat_map(|f| families.map(|fam| (f, fam))) {
            let Some(r) = khandaq_core::remedies::for_finding_on(f, family) else { continue };
            for s in r.steps {
                match s {
                    Step::Text { key, .. } => need(key),
                    Step::Open { target_id } => need(format!("open.{target_id}")),
                    Step::Fix(fix) if fix.action_id != khandaq_core::remedies::FIX_SETTING => need(format!("fix.{}", fix.action_id)),
                    _ => {}
                }
            }
        }
        missing.sort();
        missing.dedup();
        assert!(missing.is_empty(), "missing in en.json: {missing:?}");
    }

    /// The Mac table opens System Settings panes and nothing else, and has
    /// every pane a macOS remedy can name.
    #[test]
    fn mac_table_opens_settings_panes_only() {
        let mut ids = std::collections::HashSet::new();
        for e in MAC_TABLE {
            assert!(ids.insert(e.id), "{} twice", e.id);
            assert!(khandaq_core::remedies::OPEN_TARGETS.contains(&e.id), "{}", e.id);
            assert!(!e.confirm);
            match e.launch {
                Launch::Exe { exe: "/usr/bin/open", args: [pane], admin: false } => {
                    assert!(pane.starts_with("x-apple.systempreferences:com.apple.") && !pane.contains([' ', '/', '\\']), "{pane}")
                }
                other => panic!("{}: {other:?}", e.id),
            }
        }
        for id in khandaq_core::remedies::MAC_OPEN_TARGETS {
            assert!(ids.contains(id), "{id} has no Mac entry");
        }
        for m in khandaq_core::frameworks::MAPPINGS {
            let f = khandaq_core::Finding::new(
                m.check_id,
                khandaq_core::Domain::Os,
                khandaq_core::Severity::Medium,
                khandaq_core::Status::Fail,
                "x",
            );
            let Some(r) = khandaq_core::remedies::for_finding_on(&f, khandaq_core::OsFamily::MacOS) else { continue };
            for s in r.steps {
                if let khandaq_core::Step::Open { target_id } = s {
                    assert!(target_id.starts_with("app:") || ids.contains(target_id.as_str()), "{}: {target_id}", m.check_id);
                }
            }
        }
    }

    /// Every place a Linux remedy opens is in the Linux table, and no sentence
    /// a Linux check can show is about a Windows tool.
    #[test]
    fn linux_remedies_are_about_linux() {
        use khandaq_core::{Domain, Finding, OsFamily, Severity, Status, Step};
        let en: std::collections::HashMap<String, String> = serde_json::from_str(include_str!("../ui/i18n/en.json")).unwrap();
        for m in khandaq_core::frameworks::MAPPINGS {
            // Alone, and as the file sharing port that has its own sentence.
            for port in ["tcp/8080", "tcp/445"] {
                let f = Finding::new(m.check_id, Domain::Os, Severity::Medium, Status::Fail, "x").evidence("port", port);
                let Some(r) = khandaq_core::remedies::for_finding_on(&f, OsFamily::Linux) else { continue };
                for s in r.steps {
                    match s {
                        Step::Open { target_id } => assert!(
                            target_id.starts_with("app:") || LINUX_TABLE.iter().any(|e| e.id == target_id),
                            "{}: {target_id}",
                            m.check_id
                        ),
                        Step::Text { key, .. } => {
                            let said = &en[&key];
                            for bad in
                                ["Windows", "BitLocker", "Defender", "Task Scheduler", "Task Manager", "Device Manager", "File History"]
                            {
                                assert!(!said.contains(bad), "{key}: {said}");
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    #[test]
    fn unknown_ids_and_raw_uris_are_refused() {
        assert!(open("ms-settings:windowsupdate", false).is_err());
        assert!(open("https://example.com", false).is_err());
        assert!(open(r"C:\Windows\System32\cmd.exe", false).is_err());
        // macOS has no firmware restart entry, so there it is refused as unknown.
        let firmware = open("firmware", false).unwrap_err();
        assert!(entry("firmware").is_none() || firmware.contains("confirmation"), "no firmware restart without a yes");
        assert!(open("restart_now", false).is_err());
    }
}
