//! Which language to start in, where the choice is kept, and the app's fixed
//! outbound links.
//!
//! The person's choice is saved to a small file that `khandaq-tray` reads too,
//! so its menu and notifications follow the app: `%LOCALAPPDATA%\Al-Khandaq\language`
//! on Windows, `$XDG_STATE_HOME/khandaq/language` on Linux, holding `en`,
//! `ps` or `fa-AF`. Without it the system locale decides.

use std::path::PathBuf;

use crate::format::Lang;

/// Links the UI may open, by name. The UI sends a name, never a URL, so it
/// cannot make the app launch anything else.
pub const LINKS: &[(&str, &str)] = &[
    ("website", "https://www.al-khandaq.com"),
    // Placeholders until Akhund Baba publishes these pages.
    ("docs", "https://www.al-khandaq.com/docs/"),
    ("privacy", "https://www.al-khandaq.com/privacy/"),
    // Settings > Licence: donations, and the desk for organisation keys.
    ("donate", khandaq_core::ipc::DONATE_URL),
    ("contact", "mailto:info@akhundbaba.af?subject=Al-Khandaq%20organisation%20key"),
];

pub fn link(name: &str) -> Option<&'static str> {
    LINKS.iter().find(|(n, _)| *n == name).map(|(_, url)| *url)
}

/// The MITRE ATT&CK page of a technique id (`T1003` or `T1003.001`); `None`
/// for anything else, so the UI can only open attack.mitre.org technique pages.
pub fn attack_link(id: &str) -> Option<String> {
    let digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    let rest = id.strip_prefix('T')?;
    let (main, sub) = rest.split_once('.').map_or((rest, None), |(m, s)| (m, Some(s)));
    if !digits(main, 4) || sub.is_some_and(|s| !digits(s, 3)) {
        return None;
    }
    Some(match sub {
        Some(s) => format!("https://attack.mitre.org/techniques/T{main}/{s}/"),
        None => format!("https://attack.mitre.org/techniques/T{main}/"),
    })
}

#[cfg(windows)]
pub fn state_dir() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("Al-Khandaq"))
}

#[cfg(not(windows))]
pub fn state_dir() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))?;
    Some(base.join("khandaq"))
}

/// `notify.json`, read by khandaq-tray (`khandaq_core::notify_prefs`).
pub fn notify_prefs_file() -> Option<PathBuf> {
    state_dir().map(|d| d.join(khandaq_core::notify_prefs::FILE_NAME))
}

fn language_file() -> Option<PathBuf> {
    state_dir().map(|d| d.join("language"))
}

/// The saved choice, if the file holds exactly one of our codes.
pub fn saved_language() -> Option<Lang> {
    let text = std::fs::read_to_string(language_file()?).ok()?;
    parse_saved(&text)
}

fn parse_saved(text: &str) -> Option<Lang> {
    let code = text.trim();
    Lang::ALL.into_iter().find(|l| l.code() == code)
}

pub fn save_language(lang: Lang) {
    let Some(path) = language_file() else { return };
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Err(e) = std::fs::write(&path, lang.code()) {
        tracing::warn!("could not save the language to {}: {e}", path.display());
    }
}

#[cfg(windows)]
fn system_locale() -> String {
    use windows::Win32::Globalization::GetUserDefaultLocaleName;
    let mut buf = [0u16; 85];
    let n = unsafe { GetUserDefaultLocaleName(&mut buf) };
    if n > 1 { String::from_utf16_lossy(&buf[..n as usize - 1]) } else { String::new() }
}

#[cfg(not(windows))]
fn system_locale() -> String {
    ["LC_ALL", "LC_MESSAGES", "LANG"].iter().filter_map(|v| std::env::var(v).ok()).find(|v| !v.is_empty()).unwrap_or_default()
}

/// Saved choice, else the system locale, else English.
pub fn initial_language() -> Lang {
    saved_language().unwrap_or_else(|| Lang::parse(&system_locale()))
}

/// Opens `url` in the default browser, outside the app.
#[cfg(windows)]
pub fn open_in_browser(url: &str) -> Result<(), String> {
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows::core::{HSTRING, w};
    let result = unsafe { ShellExecuteW(None, w!("open"), &HSTRING::from(url), None, None, SW_SHOWNORMAL) };
    // ShellExecute returns a value > 32 on success.
    if result.0 as isize > 32 { Ok(()) } else { Err(format!("could not open {url}")) }
}

#[cfg(not(windows))]
pub fn open_in_browser(url: &str) -> Result<(), String> {
    std::process::Command::new("xdg-open").arg(url).spawn().map(|_| ()).map_err(|e| format!("could not open {url}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_language_is_exact() {
        assert_eq!(parse_saved("ps\n"), Some(Lang::Ps));
        assert_eq!(parse_saved("fa-AF"), Some(Lang::FaAf));
        assert_eq!(parse_saved("en"), Some(Lang::En));
        assert_eq!(parse_saved("ar"), None);
        assert_eq!(parse_saved("fa"), None);
    }

    /// The About screen's licence list (licenses/gen_licenses.py) must match
    /// Cargo.lock: rerun the script after changing dependencies.
    #[test]
    fn licence_list_is_current() {
        let doc: serde_json::Value = serde_json::from_str(include_str!("../ui/licenses/third-party.json")).unwrap();
        let lock = include_str!("../../../Cargo.lock").replace("\r\n", "\n");
        let packages = doc["packages"].as_array().unwrap();
        for p in packages {
            let (name, version) = (p["name"].as_str().unwrap(), p["version"].as_str().unwrap());
            let entry = format!("name = \"{name}\"\nversion = \"{version}\"");
            assert!(lock.contains(&entry), "{name} {version} is no longer in Cargo.lock; rerun gen_licenses.py");
        }
        for needed in ["tauri", "serde", "jiff"] {
            assert!(packages.iter().any(|p| p["name"] == needed), "{needed} missing; rerun gen_licenses.py");
        }
        assert_eq!(doc["product"]["license"], "GPL-3.0-only");
        let other: Vec<&str> = doc["other"].as_array().unwrap().iter().map(|o| o["name"].as_str().unwrap()).collect();
        for needed in ["Mona Sans", "Noto Sans Arabic", "Inter", "JetBrains Mono", "Noto Naskh Arabic", "LOLRMM", "YARA Forge rule packs"] {
            assert!(other.contains(&needed), "{needed} attribution missing");
        }
    }

    #[test]
    fn links_are_fixed_https() {
        assert_eq!(link("website"), Some("https://www.al-khandaq.com"));
        assert_eq!(link("donate"), Some("https://www.al-khandaq.com/donate/"));
        assert_eq!(link("buy"), None, "nothing is sold in the app");
        assert_eq!(link("https://example.com"), None);
        assert!(LINKS.iter().all(|(_, u)| u.starts_with("https://www.al-khandaq.com")
            || u.starts_with("https://akhundbaba.af")
            || u.starts_with("mailto:info@akhundbaba.af")));
    }

    #[test]
    fn attack_links_are_technique_pages_only() {
        assert_eq!(attack_link("T1003.001").as_deref(), Some("https://attack.mitre.org/techniques/T1003/001/"));
        assert_eq!(attack_link("T1210").as_deref(), Some("https://attack.mitre.org/techniques/T1210/"));
        for bad in ["T12", "T1003.1", "t1003", "T1003/../../x", "T1003.001.002", "https://evil", "T100a"] {
            assert_eq!(attack_link(bad), None, "{bad}");
        }
    }
}
