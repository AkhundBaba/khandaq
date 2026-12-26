//! The window's background colour before the page paints.
//!
//! The page picks its theme from the person's preference (`kq.prefs` in the
//! webview's storage, which Rust cannot read before the page loads). So
//! `ui/js/theme.js`, the first script on each page, reports the theme it
//! resolved (`set_window_theme` in main.rs); it is saved here and the
//! next start opens the window in that colour instead of the webview's white.
//! Before anything was saved: the system's app theme on Windows, else dark
//! (the app's default).

use tauri::window::Color;

/// `--bg` of the dark and the light theme in `ui/css/tokens.css`.
pub const DARK: Color = Color(0x0b, 0x2a, 0x33, 0xff);
pub const LIGHT: Color = Color(0xc8, 0xd1, 0xd8, 0xff);

pub fn background(light: bool) -> Color {
    if light { LIGHT } else { DARK }
}

fn file() -> Option<std::path::PathBuf> {
    crate::locale::state_dir().map(|d| d.join("theme"))
}

/// `light` or `dark` as saved; anything else counts as nothing saved.
pub fn parse(saved: &str) -> Option<bool> {
    match saved.trim() {
        "light" => Some(true),
        "dark" => Some(false),
        _ => None,
    }
}

pub fn save(light: bool) {
    let Some(path) = file() else { return };
    if std::fs::read_to_string(&path).ok().and_then(|s| parse(&s)) == Some(light) {
        return;
    }
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Err(e) = std::fs::write(&path, if light { "light" } else { "dark" }) {
        tracing::warn!("could not save the theme to {}: {e}", path.display());
    }
}

/// Whether the window should open light.
pub fn initial_light() -> bool {
    file().and_then(|p| std::fs::read_to_string(p).ok()).and_then(|s| parse(&s)).unwrap_or_else(system_light)
}

/// Windows: "Choose your app mode" (`AppsUseLightTheme`, 1 when light).
#[cfg(windows)]
fn system_light() -> bool {
    winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER)
        .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
        .and_then(|k| k.get_value::<u32, _>("AppsUseLightTheme"))
        .is_ok_and(|v| v == 1)
}

#[cfg(not(windows))]
fn system_light() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colours_match_the_stylesheet() {
        let css = include_str!("../ui/css/tokens.css");
        let hex = |c: Color| format!("--bg: #{:02x}{:02x}{:02x};", c.0, c.1, c.2);
        let (dark, light) = css.split_once(".pearl {").expect("tokens.css has a .pearl block");
        assert!(dark.contains(&hex(DARK)), "the dark --bg changed in tokens.css");
        assert!(light.contains(&hex(LIGHT)), "the light --bg changed in tokens.css");
        assert_eq!(background(false), DARK);
        assert_eq!(background(true), LIGHT);
    }

    #[test]
    fn only_light_or_dark_is_read_back() {
        assert_eq!(parse("light\n"), Some(true));
        assert_eq!(parse("dark"), Some(false));
        assert_eq!(parse("system"), None);
        assert_eq!(parse(""), None);
    }
}
