//! Per-user autostart.
//!
//! - Windows: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
//! - Linux: `~/.config/autostart/khandaq-tray.desktop` (XDG autostart, honoured
//!   by GNOME, KDE, Xfce and the other freedesktop.org desktops).

pub use imp::{install, uninstall};

#[cfg(windows)]
mod imp {
    use std::io;

    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;

    const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const VALUE: &str = "KhandaqTray";

    pub fn install() -> io::Result<()> {
        let exe = std::env::current_exe()?;
        let (key, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(RUN_KEY)?;
        key.set_value(VALUE, &format!("\"{}\"", exe.display()))
    }

    pub fn uninstall() -> io::Result<()> {
        let key = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(RUN_KEY, winreg::enums::KEY_SET_VALUE)?;
        match key.delete_value(VALUE) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::io;
    use std::path::{Path, PathBuf};

    const FILE_NAME: &str = "khandaq-tray.desktop";

    /// `$XDG_CONFIG_HOME/autostart`, defaulting to `~/.config/autostart`.
    fn autostart_dir() -> io::Result<PathBuf> {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "neither XDG_CONFIG_HOME nor HOME is set"))?;
        Ok(config.join("autostart"))
    }

    pub fn install() -> io::Result<()> {
        let exe = std::env::current_exe()?;
        let dir = autostart_dir()?;
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join(FILE_NAME), desktop_entry(&exe))
    }

    pub fn uninstall() -> io::Result<()> {
        match std::fs::remove_file(autostart_dir()?.join(FILE_NAME)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }

    pub(super) fn desktop_entry(exe: &Path) -> String {
        format!(
            "[Desktop Entry]\n\
             Type=Application\n\
             Name=Al-Khandaq\n\
             Comment=Security posture notifications from the Al-Khandaq agent\n\
             TryExec={}\n\
             Exec={}\n\
             Icon=security-high\n\
             Terminal=false\n\
             NoDisplay=true\n\
             X-GNOME-Autostart-enabled=true\n",
            // A plain string value, so only `\` is escaped. Desktops skip the
            // entry once the program is uninstalled.
            exe.to_string_lossy().replace('\\', "\\\\"),
            quote_exec(&exe.to_string_lossy())
        )
    }

    /// Quotes a path for `Exec=` as the Desktop Entry spec requires: inside
    /// double quotes, `"`, `` ` ``, `$` and `\` are backslash-escaped; then
    /// every `\` is doubled again by the string-value escaping, and `%` is a
    /// field code so it becomes `%%`.
    fn quote_exec(path: &str) -> String {
        let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+".contains(c);
        if path.chars().all(plain) {
            return path.to_owned();
        }
        let mut quoted = String::from("\"");
        for c in path.chars() {
            match c {
                '"' | '`' | '$' => {
                    quoted.push_str("\\\\");
                    quoted.push(c);
                }
                '\\' => quoted.push_str("\\\\\\\\"),
                '%' => quoted.push_str("%%"),
                c => quoted.push(c),
            }
        }
        quoted.push('"');
        quoted
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn entry_runs_the_binary() {
            let entry = desktop_entry(Path::new("/usr/local/bin/khandaq-tray"));
            assert!(entry.starts_with("[Desktop Entry]\n"));
            assert!(entry.contains("\nExec=/usr/local/bin/khandaq-tray\n"));
            assert!(entry.contains("\nTryExec=/usr/local/bin/khandaq-tray\n"), "skipped once uninstalled");
            assert!(entry.contains("\nType=Application\n"));
        }

        #[test]
        fn odd_paths_are_quoted() {
            assert_eq!(quote_exec("/opt/My Apps/khandaq-tray"), "\"/opt/My Apps/khandaq-tray\"");
            assert_eq!(quote_exec("/opt/a$b"), "\"/opt/a\\\\$b\"");
            assert_eq!(quote_exec("/opt/100%"), "\"/opt/100%%\"");
        }
    }
}
