//! `sw.browser.extensions` on Linux: the Windows check with Linux profile
//! locations (deb and snap installs) for every readable user.

use std::path::{Path, PathBuf};
use std::time::Duration;

use khandaq_core::{CheckMeta, Domain, Severity, Targets};

use crate::extensions::{BrowserExtensions, Root};

/// Chromium-based browsers: (name, user-data folder relative to `$HOME`).
const CHROMIUM: &[(&str, &str)] = &[
    ("Chrome", ".config/google-chrome"),
    ("Chromium", ".config/chromium"),
    ("Chromium", "snap/chromium/common/chromium"),
    ("Edge", ".config/microsoft-edge"),
    ("Brave", ".config/BraveSoftware/Brave-Browser"),
];

/// Firefox profile folders: (name, folder relative to `$HOME`).
const FIREFOX: &[(&str, &str)] = &[("Firefox", ".mozilla/firefox"), ("Firefox", "snap/firefox/common/.mozilla/firefox")];

/// Login accounts from `/etc/passwd`: root and regular users (uid >= 1000,
/// not `nobody`), as (name, home).
pub fn parse_passwd(text: &str) -> Vec<(String, PathBuf)> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            let (name, uid, home) = (f.first()?, f.get(2)?.parse::<u32>().ok()?, f.get(5)?);
            ((uid == 0 || (1000..65534).contains(&uid)) && home.starts_with('/')).then(|| (name.to_string(), PathBuf::from(home)))
        })
        .collect()
}

/// Browser data folders for each (user, home).
pub fn roots_for(users: &[(String, PathBuf)]) -> Vec<Root> {
    let mut roots = Vec::new();
    for (user, home) in users {
        let owner = khandaq_core::safe::userfile::owner_of_home(home);
        for (browser, rel) in CHROMIUM {
            roots.push(Root::Chromium { browser, user: user.clone(), user_data: home.join(rel), owner: owner.clone() });
        }
        for (browser, rel) in FIREFOX {
            roots.push(Root::Firefox { browser, user: user.clone(), profiles: home.join(rel), owner: owner.clone() });
        }
    }
    roots
}

/// The current user, plus every login account when running as root.
pub(crate) fn linux_roots() -> Vec<Root> {
    if !cfg!(target_os = "linux") {
        return Vec::new();
    }
    let mut users: Vec<(String, PathBuf)> = Vec::new();
    if let Some(home) = std::env::var_os("HOME") {
        let name = std::env::var("USER").unwrap_or_default();
        users.push((name, PathBuf::from(home)));
    }
    if khandaq_core::platform::is_elevated()
        && let Ok(text) = std::fs::read_to_string("/etc/passwd")
    {
        for (name, home) in parse_passwd(&text) {
            if Path::new(&home).is_dir() && !users.iter().any(|(_, h)| *h == home) {
                users.push((name, home));
            }
        }
    }
    roots_for(&users)
}

pub fn check() -> BrowserExtensions {
    BrowserExtensions::with_roots(
        CheckMeta {
            id: "sw.browser.extensions",
            title: "Browser extensions",
            domain: Domain::Software,
            targets: Targets::LINUX,
            severity: Severity::Low,
            description: "Lists Chrome, Chromium, Edge, Brave and Firefox (deb and snap) extensions and warns on ones that can read every site or control the browser.",
            requires_admin: false,
            interval: Duration::from_secs(6 * 60 * 60),
        },
        linux_roots,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwd_users() {
        let text = "root:x:0:0:root:/root:/bin/bash\n\
                    daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
                    alice:x:1000:1000:Alice,,,:/home/alice:/bin/bash\n\
                    nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n\
                    broken line\n";
        assert_eq!(parse_passwd(text), [("root".to_string(), PathBuf::from("/root")), ("alice".to_string(), PathBuf::from("/home/alice"))]);
    }

    #[test]
    fn covers_deb_and_snap_locations() {
        let roots = roots_for(&[("alice".into(), PathBuf::from("/home/alice"))]);
        let paths: Vec<String> = roots
            .iter()
            .map(|r| match r {
                Root::Chromium { user_data, .. } => user_data.to_string_lossy().replace('\\', "/"),
                Root::Firefox { profiles, .. } => profiles.to_string_lossy().replace('\\', "/"),
            })
            .collect();
        for want in [
            "/home/alice/.config/google-chrome",
            "/home/alice/.config/chromium",
            "/home/alice/.config/microsoft-edge",
            "/home/alice/.config/BraveSoftware/Brave-Browser",
            "/home/alice/.mozilla/firefox",
            "/home/alice/snap/firefox/common/.mozilla/firefox",
        ] {
            assert!(paths.iter().any(|p| p == want), "missing {want}");
        }
    }

    #[test]
    fn reads_extensions_from_linux_layout() {
        use std::fs;
        let home = std::env::temp_dir().join(format!("khandaq-linux-home-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let ext = home.join(".config/google-chrome/Default/Extensions/abcdefghijklmnop/1.2_0");
        fs::create_dir_all(&ext).unwrap();
        fs::write(ext.join("manifest.json"), r#"{"name": "Spy", "version": "1.2", "permissions": ["<all_urls>", "nativeMessaging"]}"#)
            .unwrap();
        let ff = home.join("snap/firefox/common/.mozilla/firefox/x1y2.default");
        fs::create_dir_all(&ff).unwrap();
        fs::write(ff.join("prefs.js"), "").unwrap();
        fs::write(
            ff.join("extensions.json"),
            r#"{"addons": [{"id": "ublock@raymondhill.net", "type": "extension", "location": "app-profile",
                "version": "1.60.0", "defaultLocale": {"name": "uBlock Origin"},
                "userPermissions": {"permissions": ["storage"], "origins": ["<all_urls>"]}}]}"#,
        )
        .unwrap();
        // Not a profile: no prefs.js / extensions.json.
        fs::create_dir_all(home.join(".mozilla/firefox/Crash Reports")).unwrap();

        // The temp folder is no profile on Windows: give the roots the test account as owner.
        let me = crate::extensions::tests::me(&ff.join("prefs.js"));
        let mut roots = roots_for(&[("alice".into(), home.clone())]);
        for r in &mut roots {
            match r {
                Root::Chromium { owner, .. } | Root::Firefox { owner, .. } => *owner = me.clone(),
            }
        }
        let (exts, profiles) = crate::extensions::collect(&roots);
        let _ = fs::remove_dir_all(&home);
        assert_eq!(profiles, 2);
        let names: Vec<(&str, &str, &str)> = exts.iter().map(|e| (e.browser, e.name.as_str(), e.user.as_str())).collect();
        assert_eq!(names, [("Chrome", "Spy", "alice"), ("Firefox", "uBlock Origin", "alice")]);
        assert!(exts[0].permissions.contains(&"nativeMessaging".to_string()));
    }
}
