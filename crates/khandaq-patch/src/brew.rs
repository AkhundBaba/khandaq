//! `sw.package.upgrade` on macOS: Homebrew and, when installed, the Mac App
//! Store through `mas`.
//!
//! Both belong to the person signed in at the Mac, and Homebrew refuses to
//! run as root, so the agent runs them as that person
//! (`sudo -n -H -u <user> --`). The tool is only used from its usual fixed
//! path and only when that file belongs to the person or to root: running a
//! program the person can change, as that person, gives nothing away.
//!
//! - Homebrew: `brew outdated --json=v2` (JSON); pinned formulae are left
//!   out. Keys are `formula:<name>` / `cask:<name>`; upgrades are
//!   `brew upgrade --formula|--cask <name>`, one at a time. Brew's own
//!   auto-update is turned off for listing (the update service refreshes).
//! - mas: `mas outdated` prints `<app id> <name> (<from> -> <to>)`; keys are
//!   the numeric App Store ids, and upgrades are `mas upgrade <id>`.

use std::time::Duration;

use khandaq_core::updates::ItemState;
use serde_json::Value;

use crate::cmd::{self, RunError};
use crate::update::{Installed, Scope, Source, Update};

/// Where Homebrew lives on Apple silicon and on Intel Macs.
pub const BREW_PATHS: &[&str] = &["/opt/homebrew/bin/brew", "/usr/local/bin/brew"];
pub const MAS_PATHS: &[&str] = &["/opt/homebrew/bin/mas", "/usr/local/bin/mas"];
const SUDO: &str = "/usr/bin/sudo";
const LIST_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const UPGRADE_TIMEOUT: Duration = Duration::from_secs(60 * 60);
/// Quiet, predictable Homebrew runs.
const BREW_ENV: &[&str] =
    &["HOMEBREW_NO_AUTO_UPDATE=1", "HOMEBREW_NO_ANALYTICS=1", "HOMEBREW_NO_ENV_HINTS=1", "HOMEBREW_NO_INSTALL_CLEANUP=1"];

/// The person at the screen, from `stat -f '%Su %u' /dev/console` ("amr 501").
pub fn parse_console_user(text: &str) -> Option<(String, u32)> {
    let mut f = text.split_whitespace();
    let (name, uid) = (f.next()?, f.next()?.parse::<u32>().ok()?);
    let plain = name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) && !name.starts_with('-');
    (uid >= 500 && plain && name != "root" && name != "loginwindow").then(|| (name.to_string(), uid))
}

/// Reads `brew outdated --json=v2`. Pinned formulae are left out.
pub fn parse_outdated(json: &Value) -> Vec<Update> {
    let mut out = Vec::new();
    let installed = |v: &Value| match v {
        Value::Array(a) => a.last().and_then(Value::as_str).map(str::to_string),
        Value::String(s) => Some(s.clone()),
        _ => None,
    };
    for (kind, list) in [("formula", &json["formulae"]), ("cask", &json["casks"])] {
        for p in list.as_array().into_iter().flatten() {
            let Some(name) = p["name"].as_str().filter(|n| valid_name(n)) else { continue };
            if p["pinned"].as_bool() == Some(true) {
                continue;
            }
            out.push(Update {
                source: Source::Brew,
                name: name.to_string(),
                key: format!("{kind}:{name}"),
                from: installed(&p["installed_versions"]),
                to: p["current_version"].as_str().map(str::to_string),
                kb: None,
                security: false,
                reboot: false,
                definitions: false,
                size_bytes: None,
                scope: Scope::Machine,
            });
        }
    }
    out
}

/// Reads `mas outdated`: "497799835 Xcode (15.0 -> 15.1)".
pub fn parse_mas(text: &str) -> Vec<Update> {
    text.lines()
        .filter_map(|l| {
            let (id, rest) = l.trim().split_once(' ')?;
            if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let (name, versions) = match rest.rsplit_once(" (") {
                Some((n, v)) => (n.trim(), v.trim_end_matches(')')),
                None => (rest.trim(), ""),
            };
            let (from, to) =
                versions.split_once(" -> ").map_or((None, None), |(a, b)| (Some(a.trim().to_string()), Some(b.trim().to_string())));
            Some(Update {
                source: Source::Mas,
                name: name.to_string(),
                key: id.to_string(),
                from,
                to,
                kb: None,
                security: false,
                reboot: false,
                definitions: false,
                size_bytes: None,
                scope: Scope::Machine,
            })
        })
        .collect()
}

/// A formula or cask name: what Homebrew prints, never an option.
pub fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 128
        && !n.starts_with('-')
        && n.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'@' | b'/'))
}

/// `brew upgrade` arguments for a key; `None` for anything else.
pub fn upgrade_args(key: &str) -> Option<[&str; 3]> {
    let (kind, name) = key.split_once(':')?;
    let flag = match kind {
        "formula" => "--formula",
        "cask" => "--cask",
        _ => return None,
    };
    valid_name(name).then_some(["upgrade", flag, name])
}

/// `sudo -n -H -u <user> -- env <vars> <tool> <args>`: the argument list.
pub fn as_user_args<'a>(user: &'a str, tool: &'a str, env: &[&'a str], args: &[&'a str]) -> Vec<&'a str> {
    let mut v = vec!["-n", "-H", "-u", user, "--", "/usr/bin/env"];
    v.extend_from_slice(env);
    v.push(tool);
    v.extend_from_slice(args);
    v
}

#[cfg(target_os = "macos")]
mod live {
    use std::os::unix::fs::MetadataExt;

    /// The person at the screen.
    pub fn console_user() -> Option<(String, u32)> {
        let out = std::process::Command::new("/usr/bin/stat").args(["-f", "%Su %u", "/dev/console"]).output().ok()?;
        super::parse_console_user(&String::from_utf8_lossy(&out.stdout))
    }

    /// The first of `paths` that exists and belongs to `uid` or root, and
    /// that nobody else can write.
    pub fn tool(paths: &[&'static str], uid: u32) -> Option<&'static str> {
        paths
            .iter()
            .copied()
            .find(|p| std::fs::metadata(p).is_ok_and(|m| (m.uid() == uid || m.uid() == 0) && m.mode() & 0o002 == 0 && m.is_file()))
    }
}

#[cfg(not(target_os = "macos"))]
mod live {
    pub fn console_user() -> Option<(String, u32)> {
        None
    }
    pub fn tool(_: &[&'static str], _: u32) -> Option<&'static str> {
        None
    }
}

fn run_as(user: &str, tool: &str, env: &[&str], args: &[&str], timeout: Duration) -> Result<cmd::Output, RunError> {
    cmd::run_change(SUDO, &as_user_args(user, tool, env, args), &[], timeout)
}

/// Homebrew's outdated list for the person at the Mac; `Ok(None)` when
/// nobody is signed in or Homebrew is not installed.
pub fn pending_brew() -> crate::update::Pending {
    let Some((user, uid)) = live::console_user() else { return Ok(None) };
    let Some(brew) = live::tool(BREW_PATHS, uid) else { return Ok(None) };
    let out = run_as(&user, brew, BREW_ENV, &["outdated", "--json=v2"], LIST_TIMEOUT).map_err(|e| e.to_string())?;
    if !out.success() {
        return Err(format!("brew outdated failed: {}", out.tail(3)));
    }
    let json: Value = serde_json::from_str(&out.stdout).map_err(|e| format!("brew outdated printed something else: {e}"))?;
    Ok(Some((parse_outdated(&json), Vec::new())))
}

/// The App Store's outdated list through `mas`; `Ok(None)` without `mas`.
pub fn pending_mas() -> crate::update::Pending {
    let Some((user, uid)) = live::console_user() else { return Ok(None) };
    let Some(mas) = live::tool(MAS_PATHS, uid) else { return Ok(None) };
    let out = run_as(&user, mas, &[], &["outdated"], LIST_TIMEOUT).map_err(|e| e.to_string())?;
    if !out.success() {
        return Err(format!("mas outdated failed: {}", out.tail(3)));
    }
    Ok(Some((parse_mas(&out.stdout), Vec::new())))
}

/// Upgrades one Homebrew or App Store item as the person at the Mac.
pub fn upgrade(update: &Update, stage: &dyn Fn(ItemState, Option<u8>)) -> Installed {
    let Some((user, uid)) = live::console_user() else {
        return Installed::failed("nobody is signed in at the Mac; Homebrew and App Store apps update for that person");
    };
    stage(ItemState::Installing, None);
    let result = match update.source {
        Source::Brew => {
            let (Some(brew), Some(args)) = (live::tool(BREW_PATHS, uid), upgrade_args(&update.key)) else {
                return Installed::failed("Homebrew is not available for this person, or the item is not a Homebrew package");
            };
            run_as(&user, brew, BREW_ENV, &args, UPGRADE_TIMEOUT)
        }
        Source::Mas if update.key.bytes().all(|b| b.is_ascii_digit()) && !update.key.is_empty() => {
            let Some(mas) = live::tool(MAS_PATHS, uid) else { return Installed::failed("mas is not installed") };
            run_as(&user, mas, &[], &["upgrade", &update.key], UPGRADE_TIMEOUT)
        }
        _ => return Installed::failed("not a Homebrew or App Store item"),
    };
    match result {
        Ok(out) if out.success() => Installed { succeeded: true, detail: String::new(), reboot_required: false },
        Ok(out) => Installed::failed(out.tail(3)),
        Err(e) => Installed::failed(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brew_outdated_json() {
        let json: Value = serde_json::from_str(
            r#"{"formulae":[{"name":"openssl@3","installed_versions":["3.3.1"],"current_version":"3.3.2","pinned":false,"pinned_version":null},
                {"name":"node","installed_versions":["20.1.0"],"current_version":"22.0.0","pinned":true,"pinned_version":"20.1.0"},
                {"name":"--force","installed_versions":["1"],"current_version":"2","pinned":false}],
               "casks":[{"name":"firefox","installed_versions":"130.0","current_version":"131.0"}]}"#,
        )
        .unwrap();
        let ups = parse_outdated(&json);
        let keys: Vec<&str> = ups.iter().map(|u| u.key.as_str()).collect();
        assert_eq!(keys, ["formula:openssl@3", "cask:firefox"], "pinned and option-like names are left out");
        assert_eq!(ups[0].from.as_deref(), Some("3.3.1"));
        assert_eq!(ups[1].from.as_deref(), Some("130.0"));
        assert_eq!(ups[1].to.as_deref(), Some("131.0"));
        assert!(ups.iter().all(|u| u.source == Source::Brew && u.scope == Scope::Machine));
    }

    #[test]
    fn mas_outdated_lines() {
        let ups = parse_mas("497799835 Xcode (15.0 -> 15.1)\n1295203466 Microsoft Remote Desktop (10.9.1 -> 10.9.2)\nWarning: something\n");
        assert_eq!(ups.len(), 2);
        assert_eq!(ups[0].key, "497799835");
        assert_eq!(ups[1].name, "Microsoft Remote Desktop");
        assert_eq!(ups[1].to.as_deref(), Some("10.9.2"));
    }

    #[test]
    fn upgrade_arguments_are_fixed() {
        assert_eq!(upgrade_args("formula:wget"), Some(["upgrade", "--formula", "wget"]));
        assert_eq!(upgrade_args("cask:visual-studio-code"), Some(["upgrade", "--cask", "visual-studio-code"]));
        assert_eq!(upgrade_args("cask:--greedy"), None);
        assert_eq!(upgrade_args("tap:foo"), None);
        assert_eq!(upgrade_args("wget"), None);
        let args = as_user_args("amr", "/opt/homebrew/bin/brew", BREW_ENV, &["outdated", "--json=v2"]);
        assert_eq!(&args[..6], ["-n", "-H", "-u", "amr", "--", "/usr/bin/env"]);
        assert_eq!(args.last(), Some(&"--json=v2"));
    }

    #[test]
    fn console_user_is_a_person() {
        assert_eq!(parse_console_user("amr 501\n"), Some(("amr".into(), 501)));
        assert_eq!(parse_console_user("root 0\n"), None);
        assert_eq!(parse_console_user("_mbsetupuser 248\n"), None);
        assert_eq!(parse_console_user("-x 501\n"), None);
        assert_eq!(parse_console_user(""), None);
    }
}
