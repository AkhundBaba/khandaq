//! `os.update.install` on macOS: Apple's `softwareupdate`.
//!
//! - Listing runs `softwareupdate --list` (it asks Apple's servers, so it is
//!   slow and only done when planning or on the update service's schedule).
//!   Its output is the same in every system language; items are read by
//!   their `Label:` and the `Key: value` pairs on the line below.
//! - Major macOS upgrades (another major version) are listed but never part
//!   of a plan unless named: they change the OS, not patch it.
//! - Installing runs `softwareupdate --install <label> --no-scan` per item
//!   through the shared runner (tree kill, deadline). It never passes
//!   `--restart`: the agent's restart flow asks first.
//! - On Apple silicon, macOS updates themselves need a volume owner's
//!   password, which the agent never has; `softwareupdate` then refuses and
//!   the item fails with that reason, pointing at System Settings. Safari,
//!   the command line tools and security data install unattended.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use khandaq_core::updates::ItemState;

use crate::cmd::{self, RunError};
use crate::update::{Installed, Scope, Source, Update};

pub const SOFTWAREUPDATE: &str = "/usr/sbin/softwareupdate";
const LIST_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const INSTALL_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60);

/// Set once an installed update said it needs a restart; read by the
/// agent's restart flow. macOS keeps no simple "restart pending" flag.
static RESTART_NEEDED: AtomicBool = AtomicBool::new(false);

pub fn restart_needed() -> bool {
    RESTART_NEEDED.load(Ordering::Relaxed)
}

/// One `* Label:` entry of `softwareupdate --list`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Item {
    pub label: String,
    pub title: String,
    pub version: Option<String>,
    pub size_kib: Option<u64>,
    pub recommended: bool,
    pub restart: bool,
}

/// Reads `softwareupdate --list`. Lines look like:
///
/// ```text
/// * Label: macOS Sonoma 14.6.1-23G93
///     Title: macOS Sonoma 14.6.1, Version: 14.6.1, Size: 1612880KiB, Recommended: YES, Action: restart,
/// ```
pub fn parse_list(text: &str) -> Vec<Item> {
    let mut out: Vec<Item> = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some(label) = t.strip_prefix("* Label:") {
            out.push(Item { label: label.trim().to_string(), ..Item::default() });
            continue;
        }
        let Some(item) = out.last_mut() else { continue };
        if !t.starts_with("Title:") {
            continue;
        }
        for pair in t.split(", ") {
            let Some((k, v)) = pair.split_once(':') else { continue };
            let v = v.trim().trim_end_matches(',').trim();
            match k.trim() {
                "Title" => item.title = v.to_string(),
                "Version" => item.version = Some(v.to_string()).filter(|v| !v.is_empty()),
                "Size" => item.size_kib = v.trim_end_matches("KiB").trim_end_matches('K').trim().parse().ok(),
                "Recommended" => item.recommended = v.eq_ignore_ascii_case("YES"),
                "Action" => item.restart = matches!(v.to_ascii_lowercase().as_str(), "restart" | "shut down" | "shutdown"),
                _ => {}
            }
        }
    }
    out.retain(|i| !i.label.is_empty());
    out
}

/// The major version in "14.6.1" or "26.1".
fn major(v: &str) -> Option<u32> {
    v.split('.').next()?.trim().parse().ok()
}

/// A macOS item that would move to another major version (an upgrade).
pub fn is_major_upgrade(item: &Item, installed_os: &str) -> bool {
    item.title.starts_with("macOS")
        && matches!((item.version.as_deref().and_then(major), major(installed_os)), (Some(a), Some(b)) if a != b)
}

/// Security content: macOS point releases, Background Security Improvements
/// and Rapid Security Responses, XProtect and other security data.
fn is_security(item: &Item) -> bool {
    let t = item.title.to_ascii_lowercase();
    t.starts_with("macos") || t.contains("security") || t.contains("xprotect") || t.contains("gatekeeper") || t.contains("mrt")
}

/// The listed items as updates. Major upgrades are returned separately.
pub fn to_updates(items: &[Item], installed_os: &str) -> (Vec<Update>, Vec<String>) {
    let mut ups = Vec::new();
    let mut majors = Vec::new();
    for i in items {
        if is_major_upgrade(i, installed_os) {
            majors.push(if i.title.is_empty() { i.label.clone() } else { i.title.clone() });
            continue;
        }
        ups.push(Update {
            source: Source::SoftwareUpdate,
            name: if i.title.is_empty() { i.label.clone() } else { i.title.clone() },
            key: i.label.clone(),
            from: None,
            to: i.version.clone(),
            kb: None,
            security: is_security(i),
            reboot: i.restart,
            definitions: false,
            size_bytes: i.size_kib.map(|k| k * 1024),
            scope: Scope::Machine,
        });
    }
    (ups, majors)
}

/// A label `softwareupdate --install` may be given: what `--list` printed,
/// never something that reads as an option.
pub fn valid_label(label: &str) -> bool {
    !label.is_empty() && label.len() <= 200 && !label.starts_with('-') && !label.chars().any(char::is_control)
}

/// What an install's output says went wrong, in a sentence a person can act on.
pub fn explain_failure(out: &cmd::Output) -> String {
    let all = format!("{}\n{}", out.stdout, out.stderr);
    if all.contains("Not authorized") || all.contains("requires a volume owner") || all.contains("authorization") {
        "macOS needs an administrator's password for this update; install it from System Settings > General > Software Update".into()
    } else if all.contains("No such update") || all.contains("not found") {
        "Software Update no longer offers this update; it may already be installed".into()
    } else {
        let tail = out.tail(3);
        if tail.is_empty() { format!("softwareupdate failed (exit {:?})", out.code) } else { tail }
    }
}

/// `softwareupdate --list`, as updates and the names of major upgrades
/// (in the second place, where other sources put unreadable rows).
/// `Ok(None)` off macOS.
pub fn pending(installed_os: &str) -> crate::update::Pending {
    if !cfg!(target_os = "macos") {
        return Ok(None);
    }
    match cmd::run(SOFTWAREUPDATE, &["--list"], &[], LIST_TIMEOUT) {
        Ok(out) if out.success() => Ok(Some(to_updates(&parse_list(&out.stdout), installed_os))),
        Ok(out) => Err(format!("softwareupdate --list failed: {}", out.tail(3))),
        Err(RunError::NotFound(_)) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// Installs one update; never restarts.
pub fn install(update: &Update, stage: &dyn Fn(ItemState, Option<u8>)) -> Installed {
    if !valid_label(&update.key) {
        return Installed::failed("not a Software Update label");
    }
    stage(ItemState::Installing, None);
    match cmd::run_change(SOFTWAREUPDATE, &["--install", &update.key, "--no-scan"], &[], INSTALL_TIMEOUT) {
        Ok(out) if out.success() => {
            let restart = update.reboot || out.stdout.to_ascii_lowercase().contains("restart");
            if restart {
                RESTART_NEEDED.store(true, Ordering::Relaxed);
            }
            Installed { succeeded: true, detail: String::new(), reboot_required: restart }
        }
        Ok(out) => Installed::failed(explain_failure(&out)),
        Err(e) => Installed::failed(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = "Software Update Tool\n\nFinding available software\nSoftware Update found the following new or updated software:\n\
* Label: macOS Sonoma 14.6.1-23G93\n\tTitle: macOS Sonoma 14.6.1, Version: 14.6.1, Size: 1612880KiB, Recommended: YES, Action: restart, \n\
* Label: Safari17.6SonomaAuto-17.6\n\tTitle: Safari, Version: 17.6, Size: 154112KiB, Recommended: YES, \n\
* Label: Command Line Tools for Xcode-16.0\n\tTitle: Command Line Tools for Xcode, Version: 16.0, Size: 751000K, Recommended: YES, \n\
* Label: macOS Sequoia 15.1-24B83\n\tTitle: macOS Sequoia 15.1, Version: 15.1, Size: 6512000KiB, Recommended: YES, Action: restart, \n";

    #[test]
    fn reads_items_by_label() {
        let items = parse_list(LIST);
        assert_eq!(items.len(), 4);
        assert_eq!(items[0].label, "macOS Sonoma 14.6.1-23G93");
        assert_eq!(items[0].title, "macOS Sonoma 14.6.1");
        assert_eq!(items[0].version.as_deref(), Some("14.6.1"));
        assert_eq!(items[0].size_kib, Some(1_612_880));
        assert!(items[0].restart && items[0].recommended);
        assert!(!items[1].restart);
        assert_eq!(items[2].size_kib, Some(751_000));
        assert!(parse_list("Software Update Tool\n\nFinding available software\nNo new software available.\n").is_empty());
    }

    #[test]
    fn major_upgrades_stay_out_of_plans() {
        let (ups, majors) = to_updates(&parse_list(LIST), "14.6");
        assert_eq!(majors, ["macOS Sequoia 15.1"]);
        assert_eq!(ups.len(), 3);
        let os = &ups[0];
        assert!(os.security && os.reboot);
        assert_eq!(os.key, "macOS Sonoma 14.6.1-23G93");
        assert_eq!(os.size_bytes, Some(1_612_880 * 1024));
        assert!(!ups[1].security, "Safari is an app update here");
        assert!(ups.iter().all(|u| u.source == Source::SoftwareUpdate));
    }

    #[test]
    fn labels_never_read_as_options() {
        assert!(valid_label("macOS Sonoma 14.6.1-23G93"));
        assert!(!valid_label("--restart"));
        assert!(!valid_label("a\nb"));
        assert!(!valid_label(""));
    }

    #[test]
    fn failures_are_explained() {
        let denied = cmd::Output { code: Some(1), stdout: String::new(), stderr: "Not authorized to install macOS updates\n".into() };
        assert!(explain_failure(&denied).contains("System Settings"));
        let other = cmd::Output { code: Some(2), stdout: "x\ny\n".into(), stderr: String::new() };
        assert_eq!(explain_failure(&other), "x\ny");
    }
}
