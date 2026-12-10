//! The macOS half of the remedies table.
//!
//! macOS checks share ids with the Windows and Linux checks that mean the
//! same thing (`net.firewall.profiles`, `os.accounts.guest`), so the table is
//! picked by platform, not by id. Every sentence is `rem.<check id>.mac`.
//!
//! - `Open` targets map to `x-apple.systempreferences:` panes opened with
//!   `/usr/bin/open` from the app's fixed table.
//! - Commands use `fdesetup`, `socketfilterfw`, `softwareupdate`, `spctl`,
//!   `csrutil` (read-only: SIP changes only in Recovery), `defaults`,
//!   `launchctl` and `systemsetup`, with fixed arguments. The only finding
//!   value that reaches a command is an account name, and only when it is a
//!   plain short name.
//! - FileVault is never Auto: turning it on creates a recovery key a person
//!   has to keep, so the remedy opens the FileVault pane, where macOS asks
//!   where the key goes (iCloud or written down) and confirms it.

use crate::expert::profiles::{self, MAC_AE_SERVER, MAC_SCREEN_SHARING, MAC_SMBD};
use crate::finding::{Finding, Remediation, Tier};
use crate::platform::OsFamily;

use super::{R, ev, setting_fix};

const FIREWALL_FW: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";

/// Mac-only places to open; the shared ids (`updates`, `users`, `wifi`, …)
/// open the matching System Settings pane on a Mac.
pub const MAC_OPEN_TARGETS: &[&str] =
    &["mac_filevault", "mac_firewall", "mac_privacy_security", "mac_full_disk_access", "mac_sharing", "mac_lock_screen", "mac_network"];

/// The check-to-setting links for macOS only.
fn mac_settings_of(mut x: R, check_id: &str) -> R {
    let mut linked: Vec<_> = profiles::for_check(check_id).filter(|s| s.family == OsFamily::MacOS && !s.target.per_item()).collect();
    linked.sort_by_key(|s| (s.compat.is_some(), !s.batch));
    for s in linked {
        x = x.fix(setting_fix(s.id, None));
    }
    x
}

/// A macOS short account name: what `dscl` and `dseditgroup` accept, nothing
/// a shell would read specially.
fn is_short_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && !n.starts_with('-') && n.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub(super) fn for_finding(f: &Finding) -> Option<Remediation> {
    use Tier::{Auto, Guided, Manual};
    let id = f.check_id.as_str();
    let r = |tier| R::new(tier, id).variant("mac");
    match id {
        // ----------------------------------------------------- updates, life
        "os.lifecycle.support" => r(Manual).open("updates").sh("sw_vers", false).done(),
        "os.update.pending_security" | "os.update.pending" => r(Guided)
            .fix(crate::action::FixRef::new(super::OS_UPDATE_INSTALL))
            .open("updates")
            .sh("softwareupdate --list", false)
            .sh("sudo softwareupdate --install --all --restart", true)
            .done(),
        "os.update.auto_updates" => mac_settings_of(r(Auto), id)
            .open("updates")
            .sh(
                "sudo defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled -bool true && sudo defaults write /Library/Preferences/com.apple.SoftwareUpdate CriticalUpdateInstall -bool true",
                true,
            )
            .done(),

        // ---------------------------------------------------- system security
        // SIP and the signed system volume change only from Recovery.
        "os.hardening.sip" => r(Manual).sh("csrutil status", false).done(),
        "os.hardening.authenticated_root" => r(Manual).sh("csrutil authenticated-root status", false).done(),
        "os.hardening.gatekeeper" => mac_settings_of(r(Auto), id).open("mac_privacy_security").sh("sudo spctl --master-enable", true).done(),
        "os.hardening.xprotect" => mac_settings_of(r(Auto), id).sh("xprotect version", false).sh("sudo xprotect update", true).done(),
        // Per user, and macOS asks for that user's password to change it.
        "os.hardening.screen_lock" => r(Guided).open("mac_lock_screen").sh("sysadminctl -screenLock 300 -password -", false).done(),
        "os.privacy.full_disk_access" => r(Manual).open("mac_full_disk_access").done(),
        "os.encryption.root_volume" => r(Guided).open("mac_filevault").sh("fdesetup status", false).sh("sudo fdesetup enable", true).done(),
        "hw.boot.secure_boot" => r(Manual).sh("kmutil showloaded --list-only --variant-suffix release", false).done(),

        // ------------------------------------------------------------ accounts
        "os.accounts.guest" => mac_settings_of(r(Auto), id)
            .open("users")
            .sh("sudo defaults write /Library/Preferences/com.apple.loginwindow GuestEnabled -bool false", true)
            .done(),
        "os.identity.password_policy" => r(Manual).open("users").sh("pwpolicy -getaccountpolicies", false).done(),
        "os.device.find_my_device" => r(Manual).open("find_my_device").sh("nvram -p | grep fmm-mobileme-token-FMM", false).done(),
        "os.storage.free_space" => r(Manual).sh("df -h /", false).done(),
        "os.storage.caches" => r(Manual).sh("du -sh ~/Library/Caches /Library/Caches 2>/dev/null", false).done(),
        "os.backup.recent" => r(Manual).open("backup").sh("tmutil destinationinfo; tmutil latestbackup", false).done(),
        "os.accounts.autologin" => r(Manual)
            .open("users")
            .sh("sudo defaults delete /Library/Preferences/com.apple.loginwindow autoLoginUser; sudo rm -f /etc/kcpassword", true)
            .done(),
        "os.accounts.admins" => {
            let x = r(Manual).open("users");
            match ev(f, "member").or_else(|| ev(f, "user")).filter(|n| is_short_name(n)) {
                Some(n) => x.sh(format!("sudo dseditgroup -o edit -d {n} -t user admin"), true).done(),
                None => x.sh("dscl . -read /Groups/admin GroupMembership", false).done(),
            }
        }

        // --------------------------------------------------------- persistence
        "os.persistence.services" => r(Manual)
            .open("startup_apps")
            .sh("ls -l /Library/LaunchDaemons /Library/LaunchAgents ~/Library/LaunchAgents", false)
            .done(),
        "os.persistence.scheduled_tasks" => r(Manual).sh("crontab -l; sudo ls -l /usr/lib/cron/tabs /usr/local/etc/periodic", true).done(),
        "os.persistence.shell_profiles" => r(Manual).sh("ls -l /etc/zshrc /etc/zprofile /etc/profile ~/.zshrc ~/.zprofile ~/.bash_profile", false).done(),
        "os.persistence.auth_plugins" => r(Manual).sh("ls -l /Library/Security/SecurityAgentPlugins", false).done(),

        // ------------------------------------------------------------- network
        "net.firewall.profiles" => mac_settings_of(r(Auto), id)
            .open("mac_firewall")
            .sh(format!("sudo {FIREWALL_FW} --setglobalstate on && sudo {FIREWALL_FW} --setstealthmode on"), true)
            .done(),
        "os.ssh.user_keys" => r(Manual).sh("ls -l ~/.ssh", false).done(),
        "net.ports.listening" => r(Manual).open("mac_sharing").sh("sudo lsof -nP -iTCP -sTCP:LISTEN", true).done(),
        // Someone may be logged in over SSH right now: a person decides.
        "net.remote.ssh" => r(Guided)
            .fix(setting_fix("mac.remote_login", None))
            .open("mac_sharing")
            .sh("sudo systemsetup -setremotelogin off", true)
            .done(),
        "net.remote.services" => {
            let (setting, cmd) = match ev(f, "service") {
                Some("Screen Sharing") => (Some("mac.screen_sharing"), Some(MAC_SCREEN_SHARING.0)),
                Some("File Sharing (SMB)") => (Some("mac.file_sharing"), Some(MAC_SMBD.0)),
                Some("Remote Apple Events") => (Some("mac.remote_apple_events"), Some(MAC_AE_SERVER.0)),
                _ => (None, None),
            };
            let x = match setting {
                Some(s) => r(Guided).fix(setting_fix(s, None)),
                None => r(Manual),
            };
            let x = x.open("mac_sharing");
            match (ev(f, "service"), cmd) {
                (_, Some(label)) => x.sh(format!("sudo launchctl disable system/{label} && sudo launchctl bootout system/{label}"), true).done(),
                (Some("Remote Management"), None) => x
                    .sh("sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -deactivate -stop", true)
                    .done(),
                _ => x.done(),
            }
        }
        "net.hosts.redirects" => r(Manual).sh("cat /etc/hosts", false).sh("sudo dscacheutil -flushcache", true).done(),
        "net.wifi.encryption" | "net.wifi.open_profiles" => r(Manual).open("wifi").done(),
        "net.dns.servers" => r(Manual).open("mac_network").sh("scutil --dns", false).done(),
        "net.proxy.settings" => r(Manual).open("mac_network").sh("scutil --proxy", false).done(),
        "net.certs.roots" => r(Manual).sh("security dump-trust-settings -d", false).done(),

        // ------------------------------------------------------------ software
        "sw.inventory" | "sw.eol" => r(Manual).open("updates").sh("softwareupdate --list", false).done(),
        "sw.vuln.kev" | "sw.vuln.osv" | "sw.updates" | "sw.brew.outdated" => {
            r(Manual).open("updates").sh("softwareupdate --list", false).sh("brew outdated", false).done()
        }
        "sw.browser.extensions" => r(Manual).sh("pluginkit -mAv -p com.apple.Safari.web-extension", false).done(),

        // ------------------------------------------------- the app's own AV
        "av.scan.detections" | "av.quarantine.items" | "av.rules.status" | "av.content.age" => r(Manual).open("app:protection").done(),

        _ => None,
    }
}

/// The sharing-service settings, for the tests: each names a real label.
#[cfg(test)]
pub(super) const SERVICES: [(&str, &str); 4] = [profiles::MAC_SSHD, MAC_SCREEN_SHARING, MAC_SMBD, MAC_AE_SERVER];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Step;
    use crate::{Domain, Severity, Status};

    fn finding(id: &str, ev: &[(&str, &str)]) -> Finding {
        let mut f = Finding::new(id, Domain::Os, Severity::High, Status::Fail, "x");
        for (k, v) in ev {
            f = f.evidence(*k, *v);
        }
        f
    }

    fn commands(r: &Remediation) -> Vec<(String, String)> {
        r.steps
            .iter()
            .filter_map(|s| match s {
                Step::Command { shell, text, .. } => Some((shell.clone(), text.clone())),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn mac_steps_use_mac_tools_only() {
        for id in [
            "net.firewall.profiles",
            "os.accounts.guest",
            "os.hardening.gatekeeper",
            "os.update.auto_updates",
            "os.encryption.root_volume",
            "net.remote.ssh",
            "os.hardening.sip",
        ] {
            let r = for_finding(&finding(id, &[])).unwrap_or_else(|| panic!("{id}"));
            assert!(r.has_open_or_command(), "{id}");
            for (shell, text) in commands(&r) {
                assert_eq!(shell, "sh", "{id}");
                for bad in ["powershell", "Set-", "Get-", "reg ", "netsh", "gsettings", "apt"] {
                    assert!(!text.contains(bad), "{id}: {text}");
                }
            }
        }
    }

    #[test]
    fn filevault_and_sip_are_never_automatic() {
        let fv = for_finding(&finding("os.encryption.root_volume", &[])).unwrap();
        assert_eq!(fv.tier, Tier::Guided);
        assert!(fv.first_fix().is_none(), "FileVault is turned on by a person, who keeps the recovery key");
        assert!(fv.steps.iter().any(|s| matches!(s, Step::Open { target_id } if target_id == "mac_filevault")));
        let sip = for_finding(&finding("os.hardening.sip", &[])).unwrap();
        assert_eq!(sip.tier, Tier::Manual);
        assert!(commands(&sip).iter().all(|(_, t)| t == "csrutil status"), "csrutil is read-only outside Recovery");
    }

    #[test]
    fn settings_offered_are_mac_settings() {
        for id in
            ["net.firewall.profiles", "os.accounts.guest", "os.update.auto_updates", "os.hardening.gatekeeper", "os.hardening.xprotect"]
        {
            let r = for_finding(&finding(id, &[])).unwrap();
            assert_eq!(r.tier, Tier::Auto, "{id}");
            let fixes: Vec<_> = r.steps.iter().filter_map(|s| if let Step::Fix(f) = s { Some(f) } else { None }).collect();
            assert!(!fixes.is_empty(), "{id}");
            for f in fixes {
                let s = profiles::setting(&f.args["setting"]).unwrap();
                assert_eq!(s.family, OsFamily::MacOS, "{id}: {}", s.id);
            }
        }
        // Batchable switches first, the Strict block-all last.
        let fw = for_finding(&finding("net.firewall.profiles", &[])).unwrap();
        assert_eq!(fw.first_fix().unwrap().args["setting"], "mac.firewall");
    }

    #[test]
    fn sharing_service_evidence_picks_its_setting() {
        let r = for_finding(&finding("net.remote.services", &[("service", "Screen Sharing")])).unwrap();
        assert_eq!(r.first_fix().unwrap().args["setting"], "mac.screen_sharing");
        assert!(commands(&r).iter().any(|(_, t)| t.contains("system/com.apple.screensharing")));
        let r = for_finding(&finding("net.remote.services", &[("service", "Remote Management")])).unwrap();
        assert_eq!(r.tier, Tier::Manual);
        assert!(commands(&r)[0].1.contains("kickstart -deactivate"));
        let r = for_finding(&finding("net.remote.services", &[("service", "x; rm -rf /")])).unwrap();
        assert!(commands(&r).is_empty());
        for (label, plist) in SERVICES {
            assert!(
                profiles::SETTINGS
                    .iter()
                    .any(|s| matches!(s.target, profiles::Target::MacService { label: l, plist: p } if l == label && p == plist))
            );
        }
    }

    #[test]
    fn account_names_reach_commands_only_when_plain() {
        let r = for_finding(&finding("os.accounts.admins", &[("member", "mswr")])).unwrap();
        assert!(commands(&r)[0].1.ends_with("-d mswr -t user admin"));
        for bad in ["a b", "x;reboot", "-o", "$(id)", ""] {
            let r = for_finding(&finding("os.accounts.admins", &[("member", bad)])).unwrap();
            assert!(commands(&r)[0].1.starts_with("dscl"), "{bad:?}");
        }
    }
}
