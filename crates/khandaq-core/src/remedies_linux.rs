//! The Linux half of the remedies table.
//!
//! Linux checks share ids with the Windows checks that mean the same thing
//! (`net.firewall.profiles`, `hw.tpm.present`), so the table is picked by
//! platform, not by id: a check missing here has no remedy on Linux and shows
//! its own English advice, never a Windows step.
//!
//! - A sentence is the shared `rem.<check id>`, or `rem.<check id>.linux` for
//!   the ones in [`LINUX_SENTENCES`], whose shared text is about Windows.
//! - `Open` targets are the ones in the app's Linux opener table.
//! - Commands are `sh`. Finding values reach one only quoted ([`sh_quote`]) or
//!   when they are plain package names.

use crate::action::FixRef;
use crate::expert::profiles;
use crate::finding::{Finding, Remediation, Step, Tier};
use crate::platform::OsFamily;

use super::{LINUX_ADVICE, OS_UPDATE_INSTALL, R, ev, extensions_page, remote_tool, setting_fix, sh_quote};

/// Sentences whose shared text names Windows settings or tools. On Linux
/// `<key>.linux` is shown instead.
pub const LINUX_SENTENCES: &[&str] = &[
    "rem.hw.tpm.present",
    "rem.hw.boot.uefi",
    "rem.hw.boot.secure_boot",
    "rem.hw.cpu.speculation",
    "rem.hw.dma.kernel_protection",
    "rem.hw.usb.devices",
    "rem.os.backup.recent",
    "rem.os.persistence.scheduled_tasks",
    "rem.os.persistence.startup_folders",
    "rem.os.storage.caches",
    "rem.os.storage.dumps.found",
    "rem.os.power.plan.desktop_saver",
    "rem.os.power.plan.plugged_saver",
    "rem.os.power.plan.battery_saver",
    "rem.os.health.leftovers.orphan_server",
    "rem.os.health.leftovers.orphan_mcp",
    "rem.net.ports.listening.smb",
    "rem.net.hosts.redirects",
    "rem.net.certs.roots",
    "rem.av.behaviour",
];

/// Swaps in the Linux wording where the shared sentence is about Windows.
pub(super) fn wording(mut r: Remediation) -> Remediation {
    for s in &mut r.steps {
        if let Step::Text { key, .. } = s
            && LINUX_SENTENCES.contains(&key.as_str())
        {
            key.push_str(".linux");
        }
    }
    r
}

/// The Linux settings linked to a check.
fn settings_of(x: R, check_id: &str) -> R {
    profiles::for_check(check_id)
        .filter(|s| s.family == OsFamily::Linux && !s.target.per_item())
        .fold(x, |x, s| x.fix(setting_fix(s.id, None)))
}

/// Space-separated Debian package names, only when every one is plain.
fn packages<'a>(f: &'a Finding, key: &str) -> Option<&'a str> {
    let plain = |p: &str| {
        p.starts_with(|c: char| c.is_ascii_alphanumeric())
            && p.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.' | b':'))
    };
    ev(f, key).filter(|v| v.split(' ').all(plain))
}

fn firewall(f: &Finding, r: R) -> R {
    let ufw = ev(f, "backend") == Some("ufw");
    if ev(f, "active") == Some("true") {
        return match (ufw, ev(f, "default_incoming")) {
            (true, Some("allow")) => r.sh("sudo ufw allow ssh && sudo ufw default deny incoming", true),
            (true, _) => r.variant("ipv6").sh("grep IPV6 /etc/default/ufw; sudo ufw status verbose", true),
            (false, Some("allow")) => r.sh("sudo nft list ruleset", true),
            (false, _) => r.variant("ipv6").sh("sudo nft list ruleset; sudo ip6tables -S", true),
        };
    }
    // The check leaves a note on servers: there SSH is let in first, so nobody is cut off.
    // On a desktop without an SSH server the OpenSSH profile does not exist.
    r.sh(if ev(f, "note").is_some() { "sudo ufw allow OpenSSH && sudo ufw enable" } else { "sudo ufw enable" }, true)
}

pub(super) fn for_finding(f: &Finding) -> Option<Remediation> {
    use Tier::{Auto, Guided, Manual};
    let id = f.check_id.as_str();
    let r = |tier| R::new(tier, id);
    if LINUX_ADVICE.contains(&id) {
        return R::from_summary(Manual, f)?.done();
    }
    match id {
        // ---------------------------------------------------------- hardware
        "hw.tpm.present" => r(Guided).open("firmware").sh("ls -l /dev/tpm0 /dev/tpmrm0", false),
        "hw.tpm.version" => r(Manual).sh("cat /sys/class/tpm/tpm0/tpm_version_major", false),
        // No restart into the setup screen: that needs UEFI, which is what is missing.
        "hw.boot.uefi" => r(Manual).sh("ls /sys/firmware/efi; lsblk -o NAME,PTTYPE,FSTYPE,MOUNTPOINT", false),
        "hw.boot.secure_boot" => r(Guided).open("firmware").sh("mokutil --sb-state", false),
        "hw.cpu.speculation" => r(Manual).open("updates").sh("grep . /sys/devices/system/cpu/vulnerabilities/*; cat /proc/cmdline", false),
        "hw.dma.kernel_protection" => r(Guided).open("firmware").sh("ls /sys/class/iommu; cat /proc/cmdline", false),
        "hw.bios.info" => r(Manual).open("about").sh("fwupdmgr get-updates", false),
        "hw.privacy.camera" => r(Manual).open("privacy_camera").sh("ls -l /dev/video*", false),
        "hw.privacy.microphone" => r(Manual).open("privacy_microphone").sh("arecord -l", false),
        "hw.usb.devices" | "hw.usb.badusb" => r(Manual).sh("lsusb", false),
        "hw.bluetooth.adapter" => r(Manual).open("bluetooth").sh("bluetoothctl show", false),
        "hw.bluetooth.paired" => r(Manual).open("bluetooth").sh("bluetoothctl devices Paired", false),

        // ----------------------------------------------------------- updates
        "os.update.pending" | "os.update.pending_security" | "sw.updates" => {
            r(Auto).fix(FixRef::new(OS_UPDATE_INSTALL)).open("updates").sh("sudo apt update && sudo apt upgrade", true)
        }
        "os.update.auto_updates" => {
            r(Manual).sh("sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades", true)
        }
        "os.update.reboot_pending" => r(Guided).open("restart_10min").open("restart_now").sh("sudo reboot", true),
        "os.update.apt_keys" => {
            r(Manual).sh("apt-key list 2>/dev/null; grep -rn 'trusted=yes' /etc/apt/sources.list /etc/apt/sources.list.d/", false)
        }

        // --------------------------------------------- accounts and identity
        "os.accounts.no_password" => r(Manual).open("users").sh("sudo passwd -S -a", true),
        "os.accounts.admins" => r(Manual).open("users").sh("getent group sudo admin wheel", false),
        "os.identity.screen_lock" => r(Manual).variant("gnome").sh(
            "gsettings set org.gnome.desktop.screensaver lock-enabled true && gsettings set org.gnome.desktop.session idle-delay 300",
            false,
        ),
        "os.identity.faillock" => r(Manual).sh("sudo pam-auth-update --enable faillock", true),
        "os.identity.password_ageing" => r(Manual).sh("sudoedit /etc/login.defs", true),
        "os.identity.docker_group" => r(Manual).sh("getent group docker lxd", false),
        "os.ssh.user_keys" => R::from_summary(Manual, f).unwrap_or_else(|| r(Manual)).sh("ls -l ~/.ssh", false),

        // --------------------------------------------------------- hardening
        "os.hardening.core_dumps" => settings_of(r(Auto), id)
            .sh("echo 'fs.suid_dumpable = 0' | sudo tee /etc/sysctl.d/60-khandaq-coredump.conf && sudo sysctl --system", true),
        "os.hardening.suid_files" => r(Manual).sh("find / -xdev -perm /6000 -type f -exec ls -l {} + 2>/dev/null", true),
        "os.hardening.world_writable" => r(Manual).sh("find / -xdev -type d -perm -0002 ! -perm -1000 -exec ls -ld {} + 2>/dev/null", true),
        "os.hardening.tmp_mount" => r(Manual).sh("sudo systemctl enable tmp.mount && findmnt /tmp", true),
        // Without the module in the kernel there is no setting to change.
        "os.hardening.yama" if ev(f, "ptrace_scope") == Some("absent") => r(Manual).variant("absent"),
        "os.hardening.yama" => settings_of(r(Guided), id)
            .sh("echo 'kernel.yama.ptrace_scope = 1' | sudo tee /etc/sysctl.d/10-ptrace.conf && sudo sysctl --system", true),
        // The sentence names the setting and its value (`{key}`, `{target}`).
        "os.hardening.sysctl" => f.summary_key.iter().flat_map(|m| &m.args).fold(r(Manual), |x, (k, v)| x.arg(k, v)),

        // ------------------------------------------------------- persistence
        "os.persistence.scheduled_tasks" => r(Manual).sh("crontab -l; sudo ls -l /etc/crontab /etc/cron.* /var/spool/cron/crontabs", true),
        "os.persistence.startup_folders" => r(Manual).sh("grep -H ^Exec ~/.config/autostart/*.desktop", false),
        "os.persistence.authorized_keys" => {
            r(Manual).sh("chmod 600 ~/.ssh/authorized_keys && ssh-keygen -lf ~/.ssh/authorized_keys", false)
        }
        "os.persistence.ld_preload" => r(Manual).sh("cat /etc/ld.so.preload && dpkg -S $(cat /etc/ld.so.preload)", true),
        "os.persistence.shell_profiles" => r(Manual).sh("dpkg -S /etc/profile.d/*", false),
        "os.persistence.udev_rules" => r(Manual).sh("ls -l /etc/udev/rules.d/ && dpkg -S /etc/udev/rules.d/*", false),
        "os.persistence.pam_modules" => r(Manual).sh("grep -rn 'pam_' /etc/pam.d/ && sudo debsums -s libpam-modules", true),

        // ------------------------------------------------ storage and backup
        // Only the operating system's own cleanup, run or switched on by a person; Al-Khandaq deletes nothing.
        "os.storage.free_space" => r(Manual).sh("df -h / && sudo du -xh --max-depth=1 / 2>/dev/null | sort -h | tail -n 15", true),
        "os.storage.caches" => {
            let x = r(Manual).sh("sudo du -sh /tmp /var/tmp /var/cache /var/log/journal 2>/dev/null", true);
            let x = if ev(f, "apt_cache").is_some() { x.sh("sudo apt-get clean", true) } else { x };
            let x = if ev(f, "dnf_cache").is_some() { x.sh("sudo dnf clean packages", true) } else { x };
            if ev(f, "journal").is_some() { x.sh("sudo journalctl --vacuum-size=500M", true) } else { x }
        }
        "os.storage.auto_cleanup" => {
            let x = R::from_summary(Manual, f)?;
            match f.summary_key.as_ref().map(|m| m.key.as_str()) {
                Some("sum.os.storage.auto_cleanup.journal_large") => {
                    x.sh("grep -rh SystemMaxUse /etc/systemd/journald.conf /etc/systemd/journald.conf.d/ 2>/dev/null", false)
                }
                _ => x.sh("sudo systemctl enable --now systemd-tmpfiles-clean.timer", true),
            }
        }
        "os.backup.recent" => r(Manual).sh("systemctl list-timers --all", false),

        // ----------------------------------------------------------- network
        "net.firewall.profiles" => firewall(f, r(Manual)),
        "net.ports.listening" => {
            let smb = matches!(ev(f, "port"), Some("tcp/445" | "tcp/139"));
            let x = if smb { r(Manual).variant("smb") } else { r(Manual) }.open("firewall_advanced");
            match ev(f, "port").and_then(|p| p.split('/').nth(1)).filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) {
                Some(port) => x.sh(format!("sudo ss -tulnp 'sport = :{port}'"), true),
                None => x.sh("sudo ss -tulnp", true),
            }
        }
        "net.wifi.encryption" => r(Manual).open("wifi").sh("nmcli -f IN-USE,SSID,SECURITY device wifi list", false),
        "net.wifi.open_profiles" => match ev(f, "profile") {
            // Already manual: forgetting is the only step that changes anything.
            Some(p) if ev(f, "auto_connect") == Some("false") => {
                r(Manual).variant("forget").arg("profile", p).open("wifi").sh(format!("nmcli connection delete id {}", sh_quote(p)), false)
            }
            Some(p) => r(Manual)
                .arg("profile", p)
                .open("wifi")
                .sh(format!("nmcli connection modify id {} connection.autoconnect no", sh_quote(p)), false),
            None => r(Manual).open("wifi").sh("nmcli connection show", false),
        },
        "net.router.upnp" => r(Manual).sh("ip route show default", false),
        "net.dns.servers" => r(Manual).sh("resolvectl status", false),
        "net.proxy.settings" => {
            r(Manual).open("proxy").sh("gsettings list-recursively org.gnome.system.proxy; grep -i proxy /etc/environment", false)
        }
        "net.hosts.redirects" => r(Manual).sh("sudoedit /etc/hosts", true),
        "net.certs.roots" => match ev(f, "file") {
            Some(p) => r(Manual).sh(format!("openssl x509 -noout -subject -issuer -dates -in {}", sh_quote(p)), false),
            None => r(Manual).sh("ls -lR /usr/local/share/ca-certificates", false),
        },

        // ---------------------------------------------------------- software
        "sw.inventory" => r(Manual).sh("apt list --installed; snap list; flatpak list", false),
        "sw.eol" => match packages(f, "packages") {
            Some(p) => r(Manual).sh(format!("apt-cache policy {p}"), false),
            None => r(Manual).sh("apt list --installed", false),
        },
        "sw.vuln.osv" => match (ev(f, "fixed_version"), packages(f, "binaries")) {
            (Some(_), Some(p)) => r(Manual).open("updates").sh(format!("sudo apt update && sudo apt install --only-upgrade {p}"), true),
            (Some(_), None) => r(Manual).open("updates").sh("sudo apt update && sudo apt upgrade", true),
            (None, Some(p)) => r(Manual).variant("unfixed").sh(format!("apt-cache policy {p}"), false),
            (None, None) => r(Manual).variant("unfixed").sh("sudo apt update && apt list --upgradable", true),
        },
        "sw.browser.extensions" => match extensions_page(ev(f, "browser"), OsFamily::Linux) {
            Some(c) => r(Manual).sh(c, false),
            None => r(Manual),
        },
        "sw.remote.installed" => return remote_tool(f, None),
        // A log left behind by an uninstalled app: nothing to close, only a file to review and delete.
        "sw.remote.sessions" if ev(f, "app_installed") == Some("false") => r(Manual).variant("leftover"),
        "sw.remote.sessions" => r(Manual).sh("who; sudo ss -tnp", true),

        // ------------------------------------------------- the app's own AV
        "av.scan.detections" | "av.quarantine.items" | "av.rules.status" | "av.content.age" | "av.persistence.targets" => {
            r(Manual).open("app:protection")
        }
        "av.behaviour" => r(Guided).open("app:protection"),

        _ => return None,
    }
    .done()
}

#[cfg(test)]
mod tests {
    use super::super::{FIX_SETTING, for_finding_on};
    use super::*;
    use crate::{Domain, Severity, Status};

    fn finding(id: &str, ev: &[(&str, &str)]) -> Finding {
        let mut f = Finding::new(id, Domain::Os, Severity::High, Status::Fail, "x");
        for (k, v) in ev {
            f = f.evidence(*k, *v);
        }
        f
    }

    fn on(id: &str, ev: &[(&str, &str)]) -> Remediation {
        for_finding_on(&finding(id, ev), OsFamily::Linux).unwrap_or_else(|| panic!("{id}"))
    }

    fn command(id: &str, ev: &[(&str, &str)]) -> String {
        on(id, ev)
            .steps
            .into_iter()
            .find_map(|s| match s {
                Step::Command { text, .. } => Some(text),
                _ => None,
            })
            .unwrap_or_else(|| panic!("{id} has no command"))
    }

    /// The bug this table exists for: PowerShell and Windows fixes shown on Linux.
    #[test]
    fn linux_gets_no_windows_steps() {
        let mut seen = 0;
        for m in crate::frameworks::MAPPINGS {
            let Some(r) = for_finding_on(&finding(m.check_id, &[]), OsFamily::Linux) else { continue };
            seen += 1;
            for s in &r.steps {
                match s {
                    Step::Command { shell, text, .. } => {
                        assert_eq!(shell, "sh", "{}: {text}", m.check_id);
                    }
                    Step::Fix(x) if x.action_id == FIX_SETTING => {
                        assert_eq!(profiles::setting(&x.args["setting"]).unwrap().family, OsFamily::Linux, "{}", m.check_id)
                    }
                    Step::Fix(x) => assert_eq!(x.action_id, OS_UPDATE_INSTALL, "{}", m.check_id),
                    _ => {}
                }
            }
        }
        assert!(seen > 60, "only {seen} checks have a Linux remedy");
    }

    #[test]
    fn the_firewall_command_follows_its_state() {
        let fw = |ev: &[(&str, &str)]| command("net.firewall.profiles", ev);
        assert_eq!(fw(&[("active", "false"), ("backend", "none")]), "sudo ufw enable");
        assert_eq!(fw(&[("active", "false"), ("note", "server")]), "sudo ufw allow OpenSSH && sudo ufw enable");
        assert!(fw(&[("active", "true"), ("backend", "ufw"), ("default_incoming", "allow")]).ends_with("ufw default deny incoming"));
        let v6 = on("net.firewall.profiles", &[("active", "true"), ("backend", "nftables"), ("default_incoming", "deny")]);
        assert!(matches!(&v6.steps[0], Step::Text { key, .. } if key == "rem.net.firewall.profiles.ipv6"));
    }

    #[test]
    fn finding_values_cannot_break_out_of_a_command() {
        assert_eq!(
            command("net.wifi.open_profiles", &[("profile", "It's; reboot"), ("auto_connect", "true")]),
            r"nmcli connection modify id 'It'\''s; reboot' connection.autoconnect no"
        );
        assert_eq!(
            command("net.wifi.open_profiles", &[("profile", "Cafe"), ("auto_connect", "false")]),
            "nmcli connection delete id 'Cafe'"
        );
        assert_eq!(command("net.ports.listening", &[("port", "tcp/8080")]), "sudo ss -tulnp 'sport = :8080'");
        assert_eq!(command("net.ports.listening", &[("port", "tcp/1;x")]), "sudo ss -tulnp");
        let osv = |b: &str| command("sw.vuln.osv", &[("fixed_version", "1"), ("binaries", b)]);
        assert!(osv("libssl3 openssl").ends_with("--only-upgrade libssl3 openssl"));
        for bad in ["a; reboot", "--allow-downgrades", "$(id)"] {
            assert!(osv(bad).ends_with("apt upgrade"), "{bad}");
        }
    }

    #[test]
    fn yama_is_only_offered_where_the_kernel_has_it() {
        let absent = on("os.hardening.yama", &[("ptrace_scope", "absent")]);
        assert_eq!(absent.steps.len(), 1, "no button and no command that cannot work");
        assert!(matches!(&absent.steps[0], Step::Text { key, .. } if key == "rem.os.hardening.yama.absent"));
        let off = on("os.hardening.yama", &[("ptrace_scope", "0")]);
        assert_eq!(off.first_fix().unwrap().args["setting"], "linux.ptrace");
    }

    #[test]
    fn a_vulnerability_without_an_update_does_not_say_update() {
        let r = on("sw.vuln.osv", &[("binaries", "libssl3")]);
        assert!(matches!(&r.steps[0], Step::Text { key, .. } if key == "rem.sw.vuln.osv.unfixed"));
    }
}
