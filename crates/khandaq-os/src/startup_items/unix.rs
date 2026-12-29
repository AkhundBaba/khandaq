//! Linux: systemd units and users' XDG autostart entries. macOS: launchd jobs.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(target_os = "macos")]
use super::plist_allowed;
use super::{Backend, Inspected, ItemRef, Kind, OFF_SUFFIX, Undo, autostart_allowed, unit_name_ok};

pub struct System;

/// Output of a read-only command, `None` when it cannot run or fails.
fn read(program: &str, args: &[&str]) -> Option<String> {
    if !Path::new(program).exists() {
        return None;
    }
    let out = Command::new(program).args(args).stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// A command that changes the system (outside the agent's sandbox when it has one).
fn change(program: &str, args: &[&str]) -> Result<(), String> {
    let mut cmd = Command::new(program);
    cmd.args(args).stdin(Stdio::null());
    let out = khandaq_core::host_exec::outside_agent_sandbox(cmd).output().map_err(|e| format!("{program}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let said = String::from_utf8_lossy(&out.stderr);
        Err(format!("{program} {} failed: {}", args.join(" "), said.trim().lines().next().unwrap_or("no message")))
    }
}

/// `Key=Value` lines of `systemctl show` as pairs.
pub(crate) fn parse_show(text: &str) -> Vec<(String, String)> {
    text.lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

fn show<'a>(pairs: &'a [(String, String)], key: &str) -> &'a str {
    pairs.iter().find(|(k, _)| k == key).map_or("", |(_, v)| v.as_str())
}

/// Units that keep the machine working: never offered, whoever ships them.
pub(crate) fn core_unit(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [
        "systemd-",
        "dbus",
        "getty",
        "user@",
        "user-runtime-dir",
        "networkmanager",
        "network-manager",
        "wpa_supplicant",
        "apparmor",
        "auditd",
        "polkit",
        "rsyslog",
        "cron",
        "ssh",
        "sshd",
        "ufw",
        "firewalld",
        "snapd",
        "khandaq",
    ]
    .iter()
    .any(|p| n.starts_with(p))
}

/// The package owning `path` (dpkg, then rpm), if any.
fn package_of(path: &str) -> Option<String> {
    if let Some(out) = read("/usr/bin/dpkg", &["-S", "--", path]) {
        return out.lines().next().and_then(|l| l.split_once(':')).map(|(p, _)| p.trim().to_string());
    }
    read("/usr/bin/rpm", &["-qf", "--qf", "%{NAME}", "--", path])
        .filter(|s| !s.trim().is_empty() && !s.contains("not owned"))
        .map(|s| s.trim().to_string())
}

/// Renames `from` to `from` + [`OFF_SUFFIX`]; the undo names both.
pub(crate) fn rename_off(from: &Path) -> Result<Undo, String> {
    let mut to = from.as_os_str().to_owned();
    to.push(OFF_SUFFIX);
    let to = PathBuf::from(to);
    if to.exists() {
        return Err(format!("{} already exists", to.display()));
    }
    std::fs::rename(from, &to).map_err(|e| format!("could not rename {}: {e}", from.display()))?;
    Ok(Undo::Renamed { from: from.to_path_buf(), to })
}

/// Puts back a rename made by [`rename_off`], refusing anything else.
pub(crate) fn rename_back(from: &Path, to: &Path) -> Result<(), String> {
    if to.as_os_str() != format!("{}{OFF_SUFFIX}", from.display()).as_str() {
        return Err("the recorded file does not look like one this feature renamed".into());
    }
    if from.exists() {
        return Err(format!("{} exists again; not overwriting it", from.display()));
    }
    std::fs::rename(to, from).map_err(|e| format!("could not rename {}: {e}", to.display()))
}

/// `Exec=` of a `.desktop` file.
pub(crate) fn desktop_exec(text: &str) -> Option<String> {
    text.lines().find_map(|l| l.trim().strip_prefix("Exec=")).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

const SYSTEMCTL: &str = "/usr/bin/systemctl";
#[cfg(target_os = "macos")]
const LAUNCHCTL: &str = "/bin/launchctl";

impl Backend for System {
    fn inspect(&self, item: &ItemRef) -> Result<Option<Inspected>, String> {
        match item.kind {
            Kind::SystemdUnit => {
                if !unit_name_ok(&item.id) {
                    return Err("not a systemd unit name".into());
                }
                let Some(text) = read(
                    SYSTEMCTL,
                    &[
                        "show",
                        "-p",
                        "LoadState",
                        "-p",
                        "UnitFileState",
                        "-p",
                        "FragmentPath",
                        "-p",
                        "Description",
                        "-p",
                        "ExecStart",
                        "--",
                        &item.id,
                    ],
                ) else {
                    return Err("systemctl could not be run".into());
                };
                let pairs = parse_show(&text);
                if show(&pairs, "LoadState") == "not-found" || show(&pairs, "LoadState").is_empty() {
                    return Ok(None);
                }
                let state = show(&pairs, "UnitFileState");
                let fragment = show(&pairs, "FragmentPath");
                let package = (!fragment.is_empty()).then(|| package_of(fragment)).flatten();
                let note = match state {
                    "enabled" | "enabled-runtime" | "disabled" => None,
                    other => Some(format!(
                        "it is \"{}\": systemd starts it for another unit, not by its own setting",
                        if other.is_empty() { "static" } else { other }
                    )),
                };
                Ok(Some(Inspected {
                    command: show(&pairs, "Description").to_string() + " " + show(&pairs, "ExecStart"),
                    enabled: matches!(state, "enabled" | "enabled-runtime"),
                    vendor: package.map(|p| format!("the package {p}")),
                    os_owned: core_unit(&item.id),
                    note,
                }))
            }
            Kind::Autostart => {
                if !autostart_allowed(&item.id) {
                    return Err("not a user's own autostart entry".into());
                }
                let Ok(text) = std::fs::read_to_string(&item.id) else { return Ok(None) };
                let command = desktop_exec(&text).unwrap_or_default();
                let program = command.split_whitespace().next().unwrap_or("").trim_matches('"').to_string();
                let package = (!program.is_empty()).then(|| package_of(&program)).flatten();
                Ok(Some(Inspected {
                    command,
                    enabled: true,
                    vendor: package.map(|p| format!("the package {p}")),
                    os_owned: false,
                    note: None,
                }))
            }
            #[cfg(target_os = "macos")]
            Kind::LaunchAgent => mac::inspect(&item.id),
            _ => Err("this kind of item does not exist on this operating system".into()),
        }
    }

    fn disable(&self, item: &ItemRef) -> Result<Undo, String> {
        match item.kind {
            Kind::SystemdUnit => {
                if !unit_name_ok(&item.id) {
                    return Err("not a systemd unit name".into());
                }
                change(SYSTEMCTL, &["disable", "--", &item.id])?;
                Ok(Undo::UnitWasEnabled)
            }
            Kind::Autostart => {
                if !autostart_allowed(&item.id) {
                    return Err("not a user's own autostart entry".into());
                }
                rename_off(Path::new(&item.id))
            }
            #[cfg(target_os = "macos")]
            Kind::LaunchAgent => mac::disable(&item.id),
            _ => Err("this kind of item does not exist on this operating system".into()),
        }
    }

    fn restore(&self, item: &ItemRef, undo: &Undo) -> Result<(), String> {
        match (item.kind, undo) {
            (Kind::SystemdUnit, Undo::UnitWasEnabled) => {
                if !unit_name_ok(&item.id) {
                    return Err("not a systemd unit name".into());
                }
                change(SYSTEMCTL, &["enable", "--", &item.id])
            }
            (Kind::Autostart, Undo::Renamed { from, to }) => {
                if !autostart_allowed(&from.to_string_lossy()) {
                    return Err("not a user's own autostart entry".into());
                }
                rename_back(from, to)
            }
            #[cfg(target_os = "macos")]
            (Kind::LaunchAgent, Undo::JobWasEnabled { domain, label }) => change(LAUNCHCTL, &["enable", &format!("{domain}/{label}")]),
            _ => Err("the recorded undo does not match this item".into()),
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) mod mac {
    use std::os::unix::fs::MetadataExt;

    use super::*;

    /// `Label`, program and `Disabled` of a plist, read with `plutil` (XML or binary).
    pub(crate) fn plist(path: &str) -> Option<serde_json::Value> {
        let json = read("/usr/bin/plutil", &["-convert", "json", "-o", "-", "--", path])?;
        serde_json::from_str(&json).ok()
    }

    fn arguments(job: &serde_json::Value) -> Vec<&str> {
        job["ProgramArguments"].as_array().map(|a| a.iter().filter_map(|v| v.as_str()).collect()).unwrap_or_default()
    }

    /// The program file a job runs, whole: its path can hold spaces
    /// (`/Library/Application Support/...`). Empty for the `{}` stubs updaters leave behind.
    pub(crate) fn program(job: &serde_json::Value) -> &str {
        job["Program"].as_str().or_else(|| arguments(job).first().copied()).unwrap_or("")
    }

    /// The `launchctl` domain a job in `path` belongs to: `system` for daemons, the owner's `gui/<uid>` for agents.
    pub(crate) fn domain(path: &str) -> String {
        if path.starts_with("/Library/LaunchDaemons/") {
            return "system".into();
        }
        let uid = std::fs::metadata(path)
            .ok()
            .map(|m| m.uid())
            .filter(|u| *u != 0)
            .or_else(|| std::fs::metadata("/dev/console").ok().map(|m| m.uid()))
            .unwrap_or(501);
        format!("gui/{uid}")
    }

    /// The first `Authority=` of `codesign -dv` and whether it is Apple's own.
    fn signer(program: &str) -> (Option<String>, bool) {
        let Some(out) = Command::new("/usr/bin/codesign")
            .args(["-dv", "--verbose=2", "--", program])
            .stdin(Stdio::null())
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stderr).into_owned())
        else {
            return (None, false);
        };
        let authorities: Vec<&str> = out.lines().filter_map(|l| l.trim().strip_prefix("Authority=")).collect();
        let apple = authorities.first() == Some(&"Software Signing") && authorities.last() == Some(&"Apple Root CA");
        (authorities.first().map(|s| s.to_string()), apple)
    }

    pub(crate) fn inspect(path: &str) -> Result<Option<Inspected>, String> {
        if !plist_allowed(path) {
            return Err("not a launchd job in a LaunchAgents or LaunchDaemons folder".into());
        }
        if !Path::new(path).is_file() {
            return Ok(None);
        }
        let job = plist(path).ok_or("the property list could not be read")?;
        let args = arguments(&job);
        let program = program(&job);
        let (vendor, apple) = signer(program);
        Ok(Some(Inspected {
            command: if args.is_empty() { program.to_string() } else { args.join(" ") },
            enabled: job["Disabled"].as_bool() != Some(true),
            vendor,
            os_owned: apple || program.starts_with("/System/") || program.starts_with("/usr/libexec/"),
            note: None,
        }))
    }

    pub(crate) fn disable(path: &str) -> Result<Undo, String> {
        if !plist_allowed(path) {
            return Err("not a launchd job in a LaunchAgents or LaunchDaemons folder".into());
        }
        let label = plist(path).and_then(|j| j["Label"].as_str().map(str::to_string)).ok_or("the job has no Label")?;
        if label.contains(['/', ' ']) || label.is_empty() {
            return Err("the job's Label is not usable".into());
        }
        let domain = domain(path);
        change(LAUNCHCTL, &["disable", &format!("{domain}/{label}")])?;
        Ok(Undo::JobWasEnabled { domain, label })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn systemctl_show_is_parsed() {
        let pairs = parse_show(
            "LoadState=loaded\nUnitFileState=enabled\nFragmentPath=/lib/systemd/system/cups.service\nDescription=CUPS Scheduler\nExecStart={ path=/usr/sbin/cupsd ; argv[]=/usr/sbin/cupsd -l }\n",
        );
        assert_eq!(show(&pairs, "UnitFileState"), "enabled");
        assert_eq!(show(&pairs, "Description"), "CUPS Scheduler");
        assert!(show(&pairs, "ExecStart").contains("cupsd"), "values may contain '='");
        assert_eq!(show(&pairs, "Missing"), "");
    }

    #[test]
    fn core_services_are_never_offered() {
        for core in [
            "systemd-resolved.service",
            "dbus.service",
            "NetworkManager.service",
            "ssh.service",
            "cron.service",
            "khandaq-agent.service",
            "apparmor.service",
        ] {
            assert!(core_unit(core), "{core}");
        }
        for vendor in ["cups-browsed.service", "docker.service", "teamviewerd.service", "anydesk.service"] {
            assert!(!core_unit(vendor), "{vendor}");
        }
    }

    #[test]
    fn desktop_exec_is_read() {
        assert_eq!(
            desktop_exec("[Desktop Entry]\nName=Dropbox\nExec=/usr/bin/dropbox start -i\n").as_deref(),
            Some("/usr/bin/dropbox start -i")
        );
        assert_eq!(desktop_exec("[Desktop Entry]\nName=x\n"), None);
    }

    /// Entries are renamed and put back; only a rename this feature made is undone.
    #[test]
    fn autostart_files_are_renamed_and_restored() {
        let dir = std::env::temp_dir().join(format!("kq-auto-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("dropbox.desktop");
        std::fs::write(&f, "[Desktop Entry]\nExec=/usr/bin/dropbox\n").unwrap();
        let Undo::Renamed { from, to } = rename_off(&f).unwrap() else { panic!("a rename") };
        assert!(!f.exists() && to.exists());
        assert!(rename_off(&f).is_err(), "nothing left to rename");
        // Not a rename of this feature: refused.
        assert!(rename_back(&from, &dir.join("other-file")).is_err());
        std::fs::write(&f, "new").unwrap();
        assert!(rename_back(&from, &to).is_err(), "never overwrites a file that is back");
        std::fs::remove_file(&f).unwrap();
        rename_back(&from, &to).unwrap();
        assert!(f.exists() && !to.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
