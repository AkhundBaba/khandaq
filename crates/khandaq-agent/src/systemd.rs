//! Linux service plumbing through systemd: install/uninstall/start/stop and
//! the service entry point (`khandaq-agent service run`, started by systemd).
//!
//! The unit is `packaging/linux/khandaq-agent.service`, compiled in, with
//! `ExecStart=` pointed at the running binary.

use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::config;
use crate::ipc;
use crate::paths::Paths;

pub const UNIT_NAME: &str = "khandaq-agent.service";
const UNIT_PATH: &str = "/etc/systemd/system/khandaq-agent.service";
const UNIT_TEMPLATE: &str = include_str!("../packaging/linux/khandaq-agent.service");
const TEMPLATE_EXEC_START: &str = "ExecStart=/usr/local/bin/khandaq-agent service run";

type BoxError = Box<dyn std::error::Error>;

/// The unit file with `ExecStart=` running `exe`.
pub fn unit_file(exe: &Path) -> Result<String, BoxError> {
    let exe = exe.to_str().ok_or("the binary's path is not valid UTF-8")?;
    Ok(UNIT_TEMPLATE.replacen(TEMPLATE_EXEC_START, &format!("ExecStart={} service run", quote_exec(exe)), 1))
}

/// Quotes a path for `ExecStart=`: `%` and `$` are specifier and variable
/// characters there, and whitespace splits arguments.
fn quote_exec(path: &str) -> String {
    let escaped = path.replace('%', "%%").replace('$', "$$");
    if escaped.contains(|c: char| c.is_whitespace() || c == '"' || c == '\\' || c == '\'') {
        format!("\"{}\"", escaped.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        escaped
    }
}

fn require_root() -> Result<(), BoxError> {
    if khandaq_core::platform::is_elevated() { Ok(()) } else { Err("this needs root; run it with sudo".into()) }
}

/// A system tool by absolute path (`/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`,
/// root-owned and not writable by others), never through `$PATH`: this runs
/// as root, often under `sudo`, whose environment the caller may control.
pub(crate) fn tool(name: &str) -> Result<PathBuf, String> {
    khandaq_core::safe::unix::system_binary(name)
        .ok_or_else(|| format!("cannot find {name} in /usr/bin, /usr/sbin, /bin or /sbin (root-owned, not writable by others)"))
}

fn systemctl(args: &[&str]) -> Result<(), BoxError> {
    let status = std::process::Command::new(tool("systemctl")?).args(args).status().map_err(|e| format!("cannot run systemctl: {e}"))?;
    if status.success() { Ok(()) } else { Err(format!("`systemctl {}` failed ({status})", args.join(" ")).into()) }
}

/// The first of `exe` and its parent directories that is not root-owned or is
/// writable by group or others. A root service must not run a binary that an
/// ordinary user could replace.
fn writable_by_others(exe: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    exe.ancestors().find_map(|p| match std::fs::metadata(p) {
        Ok(m) if m.uid() == 0 && m.mode() & 0o022 == 0 => None,
        // Sticky world-writable dirs like /tmp still let users swap our file.
        _ => Some(p.to_path_buf()),
    })
}

pub fn install() -> Result<(), BoxError> {
    require_root()?;
    let exe = std::env::current_exe()?;
    if let Some(weak) = writable_by_others(&exe) {
        eprintln!(
            "warning: {} is not root-owned or is writable by other users. A root service must run from a \
             location only root can change; copy the binary to /usr/local/bin first.",
            weak.display()
        );
    }
    ensure_group();

    let unit = unit_file(&exe)?;
    let tmp = format!("{UNIT_PATH}.tmp");
    std::fs::write(&tmp, unit)?;
    std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
    std::fs::rename(&tmp, UNIT_PATH)?;
    println!("wrote {UNIT_PATH}");

    systemctl(&["daemon-reload"])?;
    systemctl(&["enable", "--now", UNIT_NAME])?;
    println!("installed and started {UNIT_NAME}; check it with `systemctl status {UNIT_NAME}`");
    println!(
        "desktop users who should see the status need to be in group {}: `sudo usermod -aG {} <user>` (then log in again)",
        ipc::GROUP,
        ipc::GROUP
    );
    println!(
        "users who may approve fixes without sudo also need group {}: `sudo usermod -aG {},{} <user>`",
        crate::acl::ADMIN_GROUP,
        ipc::GROUP,
        crate::acl::ADMIN_GROUP
    );
    Ok(())
}

/// Creates the system groups if missing: `khandaq` may query the agent,
/// `khandaq-admin` may also approve changes (its members need `khandaq` too).
fn ensure_group() {
    for group in [ipc::GROUP, crate::acl::ADMIN_GROUP] {
        if ipc::group_id(group).is_some() {
            continue;
        }
        let groupadd = match tool("groupadd") {
            Ok(p) => p,
            Err(e) => {
                eprintln!("warning: {e}");
                continue;
            }
        };
        match std::process::Command::new(groupadd).args(["--system", group]).status() {
            Ok(s) if s.success() => println!("created system group {group}"),
            Ok(s) => eprintln!("warning: `groupadd --system {group}` failed ({s})"),
            Err(e) => eprintln!("warning: cannot run groupadd: {e}"),
        }
    }
}

pub fn uninstall() -> Result<(), BoxError> {
    require_root()?;
    if Path::new(UNIT_PATH).exists() {
        systemctl(&["disable", "--now", UNIT_NAME])?;
    }
    match std::fs::remove_file(UNIT_PATH) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    systemctl(&["daemon-reload"])?;
    let paths = Paths::system();
    println!(
        "uninstalled {UNIT_NAME}. Kept {}, {}, {}, {} and group {}; remove them by hand if wanted.",
        paths.root().display(),
        paths.logs().display(),
        paths.cache().display(),
        config::default_path().display(),
        ipc::GROUP
    );
    Ok(())
}

pub fn start() -> Result<(), BoxError> {
    systemctl(&["start", UNIT_NAME])
}

pub fn stop() -> Result<(), BoxError> {
    systemctl(&["stop", UNIT_NAME])
}

/// Service entry point. Logs go to `/var/log/khandaq` and, when systemd
/// captures stderr, to the journal too.
pub fn run() -> ExitCode {
    let journal = std::env::var_os("JOURNAL_STREAM").is_some();
    crate::run_agent(&Paths::system(), &config::default_path(), journal, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_tools_are_run_by_absolute_path() {
        let sh = tool("sh").expect("sh is in /usr/bin or /bin");
        assert!(sh.is_absolute(), "{sh:?}");
        assert!(tool("khandaq-no-such-tool").is_err());
        assert!(tool("../bin/sh").is_err());
        if std::path::Path::new("/usr/bin/systemctl").is_file() || std::path::Path::new("/bin/systemctl").is_file() {
            assert!(tool("systemctl").unwrap().is_absolute());
        }
        // No program started from these files is looked up through $PATH.
        for (file, text) in [("systemd.rs", include_str!("systemd.rs")), ("selfupdate/install.rs", include_str!("selfupdate/install.rs"))] {
            let code = text.split("#[cfg(test)]").next().unwrap();
            assert!(!code.contains("Command::new(\""), "{file} starts a program by bare name");
        }
    }

    #[test]
    fn unit_runs_the_installed_binary() {
        let unit = unit_file(Path::new("/opt/khandaq/bin/khandaq-agent")).unwrap();
        assert!(unit.lines().any(|l| l == "ExecStart=/opt/khandaq/bin/khandaq-agent service run"));
        assert!(!unit.contains("/usr/local/bin/khandaq-agent service run"));
        for directive in [
            "Type=simple",
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "StateDirectory=khandaq khandaq-licence khandaq-update",
            "RuntimeDirectory=khandaq",
        ] {
            assert!(unit.lines().any(|l| l == directive), "missing {directive}");
        }
    }

    /// Writes are limited to the agent's own folders, the hardening
    /// profile's drop-ins and where quarantine must reach; package tools
    /// leave the unit (`host_exec`), and nothing else is writable. The AV
    /// still needs the real /tmp and /home.
    #[test]
    fn unit_writes_only_what_the_agent_needs() {
        let unit = unit_file(Path::new("/usr/bin/khandaq-agent")).unwrap();
        let directives: Vec<&str> = unit.lines().filter(|l| !l.starts_with('#')).collect();
        for banned in ["PrivateTmp=", "ProtectHome=read-only", "ProtectHome=yes", "PrivateDevices="] {
            assert!(!directives.iter().any(|l| l.starts_with(banned)), "{banned} breaks the AV");
        }
        let writable: Vec<&str> = directives
            .iter()
            .filter_map(|l| l.strip_prefix("ReadWritePaths="))
            .flat_map(|v| v.split_whitespace())
            .map(|p| p.trim_start_matches('-'))
            .collect();
        let allowed = ["/etc/sysctl.d", "/home", "/root", "/tmp", "/var/tmp", "/srv", "/opt", "/media", "/mnt", "/run/media"];
        assert_eq!(writable, allowed, "every writable path is documented in the unit's header");
        for gone in ["/usr", "/etc", "/boot", "/var", "/run", "/bin", "/sbin", "/lib"] {
            assert!(!writable.contains(&gone), "{gone} must stay read-only");
        }
        assert!(directives.contains(&"Environment=KHANDAQ_UNIT_SANDBOX=1"), "package tools must leave the unit");
        assert_eq!(khandaq_core::host_exec::UNIT_SANDBOX_ENV, "KHANDAQ_UNIT_SANDBOX");
        assert!(directives.contains(&"RestrictNamespaces=net ipc"), "the scan worker unshares net and ipc");
        // ProtectSystem=strict leaves /var/lib read-only except these: the
        // system copies of the licence and update trust ledgers live there.
        assert!(directives.contains(&"StateDirectory=khandaq khandaq-licence khandaq-update"));
        assert!(include_str!("selfupdate/trust.rs").contains("const DIR: &str = \"/var/lib/khandaq-update\";"));
        for mode in ["StateDirectoryMode=0750", "LogsDirectoryMode=0750", "CacheDirectoryMode=0750"] {
            assert!(directives.contains(&mode), "missing {mode}");
        }
    }

    #[test]
    fn template_has_the_line_we_replace() {
        assert_eq!(UNIT_TEMPLATE.matches(TEMPLATE_EXEC_START).count(), 1);
    }

    #[test]
    fn odd_paths_are_quoted() {
        assert_eq!(quote_exec("/usr/bin/khandaq-agent"), "/usr/bin/khandaq-agent");
        assert_eq!(quote_exec("/opt/my apps/khandaq"), "\"/opt/my apps/khandaq\"");
        assert_eq!(quote_exec("/opt/100%/b"), "/opt/100%%/b");
    }

    #[test]
    fn tmp_is_not_a_safe_install_location() {
        let dir = std::env::temp_dir();
        assert!(writable_by_others(&dir.join("khandaq-agent")).is_some());
    }
}
