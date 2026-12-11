//! macOS service plumbing through launchd: install/uninstall/start/stop and
//! the service entry point (`khandaq-agent service run`, started by launchd).
//!
//! The job is a system daemon, `/Library/LaunchDaemons/org.alkhandaq.agent.plist`,
//! running as root from boot. `stop` unloads it (`launchctl bootout`); the
//! plist stays, so it loads again at the next boot or `start`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use crate::config;
use crate::ipc;
use crate::paths::Paths;

pub const LABEL: &str = "org.alkhandaq.agent";
const PLIST_PATH: &str = "/Library/LaunchDaemons/org.alkhandaq.agent.plist";

type BoxError = Box<dyn std::error::Error>;

/// Escapes text for an XML plist `<string>`.
fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// The launchd job running `exe service run` as root, at boot, restarted if it exits.
///
/// Hardened as far as launchd allows for a root daemon that must read the
/// whole disk (the systemd unit's ProtectSystem and friends have no launchd
/// equivalent): files it creates are not world-readable (`Umask` 027, as the
/// unit's `UMask=0027`), a fixed `PATH` and working directory so nothing
/// from the installing shell leaks in, a crash loop is slowed
/// (`ThrottleInterval`), and a stop gets 30 s before SIGKILL (`ExitTimeOut`).
/// Its children (the scan workers) stay in its process group, so launchd
/// ends them with it. `AssociatedBundleIdentifiers` lets System Settings >
/// Login Items show it as Al-Khandaq, with the app's icon (macOS 13+).
pub fn plist_file(exe: &Path) -> Result<String, BoxError> {
    let exe = exe.to_str().ok_or("the binary's path is not valid UTF-8")?;
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{LABEL}</string>
	<key>ProgramArguments</key>
	<array>
		<string>{}</string>
		<string>service</string>
		<string>run</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ProcessType</key>
	<string>Background</string>
	<key>Umask</key>
	<integer>23</integer>
	<key>WorkingDirectory</key>
	<string>/</string>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key>
		<string>/usr/bin:/bin:/usr/sbin:/sbin</string>
	</dict>
	<key>ThrottleInterval</key>
	<integer>10</integer>
	<key>ExitTimeOut</key>
	<integer>30</integer>
	<key>AbandonProcessGroup</key>
	<false/>
	<key>AssociatedBundleIdentifiers</key>
	<string>org.alkhandaq.app</string>
</dict>
</plist>
"#,
        xml_escape(exe)
    ))
}

fn require_root() -> Result<(), BoxError> {
    if khandaq_core::platform::is_elevated() { Ok(()) } else { Err("this needs root; run it with sudo".into()) }
}

fn launchctl(args: &[&str]) -> Result<(), BoxError> {
    let status = std::process::Command::new("/bin/launchctl").args(args).status().map_err(|e| format!("cannot run launchctl: {e}"))?;
    if status.success() { Ok(()) } else { Err(format!("`launchctl {}` failed ({status})", args.join(" ")).into()) }
}

/// launchd knows the job (it is loaded, running or not).
fn loaded() -> bool {
    std::process::Command::new("/bin/launchctl")
        .args(["print", &format!("system/{LABEL}")])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// The first of `exe` and its parent directories that is not root-owned or is
/// writable by group or others (as in `systemd.rs`). A root daemon must not run
/// a binary that an ordinary user could replace.
fn writable_by_others(exe: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    exe.ancestors().find_map(|p| match std::fs::metadata(p) {
        Ok(m) if m.uid() == 0 && m.mode() & 0o022 == 0 => None,
        _ => Some(p.to_path_buf()),
    })
}

pub fn install() -> Result<(), BoxError> {
    require_root()?;
    let exe = std::env::current_exe()?;
    if let Some(weak) = writable_by_others(&exe) {
        eprintln!(
            "warning: {} is not root-owned or is writable by other users. A root daemon must run from a \
             location only root can change; copy the binary to /usr/local/bin first.",
            weak.display()
        );
    }
    ensure_groups();

    let tmp = format!("{PLIST_PATH}.tmp");
    std::fs::write(&tmp, plist_file(&exe)?)?;
    std::os::unix::fs::lchown(&tmp, Some(0), Some(0))?;
    std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
    std::fs::rename(&tmp, PLIST_PATH)?;
    println!("wrote {PLIST_PATH}");

    if loaded() {
        stop()?;
    }
    launchctl(&["bootstrap", "system", PLIST_PATH])?;
    println!("installed and started {LABEL}; check it with `sudo launchctl print system/{LABEL}`");
    println!(
        "users who should see the status need to be in group {}: `sudo dseditgroup -o edit -a <user> -t user {}` (then log in again)",
        ipc::GROUP,
        ipc::GROUP
    );
    println!(
        "users who may approve fixes without sudo also need group {}: `sudo dseditgroup -o edit -a <user> -t user {}`",
        crate::acl::ADMIN_GROUP,
        crate::acl::ADMIN_GROUP
    );
    Ok(())
}

/// Creates the groups if missing: `khandaq` may query the agent,
/// `khandaq-admin` may also approve changes (its members need `khandaq` too).
fn ensure_groups() {
    for (group, real_name) in [(ipc::GROUP, "Al-Khandaq users"), (crate::acl::ADMIN_GROUP, "Al-Khandaq administrators")] {
        if ipc::group_id(group).is_some() {
            continue;
        }
        match std::process::Command::new("/usr/sbin/dseditgroup").args(["-o", "create", "-r", real_name, group]).status() {
            Ok(s) if s.success() => println!("created group {group}"),
            Ok(s) => eprintln!("warning: `dseditgroup -o create {group}` failed ({s})"),
            Err(e) => eprintln!("warning: cannot run dseditgroup: {e}"),
        }
    }
}

pub fn uninstall() -> Result<(), BoxError> {
    require_root()?;
    // The plist goes even if bootout fails: left behind, it would start a
    // deleted binary at every boot.
    let stopped = if loaded() { launchctl(&["bootout", &format!("system/{LABEL}")]) } else { Ok(()) };
    match std::fs::remove_file(PLIST_PATH) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    stopped?;
    let paths = Paths::system();
    println!(
        "uninstalled {LABEL}. Kept {}, {}, {} and groups {} and {}; remove them by hand if wanted.",
        paths.root().display(),
        paths.logs().display(),
        config::default_path().display(),
        ipc::GROUP,
        crate::acl::ADMIN_GROUP
    );
    Ok(())
}

pub fn start() -> Result<(), BoxError> {
    if loaded() { launchctl(&["kickstart", &format!("system/{LABEL}")]) } else { launchctl(&["bootstrap", "system", PLIST_PATH]) }
}

/// Unloads the job, so `KeepAlive` does not restart it.
pub fn stop() -> Result<(), BoxError> {
    launchctl(&["bootout", &format!("system/{LABEL}")])?;
    // bootout returns before launchd finishes removing the job. Starting or
    // re-registering it during that interval can leave protection stopped.
    let deadline = Instant::now() + Duration::from_secs(45);
    while loaded() {
        if Instant::now() >= deadline {
            return Err(format!("{LABEL} did not unload within 45 seconds").into());
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Ok(())
}

/// Service entry point. Logs go to `/Library/Logs/Al-Khandaq`; launchd
/// discards stderr.
pub fn run() -> ExitCode {
    crate::run_agent(&Paths::system(), &config::default_path(), false, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plist_runs_the_installed_binary() {
        let plist = plist_file(Path::new("/usr/local/bin/khandaq-agent")).unwrap();
        assert!(plist.contains("<string>org.alkhandaq.agent</string>"));
        assert!(plist.contains("<string>/usr/local/bin/khandaq-agent</string>\n\t\t<string>service</string>\n\t\t<string>run</string>"));
        for key in ["RunAtLoad", "KeepAlive"] {
            assert!(plist.contains(&format!("<key>{key}</key>\n\t<true/>")), "missing {key}");
        }
        assert!(plist.contains("<key>Umask</key>\n\t<integer>23</integer>"), "027, as the systemd unit");
        assert!(plist.contains("<string>/usr/bin:/bin:/usr/sbin:/sbin</string>"));
        assert!(plist.contains("<key>AbandonProcessGroup</key>\n\t<false/>"));
        assert!(
            plist.contains("<key>AssociatedBundleIdentifiers</key>\n\t<string>org.alkhandaq.app</string>"),
            "Login Items name and icon"
        );
    }

    #[test]
    fn odd_paths_are_escaped() {
        let plist = plist_file(Path::new("/Applications/A & B <x>/khandaq-agent")).unwrap();
        assert!(plist.contains("<string>/Applications/A &amp; B &lt;x&gt;/khandaq-agent</string>"));
    }

    /// The plist must be well-formed, or launchd refuses it.
    #[test]
    fn plist_lints() {
        let path = std::env::temp_dir().join(format!("khandaq-launchd-test-{}.plist", std::process::id()));
        std::fs::write(&path, plist_file(Path::new("/usr/local/bin/khandaq-agent")).unwrap()).unwrap();
        let status = std::process::Command::new("/usr/bin/plutil").arg("-lint").arg(&path).status().unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(status.success());
    }

    #[test]
    fn tmp_is_not_a_safe_install_location() {
        let dir = std::env::temp_dir();
        assert!(writable_by_others(&dir.join("khandaq-agent")).is_some());
    }
}
