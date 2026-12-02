//! Screen lock after sleep or screen saver (`sysadminctl -screenLock status`)
//! and XProtect, Apple's built-in malware definitions.
//!
//! The screen lock is a per-user setting and `sysadminctl` answers for the
//! user running it. The agent runs as root, so it asks as the user at the
//! console (`launchctl asuser` + `sudo -u`); with nobody logged in there is no
//! one to ask, and the check says so instead of reading root's setting.

use khandaq_core::{Check, CheckMeta, Finding, Severity};
use khandaq_time::{CivilDateTime, UtcTimestamp};

use super::{Spec, probe};

/// Longest lock delay that still passes; macOS offers 5 minutes as a choice.
const MAX_LOCK_DELAY_SECS: u64 = 5 * 60;
/// Apple pushes XProtect definitions every few weeks.
const XPROTECT_STALE_DAYS: i64 = 45;

/// Always protected by macOS privacy controls (TCC): readable only with Full
/// Disk Access, and refused at once rather than with a prompt, unlike Desktop
/// or Downloads, where a read can block until someone answers.
pub const TCC_PROBE: &str = "/Library/Application Support/com.apple.TCC/TCC.db";

/// XProtect bundles: updates land in the protected copy on macOS 15 and later.
pub const XPROTECT_BUNDLES: &[&str] = &[
    "/private/var/protected/xprotect/XProtect.bundle/Contents/Info.plist",
    "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist",
];

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.hardening.screen_lock",
            title: "Screen lock",
            severity: Severity::Medium,
            description: "The Mac should ask for the password soon after sleep or the screen saver starts.",
            requires_admin: false,
            interval_mins: 60,
        }
        .build(probe!(live::screen_lock)),
        Spec {
            id: "os.hardening.xprotect",
            title: "XProtect malware definitions",
            severity: Severity::Medium,
            description: "XProtect is the malware scanner built into macOS; its definitions should be present and recent.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::xprotect)),
        Spec {
            id: "os.privacy.full_disk_access",
            title: "Full Disk Access for the agent",
            severity: Severity::Medium,
            description: "Without Full Disk Access macOS hides Desktop, Downloads and Documents from the agent, so malware scans cannot read them.",
            requires_admin: true,
            interval_mins: 60,
        }
        .build(probe!(live::full_disk_access)),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScreenLock {
    Off,
    /// Password required this many seconds after sleep or screen saver (0 = immediately).
    After(u64),
}

/// Parses `sysadminctl -screenLock status`, which logs (to stderr) e.g.
/// "2026-11-03 18:57:53.996 sysadminctl[44501:20357356] screenLock delay is 300 seconds".
pub fn parse_screen_lock(text: &str) -> Option<ScreenLock> {
    let (_, rest) = text.split_once("screenLock ")?;
    let rest = rest.lines().next()?.trim();
    if rest.starts_with("is off") {
        return Some(ScreenLock::Off);
    }
    let delay = rest.strip_prefix("delay is ")?;
    if delay.starts_with("immediate") {
        return Some(ScreenLock::After(0));
    }
    delay.split_whitespace().next()?.parse().ok().map(ScreenLock::After)
}

/// The user logged in at the screen, from `stat -f '%Su %u' /dev/console`
/// ("mswr 501"). `None` at the login window or during setup.
pub fn parse_console_user(text: &str) -> Option<(String, u32)> {
    let mut fields = text.split_whitespace();
    let (name, uid) = (fields.next()?, fields.next()?.parse().ok()?);
    (uid != 0 && name != "root" && name != "loginwindow" && !name.starts_with('_')).then(|| (name.to_string(), uid))
}

pub fn evaluate_screen_lock(meta: &CheckMeta, state: Option<ScreenLock>, raw: &str) -> Finding {
    let fix = "Open System Settings > Lock Screen and set \"Require password after screen saver begins or display is turned off\" to 5 minutes or less.";
    match state {
        Some(ScreenLock::After(0)) => {
            meta.pass("The password is required immediately after sleep or screen saver").key("sum.os.hardening.screen_lock.immediate", &[])
        }
        Some(ScreenLock::After(secs)) if secs <= MAX_LOCK_DELAY_SECS => meta
            .pass(format!("The password is required {secs} seconds after sleep or screen saver"))
            .key("sum.os.hardening.screen_lock.delay", &[("n", &secs.to_string())]),
        Some(ScreenLock::After(secs)) => meta
            .warn(format!("The password is only required {} minutes after sleep or screen saver", secs / 60))
            .key("sum.os.hardening.screen_lock.slow", &[("n", &(secs / 60).to_string())])
            .evidence("delay_seconds", secs)
            .remediation(fix),
        Some(ScreenLock::Off) => {
            meta.fail("No password is required after sleep or screen saver").key("sum.os.hardening.screen_lock.off", &[]).remediation(fix)
        }
        None => meta
            .error("Could not read the screen lock setting")
            .key("sum.os.hardening.screen_lock.unknown", &[])
            .evidence("sysadminctl", raw.trim()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XProtect {
    pub version: String,
    pub installed: Option<UtcTimestamp>,
}

/// Parses `xprotect version`: "Version: 5368 Installed: 2026-10-22 05:08:02 +0000".
pub fn parse_xprotect_version(text: &str) -> Option<XProtect> {
    let (_, rest) = text.split_once("Version:")?;
    let (version, installed) = match rest.split_once("Installed:") {
        Some((v, i)) => (v.trim(), Some(i.trim())),
        None => (rest.trim(), None),
    };
    if version.is_empty() {
        return None;
    }
    let installed = installed.and_then(|i| {
        UtcTimestamp::parse_from_str(i, "%Y-%m-%d %H:%M:%S %z")
            .or_else(|_| CivilDateTime::strptime("%Y-%m-%d %H:%M:%S", i).and_then(UtcTimestamp::from_civil))
            .ok()
    });
    Some(XProtect { version: version.to_string(), installed })
}

pub fn evaluate_xprotect(meta: &CheckMeta, found: Option<&XProtect>, now: UtcTimestamp) -> Finding {
    let Some(x) = found else {
        return meta
            .error("Could not find XProtect's definitions")
            .key("sum.os.hardening.xprotect.missing", &[])
            .evidence("searched", XPROTECT_BUNDLES.join("; "));
    };
    let age = x.installed.map(|t| (now - t).num_days());
    let finding = match age {
        Some(days) if days > XPROTECT_STALE_DAYS => meta.warn(format!("XProtect definitions are {days} days old")).key("sum.os.hardening.xprotect.stale", &[("n", &days.to_string())]).remediation(
            "Turn on System Settings > General > Software Update > Automatic updates > \"Install Security Responses and system files\".",
        ),
        Some(_) => meta.pass(format!("XProtect definitions are up to date (version {})", x.version)).key("sum.os.hardening.xprotect.ok", &[("version", &x.version)]),
        None => meta.warn("Could not tell when XProtect's definitions were last updated").key("sum.os.hardening.xprotect.no_date", &[]),
    };
    let finding = finding.evidence("version", &x.version);
    match (x.installed, age) {
        (Some(t), Some(days)) => finding.evidence("installed", format!("{} ({days} days ago)", t.strftime("%Y-%m-%d"))),
        _ => finding,
    }
}

/// What opening [`TCC_PROBE`] said. `None` when not running as root, where
/// the answer would be about the user's terminal, not the agent.
pub fn evaluate_full_disk_access(meta: &CheckMeta, opened: Option<Result<(), std::io::ErrorKind>>) -> Finding {
    match opened {
        None => meta.not_applicable("Only meaningful for the agent running as a service").key("sum.os.privacy.full_disk_access.not_service", &[]),
        Some(Ok(())) => meta.pass("The agent has Full Disk Access").key("sum.os.privacy.full_disk_access.on", &[]),
        Some(Err(std::io::ErrorKind::PermissionDenied)) => meta
            .warn("The agent has no Full Disk Access: malware scans cannot read Desktop, Downloads or Documents")
            .key("sum.os.privacy.full_disk_access.off", &[])
            .remediation("Open System Settings > Privacy & Security > Full Disk Access, add /usr/local/libexec/al-khandaq/khandaq-agent (press Cmd-Shift-G to type the path), then run `sudo khandaq-agent service stop` and `sudo khandaq-agent service start`."),
        Some(Err(kind)) => meta.error("Could not tell whether the agent has Full Disk Access").key("sum.os.privacy.full_disk_access.unknown", &[]).evidence("error", kind),
    }
}

#[cfg(target_os = "macos")]
mod live {
    use std::time::Duration;

    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use khandaq_time::UtcTimestamp;

    use super::{
        TCC_PROBE, XPROTECT_BUNDLES, XProtect, evaluate_full_disk_access, evaluate_screen_lock, evaluate_xprotect, parse_console_user,
        parse_screen_lock, parse_xprotect_version,
    };
    use crate::macos::{plist_value, sys};

    pub fn full_disk_access(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let opened = ctx.is_elevated.then(|| std::fs::File::open(TCC_PROBE).map(drop).map_err(|e| e.kind()));
        Ok(vec![evaluate_full_disk_access(meta, opened)])
    }

    pub fn screen_lock(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        const SYSADMINCTL: &[&str] = &["/usr/sbin/sysadminctl", "-screenLock", "status"];
        let (program, args, user): (&str, Vec<String>, Option<String>) = if ctx.is_elevated {
            // Root's own setting means nothing: ask as the person at the screen.
            let console = sys::run("stat", &["-f", "%Su %u", "/dev/console"], Duration::from_secs(5))
                .ok()
                .and_then(|o| parse_console_user(&o.stdout));
            let Some((name, uid)) = console else {
                return Ok(vec![
                    meta.not_applicable("Nobody is logged in at the screen, so there is no screen lock to check")
                        .key("sum.os.hardening.screen_lock.no_console", &[]),
                ]);
            };
            let mut args = vec!["asuser".to_string(), uid.to_string(), "/usr/bin/sudo".into(), "-u".into(), name.clone(), "--".into()];
            args.extend(SYSADMINCTL.iter().map(|a| a.to_string()));
            ("launchctl", args, Some(name))
        } else {
            (SYSADMINCTL[0], SYSADMINCTL[1..].iter().map(|a| a.to_string()).collect(), None)
        };
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let finding = match sys::run(program, &args, Duration::from_secs(10)) {
            // sysadminctl logs its answer to stderr.
            Ok(out) => {
                let text = format!("{}\n{}", out.stderr, out.stdout);
                evaluate_screen_lock(meta, parse_screen_lock(&text), &text)
            }
            Err(e) => meta
                .error(format!("Could not run `sysadminctl`: {e}"))
                .key("sum.os.hardening.screen_lock.run_error", &[("error", &e.to_string())]),
        };
        Ok(vec![match user {
            Some(name) => finding.evidence("user", name),
            None => finding,
        }])
    }

    /// `xprotect version` (macOS 15+), else the newest bundle's version and file date.
    fn read_xprotect() -> Option<XProtect> {
        if let Some(x) = sys::run("xprotect", &["version"], Duration::from_secs(10))
            .ok()
            .filter(|o| o.ok())
            .and_then(|o| parse_xprotect_version(&o.stdout))
        {
            return Some(x);
        }
        XPROTECT_BUNDLES
            .iter()
            .filter_map(|path| {
                let version = plist_value(path, "CFBundleShortVersionString", "raw").ok().flatten()?;
                let installed = std::fs::metadata(path).and_then(|m| m.modified()).ok().map(UtcTimestamp::from);
                Some(XProtect { version, installed })
            })
            .max_by_key(|x| x.installed)
    }

    pub fn xprotect(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(vec![evaluate_xprotect(meta, read_xprotect().as_ref(), UtcTimestamp::now())])
    }
}

#[cfg(test)]
mod tests {

    use khandaq_core::Status;

    use super::*;
    use crate::macos::tests::meta;

    #[test]
    fn screen_lock_states() {
        let line = "2026-11-03 18:57:53.996 sysadminctl[44501:20357356] screenLock delay is 300 seconds\n";
        assert_eq!(parse_screen_lock(line), Some(ScreenLock::After(300)));
        assert_eq!(parse_screen_lock("... screenLock delay is immediate\n"), Some(ScreenLock::After(0)));
        assert_eq!(parse_screen_lock("... screenLock is off\n"), Some(ScreenLock::Off));
        assert_eq!(parse_screen_lock("something else"), None);

        let m = meta(Severity::Medium);
        assert_eq!(evaluate_screen_lock(&m, Some(ScreenLock::After(300)), "").status, Status::Pass);
        assert_eq!(evaluate_screen_lock(&m, Some(ScreenLock::After(3600)), "").status, Status::Warn);
        assert_eq!(evaluate_screen_lock(&m, Some(ScreenLock::Off), "").status, Status::Fail);
        assert_eq!(evaluate_screen_lock(&m, None, "").status, Status::Error);
    }

    #[test]
    fn full_disk_access_states() {
        use std::io::ErrorKind;
        let m = meta(Severity::Medium);
        assert_eq!(evaluate_full_disk_access(&m, None).status, Status::NotApplicable);
        assert_eq!(evaluate_full_disk_access(&m, Some(Ok(()))).status, Status::Pass);
        assert_eq!(evaluate_full_disk_access(&m, Some(Err(ErrorKind::PermissionDenied))).status, Status::Warn);
        assert_eq!(evaluate_full_disk_access(&m, Some(Err(ErrorKind::NotFound))).status, Status::Error);
    }

    #[test]
    fn console_user() {
        assert_eq!(parse_console_user("mswr 501\n"), Some(("mswr".into(), 501)));
        assert_eq!(parse_console_user("root 0\n"), None, "login window");
        assert_eq!(parse_console_user("_mbsetupuser 248\n"), None, "setup assistant");
        assert_eq!(parse_console_user(""), None);
    }

    #[test]
    fn xprotect_age() {
        let x = parse_xprotect_version("Version: 5368 Installed: 2026-10-22 05:08:02 +0000\n").unwrap();
        assert_eq!(x.version, "5368");
        assert_eq!(x.installed, Some(UtcTimestamp::from_ymd_and_hms(2026, 10, 22, 5, 8, 2).unwrap()));

        let m = meta(Severity::Medium);
        let now = UtcTimestamp::from_ymd_and_hms(2026, 11, 3, 12, 0, 0).unwrap();
        assert_eq!(evaluate_xprotect(&m, Some(&x), now).status, Status::Pass);
        let later = UtcTimestamp::from_ymd_and_hms(2027, 1, 30, 12, 0, 0).unwrap();
        assert_eq!(evaluate_xprotect(&m, Some(&x), later).status, Status::Warn);
        assert_eq!(evaluate_xprotect(&m, None, now).status, Status::Error);
        assert!(parse_xprotect_version("Version: \n").is_none());
    }
}
