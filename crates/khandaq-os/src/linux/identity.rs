//! Ubuntu identity: failed-login lockout (pam_faillock), password hashing
//! and ageing in login.defs, the GNOME screen lock, and the docker group.
//! Values follow DISA STIG and the Canonical Ubuntu Security Guide.

use khandaq_core::{Check, CheckMeta, Finding, Severity};

use super::{Spec, join_capped, probe, strip_comment};
use crate::util::with_severity;

/// Most failed attempts before lockout (STIG: 3; 10 is the Windows baseline).
pub const MAX_DENY: u32 = 10;
/// Longest GNOME idle time before the screen blanks and locks.
pub const MAX_IDLE_SECS: u32 = 900;

pub fn checks() -> Vec<Box<dyn Check>> {
    let s = |id, title, severity, description, wsl_skip| Spec {
        id,
        title,
        severity,
        description,
        requires_admin: false,
        interval_mins: 12 * 60,
        wsl_skip,
    };
    vec![
        s(
            "os.identity.faillock",
            "Lockout after failed logins",
            Severity::Medium,
            "pam_faillock locks an account after repeated wrong passwords, which stops password guessing.",
            None,
        )
        .build(probe!(live::faillock)),
        s(
            "os.identity.password_ageing",
            "Password hashing and ageing",
            Severity::Low,
            "/etc/login.defs sets how new passwords are hashed and how long they last.",
            None,
        )
        .build(probe!(live::password_ageing)),
        s(
            "os.identity.screen_lock",
            "Screen locks when idle",
            Severity::Medium,
            "An unlocked, unattended screen gives anyone nearby your account. GNOME should lock after 15 minutes or less.",
            Some("no graphical session"),
        )
        .build(probe!(live::screen_lock)),
        s(
            "os.identity.docker_group",
            "Members of the docker group",
            Severity::Medium,
            "Anyone in the docker (or lxd) group can start a container that mounts the whole disk, so they are root in effect.",
            None,
        )
        .build(probe!(live::docker_group)),
    ]
}

/// `pam_faillock` settings: from `/etc/security/faillock.conf` and any
/// options on the PAM line.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Faillock {
    /// The module is in the auth stack (`/etc/pam.d/common-auth`).
    pub in_stack: bool,
    pub deny: Option<u32>,
    pub unlock_time: Option<u32>,
}

pub fn parse_faillock(common_auth: &str, conf: &str) -> Faillock {
    let mut f = Faillock::default();
    let mut set = |k: &str, v: &str| match k {
        "deny" => f.deny = v.parse().ok(),
        "unlock_time" => f.unlock_time = v.parse().ok(),
        _ => {}
    };
    for line in conf.lines().map(strip_comment).filter(|l| !l.is_empty()) {
        if let Some((k, v)) = line.split_once('=') {
            set(k.trim(), v.trim());
        }
    }
    let mut in_stack = false;
    for line in common_auth.lines().map(strip_comment) {
        let words: Vec<&str> = line.split_whitespace().collect();
        if words.first() == Some(&"auth") && words.iter().any(|w| w.ends_with("pam_faillock.so")) {
            in_stack = true;
            for w in &words {
                if let Some((k, v)) = w.split_once('=') {
                    set(k, v);
                }
            }
        }
    }
    f.in_stack = in_stack;
    f
}

pub fn evaluate_faillock(meta: &CheckMeta, f: &Faillock) -> Finding {
    // faillock's own default is deny=3 when the module is used without one.
    let deny = f.deny.unwrap_or(3);
    let out = if !f.in_stack {
        meta.warn("Accounts never lock after wrong passwords (pam_faillock is not in the login stack)")
            .key("sum.os.identity.faillock.off", &[])
    } else if deny == 0 || deny > MAX_DENY {
        let n = deny.to_string();
        with_severity(
            meta.warn(format!("Accounts lock only after {n} wrong passwords")).key("sum.os.identity.faillock.weak", &[("n", &n)]),
            Severity::Low,
        )
    } else {
        let n = deny.to_string();
        meta.pass(format!("Accounts lock after {n} wrong passwords")).key("sum.os.identity.faillock.on", &[("n", &n)])
    };
    out.evidence("in_stack", f.in_stack)
        .evidence("deny", deny)
        .evidence("unlock_time", f.unlock_time.map_or("default".into(), |v| v.to_string()))
}

/// `/etc/login.defs`: key/value pairs, last one wins.
pub fn parse_login_defs(text: &str) -> std::collections::BTreeMap<String, String> {
    text.lines()
        .map(strip_comment)
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            Some((it.next()?.to_string(), it.next()?.to_string()))
        })
        .collect()
}

pub fn evaluate_password_ageing(meta: &CheckMeta, defs: &std::collections::BTreeMap<String, String>) -> Finding {
    let method = defs.get("ENCRYPT_METHOD").map(|s| s.to_ascii_uppercase()).unwrap_or_else(|| "DES".into());
    let strong = matches!(method.as_str(), "YESCRYPT" | "SHA512" | "GOST_YESCRYPT" | "BCRYPT");
    let umask = defs.get("UMASK").cloned().unwrap_or_else(|| "022".into());
    let open_umask = u32::from_str_radix(umask.trim_start_matches('0'), 8).is_ok_and(|m| m & 0o002 == 0) && umask != "0";
    let f = if !strong {
        meta.fail(format!("New passwords are hashed with {method}, which is quick to crack"))
            .key("sum.os.identity.password_ageing.weak_hash", &[("method", &method)])
            .evidence("variant", "hash")
    } else if open_umask || umask == "0" || umask == "000" {
        with_severity(
            meta.warn(format!("New files are writable by everyone (UMASK {umask})"))
                .key("sum.os.identity.password_ageing.umask", &[("umask", &umask)]),
            Severity::Low,
        )
        .evidence("variant", "umask")
    } else {
        // NIST SP 800-63B advises against forced periodic changes, so ageing is reported, not judged.
        meta.pass(format!("Passwords are hashed with {method}")).key("sum.os.identity.password_ageing.ok", &[("method", &method)])
    };
    let get = |k: &str| defs.get(k).cloned().unwrap_or_else(|| "not set".into());
    f.evidence("encrypt_method", method)
        .evidence("pass_max_days", get("PASS_MAX_DAYS"))
        .evidence("pass_min_days", get("PASS_MIN_DAYS"))
        .evidence("pass_warn_age", get("PASS_WARN_AGE"))
        .evidence("umask", umask)
}

/// GNOME lock settings as far as they can be read: system dconf keyfiles
/// (`/etc/dconf/db/*.d/*`), then the signed-in user's own (`gsettings`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GnomeLock {
    pub lock_enabled: Option<bool>,
    /// `org/gnome/desktop/session idle-delay`, seconds; 0 = never.
    pub idle_delay: Option<u32>,
    /// Where the values came from.
    pub source: String,
}

/// One dconf keyfile: `[org/gnome/desktop/screensaver] lock-enabled=true`,
/// `[org/gnome/desktop/session] idle-delay=uint32 300`.
pub fn parse_dconf(text: &str, into: &mut GnomeLock) {
    let mut section = String::new();
    for line in text.lines().map(str::trim) {
        if let Some(s) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = s.to_string();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = v.trim().trim_start_matches("uint32").trim().trim_matches('\'');
        match (section.as_str(), k.trim()) {
            ("org/gnome/desktop/screensaver", "lock-enabled") => into.lock_enabled = v.parse().ok(),
            ("org/gnome/desktop/session", "idle-delay") => into.idle_delay = v.parse().ok(),
            _ => {}
        }
    }
}

pub fn evaluate_gnome_lock(meta: &CheckMeta, gnome: bool, l: &GnomeLock) -> Finding {
    if !gnome {
        return meta.not_applicable("No GNOME desktop is installed").key("sum.os.identity.screen_lock.no_gnome", &[]);
    }
    // GNOME defaults: lock-enabled=true, idle-delay=300.
    let lock = l.lock_enabled.unwrap_or(true);
    let idle = l.idle_delay.unwrap_or(300);
    let secs = idle.to_string();
    let f = if !lock {
        meta.warn("The screen does not lock when it blanks (GNOME lock-enabled is false)").key("sum.os.identity.screen_lock.gnome_off", &[])
    } else if idle == 0 {
        meta.warn("The screen never blanks or locks by itself (GNOME idle-delay is 0)").key("sum.os.identity.screen_lock.gnome_never", &[])
    } else if idle > MAX_IDLE_SECS {
        with_severity(
            meta.warn(format!("The screen locks only after {idle} seconds idle"))
                .key("sum.os.identity.screen_lock.gnome_too_long", &[("secs", &secs)]),
            Severity::Low,
        )
    } else {
        meta.pass(format!("The screen locks after {idle} seconds idle")).key("sum.os.identity.screen_lock.policy_ok", &[("secs", &secs)])
    };
    f.evidence("lock_enabled", lock)
        .evidence("idle_delay_secs", idle)
        .evidence("source", if l.source.is_empty() { "GNOME defaults" } else { &l.source })
}

pub fn evaluate_docker_group(meta: &CheckMeta, groups: &[super::accounts::Group], primary: &[(String, u32)]) -> Finding {
    let mut members = Vec::new();
    let mut present = false;
    for g in groups.iter().filter(|g| g.name == "docker" || g.name == "lxd") {
        present = true;
        members.extend(g.members.iter().map(|m| format!("{m} ({})", g.name)));
        members.extend(primary.iter().filter(|(_, gid)| *gid == g.gid).map(|(u, _)| format!("{u} ({})", g.name)));
    }
    members.sort();
    members.dedup();
    if !present {
        return meta.not_applicable("No docker or lxd group exists").key("sum.os.identity.docker_group.none", &[]);
    }
    let list = join_capped(&members, 10);
    if members.is_empty() {
        meta.pass("Nobody is in the docker or lxd group").key("sum.os.identity.docker_group.empty", &[])
    } else {
        meta.warn(format!("These accounts are root in effect through the docker or lxd group: {list}"))
            .key("sum.os.identity.docker_group.members", &[("users", &list)])
    }
    .evidence("members", list)
}

#[cfg(target_os = "linux")]
mod live {
    use std::time::Duration;

    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::super::accounts::parse_group;
    use super::super::sys;
    use super::*;

    pub fn faillock(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let auth = sys::read("/etc/pam.d/common-auth").ok_or_else(|| CheckError::Other("/etc/pam.d/common-auth is not readable".into()))?;
        let conf = sys::read("/etc/security/faillock.conf").unwrap_or_default();
        Ok(vec![evaluate_faillock(meta, &parse_faillock(&auth, &conf))])
    }

    pub fn password_ageing(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let defs = sys::read("/etc/login.defs").ok_or_else(|| CheckError::Other("/etc/login.defs is not readable".into()))?;
        Ok(vec![evaluate_password_ageing(meta, &parse_login_defs(&defs))])
    }

    pub fn screen_lock(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let gnome = sys::which("gnome-shell").is_some();
        let mut l = GnomeLock::default();
        let mut sources = Vec::new();
        // A signed-in user's own value, when this runs in their session.
        if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some() {
            let get = |schema: &str, key: &str| {
                sys::run("gsettings", &["get", schema, key], Duration::from_secs(5))
                    .ok()
                    .filter(|o| o.ok())
                    .map(|o| o.stdout.trim().to_string())
            };
            if let Some(v) = get("org.gnome.desktop.screensaver", "lock-enabled") {
                l.lock_enabled = v.parse().ok();
                sources.push("gsettings (current user)".to_string());
            }
            if let Some(v) = get("org.gnome.desktop.session", "idle-delay") {
                l.idle_delay = v.trim_start_matches("uint32").trim().parse().ok();
            }
        }
        // System-wide dconf keyfiles override the user, as do their locks.
        for db in sys::list_dir("/etc/dconf/db").into_iter().filter(|d| d.ends_with(".d")) {
            let dir = format!("/etc/dconf/db/{db}");
            for file in sys::list_dir(&dir).into_iter().filter(|f| f != "locks") {
                if let Some(text) = sys::read(format!("{dir}/{file}")) {
                    let before = l.clone();
                    parse_dconf(&text, &mut l);
                    if l != before {
                        sources.push(format!("{dir}/{file}"));
                    }
                }
            }
        }
        l.source = sources.join("; ");
        Ok(vec![evaluate_gnome_lock(meta, gnome, &l)])
    }

    pub fn docker_group(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let group = sys::read("/etc/group").ok_or_else(|| CheckError::Other("/etc/group is not readable".into()))?;
        let passwd = sys::read("/etc/passwd").unwrap_or_default();
        let primary: Vec<(String, u32)> = passwd
            .lines()
            .filter_map(|l| {
                let f: Vec<&str> = l.split(':').collect();
                Some((f.first()?.to_string(), f.get(3)?.parse().ok()?))
            })
            .collect();
        Ok(vec![evaluate_docker_group(meta, &parse_group(&group), &primary)])
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::super::accounts::parse_group;
    use super::super::tests::meta;
    use super::*;

    #[test]
    fn faillock() {
        let ubuntu = "auth [success=1 default=ignore] pam_unix.so nullok\nauth requisite pam_deny.so\n";
        let m = meta(Severity::Medium);
        assert_eq!(evaluate_faillock(&m, &parse_faillock(ubuntu, "")).status, Status::Warn);
        let stig = "auth required pam_faillock.so preauth\nauth [success=1 default=ignore] pam_unix.so\nauth [default=die] pam_faillock.so authfail\n";
        let f = parse_faillock(stig, "# deny = 3\ndeny = 3\nunlock_time = 0\n");
        assert_eq!((f.in_stack, f.deny, f.unlock_time), (true, Some(3), Some(0)));
        assert_eq!(evaluate_faillock(&m, &f).status, Status::Pass);
        let f = parse_faillock("auth required pam_faillock.so preauth deny=50", "");
        assert_eq!(evaluate_faillock(&m, &f).status, Status::Warn);
    }

    #[test]
    fn login_defs() {
        let m = meta(Severity::Low);
        let ubuntu = "PASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\nUMASK\t\t022\nENCRYPT_METHOD YESCRYPT\n";
        assert_eq!(evaluate_password_ageing(&m, &parse_login_defs(ubuntu)).status, Status::Pass);
        let old = "ENCRYPT_METHOD MD5\n";
        assert_eq!(evaluate_password_ageing(&m, &parse_login_defs(old)).status, Status::Fail);
        let umask = "ENCRYPT_METHOD SHA512\nUMASK 000\n";
        assert_eq!(evaluate_password_ageing(&m, &parse_login_defs(umask)).evidence["variant"], "umask");
    }

    #[test]
    fn gnome() {
        let m = meta(Severity::Medium);
        assert_eq!(evaluate_gnome_lock(&m, false, &GnomeLock::default()).status, Status::NotApplicable);
        assert_eq!(evaluate_gnome_lock(&m, true, &GnomeLock::default()).status, Status::Pass, "GNOME defaults lock after 5 minutes");
        let mut l = GnomeLock::default();
        parse_dconf("[org/gnome/desktop/session]\nidle-delay=uint32 0\n[org/gnome/desktop/screensaver]\nlock-enabled=true\n", &mut l);
        assert_eq!((l.idle_delay, l.lock_enabled), (Some(0), Some(true)));
        assert_eq!(evaluate_gnome_lock(&m, true, &l).status, Status::Warn);
    }

    #[test]
    fn docker() {
        let m = meta(Severity::Medium);
        let groups = parse_group("sudo:x:27:amr\ndocker:x:998:amr,ci\n");
        let f = evaluate_docker_group(&m, &groups, &[]);
        assert_eq!(f.status, Status::Warn);
        assert!(f.summary.contains("amr (docker)") && f.summary.contains("ci (docker)"));
        assert_eq!(evaluate_docker_group(&m, &parse_group("sudo:x:27:amr\n"), &[]).status, Status::NotApplicable);
        assert_eq!(evaluate_docker_group(&m, &parse_group("docker:x:998:\n"), &[]).status, Status::Pass);
    }
}
