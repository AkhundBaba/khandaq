//! Identity: how people sign in and what an attacker with the machine in
//! hand, or a foothold on it, can do with their credentials.
//!
//! Every value is read from the registry, the SAM policy (NetUserModalsGet)
//! or files; nothing is changed. Values follow the Microsoft security
//! baselines and DISA STIG where they set one; the thresholds are named
//! constants so the docs can quote them.

use khandaq_core::{Check, CheckMeta, Finding, Severity};

use crate::util::{Spec, probe, with_severity};

/// Longest idle time before the screen locks (Microsoft baseline: 900 s).
pub const MAX_IDLE_SECS: u32 = 900;
/// Shortest local password (Microsoft baseline: 14).
pub const MIN_PASSWORD_LEN: u32 = 14;
/// Most failed sign-ins before lockout (Microsoft baseline: 10).
pub const MAX_LOCKOUT_THRESHOLD: u32 = 10;
/// Shortest lockout (Microsoft baseline: 10 minutes).
pub const MIN_LOCKOUT_MINUTES: u32 = 10;
/// Most cached domain sign-ins (DISA STIG: 10; 4 recommended for laptops).
pub const MAX_CACHED_LOGONS: u32 = 4;

pub fn checks() -> Vec<Box<dyn Check>> {
    let s = |id, title, severity, description, requires_admin| Spec {
        id,
        title,
        severity,
        description,
        requires_admin,
        interval_mins: 12 * 60,
    };
    vec![
        s("os.identity.screen_lock", "Screen locks when idle", Severity::Medium,
            "An unlocked, unattended screen gives anyone nearby your account. The screen should lock after 15 minutes or less.", false)
            .build(probe!(live::screen_lock)),
        s("os.identity.sleep_lock", "Sign-in required after sleep", Severity::Medium,
            "When the computer wakes from sleep it should ask for your password, PIN or face.", false)
            .build(probe!(live::sleep_lock)),
        s("os.identity.autologon", "Automatic sign-in", Severity::High,
            "Automatic sign-in skips the password at start-up; with DefaultPassword the password is stored in readable form.", false)
            .build(probe!(live::autologon)),
        s("os.identity.password_policy", "Local password and lockout policy", Severity::Medium,
            "Short passwords and no account lockout let password guessing succeed.", false)
            .build(probe!(live::password_policy)),
        s("os.identity.hello", "Windows Hello sign-in", Severity::Low,
            "Windows Hello (PIN, face or fingerprint) is bound to this device's TPM and is phishing-resistant.", false)
            .build(probe!(live::hello)),
        s("os.identity.cached_logons", "Cached domain sign-ins", Severity::Low,
            "Each cached domain sign-in is a password verifier on disk that can be cracked offline.", false)
            .build(probe!(live::cached_logons)),
        s("os.identity.always_install_elevated", "Installer always elevated", Severity::Critical,
            "With AlwaysInstallElevated any user can install a package that runs as SYSTEM.", false)
            .build(probe!(live::always_install_elevated)),
        s("os.identity.no_lm_hash", "LAN Manager hashes not stored", Severity::High,
            "LAN Manager password hashes are cracked in seconds; Windows should not store them.", false)
            .build(probe!(live::no_lm_hash)),
        s("os.identity.restrict_anonymous", "Anonymous enumeration restricted", Severity::Medium,
            "Anonymous network users should not list accounts and shares.", false)
            .build(probe!(live::restrict_anonymous)),
        s("os.identity.unattend", "Setup answer files with passwords", Severity::High,
            "Answer files left by Windows setup or imaging can hold administrator passwords in plain text or base64.", false)
            .build(probe!(live::unattend)),
        s("os.identity.hidden_accounts", "Accounts hidden from the sign-in screen", Severity::Medium,
            "An enabled account hidden from the sign-in screen, above all an administrator, is a common backdoor.", false)
            .build(probe!(live::hidden_accounts)),
        s("os.identity.online_account", "Microsoft and work account sign-in", Severity::Low,
            "Shows which people sign in here with a Microsoft or work (Entra ID) account and whether they have a Windows Hello PIN. Whether the account itself asks for a second step is set online and cannot be read from this computer.", true)
            .build(probe!(live::online_account)),
    ]
}

// ------------------------------------------------------------ screen lock

/// What locks the screen for one user: their secure screen saver, if any.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ScreenSaver {
    pub user: String,
    pub active: Option<bool>,
    pub secure: Option<bool>,
    pub timeout_secs: Option<u32>,
}

impl ScreenSaver {
    fn locks_within(&self, max: u32) -> bool {
        self.active == Some(true) && self.secure == Some(true) && self.timeout_secs.is_some_and(|t| t > 0 && t <= max)
    }
}

/// `machine_timeout`: `InactivityTimeoutSecs` (machine inactivity limit);
/// `savers`: each user's screen saver settings, policy over preference;
/// `standby_lock`: on a Modern Standby PC that asks for sign-in on wake,
/// the longer of the plugged-in and battery display-off timeouts. There the
/// display turning off enters standby, which locks the session.
pub fn evaluate_screen_lock(meta: &CheckMeta, machine_timeout: Option<u32>, savers: &[ScreenSaver], standby_lock: Option<u32>) -> Finding {
    let secs = MAX_IDLE_SECS.to_string();
    let savers_lock = !savers.is_empty() && savers.iter().all(|s| s.locks_within(MAX_IDLE_SECS));
    if machine_timeout.filter(|t| *t > 0).is_none()
        && !savers_lock
        && let Some(t) = standby_lock.filter(|t| *t > 0)
    {
        let ts = t.to_string();
        let f = if t <= MAX_IDLE_SECS {
            meta.pass(format!("The screen turns off and locks after {t} seconds idle (standby)"))
                .key("sum.os.identity.screen_lock.policy_ok", &[("secs", &ts)])
        } else {
            meta.warn(format!("The screen locks only after {t} seconds idle; {MAX_IDLE_SECS} or less is recommended"))
                .key("sum.os.identity.screen_lock.too_long", &[("secs", &ts), ("max", &secs)])
        };
        return f
            .evidence("standby_lock_secs", t)
            .evidence("source", "display off enters Modern Standby")
            .evidence("max_secs", MAX_IDLE_SECS);
    }
    if let Some(t) = machine_timeout.filter(|t| *t > 0) {
        let ts = t.to_string();
        let f = if t <= MAX_IDLE_SECS {
            meta.pass(format!("The screen locks after {t} seconds idle (machine policy)"))
                .key("sum.os.identity.screen_lock.policy_ok", &[("secs", &ts)])
        } else {
            meta.warn(format!("The screen locks only after {t} seconds idle; {MAX_IDLE_SECS} or less is recommended"))
                .key("sum.os.identity.screen_lock.too_long", &[("secs", &ts), ("max", &secs)])
        };
        return f.evidence("inactivity_timeout_secs", t).evidence("max_secs", MAX_IDLE_SECS);
    }
    let unlocked: Vec<&ScreenSaver> = savers.iter().filter(|s| !s.locks_within(MAX_IDLE_SECS)).collect();
    let f = if savers.is_empty() {
        meta.warn("No inactivity lock is set for this computer").key("sum.os.identity.screen_lock.none", &[])
    } else if unlocked.is_empty() {
        meta.pass("Every user's screen locks within 15 minutes").key("sum.os.identity.screen_lock.users_ok", &[])
    } else {
        let names = unlocked.iter().map(|s| s.user.as_str()).collect::<Vec<_>>().join(", ");
        meta.warn(format!("The screen does not lock by itself for: {names}")).key("sum.os.identity.screen_lock.users", &[("users", &names)])
    };
    let detail = savers
        .iter()
        .map(|s| format!("{}: active={:?} secure={:?} timeout={:?}", s.user, s.active, s.secure, s.timeout_secs))
        .collect::<Vec<_>>()
        .join("; ");
    f.evidence("inactivity_timeout_secs", "not set")
        .evidence("screen_savers", if detail.is_empty() { "(none)".into() } else { detail })
        .evidence("max_secs", MAX_IDLE_SECS)
}

/// `policy`: the Group Policy "Require a password when a computer wakes"
/// values (AC, DC); `scheme`: the active power plan's own values. Windows
/// asks by default, so a missing value is a pass.
pub fn evaluate_sleep_lock(meta: &CheckMeta, policy: (Option<u32>, Option<u32>), scheme: (Option<u32>, Option<u32>)) -> Finding {
    let ac = policy.0.or(scheme.0);
    let dc = policy.1.or(scheme.1);
    let source = if policy.0.is_some() || policy.1.is_some() { "policy" } else { "power plan" };
    let off: Vec<&str> = [("plugged in", ac), ("on battery", dc)].into_iter().filter(|(_, v)| *v == Some(0)).map(|(n, _)| n).collect();
    let f = if off.is_empty() {
        meta.pass("Windows asks for sign-in when it wakes from sleep").key("sum.os.identity.sleep_lock.ok", &[])
    } else {
        let when = off.join(", ");
        meta.warn(format!("Windows does not ask for sign-in after sleep ({when})"))
            .key("sum.os.identity.sleep_lock.off", &[("when", &when)])
    };
    f.evidence("ac", fmt_opt(ac)).evidence("dc", fmt_opt(dc)).evidence("source", source)
}

fn fmt_opt(v: Option<u32>) -> String {
    v.map_or_else(|| "default (ask)".into(), |v| v.to_string())
}

// -------------------------------------------------------------- autologon

/// Winlogon values; the password itself is never read into evidence.
pub fn evaluate_autologon(
    meta: &CheckMeta,
    auto_admin_logon: Option<&str>,
    default_user: Option<&str>,
    has_default_password: bool,
    lsa_secret: bool,
) -> Finding {
    let on = auto_admin_logon.is_some_and(|v| v.trim() == "1");
    let user = default_user.unwrap_or("").to_string();
    let f = if on && has_default_password {
        meta.fail(format!("Windows signs in automatically as '{user}' and the password is stored in readable form in the registry"))
            .key("sum.os.identity.autologon.plaintext", &[("user", &user)])
            .evidence("variant", "plaintext")
    } else if has_default_password {
        with_severity(
            meta.warn("A readable password (DefaultPassword) is left in the registry from an old automatic sign-in")
                .key("sum.os.identity.autologon.leftover", &[]),
            Severity::Medium,
        )
        .evidence("variant", "leftover")
    } else if on {
        with_severity(
            meta.warn(format!("Windows signs in automatically as '{user}' without asking for a password"))
                .key("sum.os.identity.autologon.on", &[("user", &user)]),
            Severity::Medium,
        )
        .evidence("variant", "on")
    } else {
        meta.pass("Automatic sign-in is off").key("sum.os.identity.autologon.off", &[])
    };
    f.evidence("auto_admin_logon", auto_admin_logon.unwrap_or("not set"))
        .evidence("default_password_present", has_default_password)
        .evidence("lsa_secret_present", lsa_secret)
}

// -------------------------------------------------------- password policy

/// `NetUserModalsGet` levels 0 and 3, as Windows reports them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordPolicy {
    pub min_length: u32,
    /// Seconds; `u32::MAX` means never.
    pub max_age_secs: u32,
    pub history: u32,
    /// 0 means accounts never lock.
    pub lockout_threshold: u32,
    pub lockout_duration_secs: u32,
}

pub fn evaluate_password_policy(meta: &CheckMeta, p: &PasswordPolicy) -> Vec<Finding> {
    let mut out = Vec::new();
    let ev = |f: Finding| {
        f.evidence("min_length", p.min_length)
            .evidence("lockout_threshold", p.lockout_threshold)
            .evidence("lockout_minutes", p.lockout_duration_secs / 60)
            .evidence("history", p.history)
            .evidence("max_age_days", if p.max_age_secs == u32::MAX { "never".into() } else { (p.max_age_secs / 86_400).to_string() })
    };
    if p.lockout_threshold == 0 {
        out.push(ev(meta
            .fail("Local accounts never lock after wrong passwords, so guessing is unlimited")
            .key("sum.os.identity.password_policy.no_lockout", &[])
            .evidence("variant", "lockout")));
    } else if p.lockout_threshold > MAX_LOCKOUT_THRESHOLD || p.lockout_duration_secs < MIN_LOCKOUT_MINUTES * 60 {
        let (n, m) = (p.lockout_threshold.to_string(), (p.lockout_duration_secs / 60).to_string());
        out.push(ev(with_severity(meta.warn(format!("Accounts lock after {n} wrong passwords for {m} minutes; at most {MAX_LOCKOUT_THRESHOLD} tries and {MIN_LOCKOUT_MINUTES} minutes is recommended")).key("sum.os.identity.password_policy.weak_lockout", &[("n", &n), ("minutes", &m)]), Severity::Low)
            .evidence("variant", "lockout")));
    }
    if p.min_length < MIN_PASSWORD_LEN {
        let n = p.min_length.to_string();
        let min = MIN_PASSWORD_LEN.to_string();
        let short = if p.min_length == 0 {
            meta.warn(format!("There is no minimum password length; {MIN_PASSWORD_LEN} or more characters is recommended"))
                .key("sum.os.identity.password_policy.none", &[("min", &min)])
        } else {
            meta.warn(format!(
                "Local passwords may be as short as {n} {}; {MIN_PASSWORD_LEN} or more is recommended",
                khandaq_core::plural(p.min_length, "character", "characters")
            ))
            .key("sum.os.identity.password_policy.short", &[("n", &n), ("min", &min)])
        };
        out.push(ev(with_severity(short, Severity::Low).evidence("variant", "length")));
    }
    if out.is_empty() {
        out.push(ev(meta
            .pass("Local password length and account lockout meet the baseline")
            .key("sum.os.identity.password_policy.ok", &[])));
    }
    out
}

// ------------------------------------------------------------------ Hello

/// `users_with_pin`: users who have set up Windows Hello on this device;
/// `whfb_policy`: Windows Hello for Business required by policy.
pub fn evaluate_hello(meta: &CheckMeta, users_with_pin: &[String], users_checked: usize, whfb_policy: Option<u32>) -> Finding {
    let f = if !users_with_pin.is_empty() {
        let names = users_with_pin.join(", ");
        meta.pass(format!("Windows Hello is set up for: {names}")).key("sum.os.identity.hello.on", &[("users", &names)])
    } else if whfb_policy == Some(0) {
        meta.warn("Windows Hello for Business is turned off by policy").key("sum.os.identity.hello.policy_off", &[])
    } else {
        meta.warn("Nobody signs in with Windows Hello (PIN, face or fingerprint); it is safer than a password alone")
            .key("sum.os.identity.hello.none", &[])
    };
    f.evidence("users_checked", users_checked).evidence("whfb_policy", whfb_policy.map_or("not set".into(), |v| v.to_string()))
}

// ---------------------------------------------------------- cached logons

pub fn evaluate_cached_logons(meta: &CheckMeta, domain_joined: bool, value: Option<&str>) -> Finding {
    if !domain_joined {
        return meta.not_applicable("Not joined to a domain; no domain sign-ins are cached").key("sum.os.identity.cached_logons.na", &[]);
    }
    // Windows' default is 10.
    let n = value.and_then(|v| v.trim().parse::<u32>().ok()).unwrap_or(10);
    let ns = n.to_string();
    let f = if n <= MAX_CACHED_LOGONS {
        meta.pass(format!("{n} domain sign-ins are cached")).key("sum.os.identity.cached_logons.ok", &[("n", &ns)])
    } else {
        let max = MAX_CACHED_LOGONS.to_string();
        meta.warn(format!("{n} domain sign-ins are cached; {MAX_CACHED_LOGONS} or fewer is recommended for laptops"))
            .key("sum.os.identity.cached_logons.many", &[("n", &ns), ("max", &max)])
    };
    f.evidence("cached_logons_count", n).evidence("value", value.unwrap_or("not set (10)"))
}

// ------------------------------------------------- AlwaysInstallElevated

/// Elevation needs the machine value and the user's value both at 1.
pub fn evaluate_always_install_elevated(meta: &CheckMeta, machine: Option<u32>, users_on: &[String]) -> Finding {
    let m = machine == Some(1);
    let names = users_on.join(", ");
    let f = match (m, users_on.is_empty()) {
        (true, false) => meta
            .fail(format!("Any program installer runs as SYSTEM for: {names}"))
            .key("sum.os.identity.always_install_elevated.on", &[("users", &names)]),
        (true, true) => with_severity(
            meta.warn("AlwaysInstallElevated is set for the machine; one user setting away from SYSTEM installs")
                .key("sum.os.identity.always_install_elevated.machine", &[]),
            Severity::Medium,
        ),
        (false, false) => with_severity(
            meta.warn(format!("AlwaysInstallElevated is set for {names} but not the machine"))
                .key("sum.os.identity.always_install_elevated.user", &[("users", &names)]),
            Severity::Low,
        ),
        (false, true) => meta.pass("Installers do not run elevated by default").key("sum.os.identity.always_install_elevated.off", &[]),
    };
    f.evidence("machine", machine.map_or("not set".into(), |v| v.to_string()))
        .evidence("users", if names.is_empty() { "(none)".into() } else { names.clone() })
}

// ------------------------------------------------------ LSA hash settings

pub fn evaluate_no_lm_hash(meta: &CheckMeta, value: Option<u32>) -> Finding {
    // Windows' default (missing) is 1.
    let f = if value == Some(0) {
        meta.fail("Windows stores LAN Manager password hashes").key("sum.os.identity.no_lm_hash.stored", &[])
    } else {
        meta.pass("LAN Manager password hashes are not stored").key("sum.os.identity.no_lm_hash.ok", &[])
    };
    f.evidence("NoLMHash", value.map_or("not set (1)".into(), |v| v.to_string()))
}

/// RestrictAnonymous, RestrictAnonymousSAM, EveryoneIncludesAnonymous.
pub fn evaluate_restrict_anonymous(
    meta: &CheckMeta,
    restrict: Option<u32>,
    restrict_sam: Option<u32>,
    everyone_anon: Option<u32>,
) -> Finding {
    let mut gaps = Vec::new();
    if restrict_sam == Some(0) {
        gaps.push("anonymous users can list accounts (RestrictAnonymousSAM=0)");
    }
    if everyone_anon == Some(1) {
        gaps.push("anonymous users count as Everyone (EveryoneIncludesAnonymous=1)");
    }
    if restrict.unwrap_or(0) == 0 {
        gaps.push("anonymous users can list shares (RestrictAnonymous=0)");
    }
    let sev = if restrict_sam == Some(0) || everyone_anon == Some(1) { Severity::Medium } else { Severity::Low };
    let f = if gaps.is_empty() {
        meta.pass("Anonymous users cannot list accounts or shares").key("sum.os.identity.restrict_anonymous.ok", &[])
    } else {
        let what = gaps.join("; ");
        with_severity(
            meta.warn(format!("Anonymous access is wider than the baseline: {what}"))
                .key("sum.os.identity.restrict_anonymous.open", &[("n", &gaps.len().to_string())]),
            sev,
        )
    };
    let s = |v: Option<u32>| v.map_or("not set".into(), |v| v.to_string());
    f.evidence("RestrictAnonymous", s(restrict))
        .evidence("RestrictAnonymousSAM", s(restrict_sam))
        .evidence("EveryoneIncludesAnonymous", s(everyone_anon))
}

// ----------------------------------------------------------- answer files

/// Answer-file locations Windows setup, sysprep and imaging tools use.
pub const ANSWER_FILES: &[&str] = &[
    r"Panther\Unattend.xml",
    r"Panther\Unattended.xml",
    r"Panther\Unattend\Unattend.xml",
    r"Panther\Unattend\Unattended.xml",
    r"System32\Sysprep\unattend.xml",
    r"System32\Sysprep\sysprep.xml",
    r"System32\Sysprep\Panther\unattend.xml",
    r"System32\sysprep.inf",
    r"Panther\setupinfo",
];

/// Whether an answer file carries a password value. Windows setup replaces
/// used values with `*SENSITIVE*DATA*DELETED*`; those are fine.
pub fn answer_file_has_password(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    // XML: <Password><Value>…</Value>, <AdministratorPassword><Value>…</Value>,
    // or a bare <Password>…</Password>. Each opening tag ending in "password>".
    for (i, _) in lower.match_indices("password>") {
        let Some(lt) = lower[..i].rfind('<') else { continue };
        let tag = &lower[lt + 1..i];
        if tag.starts_with('/') || tag.contains(' ') || tag.contains('>') {
            continue;
        }
        let rest = &lower[i + "password>".len()..];
        let inner = &rest[..rest.find("password>").unwrap_or(rest.len())];
        let value = match inner.find("<value>") {
            Some(v) => inner[v + "<value>".len()..].split('<').next().unwrap_or(""),
            None => inner.split('<').next().unwrap_or(""),
        }
        .trim();
        if !value.is_empty() && !value.contains("*sensitive*data*deleted*") {
            return true;
        }
    }
    // sysprep.inf: AdminPassword=secret
    lower.lines().any(|l| {
        let l = l.trim();
        l.strip_prefix("adminpassword").and_then(|r| r.trim_start().strip_prefix('=')).is_some_and(|v| {
            let v = v.trim().trim_matches('"');
            !v.is_empty() && v != "*"
        })
    })
}

pub fn evaluate_unattend(meta: &CheckMeta, found: &[(String, bool)]) -> Vec<Finding> {
    let with_pw: Vec<Finding> = found
        .iter()
        .filter(|(_, pw)| *pw)
        .map(|(path, _)| {
            meta.fail(format!("A setup answer file holds a password: {path}"))
                .key("sum.os.identity.unattend.password", &[("path", path)])
                .evidence("path", path)
                .evidence("subject", path)
        })
        .collect();
    if !with_pw.is_empty() {
        return with_pw;
    }
    let names = found.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>().join("; ");
    vec![
        meta.pass(if found.is_empty() {
            "No setup answer files with passwords".to_string()
        } else {
            format!("Answer files found, none with a password: {names}")
        })
        .key("sum.os.identity.unattend.ok", &[])
        .evidence("files", if names.is_empty() { "(none)".into() } else { names }),
    ]
}

// -------------------------------------------------------- hidden accounts

/// A local account with its `Winlogon\SpecialAccounts\UserList` entry.
#[derive(Debug, Clone)]
pub struct HiddenAccount {
    pub name: String,
    pub sid: String,
    pub enabled: bool,
    pub admin: bool,
}

/// Accounts Windows itself hides or manages.
fn windows_managed(name: &str, sid: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["wsiaccount", "wdagutilityaccount", "defaultaccount", "guest"].contains(&n.as_str())
        || n.starts_with("defaultuser")
        || ["-500", "-501", "-503", "-504"].iter().any(|r| sid.ends_with(r))
}

pub fn evaluate_hidden_accounts(meta: &CheckMeta, hidden: &[HiddenAccount]) -> Vec<Finding> {
    let flagged: Vec<Finding> = hidden
        .iter()
        .filter(|a| a.enabled && !windows_managed(&a.name, &a.sid))
        .map(|a| {
            let f = if a.admin {
                meta.warn(format!("Administrator account '{}' is enabled and hidden from the sign-in screen", a.name))
                    .key("sum.os.identity.hidden_accounts.admin", &[("name", &a.name)])
            } else {
                with_severity(
                    meta.warn(format!("Account '{}' is enabled and hidden from the sign-in screen", a.name))
                        .key("sum.os.identity.hidden_accounts.user", &[("name", &a.name)]),
                    Severity::Low,
                )
            };
            f.evidence("account", &a.name).evidence("sid", &a.sid).evidence("administrator", a.admin).evidence("subject", &a.sid)
        })
        .collect();
    if flagged.is_empty() {
        vec![
            meta.pass("No enabled accounts are hidden from the sign-in screen")
                .key("sum.os.identity.hidden_accounts.ok", &[])
                .evidence("hidden_entries", hidden.len()),
        ]
    } else {
        flagged
    }
}

// -------------------------------------------------------- online accounts

/// Told to everyone: a computer cannot see an online account's sign-in rules.
pub const SECOND_FACTOR_NOT_VISIBLE: &str = "not visible from this computer; it is set on the account online";

/// A person who signs in here with an online account. Never the address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnlineAccount {
    pub user: String,
    /// Entra ID (work or school) rather than a personal Microsoft account.
    pub entra: bool,
    pub has_pin: bool,
}

pub fn evaluate_online_accounts(meta: &CheckMeta, accounts: &[OnlineAccount], device_joined: bool) -> Finding {
    let names = |pin: bool| accounts.iter().filter(|a| a.has_pin == pin).map(|a| a.user.as_str()).collect::<Vec<_>>().join(", ");
    let without = names(false);
    let f = if accounts.is_empty() && !device_joined {
        return meta.not_applicable("Only local accounts sign in here").key("sum.os.identity.online_account.none", &[]);
    } else if accounts.is_empty() {
        meta.pass("This computer is joined to Entra ID, but nobody has signed in with an online account yet")
            .key("sum.os.identity.online_account.joined", &[])
    } else if without.is_empty() {
        let with = names(true);
        meta.pass(format!(
            "Windows Hello PIN is set up for the online accounts of: {with}. Two-step sign-in cannot be checked from this computer"
        ))
        .key("sum.os.identity.online_account.pin", &[("users", &with)])
    } else {
        with_severity(meta.warn(format!("No Windows Hello PIN for the online accounts of: {without}. Two-step sign-in cannot be checked from this computer"))
            .key("sum.os.identity.online_account.no_pin", &[("users", &without)])
            .remediation("Set up a Windows Hello PIN, and check at account.microsoft.com/security (or with your IT administrator) that two-step sign-in is on."), Severity::Low)
    };
    f.evidence("entra_joined", device_joined)
        .evidence("personal_accounts", accounts.iter().filter(|a| !a.entra).count())
        .evidence("work_accounts", accounts.iter().filter(|a| a.entra).count())
        .evidence("second_factor", SECOND_FACTOR_NOT_VISIBLE)
}

#[cfg(windows)]
pub(crate) use live::managed;

#[cfg(windows)]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use serde::Deserialize;
    use winreg::RegKey;

    use super::*;
    use crate::users;
    use crate::util::win;

    const SYSTEM_POLICY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    const WINLOGON: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    const PROFILE_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    const LSA: &str = r"SYSTEM\CurrentControlSet\Control\Lsa";
    const DESKTOP: &str = r"Control Panel\Desktop";
    const DESKTOP_POLICY: &str = r"Software\Policies\Microsoft\Windows\Control Panel\Desktop";
    const INSTALLER_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\Installer";
    /// "Require a password when a computer wakes" power setting.
    const CONSOLE_LOCK: &str = "0e796bdb-100d-47d6-a2d5-f7d2daa51f51";
    const NO_SUBGROUP: &str = "fea3413e-7e05-4911-9a71-700331f1c294";

    fn sz_flag(hive: &RegKey, path: &str, name: &str) -> Option<String> {
        win::string(hive, path, name)
    }

    fn saver(user: &str, hive: &RegKey) -> ScreenSaver {
        let get = |name: &str| sz_flag(hive, DESKTOP_POLICY, name).or_else(|| sz_flag(hive, DESKTOP, name));
        let flag = |name: &str| get(name).map(|v| v.trim() == "1");
        ScreenSaver {
            user: user.to_string(),
            active: flag("ScreenSaveActive").map(|a| a && get("SCRNSAVE.EXE").is_some_and(|s| !s.trim().is_empty())),
            secure: flag("ScreenSaverIsSecure"),
            timeout_secs: get("ScreenSaveTimeOut").and_then(|v| v.trim().parse().ok()),
        }
    }

    pub fn screen_lock(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let machine = win::dword_checked(&win::hklm(), SYSTEM_POLICY, "InactivityTimeoutSecs")?;
        let (people, coverage) = users::users(ctx.is_elevated);
        let savers: Vec<ScreenSaver> = people.iter().filter_map(|u| Some(saver(&u.name, u.hive.as_ref()?))).collect();
        Ok(vec![coverage.annotate(evaluate_screen_lock(meta, machine, &savers, standby_lock()))])
    }

    /// Display-off timeout, subgroup "Display".
    const VIDEO_SUBGROUP: &str = "7516b95f-f776-4464-8c53-06167f40cc99";
    const VIDEO_IDLE: &str = "3c0bc021-c8a8-4e07-a973-6b14cbcb2b7e";

    /// A power setting's (plugged in, battery) values from Group Policy,
    /// else from the active power plan.
    /// (plugged in, battery).
    type AcDc = (Option<u32>, Option<u32>);

    fn power_setting(subgroup: &str, setting: &str) -> (AcDc, AcDc) {
        let hklm = win::hklm();
        let policy_key = format!(r"SOFTWARE\Policies\Microsoft\Power\PowerSettings\{setting}");
        let policy = (win::dword(&hklm, &policy_key, "ACSettingIndex"), win::dword(&hklm, &policy_key, "DCSettingIndex"));
        let schemes = r"SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes";
        let scheme = win::string(&hklm, schemes, "ActivePowerScheme")
            .map(|active| {
                let key = format!(r"{schemes}\{active}\{subgroup}\{setting}");
                (win::dword(&hklm, &key, "ACSettingIndex"), win::dword(&hklm, &key, "DCSettingIndex"))
            })
            .unwrap_or((None, None));
        (policy, scheme)
    }

    /// On a Modern Standby (S0 low power idle) PC that asks for sign-in on
    /// wake, the longer display-off timeout; `None` otherwise.
    fn standby_lock() -> Option<u32> {
        use windows::Win32::System::Power::{GetPwrCapabilities, SYSTEM_POWER_CAPABILITIES};
        let mut caps = SYSTEM_POWER_CAPABILITIES::default();
        if unsafe { GetPwrCapabilities(&mut caps) } == 0 || caps.AoAc == 0 {
            return None;
        }
        let (lp, ls) = power_setting(NO_SUBGROUP, CONSOLE_LOCK);
        if [lp.0.or(ls.0), lp.1.or(ls.1)].contains(&Some(0)) {
            return None;
        }
        let (vp, vs) = power_setting(VIDEO_SUBGROUP, VIDEO_IDLE);
        let (ac, dc) = (vp.0.or(vs.0)?, vp.1.or(vs.1)?);
        // 0 is "never turn off".
        if ac == 0 || dc == 0 { Some(0) } else { Some(ac.max(dc)) }
    }

    pub fn sleep_lock(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let (policy, scheme) = power_setting(NO_SUBGROUP, CONSOLE_LOCK);
        Ok(vec![evaluate_sleep_lock(meta, policy, scheme)])
    }

    pub fn autologon(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let hklm = win::hklm();
        let auto = win::string_checked(&hklm, WINLOGON, "AutoAdminLogon")?;
        let user = win::string(&hklm, WINLOGON, "DefaultUserName");
        // Presence only; the value is never read into memory we keep.
        let has_pw = win::open(&hklm, WINLOGON).is_some_and(|k| k.get_raw_value("DefaultPassword").is_ok_and(|v| v.bytes.len() > 2));
        // The LSA secret (DefaultPassword) is under SECURITY, readable by SYSTEM only.
        let secret = win::open(&hklm, r"SECURITY\Policy\Secrets\DefaultPassword").is_some();
        Ok(vec![evaluate_autologon(meta, auto.as_deref(), user.as_deref(), has_pw, secret)])
    }

    pub fn password_policy(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        use windows::Win32::NetworkManagement::NetManagement::{
            NetApiBufferFree, NetUserModalsGet, USER_MODALS_INFO_0, USER_MODALS_INFO_3,
        };
        unsafe {
            let mut p0: *mut u8 = std::ptr::null_mut();
            let rc = NetUserModalsGet(None, 0, &mut p0);
            if rc != 0 || p0.is_null() {
                return Err(CheckError::Win32(format!("NetUserModalsGet(0): {rc}")));
            }
            let i0 = *(p0 as *const USER_MODALS_INFO_0);
            let _ = NetApiBufferFree(Some(p0.cast()));
            let mut p3: *mut u8 = std::ptr::null_mut();
            let rc = NetUserModalsGet(None, 3, &mut p3);
            if rc != 0 || p3.is_null() {
                return Err(CheckError::Win32(format!("NetUserModalsGet(3): {rc}")));
            }
            let i3 = *(p3 as *const USER_MODALS_INFO_3);
            let _ = NetApiBufferFree(Some(p3.cast()));
            let p = PasswordPolicy {
                min_length: i0.usrmod0_min_passwd_len,
                max_age_secs: i0.usrmod0_max_passwd_age,
                history: i0.usrmod0_password_hist_len,
                lockout_threshold: i3.usrmod3_lockout_threshold,
                lockout_duration_secs: i3.usrmod3_lockout_duration,
            };
            Ok(evaluate_password_policy(meta, &p))
        }
    }

    /// The PIN credential provider keeps a subkey per user SID, also for accounts
    /// without a PIN (services, the disabled Administrator); `LogonCredsAvailable` = 1 marks a PIN.
    fn pin_sids() -> Vec<String> {
        let pin = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{D6886603-9D2F-4EB2-B667-1971041FA96B}";
        win::open(&win::hklm(), pin)
            .map(|k| {
                k.enum_keys()
                    .filter_map(Result::ok)
                    .filter(|s| users::is_user_sid(s) && win::dword(&k, s, "LogonCredsAvailable") == Some(1))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn online_account(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let pins = pin_sids();
        let has_pin = |sid: &str| pins.iter().any(|p| p.eq_ignore_ascii_case(sid));
        let (people, coverage) = users::users(ctx.is_elevated);
        let mut accounts = Vec::new();
        for u in &people {
            let Some(sid) = u.sid.as_deref() else { continue };
            // S-1-12-1 is an Entra ID account's SID. A Microsoft account has
            // the sign-in cache below; its subkeys are addresses, never read.
            let entra = sid.starts_with("S-1-12-1-");
            let personal = u
                .hive
                .as_ref()
                .and_then(|h| win::open(h, r"Software\Microsoft\IdentityCRL\UserExtendedProperties"))
                .is_some_and(|k| k.enum_keys().next().is_some());
            if entra || personal {
                accounts.push(OnlineAccount { user: u.name.clone(), entra, has_pin: has_pin(sid) });
            }
        }
        Ok(vec![coverage.annotate(evaluate_online_accounts(meta, &accounts, entra_joined()))])
    }

    pub fn hello(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let hklm = win::hklm();
        let sids = pin_sids();
        let (people, _) = users::users(ctx.is_elevated);
        let list = win::open(&hklm, PROFILE_LIST);
        let names: Vec<String> = sids
            .iter()
            .map(|sid| {
                let path =
                    list.as_ref().and_then(|l| l.open_subkey(sid).ok()).and_then(|k| k.get_value::<String, _>("ProfileImagePath").ok());
                users::user_name(path.as_deref(), sid)
            })
            .collect();
        let policy = win::dword(&hklm, r"SOFTWARE\Policies\Microsoft\PassportForWork", "Enabled");
        Ok(vec![evaluate_hello(meta, &names, people.len(), policy)])
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct ComputerSystem {
        part_of_domain: Option<bool>,
    }

    pub(crate) fn domain_joined() -> Result<bool, CheckError> {
        let rows: Vec<ComputerSystem> = win::query(win::CIMV2, "SELECT PartOfDomain FROM Win32_ComputerSystem")?;
        Ok(rows.first().and_then(|r| r.part_of_domain).unwrap_or(false))
    }

    fn entra_joined() -> bool {
        win::open(&win::hklm(), r"SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo")
            .is_some_and(|k| k.enum_keys().next().is_some())
    }

    /// Whether an organisation manages this PC: joined to a domain or Entra ID, or enrolled in
    /// device management. Unknown counts as managed, so advice is not dropped on a failed read.
    pub(crate) fn managed() -> bool {
        let enrolled = win::open(&win::hklm(), r"SOFTWARE\Microsoft\Enrollments").is_some_and(|k| {
            k.enum_keys().filter_map(Result::ok).any(|id| win::string(&k, &id, "ProviderID").is_some_and(|p| p == "MS DM Server"))
        });
        enrolled || entra_joined() || domain_joined().unwrap_or(true)
    }

    pub fn cached_logons(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let joined = domain_joined()?;
        let v = win::string(&win::hklm(), WINLOGON, "CachedLogonsCount");
        Ok(vec![evaluate_cached_logons(meta, joined, v.as_deref())])
    }

    pub fn always_install_elevated(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let machine = win::dword_checked(&win::hklm(), INSTALLER_POLICY, "AlwaysInstallElevated")?;
        let (people, coverage) = users::users(ctx.is_elevated);
        let on: Vec<_> = people
            .iter()
            .filter(|u| u.hive.as_ref().and_then(|h| win::dword(h, INSTALLER_POLICY, "AlwaysInstallElevated")) == Some(1))
            .collect();
        let names: Vec<String> = on.iter().map(|u| u.name.clone()).collect();
        // The fix for a user's half names its hive by SID.
        let sids: Vec<&str> = on.iter().filter_map(|u| u.sid.as_deref()).collect();
        let f = evaluate_always_install_elevated(meta, machine, &names).evidence("user_sids", sids.join(","));
        Ok(vec![coverage.annotate(f)])
    }

    pub fn no_lm_hash(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(vec![evaluate_no_lm_hash(meta, win::dword_checked(&win::hklm(), LSA, "NoLMHash")?)])
    }

    pub fn restrict_anonymous(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let h = win::hklm();
        Ok(vec![evaluate_restrict_anonymous(
            meta,
            win::dword_checked(&h, LSA, "RestrictAnonymous")?,
            win::dword_checked(&h, LSA, "RestrictAnonymousSAM")?,
            win::dword_checked(&h, LSA, "EveryoneIncludesAnonymous")?,
        )])
    }

    pub fn unattend(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let mut paths: Vec<std::path::PathBuf> = ANSWER_FILES.iter().map(|p| std::path::Path::new(&root).join(p)).collect();
        paths.push(std::path::Path::new(&format!(r"{drive}\")).join("unattend.xml"));
        paths.push(std::path::Path::new(&format!(r"{drive}\")).join("autounattend.xml"));
        let mut found = Vec::new();
        // path-ok: unattend files under %SystemRoot% and the system drive root, machine-wide.
        for p in paths.iter().filter(|p| p.is_file()) {
            // Answer files are small; cap the read anyway.
            // path-ok: as above.
            let text = match std::fs::read(p) {
                Ok(b) => String::from_utf8_lossy(&b[..b.len().min(4 << 20)]).into_owned(),
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    return Err(CheckError::Other(format!("{}: access denied (run elevated)", p.display())));
                }
                Err(_) => continue,
            };
            found.push((p.display().to_string(), answer_file_has_password(&text)));
        }
        Ok(evaluate_unattend(meta, &found))
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Account {
        name: String,
        #[serde(rename = "SID")]
        sid: String,
        disabled: Option<bool>,
    }

    pub fn hidden_accounts(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let list = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList";
        let hidden: Vec<String> = win::open(&win::hklm(), list)
            .map(|k| {
                k.enum_values().filter_map(Result::ok).filter(|(_, v)| u32::from_reg_value(v).ok() == Some(0)).map(|(n, _)| n).collect()
            })
            .unwrap_or_default();
        if hidden.is_empty() {
            return Ok(evaluate_hidden_accounts(meta, &[]));
        }
        let accounts: Vec<Account> = win::query(win::CIMV2, "SELECT Name, SID, Disabled FROM Win32_UserAccount WHERE LocalAccount = TRUE")?;
        let admins = crate::accounts::administrator_sids().unwrap_or_default();
        let found: Vec<HiddenAccount> = hidden
            .iter()
            .filter_map(|name| accounts.iter().find(|a| a.name.eq_ignore_ascii_case(name)))
            .map(|a| HiddenAccount {
                name: a.name.clone(),
                sid: a.sid.clone(),
                enabled: !a.disabled.unwrap_or(false),
                admin: admins.iter().any(|s| s.eq_ignore_ascii_case(&a.sid)),
            })
            .collect();
        Ok(evaluate_hidden_accounts(meta, &found))
    }

    use winreg::types::FromRegValue;
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    fn meta(id: &str) -> CheckMeta {
        checks().into_iter().find(|c| c.meta().id == id).unwrap().meta().clone()
    }

    #[test]
    fn screen_lock() {
        let m = meta("os.identity.screen_lock");
        assert_eq!(evaluate_screen_lock(&m, Some(600), &[], None).status, Status::Pass);
        assert_eq!(evaluate_screen_lock(&m, Some(3600), &[], None).status, Status::Warn);
        let ok = ScreenSaver { user: "bob".into(), active: Some(true), secure: Some(true), timeout_secs: Some(600) };
        let open = ScreenSaver { user: "amr".into(), active: Some(false), secure: None, timeout_secs: Some(600) };
        assert_eq!(evaluate_screen_lock(&m, None, std::slice::from_ref(&ok), None).status, Status::Pass);
        let f = evaluate_screen_lock(&m, None, &[ok.clone(), open.clone()], None);
        assert_eq!(f.status, Status::Warn);
        assert_eq!(f.summary_key.unwrap().args["users"], "amr");
        assert_eq!(evaluate_screen_lock(&m, Some(0), &[], None).status, Status::Warn, "0 means no limit");
        // Modern Standby: the display turning off after 5 minutes locks the session.
        assert_eq!(evaluate_screen_lock(&m, None, std::slice::from_ref(&open), Some(300)).status, Status::Pass);
        assert_eq!(evaluate_screen_lock(&m, None, &[open], Some(3600)).status, Status::Warn);
    }

    #[test]
    fn sleep_lock() {
        let m = meta("os.identity.sleep_lock");
        assert_eq!(evaluate_sleep_lock(&m, (None, None), (None, None)).status, Status::Pass);
        assert_eq!(evaluate_sleep_lock(&m, (None, None), (Some(0), Some(1))).status, Status::Warn);
        assert_eq!(evaluate_sleep_lock(&m, (Some(1), Some(1)), (Some(0), Some(0))).status, Status::Pass, "policy wins");
    }

    #[test]
    fn autologon() {
        let m = meta("os.identity.autologon");
        let f = evaluate_autologon(&m, Some("1"), Some("kiosk"), true, false);
        assert_eq!((f.status, f.severity), (Status::Fail, Severity::High));
        assert!(!f.evidence.values().any(|v| v.contains("secret")), "the password never reaches evidence");
        assert_eq!(evaluate_autologon(&m, Some("1"), Some("kiosk"), false, true).status, Status::Warn);
        assert_eq!(evaluate_autologon(&m, Some("0"), None, true, false).evidence["variant"], "leftover");
        assert_eq!(evaluate_autologon(&m, Some("0"), None, false, false).status, Status::Pass);
        assert_eq!(evaluate_autologon(&m, None, None, false, false).status, Status::Pass);
    }

    #[test]
    fn password_policy() {
        let m = meta("os.identity.password_policy");
        let p = PasswordPolicy { min_length: 0, max_age_secs: 42 * 86_400, history: 0, lockout_threshold: 0, lockout_duration_secs: 1800 };
        let f = evaluate_password_policy(&m, &p);
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].status, Status::Fail);
        let win11 = PasswordPolicy { min_length: 0, max_age_secs: u32::MAX, history: 0, lockout_threshold: 10, lockout_duration_secs: 600 };
        let f = evaluate_password_policy(&m, &win11);
        assert_eq!((f.len(), f[0].evidence["variant"].as_str()), (1, "length"));
        let good = PasswordPolicy { min_length: 14, lockout_threshold: 5, lockout_duration_secs: 900, ..win11 };
        assert_eq!(evaluate_password_policy(&m, &good)[0].status, Status::Pass);
    }

    #[test]
    fn hello_and_cached() {
        let m = meta("os.identity.hello");
        assert_eq!(evaluate_hello(&m, &["bob".into()], 1, None).status, Status::Pass);
        assert_eq!(evaluate_hello(&m, &[], 1, None).status, Status::Warn);
        let m = meta("os.identity.cached_logons");
        assert_eq!(evaluate_cached_logons(&m, false, None).status, Status::NotApplicable);
        assert_eq!(evaluate_cached_logons(&m, true, None).status, Status::Warn, "default 10");
        assert_eq!(evaluate_cached_logons(&m, true, Some("2")).status, Status::Pass);
    }

    #[test]
    fn installer_and_lsa() {
        let m = meta("os.identity.always_install_elevated");
        assert_eq!(evaluate_always_install_elevated(&m, Some(1), &["bob".into()]).status, Status::Fail);
        assert_eq!(evaluate_always_install_elevated(&m, Some(1), &[]).status, Status::Warn);
        assert_eq!(evaluate_always_install_elevated(&m, None, &[]).status, Status::Pass);
        let m = meta("os.identity.no_lm_hash");
        assert_eq!(evaluate_no_lm_hash(&m, None).status, Status::Pass);
        assert_eq!(evaluate_no_lm_hash(&m, Some(0)).status, Status::Fail);
        let m = meta("os.identity.restrict_anonymous");
        assert_eq!(evaluate_restrict_anonymous(&m, Some(1), Some(1), Some(0)).status, Status::Pass);
        let f = evaluate_restrict_anonymous(&m, None, None, None);
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Low), "Windows default: shares listable");
        assert_eq!(evaluate_restrict_anonymous(&m, Some(1), Some(0), None).severity, Severity::Medium);
    }

    #[test]
    fn answer_files() {
        let used = r#"<unattend><settings><component><UserAccounts><AdministratorPassword><Value>*SENSITIVE*DATA*DELETED*</Value><PlainText>false</PlainText></AdministratorPassword></UserAccounts></component></settings></unattend>"#;
        assert!(!answer_file_has_password(used));
        let leaked = r#"<AutoLogon><Password><Value>UABhAHMAcwB3AG8AcgBkAA==</Value><PlainText>false</PlainText></Password><Username>admin</Username></AutoLogon>"#;
        assert!(answer_file_has_password(leaked));
        let plain = "<LocalAccount><Password>\n  <Value>Summer2026!</Value>\n</Password></LocalAccount>";
        assert!(answer_file_has_password(plain));
        assert!(answer_file_has_password("[GuiUnattended]\nAdminPassword=\"hunter2\"\n"));
        assert!(!answer_file_has_password("[GuiUnattended]\nAdminPassword=*\n"));
        assert!(!answer_file_has_password("<settings><ComputerName>PC</ComputerName></settings>"));
        let m = meta("os.identity.unattend");
        let f =
            evaluate_unattend(&m, &[(r"C:\Windows\Panther\Unattend.xml".into(), true), (r"C:\Windows\Panther\setupinfo".into(), false)]);
        assert_eq!((f.len(), f[0].status), (1, Status::Fail));
        assert_eq!(evaluate_unattend(&m, &[]).len(), 1);
    }

    #[test]
    fn online_accounts_never_claim_the_second_factor() {
        let m = meta("os.identity.online_account");
        assert_eq!(evaluate_online_accounts(&m, &[], false).status, Status::NotApplicable);
        assert_eq!(evaluate_online_accounts(&m, &[], true).status, Status::Pass);
        let a = |user: &str, entra, has_pin| OnlineAccount { user: user.into(), entra, has_pin };
        let ok = evaluate_online_accounts(&m, &[a("sara", false, true)], false);
        assert_eq!(ok.status, Status::Pass);
        assert!(ok.summary.contains("cannot be checked"), "a PIN says nothing about two-step sign-in: {}", ok.summary);
        assert_eq!(ok.evidence["second_factor"], SECOND_FACTOR_NOT_VISIBLE);
        let f = evaluate_online_accounts(&m, &[a("sara", false, true), a("bob", true, false)], true);
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Low));
        assert_eq!(f.summary_key.as_ref().unwrap().args["users"], "bob");
        assert_eq!(f.evidence["work_accounts"], "1");
        assert!(!serde_json::to_string(&f).unwrap().contains('@'), "no address in evidence");
    }

    #[test]
    fn hidden_accounts() {
        let m = meta("os.identity.hidden_accounts");
        let a = |name: &str, rid: u32, enabled, admin| HiddenAccount {
            name: name.into(),
            sid: format!("S-1-5-21-1-2-3-{rid}"),
            enabled,
            admin,
        };
        let f = evaluate_hidden_accounts(&m, &[a("WDAGUtilityAccount", 504, false, false), a("defaultuser0", 1000, true, false)]);
        assert_eq!(f[0].status, Status::Pass);
        let f =
            evaluate_hidden_accounts(&m, &[a("support", 1005, true, true), a("postgres", 1006, true, false), a("old", 1007, false, true)]);
        assert_eq!(f.len(), 2);
        assert_eq!((f[0].status, f[0].severity), (Status::Warn, Severity::Medium));
        assert_eq!(f[1].severity, Severity::Low);
    }
}
