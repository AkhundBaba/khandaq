//! OpenSSH server settings. Uses `sshd -T -C ...` (the effective
//! configuration for a given connection) when it can run, once for root and
//! once for an ordinary user, so `Match` blocks are applied the way sshd
//! applies them. That usually needs root to read the host keys; otherwise it
//! parses `/etc/ssh/sshd_config` and its `Include`s the way sshd does (first
//! value wins) and treats every `Match` block that could apply as if it did.
//! A configuration it cannot read is reported as unknown, never as defaults.

use std::collections::HashMap;

use khandaq_core::{Check, CheckMeta, Finding, Severity, Status};

use super::{Spec, probe, strip_comment, wildcard_match};
use crate::util::with_severity;

/// Include nesting limit, as in sshd.
const MAX_INCLUDE_DEPTH: usize = 16;
/// Included files read in all, at any depth. The depth limit alone still lets
/// a file that includes itself twice expand 2^16 times (found by fuzzing).
const MAX_INCLUDED_FILES: usize = 256;

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.ssh.root_login",
            title: "SSH root login",
            severity: Severity::High,
            description: "sshd should not accept root logins with a password (PermitRootLogin).",
            requires_admin: false,
            interval_mins: 60,
            wsl_skip: None,
        }
        .build(probe!(live::root_login)),
        Spec {
            id: "os.ssh.password_auth",
            title: "SSH password authentication",
            severity: Severity::Medium,
            description: "Password logins over SSH are exposed to brute force; keys are much stronger (PasswordAuthentication).",
            requires_admin: false,
            interval_mins: 60,
            wsl_skip: None,
        }
        .build(probe!(live::password_auth)),
        Spec {
            id: "os.ssh.empty_passwords",
            title: "SSH empty passwords",
            severity: Severity::High,
            description: "sshd must never accept accounts with an empty password (PermitEmptyPasswords).",
            requires_admin: false,
            interval_mins: 60,
            wsl_skip: None,
        }
        .build(probe!(live::empty_passwords)),
        Spec {
            id: "os.ssh.x11_forwarding",
            title: "SSH X11 forwarding",
            severity: Severity::Low,
            description: "X11 forwarding exposes the client's display to the server; disable it unless needed (X11Forwarding).",
            requires_admin: false,
            interval_mins: 60,
            wsl_skip: None,
        }
        .build(probe!(live::x11_forwarding)),
    ]
}

/// Effective sshd settings: lowercase keyword to lowercase value.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SshdConfig(pub HashMap<String, String>);

impl SshdConfig {
    pub fn get(&self, keyword: &str) -> Option<&str> {
        self.0.get(keyword).map(String::as_str)
    }

    fn set_first(&mut self, key: &str, value: &str) {
        self.0.entry(canonical_keyword(key)).or_insert_with(|| value.to_ascii_lowercase());
    }

    /// This config with `block`'s values on top, as sshd applies a matching `Match` block.
    fn overlaid(&self, block: &MatchBlock) -> SshdConfig {
        let mut out = self.clone();
        for (k, v) in &block.values.0 {
            out.0.insert(k.clone(), v.clone());
        }
        out
    }
}

/// `ChallengeResponseAuthentication` is the old name of `KbdInteractiveAuthentication`.
fn canonical_keyword(key: &str) -> String {
    match key.to_ascii_lowercase().as_str() {
        "challengeresponseauthentication" => "kbdinteractiveauthentication".to_string(),
        k => k.to_string(),
    }
}

/// A `Match` block from `sshd_config`: its criteria and the settings inside it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MatchBlock {
    /// The criteria as written, e.g. `User anoncvs` or `Address 10.0.0.0/8`.
    pub criteria: String,
    pub values: SshdConfig,
}

impl MatchBlock {
    /// Whether the block could apply to a connection by `user`. Only `User`
    /// criteria are decided; Group, Address, Host and the like are assumed to
    /// match, since any client could meet them.
    pub fn may_apply_to(&self, user: &str) -> bool {
        let words: Vec<&str> = self.criteria.split_whitespace().collect();
        let mut i = 0;
        while i < words.len() {
            let key = words[i].to_ascii_lowercase();
            if key == "all" {
                i += 1;
                continue;
            }
            let Some(value) = words.get(i + 1) else { return true };
            if key == "user" && !pattern_list_matches(value, user) {
                return false;
            }
            i += 2;
        }
        true
    }
}

/// sshd pattern lists: comma-separated wildcards, `!` negates and wins.
fn pattern_list_matches(list: &str, name: &str) -> bool {
    let mut matched = false;
    for pattern in list.split(',') {
        if let Some(negated) = pattern.strip_prefix('!') {
            if wildcard_match(negated, name) {
                return false;
            }
        } else if wildcard_match(pattern, name) {
            matched = true;
        }
    }
    matched
}

/// Global settings plus the `Match` blocks of a parsed `sshd_config`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ParsedConfig {
    pub global: SshdConfig,
    pub matches: Vec<MatchBlock>,
}

/// Parses `sshd -T` output (`keyword value` per line, already lowercase).
pub fn parse_sshd_t(text: &str) -> SshdConfig {
    let mut cfg = SshdConfig::default();
    for line in text.lines() {
        if let Some((k, v)) = line.trim().split_once(' ') {
            cfg.set_first(k, v.trim());
        }
    }
    cfg
}

/// Parses `sshd_config` text. `include` resolves an `Include` argument to the
/// texts of the matching files, in order.
pub fn parse_sshd_config(text: &str, include: &dyn Fn(&str) -> Vec<String>) -> ParsedConfig {
    let mut cfg = ParsedConfig::default();
    let mut files_left = MAX_INCLUDED_FILES;
    parse_into(&mut cfg, text, include, 0, None, &mut files_left);
    cfg
}

/// `block` is the index of the `Match` block the text is inside, if any; a
/// `Match` line starts a new block that lasts to the end of this file.
fn parse_into(
    cfg: &mut ParsedConfig,
    text: &str,
    include: &dyn Fn(&str) -> Vec<String>,
    depth: usize,
    mut block: Option<usize>,
    files_left: &mut usize,
) {
    for line in text.lines() {
        let line = strip_comment(line);
        if line.is_empty() {
            continue;
        }
        // Keyword and arguments are separated by whitespace or a single '='.
        // The separator may be any Unicode whitespace, so skip it by its own
        // length (found by fuzzing: U+3000 is three bytes).
        let (key, value) = match line.char_indices().find(|&(_, c)| c.is_whitespace() || c == '=') {
            Some((i, c)) => (&line[..i], line[i + c.len_utf8()..].trim_start_matches(|c: char| c.is_whitespace() || c == '=').trim()),
            None => (line, ""),
        };
        let key = key.to_ascii_lowercase();
        match key.as_str() {
            "match" => {
                cfg.matches.push(MatchBlock { criteria: value.to_string(), values: SshdConfig::default() });
                block = Some(cfg.matches.len() - 1);
            }
            "include" if depth < MAX_INCLUDE_DEPTH => {
                for pattern in value.split_whitespace() {
                    if *files_left == 0 {
                        break;
                    }
                    for included in include(pattern) {
                        let Some(left) = files_left.checked_sub(1) else { break };
                        *files_left = left;
                        parse_into(cfg, &included, include, depth + 1, block, files_left);
                    }
                }
            }
            "include" => {}
            _ => {
                let target = match block {
                    Some(i) => &mut cfg.matches[i].values,
                    None => &mut cfg.global,
                };
                target.set_first(&key, value.trim_matches('"'));
            }
        }
    }
}

/// One way sshd may be configured for some connection.
#[derive(Debug, Clone)]
pub struct Context {
    /// e.g. `user root` or `Match Address 10.0.0.0/8 (user alice)`.
    pub label: String,
    pub cfg: SshdConfig,
    /// The connection is (or may be) a root login.
    pub root: bool,
    /// A `Match` block for users the scan did not evaluate (e.g. `Match User
    /// deploy`), judged statically on the ordinary user's settings. What it
    /// enables is reported as a warning: it applies to someone, but who and
    /// whether they can log in is not known.
    pub other_users: bool,
}

/// Builds the contexts to judge: each `(user, effective config)` pair, each
/// `Match` block that could apply to that user laid over its config, and every
/// remaining `Match` block laid over the last (ordinary) user's config, so no
/// block goes unjudged.
pub fn contexts(effective: &[(String, SshdConfig)], blocks: &[MatchBlock]) -> Vec<Context> {
    let mut out = Vec::new();
    for (user, cfg) in effective {
        let root = user == "root";
        out.push(Context { label: format!("user {user}"), cfg: cfg.clone(), root, other_users: false });
        for block in blocks.iter().filter(|b| b.may_apply_to(user)) {
            out.push(Context {
                label: format!("Match {} (user {user})", block.criteria),
                cfg: cfg.overlaid(block),
                root,
                other_users: false,
            });
        }
    }
    if let Some((_, base)) = effective.last() {
        for block in blocks.iter().filter(|b| !effective.iter().any(|(user, _)| b.may_apply_to(user))) {
            out.push(Context {
                label: format!("Match {}", block.criteria),
                cfg: base.overlaid(block),
                root: block.may_apply_to("root"),
                other_users: true,
            });
        }
    }
    out
}

/// One of the evaluated sshd settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setting {
    PermitRootLogin,
    PasswordAuthentication,
    PermitEmptyPasswords,
    X11Forwarding,
}

impl Setting {
    pub fn keyword(self) -> &'static str {
        match self {
            Self::PermitRootLogin => "permitrootlogin",
            Self::PasswordAuthentication => "passwordauthentication",
            Self::PermitEmptyPasswords => "permitemptypasswords",
            Self::X11Forwarding => "x11forwarding",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::PermitRootLogin => "PermitRootLogin",
            Self::PasswordAuthentication => "PasswordAuthentication",
            Self::PermitEmptyPasswords => "PermitEmptyPasswords",
            Self::X11Forwarding => "X11Forwarding",
        }
    }

    /// OpenSSH's compiled-in default.
    fn default(self) -> &'static str {
        match self {
            Self::PermitRootLogin => "prohibit-password",
            Self::PasswordAuthentication => "yes",
            Self::PermitEmptyPasswords | Self::X11Forwarding => "no",
        }
    }
}

/// Whether keyboard-interactive login can prompt for a password: it is on
/// (the OpenSSH default), PAM backs it, and `AuthenticationMethods` allows it.
fn kbd_interactive_password(cfg: &SshdConfig) -> bool {
    let kbd = cfg.get("kbdinteractiveauthentication").unwrap_or("yes") == "yes";
    let pam = cfg.get("usepam").unwrap_or("no") == "yes";
    kbd && pam && methods_allow(cfg, "keyboard-interactive")
}

/// `AuthenticationMethods` permits `method` (default `any`).
fn methods_allow(cfg: &SshdConfig, method: &str) -> bool {
    match cfg.get("authenticationmethods") {
        None | Some("any") => true,
        Some(list) => list.split([' ', ',']).any(|m| m == method || m.starts_with(&format!("{method}:"))),
    }
}

pub fn evaluate(meta: &CheckMeta, setting: Setting, cfg: &SshdConfig, source: &str) -> Finding {
    let value = cfg.get(setting.keyword()).unwrap_or(setting.default());
    let name = setting.name();
    let base = |status: Status, summary: String, key: &str, args: &[(&str, &str)]| {
        meta.finding(status, summary)
            .key(key, args)
            .evidence(setting.keyword(), value)
            .evidence("source", source)
            .reference("https://man.openbsd.org/sshd_config")
    };
    let fix =
        |good: &str| format!("Set `{name} {good}` in /etc/ssh/sshd_config (or a file in sshd_config.d), then `sudo systemctl reload ssh`.");
    match (setting, value) {
        (Setting::PermitRootLogin, "yes") => {
            base(Status::Fail, "SSH allows root to log in with a password".into(), "sum.os.ssh.root_login.password", &[]).remediation(fix("no"))
        }
        (Setting::PermitRootLogin, "no") => base(Status::Pass, "SSH root login is disabled".into(), "sum.os.ssh.root_login.off", &[]),
        (Setting::PermitRootLogin, _) => {
            base(Status::Pass, format!("SSH root login is limited to keys ({value})"), "sum.os.ssh.root_login.keys", &[("value", value)])
        }
        (Setting::PasswordAuthentication, "yes") if methods_allow(cfg, "password") => {
            base(Status::Fail, "SSH accepts password logins".into(), "sum.os.ssh.password_auth.on", &[]).remediation(fix("no") + " Make sure your key works first.")
        }
        (Setting::PasswordAuthentication, _) if kbd_interactive_password(cfg) => base(
            Status::Fail,
            "SSH accepts passwords through keyboard-interactive authentication (PAM)".into(),
            "sum.os.ssh.password_auth.kbd",
            &[],
        )
        .evidence("kbdinteractiveauthentication", cfg.get("kbdinteractiveauthentication").unwrap_or("yes (default)"))
        .evidence("usepam", "yes")
        .remediation(
            "Set `KbdInteractiveAuthentication no` (and `PasswordAuthentication no`) in /etc/ssh/sshd_config, then `sudo systemctl reload ssh`. Make sure your key works first.",
        ),
        (Setting::PermitEmptyPasswords, "yes") => {
            base(Status::Fail, "SSH accepts accounts with empty passwords".into(), "sum.os.ssh.empty_passwords.on", &[]).remediation(fix("no"))
        }
        (Setting::X11Forwarding, "yes") => with_severity(
            base(Status::Warn, "SSH X11 forwarding is enabled".into(), "sum.os.ssh.x11_forwarding.on", &[]).remediation(fix("no")),
            Severity::Low,
        ),
        _ => base(Status::Pass, format!("{name} is {value}"), "sum.os.ssh.setting.value", &[("name", name), ("value", value)]),
    }
}

fn rank(status: Status) -> u8 {
    match status {
        Status::Fail => 3,
        Status::Warn => 2,
        Status::Error => 1,
        Status::Pass | Status::NotApplicable => 0,
    }
}

/// The worst finding over every context the setting applies to; root login
/// only looks at root contexts. Evidence names the context that decided it.
pub fn evaluate_contexts(meta: &CheckMeta, setting: Setting, contexts: &[Context], source: &str) -> Finding {
    let relevant: Vec<&Context> = contexts.iter().filter(|c| setting != Setting::PermitRootLogin || c.root).collect();
    let mut worst: Option<(Finding, &Context)> = None;
    for c in &relevant {
        let mut f = evaluate(meta, setting, &c.cfg, source);
        if c.other_users && f.status == Status::Fail {
            f.status = Status::Warn;
            f = f.evidence("applies_to", "users this scan did not evaluate");
        }
        if worst.as_ref().is_none_or(|(w, _)| rank(f.status) > rank(w.status)) {
            worst = Some((f, c));
        }
    }
    match worst {
        Some((f, c)) => {
            let mut f = f.evidence("context", &c.label).evidence("contexts_checked", relevant.len());
            if c.label.starts_with("Match ") && f.is_problem() {
                f.summary = format!("{} (in {})", f.summary, c.label);
                // Each problem sentence has a `.match` twin that names the block.
                if let Some(m) = f.summary_key.as_mut() {
                    m.key.push_str(".match");
                    m.args.insert("context".into(), c.label.clone());
                }
            }
            f
        }
        None => meta.error("No sshd configuration was evaluated").key("sum.os.ssh.none_evaluated", &[]),
    }
}

/// An ordinary login account to evaluate `Match` blocks for: the first
/// `/etc/passwd` entry with a uid of 1000 or more and a login shell.
pub fn pick_login_user(passwd: &str) -> Option<String> {
    passwd.lines().find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        let uid: u32 = f.get(2)?.parse().ok()?;
        let shell = f.get(6).copied().unwrap_or("");
        let login = !shell.ends_with("nologin") && !shell.ends_with("/false") && !shell.is_empty();
        ((1000..65534).contains(&uid) && login).then(|| f[0].to_string())
    })
}

/// What the probe could read.
#[derive(Debug)]
pub enum Reading {
    NotInstalled,
    /// Contexts to judge and where they came from.
    Config(Vec<Context>, &'static str),
    /// The configuration exists but could not be read (usually: needs root).
    Unreadable(String),
}

pub fn evaluate_reading(meta: &CheckMeta, setting: Setting, reading: &Reading) -> Finding {
    match reading {
        Reading::NotInstalled => meta.not_applicable("OpenSSH server is not installed").key("sum.os.ssh.not_installed", &[]),
        Reading::Config(contexts, source) => evaluate_contexts(meta, setting, contexts, source),
        Reading::Unreadable(detail) => meta
            .error(format!("Could not read the SSH server configuration to check {}", setting.name()))
            .key("sum.os.ssh.unreadable", &[("setting", setting.name())])
            .evidence("detail", detail)
            .remediation("Run the scan as root (sudo), or let the Al-Khandaq service run it, to read sshd's configuration."),
    }
}

#[cfg(target_os = "linux")]
mod live {
    use std::cell::RefCell;
    use std::path::Path;
    use std::time::Duration;

    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::{Reading, Setting, SshdConfig, contexts, evaluate_reading, parse_sshd_config, parse_sshd_t, pick_login_user};
    use crate::linux::{sys, wildcard_match};

    const MAIN: &str = "/etc/ssh/sshd_config";

    /// Expands an `Include` argument: relative paths are under /etc/ssh and
    /// the file-name part may contain wildcards. Files it cannot read are
    /// recorded in `unreadable`.
    fn include(pattern: &str, unreadable: &RefCell<Vec<String>>) -> Vec<String> {
        let full = if pattern.starts_with('/') { pattern.to_string() } else { format!("/etc/ssh/{pattern}") };
        let path = Path::new(&full);
        let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else {
            return Vec::new();
        };
        if !dir.is_dir() {
            return Vec::new();
        }
        if std::fs::read_dir(dir).is_err() {
            unreadable.borrow_mut().push(dir.display().to_string());
            return Vec::new();
        }
        sys::list_dir(dir)
            .into_iter()
            .filter(|f| wildcard_match(name, f))
            .filter_map(|f| {
                let p = dir.join(&f);
                let text = sys::read(&p);
                if text.is_none() {
                    unreadable.borrow_mut().push(p.display().to_string());
                }
                text
            })
            .collect()
    }

    /// `sshd -T` for one connection context.
    fn sshd_t(user: &str) -> Option<SshdConfig> {
        let spec = format!("user={user},host=localhost,addr=127.0.0.1");
        // Twice per check: 2 x 10 s stays under the runner's 30 s limit.
        let out = sys::run("sshd", &["-T", "-C", &spec], Duration::from_secs(10)).ok()?;
        (out.ok() && !out.stdout.trim().is_empty()).then(|| parse_sshd_t(&out.stdout))
    }

    fn reading() -> Reading {
        if sys::which("sshd").is_none() {
            return Reading::NotInstalled;
        }
        let user = sys::read("/etc/passwd").as_deref().and_then(pick_login_user).unwrap_or_else(|| "nobody".into());

        // The file's Match blocks, when readable, also cover clients other than 127.0.0.1.
        let unreadable = RefCell::new(Vec::new());
        let file = match std::fs::read_to_string(MAIN) {
            Ok(text) => Some(parse_sshd_config(&text, &|p| include(p, &unreadable))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                unreadable.borrow_mut().push(format!("{MAIN}: {e}"));
                None
            }
        };
        let blocks = file.as_ref().map(|f| f.matches.clone()).unwrap_or_default();

        if let (Some(root_cfg), Some(user_cfg)) = (sshd_t("root"), sshd_t(&user)) {
            return Reading::Config(contexts(&[("root".into(), root_cfg), (user, user_cfg)], &blocks), "sshd -T -C");
        }
        let unreadable = unreadable.into_inner();
        if !unreadable.is_empty() {
            return Reading::Unreadable(format!("not readable without root: {}", unreadable.join(", ")));
        }
        match file {
            Some(parsed) => {
                Reading::Config(contexts(&[("root".into(), parsed.global.clone()), (user, parsed.global)], &blocks), "/etc/ssh/sshd_config")
            }
            None => Reading::Unreadable(format!("{MAIN} is missing and `sshd -T` failed")),
        }
    }

    fn run(meta: &CheckMeta, setting: Setting) -> Result<Vec<Finding>, CheckError> {
        Ok(vec![evaluate_reading(meta, setting, &reading())])
    }

    pub fn root_login(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        run(meta, Setting::PermitRootLogin)
    }

    pub fn password_auth(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        run(meta, Setting::PasswordAuthentication)
    }

    pub fn empty_passwords(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        run(meta, Setting::PermitEmptyPasswords)
    }

    pub fn x11_forwarding(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        run(meta, Setting::X11Forwarding)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn multibyte_whitespace_after_a_keyword_does_not_panic() {
        // Found by the sshd_config fuzz target.
        let cfg = super::parse_sshd_config("PermitRootLogin\u{3000}no\nPort\u{2003}22\n", &|_| Vec::new());
        assert_eq!(cfg.global.get("permitrootlogin"), Some("no"));
    }

    use super::*;
    use crate::linux::tests::meta;

    // Ubuntu 24.04's stock file, trimmed.
    const SSHD_CONFIG: &str = "\
Include /etc/ssh/sshd_config.d/*.conf

#PermitRootLogin prohibit-password
KbdInteractiveAuthentication no
UsePAM yes
X11Forwarding yes
PrintMotd no
AcceptEnv LANG LC_*
Subsystem\tsftp\t/usr/lib/openssh/sftp-server

Match User anoncvs
\tPermitRootLogin yes
\tX11Forwarding no
";

    const CLOUD_INIT_CONF: &str = "PasswordAuthentication=yes\n";

    fn includes(pattern: &str) -> Vec<String> {
        if pattern == "/etc/ssh/sshd_config.d/*.conf" { vec![CLOUD_INIT_CONF.to_string()] } else { Vec::new() }
    }

    fn file_contexts(text: &str, include: &dyn Fn(&str) -> Vec<String>) -> Vec<Context> {
        let p = parse_sshd_config(text, include);
        contexts(&[("root".into(), p.global.clone()), ("alice".into(), p.global)], &p.matches)
    }

    /// Found by the sshd_config fuzz target (fuzz/corpus/sshd_config/include-itself-twice):
    /// a file that includes itself twice is 2^16 files at the depth limit.
    #[test]
    fn includes_are_capped_in_all_not_just_in_depth() {
        let text = "Include a b\nMatch User x\nPasswordAuthentication yes\n";
        let calls = std::cell::Cell::new(0usize);
        let p = parse_sshd_config(text, &|_| {
            calls.set(calls.get() + 1);
            vec![text.to_string()]
        });
        assert!(calls.get() <= MAX_INCLUDED_FILES, "{} include lookups", calls.get());
        assert_eq!(p.matches.len(), MAX_INCLUDED_FILES + 1, "every file read counts once");
        assert_eq!(p.matches[0].values.get("passwordauthentication"), Some("yes"));
    }

    #[test]
    fn config_parsing() {
        let p = parse_sshd_config(SSHD_CONFIG, &includes);
        let cfg = &p.global;
        assert_eq!(cfg.get("passwordauthentication"), Some("yes"), "include is read in place");
        assert_eq!(cfg.get("x11forwarding"), Some("yes"), "Match block is not global");
        assert_eq!(cfg.get("permitrootlogin"), None);
        assert_eq!(cfg.get("subsystem"), Some("sftp\t/usr/lib/openssh/sftp-server"));
        assert_eq!(p.matches.len(), 1);
        assert_eq!(p.matches[0].criteria, "User anoncvs");
        assert_eq!(p.matches[0].values.get("permitrootlogin"), Some("yes"));

        // First value wins, so a drop-in overrides the main file.
        let p = parse_sshd_config("Include x\nPasswordAuthentication yes\n", &|_| vec!["passwordauthentication no".into()]);
        assert_eq!(p.global.get("passwordauthentication"), Some("no"));

        // Self-including file stops at the depth limit.
        let p = parse_sshd_config("Include self\n", &|_| vec!["Include self\n".into()]);
        assert!(p.global.0.is_empty());

        // The old keyword is an alias.
        let p = parse_sshd_config("ChallengeResponseAuthentication yes\n", &|_| vec![]);
        assert_eq!(p.global.get("kbdinteractiveauthentication"), Some("yes"));
    }

    #[test]
    fn sshd_t_parsing() {
        let cfg = parse_sshd_t("port 22\npermitrootlogin without-password\npasswordauthentication no\nx11forwarding yes\n");
        assert_eq!(cfg.get("permitrootlogin"), Some("without-password"));
        assert_eq!(cfg.get("port"), Some("22"));
    }

    #[test]
    fn decisions() {
        let m = meta(Severity::High);
        let p = parse_sshd_config(SSHD_CONFIG, &includes);
        let cfg = &p.global;
        let f = evaluate(&m, Setting::PermitRootLogin, cfg, "file");
        assert_eq!(f.status, Status::Pass, "default prohibit-password");
        assert_eq!(f.evidence["permitrootlogin"], "prohibit-password");
        assert_eq!(evaluate(&m, Setting::PasswordAuthentication, cfg, "file").status, Status::Fail);
        assert_eq!(evaluate(&m, Setting::PermitEmptyPasswords, cfg, "file").status, Status::Pass);
        let f = evaluate(&m, Setting::X11Forwarding, cfg, "file");
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Low));

        let bad =
            parse_sshd_t("permitrootlogin yes\npermitemptypasswords yes\npasswordauthentication no\nkbdinteractiveauthentication no\n");
        assert_eq!(evaluate(&m, Setting::PermitRootLogin, &bad, "sshd -T").status, Status::Fail);
        assert_eq!(evaluate(&m, Setting::PermitEmptyPasswords, &bad, "sshd -T").status, Status::Fail);
        assert_eq!(evaluate(&m, Setting::PasswordAuthentication, &bad, "sshd -T").status, Status::Pass);

        // The stock Match block is for anoncvs, not root: root login stays limited to keys.
        let f = evaluate_contexts(&m, Setting::PermitRootLogin, &file_contexts(SSHD_CONFIG, &includes), "file");
        assert_eq!(f.status, Status::Pass);
    }

    /// Review P0-7: `Match` blocks were ignored, so a block that re-enables
    /// passwords or root login for some clients passed.
    #[test]
    fn match_blocks_are_evaluated() {
        let m = meta(Severity::High);
        let text = "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\n\
                    Match Address 10.0.0.0/8\n  PasswordAuthentication yes\n\
                    Match User root,!alice\n  PermitRootLogin yes\n";
        let ctx = file_contexts(text, &|_| vec![]);
        let f = evaluate_contexts(&m, Setting::PasswordAuthentication, &ctx, "file");
        assert_eq!(f.status, Status::Fail);
        assert!(f.summary.contains("Match Address 10.0.0.0/8"), "{}", f.summary);
        let f = evaluate_contexts(&m, Setting::PermitRootLogin, &ctx, "file");
        assert_eq!(f.status, Status::Fail);
        assert_eq!(f.evidence["context"], "Match User root,!alice (user root)");

        // Blocks for other users do not affect root login.
        let ctx = file_contexts("PermitRootLogin no\nMatch User deploy\n  PermitRootLogin yes\n", &|_| vec![]);
        assert_eq!(evaluate_contexts(&m, Setting::PermitRootLogin, &ctx, "file").status, Status::Pass);

        // sshd -T -C output per user is judged the same way: worst context wins.
        let root = parse_sshd_t("permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\n");
        let alice = parse_sshd_t("permitrootlogin no\npasswordauthentication yes\nkbdinteractiveauthentication no\n");
        let ctx = contexts(&[("root".into(), root), ("alice".into(), alice)], &[]);
        let f = evaluate_contexts(&m, Setting::PasswordAuthentication, &ctx, "sshd -T -C");
        assert_eq!((f.status, f.evidence["context"].as_str()), (Status::Fail, "user alice"));
        assert_eq!(evaluate_contexts(&m, Setting::PermitRootLogin, &ctx, "sshd -T -C").status, Status::Pass);
    }

    /// Re-review: a `Match User <someone else>` block that turns passwords
    /// back on passed, because only root and one login user were evaluated.
    #[test]
    fn match_blocks_for_unevaluated_users_warn_naming_the_block() {
        let m = meta(Severity::Medium);
        let global = "PasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM yes\nPermitRootLogin no\n";
        let deploy = format!("{global}Match User deploy\n  PasswordAuthentication yes\n");
        let f = evaluate_contexts(&m, Setting::PasswordAuthentication, &file_contexts(&deploy, &|_| vec![]), "file");
        assert_eq!(f.status, Status::Warn);
        assert_eq!(f.summary, "SSH accepts password logins (in Match User deploy)");
        assert_eq!(f.evidence["applies_to"], "users this scan did not evaluate");

        // Same with sshd -T -C output for root and alice, which never sees the block.
        let clean = parse_sshd_t("permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\nusepam yes\n");
        let blocks = parse_sshd_config(&deploy, &|_| vec![]).matches;
        let ctx = contexts(&[("root".into(), clean.clone()), ("alice".into(), clean)], &blocks);
        assert_eq!(evaluate_contexts(&m, Setting::PasswordAuthentication, &ctx, "sshd -T -C").status, Status::Warn);

        // Keyboard-interactive with PAM, in a Group + User block.
        let kbd = format!("{global}Match Group contractors User bob\n  KbdInteractiveAuthentication yes\n");
        let f = evaluate_contexts(&m, Setting::PasswordAuthentication, &file_contexts(&kbd, &|_| vec![]), "file");
        assert_eq!(f.status, Status::Warn);
        assert!(f.summary.contains("keyboard-interactive") && f.summary.contains("Match Group contractors User bob"), "{}", f.summary);

        // Empty passwords in a block that comes from an Include.
        let included = |_: &str| vec!["Match User ops\n  PermitEmptyPasswords yes\n".to_string()];
        let text = format!("{global}Include sshd_config.d/*.conf\n");
        let f = evaluate_contexts(&m, Setting::PermitEmptyPasswords, &file_contexts(&text, &included), "file");
        assert_eq!((f.status, f.evidence["context"].as_str()), (Status::Warn, "Match User ops"));

        // A block root can reach is a root context, and fails.
        let root_block = format!("{global}Match User admin,root\n  PermitRootLogin yes\n");
        let f = evaluate_contexts(&m, Setting::PermitRootLogin, &file_contexts(&root_block, &|_| vec![]), "file");
        assert_eq!(f.status, Status::Fail);

        // A block that keeps things key-only is fine.
        let keys = format!("{global}Match User deploy\n  PermitRootLogin prohibit-password\n  PasswordAuthentication no\n");
        let ctx = file_contexts(&keys, &|_| vec![]);
        assert_eq!(evaluate_contexts(&m, Setting::PasswordAuthentication, &ctx, "file").status, Status::Pass);
    }

    /// Review P0-7: keyboard-interactive with PAM still asks for the password.
    #[test]
    fn kbd_interactive_with_pam_is_password_capable() {
        let m = meta(Severity::Medium);
        let cfg = parse_sshd_t("passwordauthentication no\nkbdinteractiveauthentication yes\nusepam yes\nauthenticationmethods any\n");
        let f = evaluate(&m, Setting::PasswordAuthentication, &cfg, "sshd -T");
        assert_eq!(f.status, Status::Fail);
        assert!(f.summary.contains("keyboard-interactive"));
        // Without PAM, or limited to keys, it is not a password prompt.
        let no_pam = parse_sshd_t("passwordauthentication no\nkbdinteractiveauthentication yes\nusepam no\n");
        assert_eq!(evaluate(&m, Setting::PasswordAuthentication, &no_pam, "sshd -T").status, Status::Pass);
        let keys_only =
            parse_sshd_t("passwordauthentication yes\nkbdinteractiveauthentication yes\nusepam yes\nauthenticationmethods publickey\n");
        assert_eq!(evaluate(&m, Setting::PasswordAuthentication, &keys_only, "sshd -T").status, Status::Pass);
        // In a config file KbdInteractiveAuthentication defaults to yes.
        let p = parse_sshd_config("PasswordAuthentication no\nUsePAM yes\n", &|_| vec![]);
        assert_eq!(evaluate(&m, Setting::PasswordAuthentication, &p.global, "file").status, Status::Fail);
    }

    /// Review P0-7: an unreadable config fell back to defaults and passed.
    #[test]
    fn unreadable_config_is_unknown() {
        let m = meta(Severity::High);
        let r = Reading::Unreadable("not readable without root: /etc/ssh/sshd_config: Permission denied".into());
        for s in [Setting::PermitRootLogin, Setting::PermitEmptyPasswords, Setting::PasswordAuthentication] {
            let f = evaluate_reading(&m, s, &r);
            assert_eq!(f.status, Status::Error);
            assert!(f.evidence["detail"].contains("Permission denied"));
        }
        assert_eq!(evaluate_reading(&m, Setting::PermitRootLogin, &Reading::NotInstalled).status, Status::NotApplicable);
    }

    #[test]
    fn login_user_for_match_context() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n\
                      svc:x:1001:1001::/srv:/usr/sbin/nologin\n\
                      amr:x:1000:1000:Amr:/home/amr:/bin/bash\n\
                      nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n";
        assert_eq!(pick_login_user(passwd).as_deref(), Some("amr"));
        assert_eq!(pick_login_user("root:x:0:0::/root:/bin/bash\n"), None);
    }
}
