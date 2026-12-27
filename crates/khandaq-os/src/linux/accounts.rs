//! Local accounts: extra UID-0 accounts, empty passwords, sudo members and
//! passwordless sudo rules.

use khandaq_core::finding::Watched;
use khandaq_core::{Check, CheckMeta, Finding, Severity};

use super::{Spec, join_capped, probe, strip_comment};

/// Groups whose members get full sudo rights on Ubuntu (admin: pre-12.04) or elsewhere (wheel).
pub const ADMIN_GROUPS: &[&str] = &["sudo", "admin", "wheel"];

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.accounts.uid0",
            title: "Extra UID 0 accounts",
            severity: Severity::High,
            description: "Any account with UID 0 is root; only `root` itself should have it.",
            requires_admin: false,
            interval_mins: 60,
            wsl_skip: None,
        }
        .build(probe!(live::uid0)),
        Spec {
            id: "os.accounts.no_password",
            title: "Accounts with empty passwords",
            severity: Severity::High,
            description: "Accounts with an empty password field in /etc/shadow can log in without one.",
            requires_admin: true,
            interval_mins: 60,
            wsl_skip: None,
        }
        .build(probe!(live::no_password)),
        Spec {
            id: "os.accounts.admins",
            title: "sudo group members",
            severity: Severity::Info,
            description: "Lists members of the sudo/admin groups so unexpected ones stand out.",
            requires_admin: false,
            interval_mins: 60,
            wsl_skip: None,
        }
        .build(probe!(live::admins)),
        Spec {
            id: "os.accounts.sudo_nopasswd",
            title: "Passwordless sudo rules",
            severity: Severity::Medium,
            description: "NOPASSWD sudo rules let anything running as that user become root without a password.",
            requires_admin: true,
            interval_mins: 60,
            wsl_skip: None,
        }
        .build(probe!(live::sudo_nopasswd)),
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswdEntry {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
}

pub fn parse_passwd(text: &str) -> Vec<PasswdEntry> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            (f.len() >= 7).then_some(())?;
            Some(PasswdEntry { name: f[0].to_string(), uid: f[2].parse().ok()?, gid: f[3].parse().ok()? })
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

pub fn parse_group(text: &str) -> Vec<Group> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            (f.len() >= 4).then_some(())?;
            Some(Group {
                name: f[0].to_string(),
                gid: f[2].parse().ok()?,
                members: f[3].split(',').filter(|m| !m.is_empty()).map(String::from).collect(),
            })
        })
        .collect()
}

/// Accounts whose `/etc/shadow` password field is empty (as opposed to `!`/`*` locked).
pub fn empty_password_accounts(shadow: &str) -> Vec<String> {
    shadow
        .lines()
        .filter_map(|line| {
            let mut f = line.split(':');
            let name = f.next()?;
            (!name.is_empty() && f.next()?.is_empty()).then(|| name.to_string())
        })
        .collect()
}

pub fn evaluate_uid0(meta: &CheckMeta, users: &[PasswdEntry]) -> Finding {
    let extra: Vec<String> = users.iter().filter(|u| u.uid == 0 && u.name != "root").map(|u| u.name.clone()).collect();
    if extra.is_empty() {
        return meta.pass("Only root has UID 0").key("sum.os.accounts.uid0.ok", &[]);
    }
    meta.fail(format!(
        "{} besides root {} UID 0",
        khandaq_core::count(extra.len(), "account", "accounts"),
        khandaq_core::plural(extra.len(), "has", "have")
    ))
    .key("sum.os.accounts.uid0.extra", &[("n", &extra.len().to_string())])
    .evidence("accounts", extra.join(", "))
    .remediation("Investigate how these accounts were created; delete them or give them a normal UID (`usermod -u`).")
}

pub fn evaluate_no_password(meta: &CheckMeta, accounts: &[String]) -> Finding {
    if accounts.is_empty() {
        return meta.pass("No account has an empty password").key("sum.os.accounts.no_password.linux_ok", &[]);
    }
    meta.fail(format!(
        "{} {} an empty password",
        khandaq_core::count(accounts.len(), "account", "accounts"),
        khandaq_core::plural(accounts.len(), "has", "have")
    ))
    .key("sum.os.accounts.no_password.linux_found", &[("n", &accounts.len().to_string())])
    .evidence("accounts", accounts.join(", "))
    .remediation("Set a password (`sudo passwd <user>`) or lock the account (`sudo passwd -l <user>`).")
}

/// Members of the admin groups, explicit or through their primary group.
pub fn admin_members(groups: &[Group], users: &[PasswdEntry]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for g in groups.iter().filter(|g| ADMIN_GROUPS.contains(&g.name.as_str())) {
        let primary = users.iter().filter(|u| u.gid == g.gid).map(|u| u.name.clone());
        for name in g.members.iter().cloned().chain(primary) {
            let label = format!("{name} ({})", g.name);
            if !out.contains(&label) {
                out.push(label);
            }
        }
    }
    out
}

pub fn evaluate_admins(meta: &CheckMeta, members: &[String]) -> Finding {
    let f = meta
        .pass(format!("{} can use sudo through group membership", khandaq_core::count(members.len(), "account", "accounts")))
        .key("sum.os.accounts.admins.count", &[("n", &members.len().to_string())])
        .evidence("members", join_capped(members, 50));
    members.iter().fold(f, |f, m| f.watch(Watched::new(m, m)))
}

/// Joins `\`-continued lines.
fn logical_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for line in text.lines() {
        match line.strip_suffix('\\') {
            Some(head) => current.push_str(head),
            None => {
                current.push_str(line);
                out.push(std::mem::take(&mut current));
            }
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

/// Parsed sudoers file: NOPASSWD rules and include directives.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Sudoers {
    pub nopasswd: Vec<String>,
    pub include_dirs: Vec<String>,
    pub includes: Vec<String>,
}

pub fn parse_sudoers(text: &str) -> Sudoers {
    let mut out = Sudoers::default();
    for line in logical_lines(text) {
        let trimmed = line.trim();
        // `#include` / `#includedir` are directives, not comments.
        let directive = trimmed.strip_prefix('#').or_else(|| trimmed.strip_prefix('@')).unwrap_or("");
        if let Some(dir) = directive.strip_prefix("includedir") {
            out.include_dirs.push(dir.trim().to_string());
            continue;
        }
        if let Some(file) = directive.strip_prefix("include") {
            out.includes.push(file.trim().to_string());
            continue;
        }
        let rule = strip_comment(trimmed);
        if rule.contains("NOPASSWD") && !rule.starts_with("Defaults") {
            out.nopasswd.push(rule.split_whitespace().collect::<Vec<_>>().join(" "));
        }
    }
    out
}

/// sudo skips files in an includedir whose name ends in `~` or contains a `.`.
pub fn sudoers_dir_entry_used(name: &str) -> bool {
    !name.ends_with('~') && !name.contains('.')
}

pub fn evaluate_nopasswd(meta: &CheckMeta, rules: &[String]) -> Finding {
    if rules.is_empty() {
        return meta.pass("No passwordless sudo rules").key("sum.os.accounts.sudo_nopasswd.none", &[]);
    }
    meta.warn(format!("{} {} running commands without a password", khandaq_core::count(rules.len(), "sudo rule", "sudo rules"), khandaq_core::plural(rules.len(), "allows", "allow")))
        .key("sum.os.accounts.sudo_nopasswd.found", &[("n", &rules.len().to_string())])
        .evidence("rules", join_capped(rules, 20))
        .remediation("Remove NOPASSWD from these rules with `sudo visudo` (cloud images add one for the default user in /etc/sudoers.d/90-cloud-init-users).")
}

#[cfg(target_os = "linux")]
mod live {
    use std::path::Path;

    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::{parse_group, parse_passwd, parse_sudoers, sudoers_dir_entry_used};
    use crate::linux::sys;

    fn read_required(path: &str) -> Result<String, CheckError> {
        std::fs::read_to_string(path).map_err(CheckError::from)
    }

    pub fn uid0(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(vec![super::evaluate_uid0(meta, &parse_passwd(&read_required("/etc/passwd")?))])
    }

    pub fn no_password(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let shadow = read_required("/etc/shadow")?;
        Ok(vec![super::evaluate_no_password(meta, &super::empty_password_accounts(&shadow))])
    }

    pub fn admins(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let groups = parse_group(&read_required("/etc/group")?);
        let users = parse_passwd(&read_required("/etc/passwd")?);
        Ok(vec![super::evaluate_admins(meta, &super::admin_members(&groups, &users))])
    }

    /// Collects NOPASSWD rules from a sudoers file and everything it includes.
    fn collect(path: &Path, depth: usize, rules: &mut Vec<String>) {
        let Some(text) = sys::read(path) else { return };
        let parsed = parse_sudoers(&text);
        let label = path.display().to_string();
        rules.extend(parsed.nopasswd.into_iter().map(|r| format!("{label}: {r}")));
        if depth >= 8 {
            return;
        }
        let base = path.parent().unwrap_or(Path::new("/etc"));
        for file in parsed.includes {
            collect(&base.join(file), depth + 1, rules);
        }
        for dir in parsed.include_dirs {
            let dir = base.join(dir);
            for name in sys::list_dir(&dir).into_iter().filter(|n| sudoers_dir_entry_used(n)) {
                collect(&dir.join(name), depth + 1, rules);
            }
        }
    }

    pub fn sudo_nopasswd(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        read_required("/etc/sudoers")?;
        let mut rules = Vec::new();
        collect(Path::new("/etc/sudoers"), 0, &mut rules);
        Ok(vec![super::evaluate_nopasswd(meta, &rules)])
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;
    use crate::linux::tests::meta;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
        daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
        alice:x:1000:1000:Alice,,,:/home/alice:/bin/bash\n\
        toor:x:0:0::/root:/bin/sh\n\
        ops:x:1001:27::/home/ops:/bin/bash\n";

    const GROUP: &str = "root:x:0:\nsudo:x:27:alice,bob\nadm:x:4:syslog,alice\nalice:x:1000:\n";

    const SHADOW: &str = "root:*:19000:0:99999:7:::\n\
        alice:$y$j9T$abc$def:19000:0:99999:7:::\n\
        guest::19000:0:99999:7:::\n\
        locked:!:19000:0:99999:7:::\n";

    const SUDOERS: &str = "\
Defaults\tenv_reset
Defaults\t!authenticate_nopasswd_example NOPASSWD
root\tALL=(ALL:ALL) ALL
%sudo\tALL=(ALL:ALL) ALL
# deploy ALL=(ALL) NOPASSWD: ALL
backup ALL=(root) NOPASSWD: /usr/bin/rsync, \\
    /usr/bin/tar
@includedir /etc/sudoers.d
#include /etc/sudoers.local
";

    #[test]
    fn parsing() {
        let users = parse_passwd(PASSWD);
        assert_eq!(users.len(), 5);
        let groups = parse_group(GROUP);
        assert_eq!(groups[1].members, vec!["alice", "bob"]);
        assert_eq!(empty_password_accounts(SHADOW), vec!["guest"]);
        assert_eq!(admin_members(&groups, &users), vec!["alice (sudo)", "bob (sudo)", "ops (sudo)"]);

        let s = parse_sudoers(SUDOERS);
        assert_eq!(s.nopasswd, vec!["backup ALL=(root) NOPASSWD: /usr/bin/rsync, /usr/bin/tar"]);
        assert_eq!(s.include_dirs, vec!["/etc/sudoers.d"]);
        assert_eq!(s.includes, vec!["/etc/sudoers.local"]);
        assert_eq!(parse_sudoers("ubuntu ALL=(ALL) NOPASSWD:ALL\n").nopasswd.len(), 1);
        assert!(sudoers_dir_entry_used("90-cloud-init-users"));
        assert!(!sudoers_dir_entry_used("README.md") && !sudoers_dir_entry_used("old~"));
    }

    #[test]
    fn decisions() {
        let m = meta(Severity::High);
        let f = evaluate_uid0(&m, &parse_passwd(PASSWD));
        assert_eq!(f.status, Status::Fail);
        assert_eq!(f.evidence["accounts"], "toor");
        assert_eq!(evaluate_uid0(&m, &parse_passwd("root:x:0:0::/root:/bin/bash\n")).status, Status::Pass);
        assert_eq!(evaluate_no_password(&m, &["guest".into()]).status, Status::Fail);
        assert_eq!(evaluate_no_password(&m, &[]).status, Status::Pass);
        assert_eq!(evaluate_nopasswd(&m, &["x".into()]).status, Status::Warn);
        assert_eq!(evaluate_nopasswd(&m, &[]).status, Status::Pass);
        assert_eq!(evaluate_admins(&m, &[]).status, Status::Pass);
    }
}
