//! Accounts: automatic login (the Mac starts straight into a user's desktop
//! and keeps that user's password, barely obfuscated, in `/etc/kcpassword`),
//! the Guest account, and members of the admin group.

use khandaq_core::finding::Watched;
use khandaq_core::{Check, CheckMeta, Finding, Severity};

use super::{Spec, probe};

pub const LOGINWINDOW: &str = "/Library/Preferences/com.apple.loginwindow.plist";
pub const KCPASSWORD: &str = "/etc/kcpassword";

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.accounts.autologin",
            title: "Automatic login",
            severity: Severity::High,
            description: "With automatic login, anyone who turns the Mac on gets the user's desktop, files and saved passwords.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build(probe!(live::autologin)),
        Spec {
            id: "os.accounts.guest",
            title: "Guest account disabled",
            severity: Severity::Medium,
            description: "The Guest account lets anyone log in to the Mac without a password.",
            requires_admin: false,
            interval_mins: 60,
        }
        .build(probe!(live::guest)),
        Spec {
            id: "os.accounts.admins",
            title: "Administrators",
            severity: Severity::Info,
            description: "Lists members of the admin group so unexpected ones stand out.",
            requires_admin: false,
            interval_mins: 60,
        }
        .build(probe!(live::admins)),
    ]
}

pub fn evaluate(meta: &CheckMeta, user: Option<&str>, kcpassword: bool) -> Finding {
    let remediation = "Open System Settings > Users & Groups and set \"Automatically log in as\" to Off.";
    match (user.filter(|u| !u.trim().is_empty()), kcpassword) {
        (Some(user), _) => meta
            .fail(format!("The Mac logs in as {user} automatically, without a password"))
            .key("sum.os.accounts.autologin.on", &[("user", user)])
            .evidence("user", user)
            .evidence("kcpassword", kcpassword)
            .remediation(remediation),
        (None, true) => meta
            .warn("Automatic login is off, but its stored password file is still present")
            .key("sum.os.accounts.autologin.leftover_password", &[])
            .evidence("file", KCPASSWORD)
            .remediation("Turn automatic login on and off again in Users & Groups, or delete /etc/kcpassword as an administrator."),
        (None, false) => meta.pass("Automatic login is off").key("sum.os.accounts.autologin.off", &[]),
    }
}

/// `GuestEnabled` in the login window settings; missing means off (the macOS default).
pub fn evaluate_guest(meta: &CheckMeta, enabled: Option<bool>) -> Finding {
    match enabled {
        Some(true) => meta
            .fail("The Guest account is on")
            .key("sum.os.accounts.guest.mac_on", &[])
            .remediation("Open System Settings > Users & Groups > Guest User and turn off \"Allow guests to log in to this computer\"."),
        Some(false) => meta.pass("The Guest account is off").key("sum.os.accounts.guest.mac_off", &[]),
        None => meta
            .pass("The Guest account is off")
            .key("sum.os.accounts.guest.mac_off", &[])
            .evidence("GuestEnabled", "not set (default off)"),
    }
}

/// Members from `dscl . -read /Groups/admin GroupMembership`, e.g.
/// "GroupMembership: root mswr _mbsetupuser". Returns `None` when the line is missing.
pub fn parse_admins(text: &str) -> Option<Vec<String>> {
    let line = text.lines().find(|l| l.starts_with("GroupMembership:"))?;
    Some(line["GroupMembership:".len()..].split_whitespace().map(str::to_string).collect())
}

/// `root` and `_`-prefixed system accounts are in the group on every Mac.
pub fn is_system_account(name: &str) -> bool {
    name == "root" || name.starts_with('_')
}

pub fn evaluate_admins(meta: &CheckMeta, members: &[String]) -> Vec<Finding> {
    let people: Vec<&String> = members.iter().filter(|m| !is_system_account(m)).collect();
    if people.is_empty() {
        return vec![meta.pass("No user accounts are administrators").key("sum.os.accounts.admins.mac_none", &[])];
    }
    people
        .iter()
        .map(|m| {
            meta.pass(format!("'{m}' is an administrator"))
                .key("sum.os.accounts.admins.mac_member", &[("name", m.as_str())])
                .evidence("member", m)
                .evidence("group_size", people.len())
                .watch(Watched::new(m.as_str(), m.as_str()))
        })
        .collect()
}

#[cfg(target_os = "macos")]
mod live {
    use std::path::Path;

    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::{KCPASSWORD, LOGINWINDOW, evaluate, evaluate_admins, evaluate_guest, parse_admins};
    use crate::macos::{parse_bool, plist_value, run_tool};

    pub fn autologin(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(vec![match plist_value(LOGINWINDOW, "autoLoginUser", "raw") {
            Ok(user) => evaluate(meta, user.as_deref(), Path::new(KCPASSWORD).exists()),
            Err(e) => meta
                .error("Could not read the login window settings")
                .key("sum.os.accounts.autologin.read_error", &[])
                .evidence("plutil", e),
        }])
    }

    pub fn guest(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(vec![match plist_value(LOGINWINDOW, "GuestEnabled", "raw") {
            Ok(value) => match value.as_deref().map(parse_bool) {
                Some(None) => meta
                    .error("Could not read GuestEnabled")
                    .key("sum.os.accounts.guest.bad_value", &[])
                    .evidence("value", value.unwrap_or_default()),
                Some(Some(enabled)) => evaluate_guest(meta, Some(enabled)),
                None => evaluate_guest(meta, None),
            },
            Err(e) => {
                meta.error("Could not read the login window settings").key("sum.os.accounts.guest.read_error", &[]).evidence("plutil", e)
            }
        }])
    }

    pub fn admins(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(match run_tool(meta, "dscl", &[".", "-read", "/Groups/admin", "GroupMembership"]) {
            Ok(out) => match parse_admins(&out) {
                Some(members) => evaluate_admins(meta, &members),
                None => vec![
                    meta.error("Could not read the admin group")
                        .key("sum.os.accounts.admins.mac_read_error", &[])
                        .evidence("dscl", out.trim()),
                ],
            },
            Err(finding) => vec![finding],
        })
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;
    use crate::macos::tests::meta;

    #[test]
    fn autologin_states() {
        let m = meta(Severity::High);
        assert_eq!(evaluate(&m, Some("ali"), true).status, Status::Fail);
        assert_eq!(evaluate(&m, None, true).status, Status::Warn);
        assert_eq!(evaluate(&m, None, false).status, Status::Pass);
        assert_eq!(evaluate(&m, Some(" "), false).status, Status::Pass);
    }

    #[test]
    fn guest_and_admins() {
        let m = meta(Severity::Medium);
        assert_eq!(evaluate_guest(&m, Some(true)).status, Status::Fail);
        assert_eq!(evaluate_guest(&m, None).status, Status::Pass);

        let members = parse_admins("GroupMembership: root mswr _mbsetupuser\n").unwrap();
        assert_eq!(members, vec!["root", "mswr", "_mbsetupuser"]);
        let f = evaluate_admins(&m, &members);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].evidence["member"], "mswr");
        assert_eq!(evaluate_admins(&m, &["root".into()])[0].summary, "No user accounts are administrators");
        assert!(parse_admins("No such key: GroupMembership").is_none());
    }
}
