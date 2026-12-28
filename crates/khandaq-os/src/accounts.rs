//! Local accounts (LOCAL ACCOUNTS section of the audit script).

use khandaq_core::finding::Watched;
use khandaq_core::{Check, CheckMeta, Edition, Finding, Severity};

use crate::util::{Spec, probe};

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.accounts.admins",
            title: "Local administrators",
            severity: Severity::Info,
            description: "Lists members of the local Administrators group so unexpected ones stand out.",
            requires_admin: false,
            interval_mins: 60,
        }
        .build(probe!(live::admins)),
        Spec {
            id: "os.accounts.guest",
            title: "Guest account disabled",
            severity: Severity::Medium,
            description: "The built-in Guest account allows sign-in without a personal account.",
            requires_admin: false,
            interval_mins: 60,
        }
        .build(probe!(live::guest)),
        Spec {
            id: "os.accounts.no_password",
            title: "Accounts without a required password",
            severity: Severity::Medium,
            description: "Enabled accounts flagged as not requiring a password may have a blank one.",
            requires_admin: false,
            interval_mins: 60,
        }
        .build(probe!(live::no_password)),
        Spec {
            id: "os.accounts.builtin_admin",
            title: "Built-in Administrator disabled",
            severity: Severity::Medium,
            description: "The built-in Administrator (RID 500) is a well-known brute-force target and is not subject to lockout.",
            requires_admin: false,
            interval_mins: 60,
        }
        .build(probe!(live::builtin_admin)),
    ]
}

/// A local user from `Win32_UserAccount`.
#[derive(Debug, Clone)]
pub struct LocalUser {
    pub name: String,
    pub sid: String,
    pub disabled: bool,
    pub password_required: bool,
}

impl LocalUser {
    fn rid(&self) -> Option<u32> {
        self.sid.rsplit('-').next()?.parse().ok()
    }
}

fn by_rid(users: &[LocalUser], rid: u32) -> Option<&LocalUser> {
    users.iter().find(|u| u.rid() == Some(rid))
}

/// A domain controller has no local SAM: `Win32_UserAccount` there returns
/// every domain account, and the RID 500 / 501 accounts are the domain's own,
/// managed in Active Directory. The local-account checks do not apply.
pub fn domain_controller_gate(meta: &CheckMeta, edition: Edition) -> Option<Finding> {
    (edition == Edition::DomainController).then(|| {
        meta.not_applicable("Domain controllers have no local accounts; review domain accounts in Active Directory")
            .key("sum.os.accounts.dc", &[])
    })
}

pub fn evaluate_guest(meta: &CheckMeta, users: &[LocalUser]) -> Finding {
    match by_rid(users, 501) {
        Some(u) if !u.disabled => meta
            .fail(format!("The Guest account '{}' is enabled", u.name))
            .key("sum.os.accounts.guest.on", &[("name", &u.name)])
            .remediation("Disable it: Computer Management > Local Users and Groups > Users > Guest > Account is disabled.")
            .evidence("account", &u.name),
        Some(u) => meta.pass("The Guest account is disabled").key("sum.os.accounts.guest.off", &[]).evidence("account", &u.name),
        None => meta.pass("No Guest account exists").key("sum.os.accounts.guest.none", &[]),
    }
}

pub fn evaluate_builtin_admin(meta: &CheckMeta, users: &[LocalUser]) -> Finding {
    match by_rid(users, 500) {
        Some(u) if !u.disabled => meta
            .fail(format!("The built-in Administrator account '{}' is enabled", u.name))
            .key("sum.os.accounts.builtin_admin.on", &[("name", &u.name)])
            .remediation(
                "Use a named administrator account instead and disable the built-in one in Computer Management > Local Users and Groups.",
            )
            .evidence("account", &u.name)
            .reference("DISA STIG WN10-SO-000005"),
        Some(u) => meta
            .pass("The built-in Administrator account is disabled")
            .key("sum.os.accounts.builtin_admin.off", &[])
            .evidence("account", &u.name),
        None => meta.pass("No built-in Administrator account found").key("sum.os.accounts.builtin_admin.none", &[]),
    }
}

pub fn evaluate_no_password(meta: &CheckMeta, users: &[LocalUser]) -> Vec<Finding> {
    let flagged: Vec<Finding> = users
        .iter()
        .filter(|u| !u.disabled && !u.password_required)
        .map(|u| {
            meta.fail(format!("Account '{}' is enabled and does not require a password", u.name))
                .key("sum.os.accounts.no_password.found", &[("name", &u.name)])
                .evidence("account", &u.name)
                .remediation("Set a password for this account (Settings > Accounts > Sign-in options), or disable it if unused.")
        })
        .collect();
    if flagged.is_empty() {
        vec![
            meta.pass("Every enabled local account requires a password")
                .key("sum.os.accounts.no_password.ok", &[])
                .evidence("accounts_checked", users.len()),
        ]
    } else {
        flagged
    }
}

/// A member of the local Administrators group.
#[derive(Debug, Clone)]
pub struct GroupMember {
    pub name: String,
    pub sid: String,
    /// "user", "group", "well-known group", "deleted account", ...
    pub kind: String,
}

pub fn evaluate_admins(meta: &CheckMeta, members: &[GroupMember]) -> Vec<Finding> {
    if members.is_empty() {
        return vec![meta.pass("The local Administrators group has no members").key("sum.os.accounts.admins.none", &[])];
    }
    members
        .iter()
        .map(|m| {
            meta.pass(format!("'{}' is a local administrator", m.name))
                .key("sum.os.accounts.admins.member", &[("name", &m.name)])
                .evidence("member", &m.name)
                .evidence("sid", &m.sid)
                .evidence("kind", &m.kind)
                .evidence("group_size", members.len())
                .watch(Watched::new(&m.sid, &m.name))
        })
        .collect()
}

#[cfg(windows)]
pub(crate) use live::{account_name, administrator_sids, group_members};

#[cfg(windows)]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use serde::Deserialize;
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::NetworkManagement::NetManagement::{
        LOCALGROUP_MEMBERS_INFO_2, MAX_PREFERRED_LENGTH, NetApiBufferFree, NetLocalGroupGetMembers,
    };
    use windows::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
    use windows::Win32::Security::{LookupAccountSidW, PSID, SID_NAME_USE};
    use windows::core::{PCWSTR, PWSTR, w};

    use super::*;
    use crate::util::win;

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct UserRow {
        name: String,
        #[serde(rename = "SID")]
        sid: String,
        disabled: Option<bool>,
        password_required: Option<bool>,
    }

    fn local_users() -> Result<Vec<LocalUser>, CheckError> {
        let rows: Vec<UserRow> =
            win::query(win::CIMV2, "SELECT Name, SID, Disabled, PasswordRequired FROM Win32_UserAccount WHERE LocalAccount = TRUE")?;
        Ok(rows
            .into_iter()
            .map(|r| LocalUser {
                name: r.name,
                sid: r.sid,
                disabled: r.disabled.unwrap_or(false),
                password_required: r.password_required.unwrap_or(true),
            })
            .collect())
    }

    pub fn guest(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if let Some(na) = domain_controller_gate(meta, ctx.platform.edition) {
            return Ok(vec![na]);
        }
        Ok(vec![evaluate_guest(meta, &local_users()?)])
    }

    pub fn builtin_admin(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if let Some(na) = domain_controller_gate(meta, ctx.platform.edition) {
            return Ok(vec![na]);
        }
        Ok(vec![evaluate_builtin_admin(meta, &local_users()?)])
    }

    pub fn no_password(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if let Some(na) = domain_controller_gate(meta, ctx.platform.edition) {
            return Ok(vec![na]);
        }
        Ok(evaluate_no_password(meta, &local_users()?))
    }

    fn win32(what: &str, e: impl std::fmt::Display) -> CheckError {
        CheckError::Win32(format!("{what}: {e}"))
    }

    /// The Administrators group name is localised, so resolve it from its well-known SID.
    fn administrators_group_name() -> Result<Vec<u16>, CheckError> {
        sid_name(w!("S-1-5-32-544"))
    }

    /// The account's name without its domain; `None` when Windows cannot resolve the SID.
    pub(crate) fn account_name(sid: &str) -> Option<String> {
        let name = sid_name(&windows::core::HSTRING::from(sid)).ok()?;
        Some(String::from_utf16_lossy(name.strip_suffix(&[0]).unwrap_or(&name)))
    }

    /// NUL-terminated name of a SID given as text.
    fn sid_name(sid: impl windows::core::Param<PCWSTR>) -> Result<Vec<u16>, CheckError> {
        unsafe {
            let mut psid = PSID::default();
            ConvertStringSidToSidW(sid, &mut psid).map_err(|e| win32("ConvertStringSidToSidW", e))?;
            let mut name = vec![0u16; 256];
            let mut domain = vec![0u16; 256];
            let (mut name_len, mut domain_len) = (name.len() as u32, domain.len() as u32);
            let mut use_ = SID_NAME_USE::default();
            let result = LookupAccountSidW(
                PCWSTR::null(),
                psid,
                Some(PWSTR(name.as_mut_ptr())),
                &mut name_len,
                Some(PWSTR(domain.as_mut_ptr())),
                &mut domain_len,
                &mut use_,
            );
            let _ = LocalFree(Some(HLOCAL(psid.0)));
            result.map_err(|e| win32("LookupAccountSidW", e))?;
            name.truncate(name_len as usize);
            name.push(0);
            Ok(name)
        }
    }

    fn sid_kind(usage: SID_NAME_USE) -> &'static str {
        match usage.0 {
            1 => "user",
            2 | 4 => "group",
            5 => "well-known group",
            6 => "deleted account",
            9 => "computer",
            _ => "other",
        }
    }

    pub fn admins(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(evaluate_admins(meta, &administrator_members()?))
    }

    /// SIDs of the local Administrators group's members.
    pub fn administrator_sids() -> Result<Vec<String>, CheckError> {
        Ok(administrator_members()?.into_iter().map(|m| m.sid).collect())
    }

    fn administrator_members() -> Result<Vec<GroupMember>, CheckError> {
        let group = administrators_group_name()?;
        group_members(&group)?.ok_or_else(|| CheckError::Win32("the Administrators group was not found".into()))
    }

    /// Members of a local group (NUL-terminated UTF-16 name); `None` if there is no such group.
    pub(crate) fn group_members(group: &[u16]) -> Result<Option<Vec<GroupMember>>, CheckError> {
        const NERR_GROUP_NOT_FOUND: u32 = 2220;
        const ERROR_NO_SUCH_ALIAS: u32 = 1376;
        let mut members = Vec::new();
        unsafe {
            let mut buf: *mut u8 = std::ptr::null_mut();
            let (mut read, mut total) = (0u32, 0u32);
            let status = NetLocalGroupGetMembers(
                PCWSTR::null(),
                PCWSTR(group.as_ptr()),
                2,
                &mut buf,
                MAX_PREFERRED_LENGTH,
                &mut read,
                &mut total,
                None,
            );
            if status == NERR_GROUP_NOT_FOUND || status == ERROR_NO_SUCH_ALIAS {
                return Ok(None);
            }
            if status != 0 {
                return Err(CheckError::Win32(format!("NetLocalGroupGetMembers failed with status {status}")));
            }
            let entries = std::slice::from_raw_parts(buf as *const LOCALGROUP_MEMBERS_INFO_2, read as usize);
            for e in entries {
                let name = e.lgrmi2_domainandname.to_string().unwrap_or_default();
                let mut sid_str = PWSTR::null();
                let sid = if ConvertSidToStringSidW(e.lgrmi2_sid, &mut sid_str).is_ok() {
                    let s = sid_str.to_string().unwrap_or_default();
                    let _ = LocalFree(Some(HLOCAL(sid_str.0.cast())));
                    s
                } else {
                    String::new()
                };
                members.push(GroupMember { name, sid, kind: sid_kind(e.lgrmi2_sidusage).to_string() });
            }
            NetApiBufferFree(Some(buf as *const _));
        }
        Ok(Some(members))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    fn meta(id: &str) -> CheckMeta {
        checks().into_iter().find(|c| c.meta().id == id).unwrap().meta().clone()
    }

    fn user(name: &str, rid: u32, disabled: bool, password_required: bool) -> LocalUser {
        LocalUser { name: name.into(), sid: format!("S-1-5-21-1-2-3-{rid}"), disabled, password_required }
    }

    fn defaults() -> Vec<LocalUser> {
        vec![
            user("Administrator", 500, true, true),
            user("Guest", 501, true, false),
            user("DefaultAccount", 503, true, false),
            user("WDAGUtilityAccount", 504, true, true),
            user("alice", 1001, false, true),
        ]
    }

    #[test]
    fn default_install_is_clean() {
        let users = defaults();
        assert_eq!(evaluate_guest(&meta("os.accounts.guest"), &users).status, Status::Pass);
        assert_eq!(evaluate_builtin_admin(&meta("os.accounts.builtin_admin"), &users).status, Status::Pass);
        let np = evaluate_no_password(&meta("os.accounts.no_password"), &users);
        assert_eq!((np.len(), np[0].status), (1, Status::Pass));
    }

    #[test]
    fn flags_enabled_risky_accounts() {
        // Renamed Guest and Administrator are still found by RID.
        let mut users = defaults();
        users[0] = user("root", 500, false, true);
        users[1] = user("visitor", 501, false, false);
        users.push(user("kiosk", 1002, false, false));

        let g = evaluate_guest(&meta("os.accounts.guest"), &users);
        assert_eq!(g.status, Status::Fail);
        assert!(g.summary.contains("visitor"));
        assert_eq!(evaluate_builtin_admin(&meta("os.accounts.builtin_admin"), &users).status, Status::Fail);

        let np = evaluate_no_password(&meta("os.accounts.no_password"), &users);
        let names: Vec<_> = np.iter().map(|f| f.evidence["account"].as_str()).collect();
        assert_eq!(names, ["visitor", "kiosk"]);
        assert!(np.iter().all(|f| f.status == Status::Fail));
    }

    #[test]
    fn local_account_checks_skip_domain_controllers() {
        use crate::util::platform;
        for id in ["os.accounts.guest", "os.accounts.builtin_admin", "os.accounts.no_password"] {
            let m = meta(id);
            assert!(domain_controller_gate(&m, platform(Edition::Workstation, 26100).edition).is_none());
            assert!(domain_controller_gate(&m, platform(Edition::Server, 20348).edition).is_none());
            let na = domain_controller_gate(&m, platform(Edition::DomainController, 20348).edition).unwrap();
            assert_eq!(na.status, Status::NotApplicable);
        }
    }

    #[test]
    fn admins_are_informational() {
        let m = meta("os.accounts.admins");
        let members = [
            GroupMember { name: "PC\\Administrator".into(), sid: "S-1-5-21-1-2-3-500".into(), kind: "user".into() },
            GroupMember { name: "PC\\alice".into(), sid: "S-1-5-21-1-2-3-1001".into(), kind: "user".into() },
        ];
        let f = evaluate_admins(&m, &members);
        assert_eq!(f.len(), 2);
        assert!(f.iter().all(|f| f.status == Status::Pass && f.severity == Severity::Info));
    }
}
