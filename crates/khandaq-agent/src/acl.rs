//! Who is on the other end of an IPC connection, and what they may do.
//!
//! Anyone who can open the pipe or socket may read: status, plans, events,
//! the audit log, acceptances, and ask for a scan. Changing the machine or
//! its recorded decisions (`apply_action`, `cancel_action`, `accept`,
//! `unaccept`, `install_licence`) needs a local administrator:
//!
//! - Windows: the client's own token, taken by impersonating it
//!   (`ImpersonateNamedPipeClient` + `OpenThreadToken`, then `RevertToSelf`),
//!   never from the client's PID, which the client controls and which can be
//!   reused. Admin means an *enabled* (not deny-only) BUILTIN\Administrators
//!   group; a non-elevated UAC token of an admin does not count. A token below
//!   Medium integrity gets no identity at all.
//! - Linux and macOS: the socket peer's uid (`SO_PEERCRED` on Linux,
//!   `getpeereid` on macOS) is 0, or the user is in group `khandaq-admin`
//!   (primary or supplementary, from the group database). On macOS, being
//!   in the `admin` group is not enough: like a non-elevated Windows
//!   administrator, such a user must use sudo or join `khandaq-admin`.
//!
//! One more case is allowed: when the agent itself is not elevated (a
//! `run --console` development run), a client running as the very same
//! account. It gains nothing it could not do itself, since actions run with
//! the agent's (that account's) rights. An elevated agent never extends this
//! to a same-account but non-elevated client, which would bypass UAC.
//! Release builds never allow this case (`cfg!(debug_assertions)`), so an
//! installed agent that somehow runs unelevated still asks for an administrator.
//!
//! The identity is also what the agent records as approver: the client's
//! `approved_by` is replaced with the verified account name.

use khandaq_core::ipc::Request;

/// Linux and macOS group whose members may approve changes (in addition to root).
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
pub const ADMIN_GROUP: &str = "khandaq-admin";

pub use khandaq_core::ipc::NEEDS_ADMIN;

/// Verified identity of an IPC client.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Peer {
    /// `DOMAIN\user` on Windows, the user name on Linux; `None` if unknown.
    pub account: Option<String>,
    /// Local administrator as defined in the module docs.
    pub admin: bool,
    /// Runs as the same account as the agent process.
    pub same_account: bool,
    /// The account's stable id: the SID string on Windows (`S-1-5-21-...`),
    /// `uid:N` on Linux. Used to record the planner and to filter per-user
    /// evidence; `None` if unknown.
    pub id: Option<String>,
}

impl Peer {
    /// Name recorded as approver: the verified account, or a placeholder
    /// that says it could not be verified.
    pub fn approver(&self) -> String {
        self.account.clone().unwrap_or_else(|| "unknown-local-user".into())
    }
}

/// Requests that change the machine or recorded decisions, or that read
/// every user's data unfiltered (the evidence report).
pub fn requires_admin(req: &Request) -> bool {
    matches!(
        req,
        Request::ApplyAction { .. }
            | Request::CancelAction { .. }
            | Request::Accept(_)
            | Request::Unaccept { .. }
            | Request::InstallLicence { .. }
            | Request::SetUpdateSettings { .. }
            | Request::SetPrivacy { .. }
            | Request::ScheduleRestart { .. }
            | Request::CancelRestart
            | Request::CollectDiagnostics
            | Request::InstallSelfUpdate { .. }
            | Request::CancelSelfUpdate
            | Request::ImportContent { .. }
            | Request::ImportRelease { .. }
            | Request::RollbackContent
            // Signed with the machine's key, and holds every user's findings.
            // Unsigned, a standard user gets the limited view of their own
            // items (see `evidence::report`).
            | Request::ComplianceReport { sign: true, .. }
    )
}

/// May `peer` make changes, given whether the agent runs elevated?
pub fn may_change(peer: &Peer, agent_elevated: bool) -> bool {
    // Compile-time gate: only development (debug) builds have the same-account case.
    peer.admin || (DEV_SAME_ACCOUNT && peer.same_account && !agent_elevated)
}

/// Whether this build lets a same-account client change an unelevated agent.
const DEV_SAME_ACCOUNT: bool = cfg!(debug_assertions);

/// The access decision for one request: `Err` carries the message for the client.
pub fn authorize(req: &Request, peer: &Peer, agent_elevated: bool) -> Result<(), &'static str> {
    if requires_admin(req) && !may_change(peer, agent_elevated) { Err(NEEDS_ADMIN) } else { Ok(()) }
}

#[cfg(windows)]
pub use win::peer_of_pipe;

#[cfg(windows)]
mod win {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        CreateWellKnownSid, EqualSid, GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, LookupAccountSidW, PSID,
        RevertToSelf, SID_NAME_USE, TOKEN_GROUPS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER, TokenGroups, TokenIntegrityLevel,
        TokenUser, WinBuiltinAdministratorsSid,
    };
    use windows::Win32::System::Pipes::ImpersonateNamedPipeClient;
    use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken};
    use windows::core::PWSTR;

    use super::Peer;

    // winnt.h group attributes.
    #[cfg(test)]
    pub const SE_GROUP_ENABLED_BY_DEFAULT: u32 = 0x2;
    pub const SE_GROUP_ENABLED: u32 = 0x4;
    pub const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x10;

    /// Group attributes that make a group count: enabled and not deny-only.
    pub fn group_grants(attributes: u32) -> bool {
        attributes & SE_GROUP_ENABLED != 0 && attributes & SE_GROUP_USE_FOR_DENY_ONLY == 0
    }

    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    /// SECURITY_MANDATORY_MEDIUM_RID.
    pub const MEDIUM_RID: u32 = 0x2000;

    /// Whether an integrity level RID may be given an identity.
    pub fn integrity_ok(rid: u32) -> bool {
        rid >= MEDIUM_RID
    }

    /// Ends impersonation when dropped. If the thread cannot go back to the
    /// service's own identity it must not run anything else: abort.
    struct Impersonation;
    impl Drop for Impersonation {
        fn drop(&mut self) {
            if unsafe { RevertToSelf() }.is_err() {
                tracing::error!("RevertToSelf failed after impersonating an IPC client; stopping");
                std::process::abort();
            }
        }
    }

    /// The client's own token, read while impersonating it. The thread token
    /// is opened with the service's rights (`OpenAsSelf`), so an
    /// identification-level client token is enough.
    fn client_token(pipe: HANDLE) -> Option<Handle> {
        if let Err(e) = unsafe { ImpersonateNamedPipeClient(pipe) } {
            tracing::warn!(error = %e, "cannot read the IPC client's identity; treating it as nobody");
            return None;
        }
        let _revert = Impersonation;
        let mut token = HANDLE::default();
        unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token) }.ok()?;
        Some(Handle(token))
    }

    /// Identity of the client on the other end of `pipe`, from its own token
    /// (not its PID). Anything that fails, and any token below Medium
    /// integrity, yields a peer with no rights.
    pub fn peer_of_pipe(pipe: HANDLE) -> Peer {
        let Some(token) = client_token(pipe) else { return Peer::default() };
        if !integrity_level(token.0).is_some_and(integrity_ok) {
            return Peer::default();
        }
        let Some(own) = open_token(unsafe { GetCurrentProcess() }) else { return Peer::default() };

        let user = token_info(token.0, TokenUser);
        let own_user = token_info(own.0, TokenUser);
        let (account, same_account, id) = match (&user, &own_user) {
            (Some(u), Some(o)) => {
                let sid = unsafe { (*(u.as_ptr() as *const TOKEN_USER)).User.Sid };
                let own_sid = unsafe { (*(o.as_ptr() as *const TOKEN_USER)).User.Sid };
                (account_name(sid), unsafe { EqualSid(sid, own_sid) }.is_ok(), sid_string(sid))
            }
            _ => (None, false, None),
        };
        Peer { account, admin: is_admin(token.0), same_account, id }
    }

    /// The token's mandatory integrity RID (last sub-authority of its label).
    fn integrity_level(token: HANDLE) -> Option<u32> {
        let buf = token_info(token, TokenIntegrityLevel)?;
        let sid = unsafe { (*(buf.as_ptr() as *const TOKEN_MANDATORY_LABEL)).Label.Sid };
        let count = unsafe { *GetSidSubAuthorityCount(sid) };
        if count == 0 {
            return None;
        }
        Some(unsafe { *GetSidSubAuthority(sid, u32::from(count) - 1) })
    }

    /// `S-1-5-21-...` for `sid`.
    pub fn sid_string(sid: PSID) -> Option<String> {
        use windows::Win32::Foundation::{HLOCAL, LocalFree};
        use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
        let mut out = PWSTR::null();
        unsafe { ConvertSidToStringSidW(sid, &mut out) }.ok()?;
        let s = unsafe { out.to_string() }.ok();
        let _ = unsafe { LocalFree(Some(HLOCAL(out.0.cast()))) };
        s
    }

    fn open_token(process: HANDLE) -> Option<Handle> {
        let mut token = HANDLE::default();
        unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }.ok()?;
        Some(Handle(token))
    }

    /// `GetTokenInformation` into an 8-byte aligned buffer.
    fn token_info(token: HANDLE, class: windows::Win32::Security::TOKEN_INFORMATION_CLASS) -> Option<Vec<u64>> {
        let mut len = 0u32;
        let _ = unsafe { GetTokenInformation(token, class, None, 0, &mut len) };
        if len == 0 {
            return None;
        }
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        unsafe { GetTokenInformation(token, class, Some(buf.as_mut_ptr().cast()), len, &mut len) }.ok()?;
        Some(buf)
    }

    fn is_admin(token: HANDLE) -> bool {
        let Some(groups) = token_info(token, TokenGroups) else { return false };
        let mut admin = [0u64; 9]; // SECURITY_MAX_SID_SIZE = 68 bytes
        let mut size = std::mem::size_of_val(&admin) as u32;
        let admin_sid = PSID(admin.as_mut_ptr().cast());
        if unsafe { CreateWellKnownSid(WinBuiltinAdministratorsSid, None, Some(admin_sid), &mut size) }.is_err() {
            return false;
        }
        let groups = groups.as_ptr() as *const TOKEN_GROUPS;
        let count = unsafe { (*groups).GroupCount } as usize;
        let entries = unsafe { std::slice::from_raw_parts((*groups).Groups.as_ptr(), count) };
        entries.iter().any(|g| unsafe { EqualSid(g.Sid, admin_sid) }.is_ok() && group_grants(g.Attributes))
    }

    fn account_name(sid: PSID) -> Option<String> {
        let mut name = [0u16; 256];
        let mut domain = [0u16; 256];
        let (mut name_len, mut domain_len) = (name.len() as u32, domain.len() as u32);
        let mut use_ = SID_NAME_USE::default();
        unsafe {
            LookupAccountSidW(
                None,
                sid,
                Some(PWSTR(name.as_mut_ptr())),
                &mut name_len,
                Some(PWSTR(domain.as_mut_ptr())),
                &mut domain_len,
                &mut use_,
            )
        }
        .ok()?;
        let name = String::from_utf16_lossy(&name[..name_len as usize]);
        let domain = String::from_utf16_lossy(&domain[..domain_len as usize]);
        Some(if domain.is_empty() { name } else { format!("{domain}\\{name}") })
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use linux::peer_of_socket;

/// Unix peer identity; the name is historical, macOS uses it too.
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod linux {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    use super::{ADMIN_GROUP, Peer};

    /// Identity from `SO_PEERCRED` (Linux) or `getpeereid` (macOS). Anything
    /// that fails yields a peer with no rights.
    pub fn peer_of_socket(stream: &UnixStream) -> Peer {
        let Some((uid, gid)) = peer_ids(stream) else { return Peer::default() };
        let user = user_name(uid);
        let groups = user.as_deref().map(|u| user_groups(u, gid)).unwrap_or_default();
        let admin_gid = crate::ipc::group_id(ADMIN_GROUP);
        Peer {
            account: Some(user.unwrap_or_else(|| format!("uid {uid}"))),
            admin: decide(uid, &groups, admin_gid),
            same_account: uid == unsafe { libc::geteuid() },
            id: Some(format!("uid:{uid}")),
        }
    }

    #[cfg(target_os = "linux")]
    fn peer_ids(stream: &UnixStream) -> Option<(u32, u32)> {
        let mut cred = libc::ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
        let mut len = size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe { libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut cred).cast(), &mut len) };
        (rc == 0).then_some((cred.uid, cred.gid))
    }

    /// The kernel records the connecting process's effective ids at `connect`.
    #[cfg(target_os = "macos")]
    fn peer_ids(stream: &UnixStream) -> Option<(u32, u32)> {
        let (mut uid, mut gid): (libc::uid_t, libc::gid_t) = (u32::MAX, u32::MAX);
        let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
        (rc == 0).then_some((uid, gid))
    }

    /// Root, or a member of the admin group (when it exists).
    pub fn decide(uid: u32, groups: &[u32], admin_gid: Option<u32>) -> bool {
        uid == 0 || admin_gid.is_some_and(|g| groups.contains(&g))
    }

    fn user_name(uid: u32) -> Option<String> {
        let mut buf = vec![0 as libc::c_char; 4096];
        loop {
            let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
            let mut result: *mut libc::passwd = std::ptr::null_mut();
            let rc = unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result) };
            if rc == libc::ERANGE && buf.len() < 1 << 20 {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            if rc != 0 || result.is_null() {
                return None;
            }
            return Some(unsafe { std::ffi::CStr::from_ptr(pwd.pw_name) }.to_string_lossy().into_owned());
        }
    }

    /// Primary and supplementary groups of `user` (`getgrouplist`).
    fn user_groups(user: &str, primary: u32) -> Vec<u32> {
        // macOS declares the group list as `c_int` rather than `gid_t`.
        #[cfg(target_os = "macos")]
        type Gid = libc::c_int;
        #[cfg(not(target_os = "macos"))]
        type Gid = libc::gid_t;
        let Ok(name) = std::ffi::CString::new(user) else { return vec![primary] };
        let mut n: libc::c_int = 64;
        loop {
            let mut groups = vec![0 as Gid; n as usize];
            let mut count = n;
            let rc = unsafe { libc::getgrouplist(name.as_ptr(), primary as Gid, groups.as_mut_ptr(), &mut count) };
            if rc >= 0 {
                groups.truncate(count as usize);
                // Gid is c_int on macOS and u32 elsewhere.
                #[allow(clippy::unnecessary_cast)]
                return groups.into_iter().map(|g| g as u32).collect();
            }
            if count <= n || n > 65536 {
                return vec![primary];
            }
            n = count;
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn root_or_admin_group_only() {
            assert!(decide(0, &[], None));
            assert!(decide(1000, &[27, 990], Some(990)));
            assert!(!decide(1000, &[27], Some(990)));
            assert!(!decide(1000, &[990], None));
        }

        #[test]
        fn socket_pair_peer_is_this_process() {
            let (a, _b) = UnixStream::pair().unwrap();
            let p = peer_of_socket(&a);
            assert!(p.same_account);
            // Root always is; anyone else only if in the group on this machine.
            let in_group = crate::ipc::group_id(ADMIN_GROUP)
                .is_some_and(|g| user_groups(p.account.as_deref().unwrap(), unsafe { libc::getegid() }).contains(&g));
            assert_eq!(p.admin, unsafe { libc::geteuid() } == 0 || in_group);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::ipc::Acceptance;

    fn peer(admin: bool, same_account: bool) -> Peer {
        Peer { account: Some("u".into()), admin, same_account, id: None }
    }

    #[test]
    fn reads_are_open_changes_need_admin() {
        let apply = Request::ApplyAction { plan_id: "x".into(), approved_by: "x".into() };
        let cancel = Request::CancelAction { run_id: "x".into() };
        let accept = Request::Accept(Acceptance {
            check_id: "a".into(),
            subject: None,
            by: "x".into(),
            at: khandaq_time::UtcTimestamp::now(),
            note: None,
            review_on: None,
        });
        let unaccept = Request::Unaccept { check_id: "a".into(), subject: None };
        for req in [&apply, &cancel, &accept, &unaccept] {
            assert!(requires_admin(req));
            assert_eq!(authorize(req, &peer(false, false), true), Err(NEEDS_ADMIN));
            assert_eq!(authorize(req, &peer(true, false), true), Ok(()));
        }
        let plan = Request::PlanAction { action_id: "a".into(), args: Default::default() };
        for req in [Request::Status, Request::ScanNow { only: None }, Request::ListActions, plan, Request::ListAcceptances] {
            assert_eq!(authorize(&req, &Peer::default(), true), Ok(()));
        }
    }

    /// `khandaq report --format html` as a standard user: the unsigned report
    /// is theirs to read; only signing (the machine's key) needs an administrator.
    #[test]
    fn an_unsigned_evidence_report_is_open_a_signed_one_is_not() {
        use khandaq_core::ipc::EvidenceFormat;
        let unsigned = Request::ComplianceReport { format: EvidenceFormat::Html, sign: false };
        let signed = Request::ComplianceReport { format: EvidenceFormat::Html, sign: true };
        assert_eq!(authorize(&unsigned, &peer(false, false), true), Ok(()));
        assert_eq!(authorize(&signed, &peer(false, false), true), Err(NEEDS_ADMIN));
        assert_eq!(authorize(&signed, &peer(true, false), true), Ok(()));
    }

    #[test]
    fn same_account_counts_only_for_an_unelevated_agent() {
        // Release builds (tests under `--release`) never allow the same-account case.
        assert_eq!(may_change(&peer(false, true), false), cfg!(debug_assertions));
        assert!(!may_change(&peer(false, true), true));
        assert!(!may_change(&peer(false, false), false));
        assert!(may_change(&peer(true, false), true));
    }

    #[test]
    fn approver_is_the_verified_account() {
        assert_eq!(peer(true, false).approver(), "u");
        assert_eq!(Peer::default().approver(), "unknown-local-user");
    }

    #[cfg(windows)]
    #[test]
    fn deny_only_admin_group_does_not_count() {
        use win::{SE_GROUP_ENABLED, SE_GROUP_ENABLED_BY_DEFAULT, SE_GROUP_USE_FOR_DENY_ONLY};
        assert!(win::group_grants(SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT));
        assert!(!win::group_grants(SE_GROUP_USE_FOR_DENY_ONLY));
        assert!(!win::group_grants(SE_GROUP_ENABLED | SE_GROUP_USE_FOR_DENY_ONLY));
        assert!(!win::group_grants(0));
    }

    #[cfg(windows)]
    #[test]
    fn below_medium_integrity_gets_no_identity() {
        assert!(!win::integrity_ok(0x0000)); // untrusted
        assert!(!win::integrity_ok(0x1000)); // low
        assert!(win::integrity_ok(win::MEDIUM_RID));
        assert!(win::integrity_ok(0x2100)); // medium plus
        assert!(win::integrity_ok(0x3000)); // high
        assert!(win::integrity_ok(0x4000)); // system
    }
}
