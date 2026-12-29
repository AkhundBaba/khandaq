//! Whether an account has a desktop someone is using right now: an active
//! (connected, not disconnected) and unlocked Windows session. The agent
//! runs in session 0 and cannot see windows on people's desktops, so a
//! full-screen report is believed only from an account that could be
//! running a full-screen app at all. Also starts the tray on those desktops
//! after a self-update.

/// `account` (`DOMAIN\user`, as `acl` names it) has an active, unlocked session.
#[cfg(windows)]
pub fn has_active_desktop(account: &str) -> bool {
    use windows::Win32::System::RemoteDesktop::{
        WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW, WTSActive, WTSEnumerateSessionsW, WTSFreeMemory, WTSINFOEXW,
        WTSQuerySessionInformationW, WTSSessionInfoEx,
    };
    use windows::core::PWSTR;

    let mut list: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
    let mut count = 0u32;
    if unsafe { WTSEnumerateSessionsW(Some(WTS_CURRENT_SERVER_HANDLE), 0, 1, &mut list, &mut count) }.is_err() || list.is_null() {
        return false;
    }
    let sessions: Vec<(u32, bool)> =
        unsafe { std::slice::from_raw_parts(list, count as usize) }.iter().map(|s| (s.SessionId, s.State == WTSActive)).collect();
    unsafe { WTSFreeMemory(list.cast()) };

    sessions.into_iter().filter(|(_, active)| *active).any(|(id, _)| {
        let mut buf = PWSTR::null();
        let mut bytes = 0u32;
        if unsafe { WTSQuerySessionInformationW(Some(WTS_CURRENT_SERVER_HANDLE), id, WTSSessionInfoEx, &mut buf, &mut bytes) }.is_err()
            || buf.is_null()
        {
            return false;
        }
        let matched = if (bytes as usize) >= std::mem::size_of::<WTSINFOEXW>() {
            let info = unsafe { &*(buf.0 as *const WTSINFOEXW) };
            if info.Level == 1 {
                let l1 = unsafe { info.Data.WTSInfoExLevel1 };
                let text = |w: &[u16]| String::from_utf16_lossy(&w[..w.iter().position(|c| *c == 0).unwrap_or(w.len())]);
                session_matches(account, &text(&l1.DomainName), &text(&l1.UserName), l1.SessionState == WTSActive, l1.SessionFlags)
            } else {
                false
            }
        } else {
            false
        };
        unsafe { WTSFreeMemory(buf.0.cast()) };
        matched
    })
}

/// Starts `exe` (no arguments) as each signed-in person, on their desktop.
/// Needs LocalSystem, as the service is; a session that refuses is logged.
#[cfg(windows)]
pub fn start_on_desktops(exe: &std::path::Path) {
    use windows::Win32::System::RemoteDesktop::{
        WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW, WTSActive, WTSDisconnected, WTSEnumerateSessionsW, WTSFreeMemory,
    };

    let mut list: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
    let mut count = 0u32;
    if let Err(e) = unsafe { WTSEnumerateSessionsW(Some(WTS_CURRENT_SERVER_HANDLE), 0, 1, &mut list, &mut count) } {
        tracing::warn!(error = %e, "cannot list the sessions");
        return;
    }
    if list.is_null() {
        return;
    }
    // A disconnected session (fast user switching, remote desktop) is still signed in.
    let sessions: Vec<u32> = unsafe { std::slice::from_raw_parts(list, count as usize) }
        .iter()
        .filter(|s| s.SessionId != 0 && (s.State == WTSActive || s.State == WTSDisconnected))
        .map(|s| s.SessionId)
        .collect();
    unsafe { WTSFreeMemory(list.cast()) };
    for id in sessions {
        match start_in(id, exe) {
            Ok(()) => tracing::info!(session = id, exe = %exe.display(), "started"),
            Err(e) => tracing::warn!(session = id, exe = %exe.display(), error = %e, "could not start"),
        }
    }
}

#[cfg(windows)]
fn start_in(session: u32, exe: &std::path::Path) -> windows::core::Result<()> {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
    use windows::Win32::System::RemoteDesktop::WTSQueryUserToken;
    use windows::Win32::System::Threading::{CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, PROCESS_INFORMATION, STARTUPINFOW};
    use windows::core::{HSTRING, PCWSTR, PWSTR};

    let mut token = HANDLE::default();
    // The person's own, not elevated, token.
    unsafe { WTSQueryUserToken(session, &mut token) }?;
    let mut env: *mut core::ffi::c_void = std::ptr::null_mut();
    let started = unsafe { CreateEnvironmentBlock(&mut env, Some(token), false) }.and_then(|()| {
        let path = HSTRING::from(exe.as_os_str());
        // Quoted, and writable as the call requires.
        let mut line: Vec<u16> = format!("\"{}\"\0", exe.display()).encode_utf16().collect();
        let mut desktop: Vec<u16> = "winsta0\\default\0".encode_utf16().collect();
        let start =
            STARTUPINFOW { cb: std::mem::size_of::<STARTUPINFOW>() as u32, lpDesktop: PWSTR(desktop.as_mut_ptr()), ..Default::default() };
        let mut process = PROCESS_INFORMATION::default();
        unsafe {
            CreateProcessAsUserW(
                Some(token),
                PCWSTR(path.as_ptr()),
                Some(PWSTR(line.as_mut_ptr())),
                None,
                None,
                false,
                CREATE_UNICODE_ENVIRONMENT,
                Some(env),
                PCWSTR::null(),
                &start,
                &mut process,
            )?;
            let _ = CloseHandle(process.hThread);
            let _ = CloseHandle(process.hProcess);
        }
        Ok(())
    });
    unsafe {
        if !env.is_null() {
            let _ = DestroyEnvironmentBlock(env);
        }
        let _ = CloseHandle(token);
    }
    started
}

/// Other platforms: the tray never reports full-screen apps there.
#[cfg(not(windows))]
pub fn has_active_desktop(_account: &str) -> bool {
    false
}

/// WTS_SESSIONSTATE_UNLOCK: only an unlocked session counts (a locked one,
/// or one whose state is unknown, cannot be showing a game to anyone).
#[cfg_attr(not(windows), allow(dead_code))]
const UNLOCKED: i32 = 1;

#[cfg_attr(not(windows), allow(dead_code))]
fn session_matches(account: &str, domain: &str, user: &str, active: bool, flags: i32) -> bool {
    if !active || flags != UNLOCKED || user.is_empty() {
        return false;
    }
    let (want_domain, want_user) = account.rsplit_once('\\').unwrap_or(("", account));
    // WTS cuts the names at 20 and 17 characters; Windows user names are at
    // most 20 and NetBIOS domains 15, so a full match is expected.
    want_user.eq_ignore_ascii_case(user) && (want_domain.is_empty() || want_domain.eq_ignore_ascii_case(domain))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_same_account_in_an_active_unlocked_session_matches() {
        assert!(session_matches(r"PC\amr", "PC", "amr", true, UNLOCKED));
        assert!(session_matches(r"pc\AMR", "PC", "amr", true, UNLOCKED));
        assert!(!session_matches(r"PC\amr", "PC", "amr", true, 0), "locked");
        assert!(!session_matches(r"PC\amr", "PC", "amr", true, -1), "state unknown");
        assert!(!session_matches(r"PC\amr", "PC", "amr", false, UNLOCKED), "disconnected");
        assert!(!session_matches(r"PC\amr", "PC", "guest", true, UNLOCKED), "someone else's desktop");
        assert!(!session_matches(r"OTHER\amr", "PC", "amr", true, UNLOCKED), "same name, other domain");
        assert!(!session_matches(r"PC\amr", "", "", true, UNLOCKED), "no one signed in");
    }

    /// Runs against this machine: the account running the tests is not
    /// assumed to have a desktop (CI services do not), only that asking works.
    #[test]
    fn asking_about_a_made_up_account_says_no() {
        assert!(!has_active_desktop(r"NO-SUCH-DOMAIN\no-such-user-7f3a"));
    }
}
