//! Whether an account has a desktop someone is using right now: an active
//! (connected, not disconnected) and unlocked Windows session. The agent
//! runs in session 0 and cannot see windows on people's desktops, so a
//! full-screen report is believed only from an account that could be
//! running a full-screen app at all.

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
