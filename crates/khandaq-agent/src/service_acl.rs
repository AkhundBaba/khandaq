//! Who may stop or reconfigure the Windows service.
//!
//! The service's DACL is set to [`HARDENED`]: SYSTEM may query, start,
//! stop and pause it; BUILTIN\Administrators have full control (Windows
//! cannot keep an administrator out, they can always take ownership);
//! interactive and service logons may only query it. No one else gets
//! stop, pause, change-config, delete, `WRITE_DAC` or `WRITE_OWNER`.
//!
//! At start, and every hour, the agent reads the DACL. Any ACE that grants
//! one of those rights to another SID counts as weakened: it is recorded in
//! the audit trail (`service.dacl.changed`, with the old and new SDDL),
//! repaired, and reported by `agent.service.protection`. An administrator
//! stopping the service is not prevented, but it is never silent: the stop
//! is recorded (`service.stopped`), and the tray says protection is off.
//!
//! Linux has no equivalent (root can always stop a unit); this module only
//! reports "not applicable" there.

// The SDDL helpers are used by the Windows half only (and tested everywhere).
#![cfg_attr(not(windows), allow(dead_code))]

use khandaq_core::{CheckMeta, Finding, Severity};
use serde::Serialize;

/// DACL the agent keeps on its service (SDDL).
pub const HARDENED: &str = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

/// SDDL rights that let a holder stop, pause, reconfigure, delete or re-permission the service.
const DANGEROUS: [&str; 6] = ["WP", "DT", "DC", "SD", "WD", "WO"];
/// Numeric equivalents: STOP 0x20, PAUSE 0x40, CHANGE_CONFIG 0x2, DELETE 0x10000, WRITE_DAC 0x40000, WRITE_OWNER 0x80000,
/// and GENERIC_ALL / GENERIC_WRITE.
const DANGEROUS_MASK: u32 = 0x20 | 0x40 | 0x2 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x1000_0000 | 0x4000_0000;
/// SIDs allowed to hold them.
const TRUSTED: [&str; 4] = ["SY", "BA", "S-1-5-18", "S-1-5-32-544"];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Change {
    pub before: String,
    pub after: String,
}

/// What [`check_and_repair`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Status {
    /// Windows with the service installed.
    pub applies: bool,
    /// The DACL as read (SDDL), before any repair.
    pub sddl: Option<String>,
    /// ACEs that grant dangerous rights to someone else.
    pub weak_aces: Vec<String>,
    pub change: Option<Change>,
    pub repaired: bool,
    pub error: Option<String>,
}

/// ACE strings of `sddl` that grant a dangerous right to an untrusted SID.
pub fn weak_aces(sddl: &str) -> Vec<String> {
    let dacl = sddl.find("D:").map_or(sddl, |i| &sddl[i + 2..]);
    let dacl = dacl.find("S:").map_or(dacl, |i| &dacl[..i]);
    let mut out = Vec::new();
    for ace in dacl.split('(').skip(1) {
        let ace = ace.trim_end_matches(')');
        let parts: Vec<&str> = ace.split(';').collect();
        if parts.len() < 6 || !(parts[0] == "A" || parts[0] == "OA") {
            continue;
        }
        let (rights, sid) = (parts[2], parts[5]);
        if TRUSTED.iter().any(|t| t.eq_ignore_ascii_case(sid)) {
            continue;
        }
        let dangerous = if let Some(hex) = rights.strip_prefix("0x").or_else(|| rights.strip_prefix("0X")) {
            u32::from_str_radix(hex, 16).is_ok_and(|m| m & DANGEROUS_MASK != 0)
        } else {
            let codes: Vec<&str> = rights.as_bytes().chunks(2).filter_map(|c| std::str::from_utf8(c).ok()).collect();
            codes.iter().any(|c| DANGEROUS.contains(c) || *c == "GA" || *c == "GW")
        };
        if dangerous {
            out.push(format!("({ace})"));
        }
    }
    out
}

/// Reads the service DACL; when weakened, records the change and (when
/// elevated) sets [`HARDENED`]. `_at_start` only changes the log wording.
pub fn check_and_repair(_at_start: bool) -> Status {
    imp::check_and_repair()
}

/// `agent.service.protection`; nothing where it does not apply.
pub fn finding(meta: &CheckMeta, s: &Status) -> Option<Finding> {
    if !s.applies {
        return None;
    }
    Some(if let Some(e) = &s.error {
        let mut f = meta
            .warn("Could not read who may stop the Al-Khandaq service")
            .key("sum.agent.service.protection.unreadable", &[])
            .evidence("error", e);
        f.severity = Severity::Low;
        f
    } else if !s.weak_aces.is_empty() && !s.repaired {
        let mut f = meta
            .fail("Accounts other than SYSTEM and Administrators may stop or reconfigure the Al-Khandaq service")
            .key("sum.agent.service.protection.weak", &[])
            .evidence("weak_aces", s.weak_aces.join(" "))
            .evidence("sddl", s.sddl.clone().unwrap_or_default())
            .remediation(format!("Run as administrator: sc.exe sdset Khandaq \"{HARDENED}\""));
        f.severity = Severity::High;
        f
    } else if s.repaired {
        let mut f = meta
            .warn("The Al-Khandaq service's permissions had been loosened; the agent restored them")
            .key("sum.agent.service.protection.restored", &[])
            .evidence("was", s.sddl.clone().unwrap_or_default())
            .evidence("weak_aces", s.weak_aces.join(" "))
            .remediation("Find out who changed the service permissions: the change is in the audit trail (khandaq audit).");
        f.severity = Severity::Medium;
        f
    } else {
        let mut f = meta
            .pass("Only SYSTEM and Administrators may stop or reconfigure the Al-Khandaq service")
            .key("sum.agent.service.protection.ok", &[]);
        f.severity = Severity::Info;
        f
    })
}

#[cfg(windows)]
mod imp {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceObjectSecurity, SC_HANDLE, SC_MANAGER_CONNECT,
        SetServiceObjectSecurity,
    };
    use windows::core::{HSTRING, PWSTR};

    use super::{Change, HARDENED, Status, weak_aces};

    const READ_CONTROL: u32 = 0x2_0000;
    const WRITE_DAC: u32 = 0x4_0000;

    struct Sc(SC_HANDLE);
    impl Drop for Sc {
        fn drop(&mut self) {
            let _ = unsafe { CloseServiceHandle(self.0) };
        }
    }

    fn read(svc: &Sc) -> Result<String, String> {
        let mut needed = 0u32;
        let _ = unsafe { QueryServiceObjectSecurity(svc.0, DACL_SECURITY_INFORMATION.0, None, 0, &mut needed) };
        if needed == 0 {
            return Err("the service security descriptor is empty".into());
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        unsafe {
            QueryServiceObjectSecurity(
                svc.0,
                DACL_SECURITY_INFORMATION.0,
                Some(PSECURITY_DESCRIPTOR(buf.as_mut_ptr().cast())),
                needed,
                &mut needed,
            )
        }
        .map_err(|e| format!("cannot read the service permissions: {e}"))?;
        let mut s = PWSTR::null();
        unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                PSECURITY_DESCRIPTOR(buf.as_mut_ptr().cast()),
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut s,
                None,
            )
        }
        .map_err(|e| format!("cannot convert the service permissions: {e}"))?;
        let text = unsafe { s.to_string() }.unwrap_or_default();
        let _ = unsafe { LocalFree(Some(HLOCAL(s.0.cast()))) };
        Ok(text)
    }

    fn write(svc: &Sc, sddl: &str) -> Result<(), String> {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(sddl), SDDL_REVISION_1, &mut sd, None) }
            .map_err(|e| format!("bad SDDL: {e}"))?;
        let r = unsafe { SetServiceObjectSecurity(svc.0, DACL_SECURITY_INFORMATION, sd) };
        let _ = unsafe { LocalFree(Some(HLOCAL(sd.0))) };
        r.map_err(|e| format!("cannot set the service permissions: {e}"))
    }

    pub fn check_and_repair() -> Status {
        let Ok(scm) = (unsafe { OpenSCManagerW(None, None, SC_MANAGER_CONNECT) }) else {
            return Status { applies: true, error: Some("cannot connect to the service manager".into()), ..Default::default() };
        };
        let scm = Sc(scm);
        let name = HSTRING::from(crate::service::SERVICE_NAME);
        let elevated = khandaq_core::platform::is_elevated();
        let access = if elevated { READ_CONTROL | WRITE_DAC } else { READ_CONTROL };
        let svc = match unsafe { OpenServiceW(scm.0, &name, access) } {
            Ok(h) => Sc(h),
            // Console runs on a machine without the service: nothing to protect.
            Err(e) if e.code() == windows::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => return Status::default(),
            Err(e) => return Status { applies: true, error: Some(format!("cannot open the service: {e}")), ..Default::default() },
        };
        let sddl = match read(&svc) {
            Ok(s) => s,
            Err(e) => return Status { applies: true, error: Some(e), ..Default::default() },
        };
        let weak = weak_aces(&sddl);
        let mut status = Status { applies: true, sddl: Some(sddl.clone()), weak_aces: weak.clone(), ..Default::default() };
        if weak.is_empty() {
            return status;
        }
        tracing::warn!(sddl = %sddl, weak = ?weak, "the service permissions let other accounts stop or reconfigure it");
        status.change = Some(Change { before: sddl, after: HARDENED.into() });
        if elevated {
            match write(&svc, HARDENED) {
                Ok(()) => {
                    tracing::warn!("service permissions restored");
                    status.repaired = true;
                }
                Err(e) => status.error = Some(e),
            }
        }
        status
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn check_and_repair() -> super::Status {
        super::Status::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hardened_and_default_dacls_have_no_weak_aces() {
        assert!(weak_aces(HARDENED).is_empty());
        // Windows' default for a new service.
        let default = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)";
        assert!(weak_aces(default).is_empty(), "SACL entries are not grants");
    }

    #[test]
    fn grants_to_others_are_weak() {
        let users_stop = format!("{HARDENED}(A;;CCLCSWRPWPLOCRRC;;;BU)");
        assert_eq!(weak_aces(&users_stop), ["(A;;CCLCSWRPWPLOCRRC;;;BU)"]);
        let everyone_all = "D:(A;;GA;;;WD)";
        assert_eq!(weak_aces(everyone_all).len(), 1);
        let hex = "D:(A;;0x20;;;S-1-5-21-1-2-3-1001)";
        assert_eq!(weak_aces(hex).len(), 1);
        let query_only = "D:(A;;0x4;;;AU)(A;;CCLCSWLOCRRC;;;AU)";
        assert!(weak_aces(query_only).is_empty());
        // Deny ACEs never weaken anything.
        assert!(weak_aces("D:(D;;WP;;;BU)").is_empty());
    }

    #[test]
    fn findings_follow_the_status() {
        let meta = {
            use khandaq_core::Check as _;
            CheckMeta { id: crate::lifecycle::SERVICE_PROTECTION_FINDING, ..crate::lifecycle::IntegrityCheck::new().meta().clone() }
        };
        assert!(finding(&meta, &Status::default()).is_none());
        let weak = Status { applies: true, weak_aces: vec!["(A;;WP;;;BU)".into()], ..Default::default() };
        assert_eq!(finding(&meta, &weak).unwrap().status, khandaq_core::Status::Fail);
        let repaired = Status { repaired: true, ..weak };
        assert_eq!(finding(&meta, &repaired).unwrap().status, khandaq_core::Status::Warn);
        let ok = Status { applies: true, ..Default::default() };
        assert_eq!(finding(&meta, &ok).unwrap().status, khandaq_core::Status::Pass);
    }
}
