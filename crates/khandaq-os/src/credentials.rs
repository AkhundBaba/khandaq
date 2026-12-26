//! Restrict administrative privileges: a unique, rotated local administrator
//! password through Windows LAPS (Essential Eight ML2) and Remote Credential
//! Guard for outgoing Remote Desktop connections (ML3).

use khandaq_core::{Check, CheckMeta, Edition, Finding, Severity, Targets};
use khandaq_time::UtcTimestamp;

use crate::util::{Spec, probe, with_severity};

const LAPS_DOCS: &str = "https://learn.microsoft.com/windows-server/identity/laps/laps-overview";

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.accounts.laps",
            title: "Local administrator password managed (LAPS)",
            severity: Severity::Low,
            description: "Windows LAPS gives each PC a unique, regularly rotated local administrator password, so one stolen password does not open every machine.",
            requires_admin: false,
            interval_mins: 12 * 60,
        }
        .build(probe!(live::laps)),
        Spec {
            id: "os.hardening.remote_credential_guard",
            title: "Remote Credential Guard",
            severity: Severity::Low,
            description: "Remote Credential Guard keeps your credentials on your own PC when you use Remote Desktop, so a compromised server cannot steal them.",
            requires_admin: false,
            interval_mins: 24 * 60,
        }
        .build_for(Targets::WINDOWS_WORKSTATION, probe!(live::remote_credential_guard)),
    ]
}

/// Windows LAPS policy, from the first source that sets it (MDM, then Group Policy).
#[derive(Debug, Clone, Default)]
pub struct LapsPolicy {
    pub source: &'static str,
    /// `BackupDirectory`: 0 disabled, 1 Microsoft Entra ID, 2 Active Directory.
    pub backup_directory: Option<u32>,
    /// `PasswordAgeDays`; Windows uses 30 when unset.
    pub password_age_days: Option<u32>,
}

/// Newest successful password backup from the LAPS event log.
#[derive(Debug, Clone, PartialEq)]
pub enum Rotation {
    At(UtcTimestamp),
    NoneRecorded,
    Unreadable(String),
}

#[allow(clippy::too_many_arguments)] // Every input is a separate reading; a struct would only rename them.
pub fn evaluate_laps(
    meta: &CheckMeta,
    edition: Edition,
    policy: Option<&LapsPolicy>,
    legacy_enabled: bool,
    rotation: &Rotation,
    elevated: bool,
    managed: bool,
    now: UtcTimestamp,
) -> Finding {
    if edition == Edition::DomainController {
        return meta.not_applicable("Domain controllers have no local accounts for LAPS to manage").key("sum.os.accounts.laps.dc", &[]);
    }
    let fix = "Configure Windows LAPS (Intune account protection or Group Policy > System > LAPS) to back up the local administrator password to Microsoft Entra ID or Active Directory.";
    let directory = policy.and_then(|p| p.backup_directory).filter(|d| matches!(d, 1 | 2));
    let f = match directory {
        Some(dir) => {
            let age_limit = i64::from(policy.and_then(|p| p.password_age_days).unwrap_or(30));
            let target = if dir == 1 { "Microsoft Entra ID" } else { "Active Directory" };
            match rotation {
                Rotation::At(t) if (now - *t).num_days() <= age_limit + age_limit / 2 => meta
                    .pass(format!("Windows LAPS manages the local administrator password (backed up to {target})"))
                    .key("sum.os.accounts.laps.on", &[("target", target)]),
                Rotation::At(t) => meta
                    .warn(format!(
                        "Windows LAPS is configured, but its last successful password backup was {} days ago",
                        (now - *t).num_days()
                    ))
                    .key("sum.os.accounts.laps.stale", &[("days", &(now - *t).num_days().to_string())])
                    .remediation(
                        "Check Event Viewer > Applications and Services Logs > Microsoft > Windows > LAPS > Operational for errors.",
                    ),
                Rotation::NoneRecorded => meta
                    .warn(format!("Windows LAPS is configured to back up to {target}, but no successful password backup is recorded"))
                    .key("sum.os.accounts.laps.never", &[("target", target)])
                    .remediation(
                        "Check the LAPS Operational event log for errors; the device must reach the directory to rotate the password.",
                    ),
                Rotation::Unreadable(_) if !elevated => meta
                    .error("Windows LAPS is configured; whether it rotated the password can only be read with administrator rights")
                    .key("sum.os.accounts.laps.needs_admin", &[])
                    .evidence("reason", khandaq_core::score::NOT_ELEVATED_REASON),
                Rotation::Unreadable(e) => meta
                    .error(format!("Windows LAPS is configured, but its event log could not be read: {e}"))
                    .key("sum.os.accounts.laps.log_unreadable", &[("error", e.as_str())]),
            }
        }
        None if legacy_enabled => meta
            .pass("Legacy Microsoft LAPS manages the local administrator password")
            .key("sum.os.accounts.laps.legacy", &[])
            .evidence("note", "legacy LAPS is deprecated; Windows LAPS replaces it and also records each rotation"),
        // LAPS stores the password in a company directory; a personal PC has none.
        None if !managed => {
            return meta
                .not_applicable("No organisation manages this PC, so there is no directory for LAPS to keep its administrator password in")
                .key("sum.os.accounts.laps.unmanaged", &[]);
        }
        None => meta
            .warn("The local administrator password is not managed by LAPS, so it may be the same on other PCs")
            .key("sum.os.accounts.laps.off", &[])
            .remediation(fix),
    };
    let f = match policy {
        Some(p) => f
            .evidence("policy_source", p.source)
            .evidence("BackupDirectory", p.backup_directory.map_or("unset".into(), |v| v.to_string()))
            .evidence("PasswordAgeDays", p.password_age_days.map_or("unset (30)".into(), |v| v.to_string())),
        None => f.evidence("policy_source", "none"),
    };
    let f = match rotation {
        Rotation::At(t) => f.evidence("last_backup", t.to_rfc3339()),
        Rotation::NoneRecorded => f.evidence("last_backup", "none recorded"),
        Rotation::Unreadable(e) => f.evidence("last_backup", format!("unreadable: {e}")),
    };
    f.evidence("legacy_laps", legacy_enabled).reference(LAPS_DOCS)
}

/// `CredentialsDelegation\RestrictedRemoteAdministration` (1 = on) and its
/// `RestrictedRemoteAdministrationType`: 1 require Restricted Admin, 2
/// require Remote Credential Guard, 3 Remote Credential Guard with Restricted
/// Admin as fallback.
pub fn evaluate_rcg(meta: &CheckMeta, enabled: Option<u32>, kind: Option<u32>) -> Finding {
    let fix = "Enable the policy System > Credentials Delegation > Restrict delegation of credentials to remote servers, \
               with 'Require Remote Credential Guard' (or 'Restrict credential delegation').";
    let f = match (enabled, kind) {
        (Some(1), Some(2)) => meta
            .pass("Remote Desktop connections must use Remote Credential Guard")
            .key("sum.os.hardening.remote_credential_guard.required", &[]),
        (Some(1), Some(3)) => meta
            .pass("Remote Desktop connections use Remote Credential Guard, or Restricted Admin when the server lacks it")
            .key("sum.os.hardening.remote_credential_guard.fallback", &[]),
        (Some(1), Some(1)) => with_severity(
            meta.warn("Remote Desktop requires Restricted Admin mode, not Remote Credential Guard")
                .key("sum.os.hardening.remote_credential_guard.restricted_admin", &[]),
            Severity::Info,
        )
        .remediation(fix),
        _ => meta
            .warn("Remote Credential Guard is not required for Remote Desktop connections")
            .key("sum.os.hardening.remote_credential_guard.off", &[])
            .remediation(fix),
    };
    let v = |v: Option<u32>| v.map_or("unset".into(), |v| v.to_string());
    f.evidence("RestrictedRemoteAdministration", v(enabled))
        .evidence("RestrictedRemoteAdministrationType", v(kind))
        .reference("https://learn.microsoft.com/windows/security/identity-protection/remote-credential-guard")
}

#[cfg(windows)]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::*;
    use crate::util::win;

    /// MDM (Intune CSP), then Group Policy, then local configuration: the order Windows LAPS reads them in.
    const POLICY_ROOTS: &[(&str, &str)] = &[
        (r"SOFTWARE\Microsoft\Policies\LAPS", "MDM"),
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS", "Group Policy"),
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config", "local configuration"),
    ];

    /// Events for a successful password update: 10018 to Active Directory, 10029 to Microsoft Entra ID.
    const ROTATED: &[u32] = &[10018, 10029];

    pub fn laps(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let hklm = win::hklm();
        let policy = POLICY_ROOTS.iter().find_map(|(path, source)| {
            let backup_directory = win::dword(&hklm, path, "BackupDirectory")?;
            Some(LapsPolicy {
                source,
                backup_directory: Some(backup_directory),
                password_age_days: win::dword(&hklm, path, "PasswordAgeDays"),
            })
        });
        let legacy = win::dword(&hklm, r"SOFTWARE\Policies\Microsoft Services\AdmPwd", "AdmPwdEnabled") == Some(1);
        let rotation = match win::latest_event("Microsoft-Windows-LAPS/Operational", ROTATED) {
            Ok(Some(t)) => Rotation::At(t),
            Ok(None) => Rotation::NoneRecorded,
            Err(e) => Rotation::Unreadable(e.to_string()),
        };
        let managed = ctx.platform.edition.is_server() || crate::identity::managed();
        Ok(vec![evaluate_laps(
            meta,
            ctx.platform.edition,
            policy.as_ref(),
            legacy,
            &rotation,
            ctx.is_elevated,
            managed,
            UtcTimestamp::now(),
        )])
    }

    pub fn remote_credential_guard(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let hklm = win::hklm();
        let key = r"SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation";
        Ok(vec![evaluate_rcg(
            meta,
            win::dword(&hklm, key, "RestrictedRemoteAdministration"),
            win::dword(&hklm, key, "RestrictedRemoteAdministrationType"),
        )])
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;
    use khandaq_time::Duration;

    use super::*;

    fn meta(id: &str) -> CheckMeta {
        checks().into_iter().find(|c| c.meta().id == id).unwrap().meta().clone()
    }

    fn now() -> UtcTimestamp {
        UtcTimestamp::from_ymd_and_hms(2026, 11, 1, 12, 0, 0).unwrap()
    }

    #[test]
    fn laps() {
        let m = meta("os.accounts.laps");
        let entra = LapsPolicy { source: "MDM", backup_directory: Some(1), password_age_days: None };
        let s = |p: Option<&LapsPolicy>, legacy, r: Rotation, elevated| {
            evaluate_laps(&m, Edition::Workstation, p, legacy, &r, elevated, true, now()).status
        };
        assert_eq!(s(Some(&entra), false, Rotation::At(now() - Duration::days(10)), false), Status::Pass);
        assert_eq!(s(Some(&entra), false, Rotation::At(now() - Duration::days(60)), false), Status::Warn);
        assert_eq!(s(Some(&entra), false, Rotation::NoneRecorded, true), Status::Warn);
        assert_eq!(s(None, false, Rotation::NoneRecorded, true), Status::Warn);
        assert_eq!(s(None, true, Rotation::NoneRecorded, true), Status::Pass);
        let disabled = LapsPolicy { backup_directory: Some(0), ..entra.clone() };
        assert_eq!(s(Some(&disabled), false, Rotation::NoneRecorded, true), Status::Warn);
        assert_eq!(
            evaluate_laps(&m, Edition::DomainController, None, false, &Rotation::NoneRecorded, true, true, now()).status,
            Status::NotApplicable
        );
        // A personal PC has no directory to keep the password in; a policy someone did set is still checked.
        let home = |p| evaluate_laps(&m, Edition::Workstation, p, false, &Rotation::NoneRecorded, true, false, now()).status;
        assert_eq!((home(None), home(Some(&entra))), (Status::NotApplicable, Status::Warn));
    }

    /// Configured but unconfirmed is never a pass; unelevated it is "needs admin".
    #[test]
    fn laps_unreadable_log() {
        let m = meta("os.accounts.laps");
        let ad = LapsPolicy { source: "Group Policy", backup_directory: Some(2), password_age_days: Some(14) };
        let r = Rotation::Unreadable("access denied".into());
        let f = evaluate_laps(&m, Edition::Workstation, Some(&ad), false, &r, false, true, now());
        assert_eq!((f.status, f.evidence["reason"].as_str()), (Status::Error, khandaq_core::score::NOT_ELEVATED_REASON));
        assert_eq!(evaluate_laps(&m, Edition::Workstation, Some(&ad), false, &r, true, true, now()).status, Status::Error);
        // A 14-day age allows 21 days before the backup counts as stale.
        assert_eq!(
            evaluate_laps(&m, Edition::Server, Some(&ad), false, &Rotation::At(now() - Duration::days(25)), true, true, now()).status,
            Status::Warn
        );
    }

    #[test]
    fn remote_credential_guard() {
        let m = meta("os.hardening.remote_credential_guard");
        assert_eq!(evaluate_rcg(&m, Some(1), Some(2)).status, Status::Pass);
        assert_eq!(evaluate_rcg(&m, Some(1), Some(3)).status, Status::Pass);
        assert_eq!(evaluate_rcg(&m, Some(1), Some(1)).status, Status::Warn);
        assert_eq!(evaluate_rcg(&m, None, None).status, Status::Warn);
        assert_eq!(evaluate_rcg(&m, Some(0), Some(2)).status, Status::Warn);
    }
}
