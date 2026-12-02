//! Domain controller hardening (Microsoft security baseline / DISA STIG items
//! that are cheap, read-only registry and service reads): LDAP signing, SMB
//! signing, the Print Spooler and NTLMv1.
//!
//! The checks target Windows Server; on a member server they report
//! `NotApplicable` because the runner cannot tell a DC from a member server.

use khandaq_core::{Check, CheckMeta, Edition, Finding, Severity, Targets};

use crate::util::{Spec, probe, with_severity};

const LDAP_REF: &str = "https://learn.microsoft.com/troubleshoot/windows-server/active-directory/enable-ldap-signing-in-windows-server";
const SMB_REF: &str = "https://learn.microsoft.com/windows-server/storage/file-server/smb-signing";
const SPOOLER_REF: &str = "https://learn.microsoft.com/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server";
const NTLM_REF: &str = "https://learn.microsoft.com/windows/whats-new/deprecated-features";

/// First build (Windows Server 2025) that requires SMB signing by default and
/// has NTLMv1 removed.
const BUILD_2025: u32 = 26100;

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.dc.ldap_signing",
            title: "LDAP signing required (domain controller)",
            severity: Severity::High,
            description: "Without required LDAP signing, a domain controller accepts unsigned binds that can be relayed or tampered with.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build_for(Targets::WINDOWS_SERVER, probe!(live::ldap_signing)),
        Spec {
            id: "os.dc.smb_signing",
            title: "SMB signing required (domain controller)",
            severity: Severity::High,
            description: "A domain controller that does not require SMB signing allows NTLM relay against SYSVOL and other shares.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build_for(Targets::WINDOWS_SERVER, probe!(live::smb_signing)),
        Spec {
            id: "os.dc.print_spooler",
            title: "Print Spooler on a domain controller",
            severity: Severity::High,
            description: "The Print Spooler on a domain controller exposes PrintNightmare-class bugs and forced authentication (printer bug).",
            requires_admin: false,
            interval_mins: 60,
        }
        .build_for(Targets::WINDOWS_SERVER, probe!(live::print_spooler)),
        Spec {
            id: "os.dc.ntlmv1",
            title: "NTLMv1 refused (domain controller)",
            severity: Severity::High,
            description: "A domain controller that accepts LM or NTLMv1 responses lets captured hashes be cracked or relayed trivially.",
            requires_admin: false,
            interval_mins: 6 * 60,
        }
        .build_for(Targets::WINDOWS_SERVER, probe!(live::ntlmv1)),
    ]
}

/// The DC checks only apply to domain controllers.
pub fn not_a_dc(meta: &CheckMeta, edition: Edition) -> Option<Finding> {
    (edition != Edition::DomainController)
        .then(|| meta.not_applicable("This server is not a domain controller").key("sum.os.dc.not_dc", &[]))
}

fn show(v: Option<u32>) -> String {
    v.map_or("unset".into(), |v| v.to_string())
}

/// `NTDS\Parameters\LDAPServerIntegrity`: 1 (default) negotiate, 2 require.
pub fn evaluate_ldap_signing(meta: &CheckMeta, edition: Edition, integrity: Option<u32>, channel_binding: Option<u32>) -> Finding {
    if let Some(na) = not_a_dc(meta, edition) {
        return na;
    }
    let finding = if integrity == Some(2) {
        meta.pass("LDAP signing is required").key("sum.os.dc.ldap_signing.ok", &[])
    } else {
        meta.fail("The domain controller does not require LDAP signing").key("sum.os.dc.ldap_signing.off", &[])
            .remediation("Set 'Domain controller: LDAP server signing requirements' to 'Require signing' in the Default Domain Controllers Policy (after checking the 2889 events for unsigned clients).")
    };
    finding
        .evidence("LDAPServerIntegrity", show(integrity))
        .evidence("LdapEnforceChannelBinding", show(channel_binding))
        .reference(LDAP_REF)
}

/// `LanmanServer\Parameters\RequireSecuritySignature`; unset means required
/// from Windows Server 2025, not required before.
pub fn evaluate_smb_signing(meta: &CheckMeta, edition: Edition, build: u32, require: Option<u32>) -> Finding {
    if let Some(na) = not_a_dc(meta, edition) {
        return na;
    }
    let required = require.map_or(build >= BUILD_2025, |v| v == 1);
    let finding = if required {
        meta.pass("The SMB server requires signing").key("sum.os.dc.smb_signing.ok", &[])
    } else {
        meta.fail("The domain controller's SMB server does not require signing").key("sum.os.dc.smb_signing.off", &[]).remediation(
            "Set 'Microsoft network server: Digitally sign communications (always)' to Enabled in the Default Domain Controllers Policy.",
        )
    };
    finding.evidence("RequireSecuritySignature", show(require)).evidence("build", build).reference(SMB_REF)
}

/// The Spooler service's state and start mode, from `Win32_Service`.
#[derive(Debug, Clone, Default)]
pub struct ServiceState {
    pub installed: bool,
    pub running: bool,
    /// "Auto", "Manual", "Disabled".
    pub start_mode: String,
}

pub fn evaluate_print_spooler(meta: &CheckMeta, edition: Edition, s: &ServiceState) -> Finding {
    if let Some(na) = not_a_dc(meta, edition) {
        return na;
    }
    const FIX: &str = "Stop-Service Spooler; Set-Service Spooler -StartupType Disabled (or the 'Print Spooler' system service policy for domain controllers).";
    let finding = if !s.installed {
        meta.pass("The Print Spooler service is not installed").key("sum.os.dc.print_spooler.absent", &[])
    } else if s.running {
        meta.fail("The Print Spooler is running on a domain controller").key("sum.os.dc.print_spooler.running", &[]).remediation(FIX)
    } else if s.start_mode.eq_ignore_ascii_case("Disabled") {
        meta.pass("The Print Spooler is disabled").key("sum.os.dc.print_spooler.disabled", &[])
    } else {
        with_severity(meta.warn("The Print Spooler is stopped but not disabled").key("sum.os.dc.print_spooler.stopped", &[]), Severity::Low)
            .remediation(FIX)
    };
    finding.evidence("running", s.running).evidence("start_mode", &s.start_mode).reference(SPOOLER_REF)
}

/// `Lsa\LmCompatibilityLevel`: 5 refuses LM and NTLM(v1); unset means 3.
pub fn evaluate_ntlmv1(meta: &CheckMeta, edition: Edition, build: u32, level: Option<u32>) -> Finding {
    if let Some(na) = not_a_dc(meta, edition) {
        return na;
    }
    let effective = level.unwrap_or(3);
    let finding = if effective >= 5 {
        meta.pass("The domain controller refuses LM and NTLMv1 authentication").key("sum.os.dc.ntlmv1.ok", &[])
    } else if build >= BUILD_2025 {
        // NTLMv1 is removed from Windows Server 2025; the setting still documents intent.
        with_severity(
            meta.warn("LmCompatibilityLevel is below 5 (NTLMv1 itself is removed on this build)").key("sum.os.dc.ntlmv1.removed", &[]),
            Severity::Low,
        )
        .remediation("Set 'Network security: LAN Manager authentication level' to 'Send NTLMv2 response only. Refuse LM & NTLM'.")
    } else {
        meta.fail("The domain controller accepts NTLMv1 authentication").key("sum.os.dc.ntlmv1.on", &[])
            .remediation("Audit NTLMv1 use (event 4624, 'Package Name (NTLM only): NTLM V1'), then set 'Network security: LAN Manager authentication level' to 'Send NTLMv2 response only. Refuse LM & NTLM' in the Default Domain Controllers Policy.")
    };
    finding
        .evidence("LmCompatibilityLevel", show(level))
        .evidence("effective_level", effective)
        .evidence("build", build)
        .reference(NTLM_REF)
}

#[cfg(windows)]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use serde::Deserialize;

    use super::*;
    use crate::util::win;

    fn build(ctx: &CheckContext) -> u32 {
        ctx.platform.build.unwrap_or(0)
    }

    pub fn ldap_signing(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let path = r"SYSTEM\CurrentControlSet\Services\NTDS\Parameters";
        let hklm = win::hklm();
        let integrity = win::dword(&hklm, path, "LDAPServerIntegrity");
        let binding = win::dword(&hklm, path, "LdapEnforceChannelBinding");
        Ok(vec![evaluate_ldap_signing(meta, ctx.platform.edition, integrity, binding)])
    }

    pub fn smb_signing(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let require = win::dword(&win::hklm(), r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "RequireSecuritySignature");
        Ok(vec![evaluate_smb_signing(meta, ctx.platform.edition, build(ctx), require)])
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct ServiceRow {
        state: Option<String>,
        start_mode: Option<String>,
    }

    pub fn print_spooler(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if let Some(na) = not_a_dc(meta, ctx.platform.edition) {
            return Ok(vec![na]);
        }
        let rows: Vec<ServiceRow> = win::query(win::CIMV2, "SELECT State, StartMode FROM Win32_Service WHERE Name='Spooler'")?;
        let state = rows.into_iter().next().map_or_else(ServiceState::default, |r| ServiceState {
            installed: true,
            running: r.state.as_deref().is_some_and(|s| s.eq_ignore_ascii_case("Running")),
            start_mode: r.start_mode.unwrap_or_default(),
        });
        Ok(vec![evaluate_print_spooler(meta, ctx.platform.edition, &state)])
    }

    pub fn ntlmv1(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let level = win::dword(&win::hklm(), r"SYSTEM\CurrentControlSet\Control\Lsa", "LmCompatibilityLevel");
        Ok(vec![evaluate_ntlmv1(meta, ctx.platform.edition, build(ctx), level)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::platform;
    use khandaq_core::Status;

    fn meta(id: &str) -> CheckMeta {
        checks().into_iter().find(|c| c.meta().id == id).unwrap().meta().clone()
    }

    const DC: Edition = Edition::DomainController;

    #[test]
    fn targets_servers_only() {
        for c in checks() {
            let t = c.meta().targets;
            assert!(!t.includes(&platform(Edition::Workstation, 26100)));
            assert!(t.includes(&platform(Edition::Server, 20348)));
            assert!(t.includes(&platform(DC, 20348)));
        }
    }

    #[test]
    fn member_servers_are_not_applicable() {
        let server = platform(Edition::Server, 20348).edition;
        let spooler = ServiceState { installed: true, running: true, start_mode: "Auto".into() };
        assert_eq!(evaluate_ldap_signing(&meta("os.dc.ldap_signing"), server, None, None).status, Status::NotApplicable);
        assert_eq!(evaluate_smb_signing(&meta("os.dc.smb_signing"), server, 20348, Some(0)).status, Status::NotApplicable);
        assert_eq!(evaluate_print_spooler(&meta("os.dc.print_spooler"), server, &spooler).status, Status::NotApplicable);
        assert_eq!(evaluate_ntlmv1(&meta("os.dc.ntlmv1"), server, 20348, Some(1)).status, Status::NotApplicable);
    }

    #[test]
    fn ldap_signing() {
        let m = meta("os.dc.ldap_signing");
        let dc = platform(DC, 20348).edition;
        assert_eq!(evaluate_ldap_signing(&m, dc, Some(2), Some(1)).status, Status::Pass);
        let f = evaluate_ldap_signing(&m, dc, Some(1), None);
        assert_eq!((f.status, f.severity), (Status::Fail, Severity::High));
        assert_eq!(evaluate_ldap_signing(&m, dc, None, None).status, Status::Fail);
    }

    #[test]
    fn smb_signing_default_depends_on_build() {
        let m = meta("os.dc.smb_signing");
        assert_eq!(evaluate_smb_signing(&m, DC, 20348, Some(1)).status, Status::Pass);
        assert_eq!(evaluate_smb_signing(&m, DC, 20348, None).status, Status::Fail);
        assert_eq!(evaluate_smb_signing(&m, DC, 20348, Some(0)).status, Status::Fail);
        assert_eq!(evaluate_smb_signing(&m, DC, 26100, None).status, Status::Pass);
        assert_eq!(evaluate_smb_signing(&m, DC, 26100, Some(0)).status, Status::Fail);
    }

    #[test]
    fn print_spooler() {
        let m = meta("os.dc.print_spooler");
        let svc = |running, mode: &str| ServiceState { installed: true, running, start_mode: mode.into() };
        let f = evaluate_print_spooler(&m, DC, &svc(true, "Auto"));
        assert_eq!((f.status, f.severity), (Status::Fail, Severity::High));
        assert_eq!(evaluate_print_spooler(&m, DC, &svc(false, "Disabled")).status, Status::Pass);
        let stopped = evaluate_print_spooler(&m, DC, &svc(false, "Manual"));
        assert_eq!((stopped.status, stopped.severity), (Status::Warn, Severity::Low));
        assert_eq!(evaluate_print_spooler(&m, DC, &ServiceState::default()).status, Status::Pass);
    }

    #[test]
    fn ntlmv1() {
        let m = meta("os.dc.ntlmv1");
        assert_eq!(evaluate_ntlmv1(&m, DC, 20348, Some(5)).status, Status::Pass);
        let unset = evaluate_ntlmv1(&m, DC, 17763, None);
        assert_eq!((unset.status, unset.severity), (Status::Fail, Severity::High));
        assert_eq!(unset.evidence["effective_level"], "3");
        let removed = evaluate_ntlmv1(&m, DC, 26100, Some(3));
        assert_eq!((removed.status, removed.severity), (Status::Warn, Severity::Low));
    }
}
