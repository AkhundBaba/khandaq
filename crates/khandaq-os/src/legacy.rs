//! Legacy protocols, exploit mitigations and newer Windows features with a
//! security side: Schannel TLS 1.0/1.1 and RC4, the Authenticode padding
//! check, system Exploit Protection, WSL distributions, the BlackLotus boot
//! manager revocation, and Windows Recall.
//!
//! All reads; the fixes are catalogue settings with rollback or commands.

use khandaq_core::{Check, CheckMeta, Finding, Severity};

use crate::util::{Spec, probe, with_severity};

pub fn checks() -> Vec<Box<dyn Check>> {
    let s = |id, title, severity, description, requires_admin| Spec {
        id,
        title,
        severity,
        description,
        requires_admin,
        interval_mins: 12 * 60,
    };
    vec![
        s("os.legacy.schannel", "TLS 1.0, TLS 1.1 and RC4 off", Severity::Medium,
            "TLS 1.0, TLS 1.1 and the RC4 cipher have known weaknesses; Windows should not offer them.", false)
            .build(probe!(live::schannel)),
        s("os.legacy.cert_padding", "Strict Authenticode signature check", Severity::Low,
            "Without EnableCertPaddingCheck, data can be appended to a signed file without breaking its signature (CVE-2013-3900).", false)
            .build(probe!(live::cert_padding)),
        s("os.hardening.exploit_protection", "System exploit protection", Severity::Medium,
            "DEP, SEHOP, Control Flow Guard and bottom-up ASLR make memory-corruption bugs much harder to exploit.", false)
            .build(probe!(live::exploit_protection)),
        s("os.inventory.wsl", "WSL distributions", Severity::Info,
            "Linux distributions under WSL run their own software that Windows tools do not scan or update.", false)
            .build(probe!(live::wsl)),
        s("os.update.blacklotus", "BlackLotus boot manager revocation", Severity::Medium,
            "The BlackLotus bootkit (CVE-2023-24932) uses old, vulnerable boot managers; the mitigation revokes the certificate that signed them.", true)
            .build(probe!(live::blacklotus)),
        s("os.privacy.recall", "Windows Recall snapshots", Severity::Low,
            "Recall saves screenshots of what you do; anyone signed in as you can search them.", false)
            .build(probe!(live::recall)),
    ]
}

// ---------------------------------------------------------------- Schannel

/// One Schannel protocol side as the registry sets it.
#[derive(Debug, Clone, PartialEq)]
pub struct Protocol {
    /// e.g. `TLS 1.0 Server`.
    pub name: String,
    /// `Enabled`: 0 off, anything else on; `None` = Windows default.
    pub enabled: Option<u32>,
}

/// `rc4`: the `Enabled` value of `Ciphers\RC4 128/128`; missing = off by default since Windows 10.
pub fn evaluate_schannel(meta: &CheckMeta, protocols: &[Protocol], rc4: Option<u32>) -> Finding {
    let on: Vec<&str> = protocols.iter().filter(|p| p.enabled.is_some_and(|v| v != 0)).map(|p| p.name.as_str()).collect();
    let default: Vec<&str> = protocols.iter().filter(|p| p.enabled.is_none()).map(|p| p.name.as_str()).collect();
    let rc4_on = rc4.is_some_and(|v| v != 0);
    let f = if rc4_on || !on.is_empty() {
        let mut what: Vec<&str> = on.clone();
        if rc4_on {
            what.push("RC4");
        }
        let list = what.join(", ");
        meta.fail(format!("Old protocols are turned on: {list}"))
            .key("sum.os.legacy.schannel.on", &[("list", &list)])
            .evidence("variant", "on")
    } else if !default.is_empty() {
        let list = default.join(", ");
        with_severity(
            meta.warn(format!("TLS 1.0 and 1.1 are left at the Windows default and may still be offered: {list}"))
                .key("sum.os.legacy.schannel.default", &[("list", &list)]),
            Severity::Low,
        )
        .evidence("variant", "default")
    } else {
        meta.pass("TLS 1.0, TLS 1.1 and RC4 are turned off").key("sum.os.legacy.schannel.off", &[])
    };
    let detail = protocols
        .iter()
        .map(|p| format!("{}={}", p.name, p.enabled.map_or("default".into(), |v| v.to_string())))
        .collect::<Vec<_>>()
        .join("; ");
    f.evidence("protocols", detail).evidence("rc4", rc4.map_or("default (off)".into(), |v| v.to_string()))
}

/// The value as written (REG_SZ "1" per Microsoft's guidance, or a DWORD).
pub fn evaluate_cert_padding(meta: &CheckMeta, native: Option<String>, wow: Option<String>, is_64bit: bool) -> Finding {
    let on = |v: &Option<String>| v.as_deref().is_some_and(|s| s.trim() == "1");
    let ok = on(&native) && (!is_64bit || on(&wow));
    let f = if ok {
        meta.pass("Windows checks signed files strictly (EnableCertPaddingCheck)").key("sum.os.legacy.cert_padding.on", &[])
    } else {
        meta.warn("The strict Authenticode check (EnableCertPaddingCheck) is not turned on").key("sum.os.legacy.cert_padding.off", &[])
    };
    f.evidence("native", native.unwrap_or_else(|| "not set".into()))
        .evidence("wow6432node", if is_64bit { wow.unwrap_or_else(|| "not set".into()) } else { "n/a".into() })
}

// ------------------------------------------------------ exploit protection

/// Nibble of the system `MitigationOptions` value: 1 on, 2 off, 0/3 default.
pub fn mitigation_nibble(options: &[u8], shift: u32) -> u8 {
    let mut v: u64 = 0;
    for (i, b) in options.iter().take(8).enumerate() {
        v |= u64::from(*b) << (8 * i);
    }
    ((v >> shift) & 0xF) as u8
}

/// Bit positions in `PROCESS_CREATION_MITIGATION_POLICY`.
pub const BOTTOM_UP_ASLR: u32 = 16;
pub const CONTROL_FLOW_GUARD: u32 = 40;

/// `dep_policy`: `Win32_OperatingSystem.DataExecutionPrevention_SupportPolicy`
/// (0 always off, 1 always on, 2 opt-in, 3 opt-out); `sehop_disabled`:
/// `DisableExceptionChainValidation`; `options`: system `MitigationOptions`.
pub fn evaluate_exploit_protection(meta: &CheckMeta, dep_policy: Option<u32>, sehop_disabled: Option<u32>, options: &[u8]) -> Finding {
    let mut off = Vec::new();
    if dep_policy == Some(0) {
        off.push("DEP");
    }
    if sehop_disabled == Some(1) {
        off.push("SEHOP");
    }
    if mitigation_nibble(options, CONTROL_FLOW_GUARD) == 2 {
        off.push("Control Flow Guard");
    }
    if mitigation_nibble(options, BOTTOM_UP_ASLR) == 2 {
        off.push("bottom-up ASLR");
    }
    let f = if off.is_empty() {
        meta.pass("System exploit protection (DEP, SEHOP, CFG, ASLR) is at Windows' safe defaults or stricter")
            .key("sum.os.hardening.exploit_protection.ok", &[])
    } else {
        let list = off.join(", ");
        meta.fail(format!("System exploit protection is turned off for: {list}"))
            .key("sum.os.hardening.exploit_protection.off", &[("list", &list)])
    };
    f.evidence("dep_policy", dep_policy.map_or("unknown".into(), |v| v.to_string()))
        .evidence("sehop_disabled", sehop_disabled.map_or("not set".into(), |v| v.to_string()))
        .evidence(
            "mitigation_options",
            if options.is_empty() { "not set".into() } else { options.iter().map(|b| format!("{b:02x}")).collect::<String>() },
        )
}

// ---------------------------------------------------------------- WSL

#[derive(Debug, Clone)]
pub struct Distro {
    pub user: String,
    pub name: String,
    /// 1 or 2.
    pub version: Option<u32>,
    pub path: String,
}

pub fn evaluate_wsl(meta: &CheckMeta, distros: &[Distro]) -> Vec<Finding> {
    if distros.is_empty() {
        return vec![meta.not_applicable("No WSL distributions are installed").key("sum.os.inventory.wsl.none", &[])];
    }
    distros
        .iter()
        .map(|d| {
            let v = d.version.map_or("?".into(), |v| v.to_string());
            meta.pass(format!("WSL {v} distribution '{}' for {}: keep it updated from inside Linux (sudo apt upgrade)", d.name, d.user))
                .key("sum.os.inventory.wsl.distro", &[("name", &d.name), ("user", &d.user), ("version", &v)])
                .evidence("distribution", &d.name)
                .evidence("wsl_version", v)
                .evidence("path", &d.path)
                .evidence("subject", crate::users::subject(&d.user, &d.name))
        })
        .collect()
}

// --------------------------------------------------------------- BlackLotus

/// Whether the DBX (forbidden signatures) lists the certificate that signed
/// the vulnerable boot managers: Microsoft's own verification for KB5025885.
pub fn dbx_revokes_pca2011(dbx: &[u8]) -> bool {
    let needle = b"Microsoft Windows Production PCA 2011";
    dbx.windows(needle.len()).any(|w| w == needle)
}

pub fn evaluate_blacklotus(meta: &CheckMeta, secure_boot: Option<bool>, dbx: Option<&[u8]>, available_updates: Option<u32>) -> Finding {
    let f = match (secure_boot, dbx) {
        (Some(false), _) => {
            return meta
                .not_applicable("Secure Boot is off, so the boot manager revocation does not apply")
                .key("sum.os.update.blacklotus.no_secure_boot", &[]);
        }
        (_, Some(d)) if dbx_revokes_pca2011(d) => meta
            .pass("The old boot-manager certificate (Windows Production PCA 2011) is revoked")
            .key("sum.os.update.blacklotus.revoked", &[]),
        (_, Some(_)) => with_severity(
            meta.warn("The BlackLotus mitigation is not applied: old, vulnerable boot managers can still start")
                .key("sum.os.update.blacklotus.open", &[]),
            // The default on every PC: the revocation is opt-in, cannot be undone and stops older boot media,
            // and the attack needs administrator rights or the PC in hand.
            Severity::Low,
        ),
        (_, None) => {
            return meta
                .error("Could not read the Secure Boot forbidden-signature list (DBX)")
                .key("sum.os.update.blacklotus.unreadable", &[]);
        }
    };
    f.evidence("available_updates", available_updates.map_or("not set".into(), |v| format!("{v:#x}")))
}

// -------------------------------------------------------------------- Recall

/// `feature`: the Recall optional feature's state (1 enabled, 2 disabled,
/// absent = not on this PC); `machine_off` / `users_off`: DisableAIDataAnalysis = 1.
pub fn evaluate_recall(
    meta: &CheckMeta,
    feature: Option<u32>,
    machine_off: bool,
    allow_enablement: Option<u32>,
    users_on: &[String],
) -> Finding {
    if feature.is_none() {
        return meta.not_applicable("Windows Recall is not available on this PC").key("sum.os.privacy.recall.absent", &[]);
    }
    let f = if feature != Some(1) || machine_off || allow_enablement == Some(0) {
        meta.pass("Windows Recall cannot save screen snapshots").key("sum.os.privacy.recall.off", &[])
    } else if users_on.is_empty() {
        meta.pass("Windows Recall is installed; nobody's snapshots are turned on by policy")
            .key("sum.os.privacy.recall.available", &[])
            .evidence("note", "opt-in per user")
    } else {
        let names = users_on.join(", ");
        meta.warn(format!(
            "Windows Recall is installed and not turned off by policy for: {names}; check Privacy & security > Recall & snapshots"
        ))
        .key("sum.os.privacy.recall.on", &[("users", &names)])
    };
    f.evidence("feature_state", feature.map_or("absent".into(), |v| v.to_string())).evidence("machine_policy_off", machine_off)
}

#[cfg(windows)]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use serde::Deserialize;

    use super::*;
    use crate::users;
    use crate::util::win;

    const SCHANNEL: &str = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL";

    pub fn schannel(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let h = win::hklm();
        let mut protocols = Vec::new();
        for p in ["TLS 1.0", "TLS 1.1"] {
            for side in ["Server", "Client"] {
                let enabled = win::dword_checked(&h, &format!(r"{SCHANNEL}\Protocols\{p}\{side}"), "Enabled")?;
                protocols.push(Protocol { name: format!("{p} {side}"), enabled });
            }
        }
        let rc4 = win::dword_checked(&h, &format!(r"{SCHANNEL}\Ciphers\RC4 128/128"), "Enabled")?;
        Ok(vec![evaluate_schannel(meta, &protocols, rc4)])
    }

    fn sz_or_dword(key: &str, name: &str) -> Option<String> {
        let h = win::hklm();
        win::string(&h, key, name).or_else(|| win::dword(&h, key, name).map(|v| v.to_string()))
    }

    pub fn cert_padding(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let native = sz_or_dword(r"SOFTWARE\Microsoft\Cryptography\Wintrust\Config", "EnableCertPaddingCheck");
        let wow = sz_or_dword(r"SOFTWARE\Wow6432Node\Microsoft\Cryptography\Wintrust\Config", "EnableCertPaddingCheck");
        let is_64 = win::open(&win::hklm(), r"SOFTWARE\Wow6432Node").is_some();
        Ok(vec![evaluate_cert_padding(meta, native, wow, is_64)])
    }

    #[derive(Deserialize)]
    struct Os {
        #[serde(rename = "DataExecutionPrevention_SupportPolicy")]
        dep: Option<u8>,
    }

    pub fn exploit_protection(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let rows: Vec<Os> = win::query(win::CIMV2, "SELECT DataExecutionPrevention_SupportPolicy FROM Win32_OperatingSystem")?;
        let dep = rows.first().and_then(|r| r.dep).map(u32::from);
        let kernel = r"SYSTEM\CurrentControlSet\Control\Session Manager\kernel";
        let h = win::hklm();
        let sehop = win::dword_checked(&h, kernel, "DisableExceptionChainValidation")?;
        let options =
            win::open(&h, kernel).and_then(|k| k.get_raw_value("MitigationOptions").ok()).map(|v| v.bytes.to_vec()).unwrap_or_default();
        Ok(vec![evaluate_exploit_protection(meta, dep, sehop, &options)])
    }

    pub fn wsl(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let (people, coverage) = users::users(ctx.is_elevated);
        let mut distros = Vec::new();
        for u in &people {
            let Some(hive) = &u.hive else { continue };
            let Some(lxss) = win::open(hive, r"Software\Microsoft\Windows\CurrentVersion\Lxss") else { continue };
            for id in lxss.enum_keys().filter_map(Result::ok) {
                let Ok(k) = lxss.open_subkey(&id) else { continue };
                let Ok(name) = k.get_value::<String, _>("DistributionName") else { continue };
                distros.push(Distro {
                    user: u.name.clone(),
                    name,
                    version: k.get_value::<u32, _>("Version").ok(),
                    path: k.get_value::<String, _>("BasePath").unwrap_or_default(),
                });
            }
        }
        Ok(evaluate_wsl(meta, &distros).into_iter().map(|f| coverage.annotate(f)).collect())
    }

    /// Reads a UEFI variable; needs SeSystemEnvironmentPrivilege (admin).
    fn firmware_var(name: &str, guid: &str) -> Option<Vec<u8>> {
        use windows::Win32::Foundation::{CloseHandle, HANDLE, LUID};
        use windows::Win32::Security::{
            AdjustTokenPrivileges, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
        };
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        use windows::Win32::System::WindowsProgramming::GetFirmwareEnvironmentVariableW;
        use windows::core::{HSTRING, w};
        unsafe {
            let mut token = HANDLE::default();
            OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token).ok()?;
            let mut luid = LUID::default();
            let ok = LookupPrivilegeValueW(None, w!("SeSystemEnvironmentPrivilege"), &mut luid).is_ok();
            if ok {
                let mut tp = TOKEN_PRIVILEGES { PrivilegeCount: 1, ..Default::default() };
                tp.Privileges[0].Luid = luid;
                tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
                let _ = AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None);
            }
            let _ = CloseHandle(token);
            let mut buf = vec![0u8; 256 * 1024];
            let n = GetFirmwareEnvironmentVariableW(
                &HSTRING::from(name),
                &HSTRING::from(guid),
                Some(buf.as_mut_ptr().cast()),
                buf.len() as u32,
            );
            (n > 0).then(|| {
                buf.truncate(n as usize);
                buf
            })
        }
    }

    /// EFI_IMAGE_SECURITY_DATABASE_GUID, the namespace of db and dbx.
    const SECURITY_DB: &str = "{d719b2cb-3d3a-4596-a3bc-dad00e67656f}";

    pub fn blacklotus(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let h = win::hklm();
        let secure_boot = win::dword(&h, r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled").map(|v| v == 1);
        if secure_boot == Some(false) {
            return Ok(vec![evaluate_blacklotus(meta, secure_boot, None, None)]);
        }
        let dbx = firmware_var("dbx", SECURITY_DB);
        let available = win::dword(&h, r"SYSTEM\CurrentControlSet\Control\SecureBoot", "AvailableUpdates");
        if secure_boot.is_none() && dbx.is_none() {
            return Ok(vec![
                meta.not_applicable("This PC does not boot with UEFI Secure Boot").key("sum.os.update.blacklotus.no_secure_boot", &[]),
            ]);
        }
        Ok(vec![evaluate_blacklotus(meta, secure_boot, dbx.as_deref(), available)])
    }

    const AI_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI";

    pub fn recall(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let feature = win::optional_features(&["Recall"]).ok().and_then(|v| v.into_iter().next()).map(|(_, s)| s).filter(|s| *s != 3);
        let h = win::hklm();
        let machine_off = win::dword(&h, AI_POLICY, "DisableAIDataAnalysis") == Some(1);
        let allow = win::dword(&h, AI_POLICY, "AllowRecallEnablement");
        let (people, coverage) = users::users(ctx.is_elevated);
        // Recall is opt-in per user; without a policy turning it off, each user can enable it.
        let users_on: Vec<String> = people
            .iter()
            .filter(|u| {
                u.hive
                    .as_ref()
                    .is_some_and(|hv| win::dword(hv, r"Software\Policies\Microsoft\Windows\WindowsAI", "DisableAIDataAnalysis") != Some(1))
            })
            .map(|u| u.name.clone())
            .collect();
        Ok(vec![coverage.annotate(evaluate_recall(meta, feature, machine_off, allow, &users_on))])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    fn meta(id: &str) -> CheckMeta {
        checks().into_iter().find(|c| c.meta().id == id).unwrap().meta().clone()
    }

    #[test]
    fn schannel() {
        let m = meta("os.legacy.schannel");
        let p = |n: &str, e| Protocol { name: n.into(), enabled: e };
        let off = [p("TLS 1.0 Server", Some(0)), p("TLS 1.0 Client", Some(0)), p("TLS 1.1 Server", Some(0)), p("TLS 1.1 Client", Some(0))];
        assert_eq!(evaluate_schannel(&m, &off, None).status, Status::Pass);
        assert_eq!(evaluate_schannel(&m, &off, Some(0xffff_ffff)).status, Status::Fail);
        let defaults = [p("TLS 1.0 Server", None), p("TLS 1.0 Client", Some(0))];
        let f = evaluate_schannel(&m, &defaults, None);
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Low));
        assert_eq!(evaluate_schannel(&m, &[p("TLS 1.0 Server", Some(1))], None).evidence["variant"], "on");
    }

    #[test]
    fn cert_padding() {
        let m = meta("os.legacy.cert_padding");
        assert_eq!(evaluate_cert_padding(&m, Some("1".into()), Some("1".into()), true).status, Status::Pass);
        assert_eq!(evaluate_cert_padding(&m, Some("1".into()), None, true).status, Status::Warn);
        assert_eq!(evaluate_cert_padding(&m, Some("1".into()), None, false).status, Status::Pass);
        assert_eq!(evaluate_cert_padding(&m, None, None, true).status, Status::Warn);
    }

    #[test]
    fn exploit_protection() {
        let m = meta("os.hardening.exploit_protection");
        assert_eq!(evaluate_exploit_protection(&m, Some(2), None, &[]).status, Status::Pass);
        assert_eq!(evaluate_exploit_protection(&m, Some(0), None, &[]).status, Status::Fail);
        assert_eq!(evaluate_exploit_protection(&m, Some(3), Some(1), &[]).status, Status::Fail);
        // CFG off: nibble 2 at bit 40, i.e. byte 5 = 0x02.
        let cfg_off = [0, 0, 0, 0, 0, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(mitigation_nibble(&cfg_off, CONTROL_FLOW_GUARD), 2);
        assert!(evaluate_exploit_protection(&m, Some(2), None, &cfg_off).summary.contains("Control Flow Guard"));
        // Bottom-up ASLR on (1 at bit 16): fine.
        let aslr_on = [0, 0, 0x01, 0, 0, 0, 0, 0];
        assert_eq!(evaluate_exploit_protection(&m, Some(2), None, &aslr_on).status, Status::Pass);
    }

    #[test]
    fn wsl_and_recall() {
        let m = meta("os.inventory.wsl");
        assert_eq!(evaluate_wsl(&m, &[])[0].status, Status::NotApplicable);
        let d = Distro { user: "bob".into(), name: "Ubuntu-24.04".into(), version: Some(2), path: "C:\\x".into() };
        let f = evaluate_wsl(&m, &[d]);
        assert_eq!((f[0].status, f[0].evidence["subject"].as_str()), (Status::Pass, "bob\\Ubuntu-24.04"));
        let m = meta("os.privacy.recall");
        assert_eq!(evaluate_recall(&m, None, false, None, &[]).status, Status::NotApplicable);
        assert_eq!(evaluate_recall(&m, Some(1), true, None, &["bob".into()]).status, Status::Pass);
        assert_eq!(evaluate_recall(&m, Some(1), false, None, &["bob".into()]).status, Status::Warn);
    }

    #[test]
    fn blacklotus() {
        let m = meta("os.update.blacklotus");
        let mut dbx = vec![0u8; 64];
        let open = evaluate_blacklotus(&m, Some(true), Some(&dbx), None);
        assert_eq!((open.status, open.severity), (Status::Warn, Severity::Low));
        dbx.extend_from_slice(b"..CN=Microsoft Windows Production PCA 2011..");
        assert_eq!(evaluate_blacklotus(&m, Some(true), Some(&dbx), None).status, Status::Pass);
        assert_eq!(evaluate_blacklotus(&m, Some(false), None, None).status, Status::NotApplicable);
        assert_eq!(evaluate_blacklotus(&m, Some(true), None, None).status, Status::Error);
    }
}
