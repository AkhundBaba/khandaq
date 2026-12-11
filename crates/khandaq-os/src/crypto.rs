//! Windows protocol cryptography: TLS 1.3 under Schannel, .NET Framework's
//! strong-crypto switches, and the Kerberos encryption types this machine
//! allows. TLS 1.0/1.1 and RC4 in Schannel are `os.legacy.schannel`.
//!
//! All registry reads; nothing here changes a setting.

use khandaq_core::{Check, CheckMeta, Finding, Severity};

use crate::util::{Spec, probe, with_severity};

pub fn checks() -> Vec<Box<dyn Check>> {
    let s = |id, title, severity, description| Spec { id, title, severity, description, requires_admin: false, interval_mins: 12 * 60 };
    vec![
        s("os.crypto.tls13", "TLS 1.3 available", Severity::Low,
            "TLS 1.3 removes the weak ciphers and handshakes of older versions; Windows 11 and Server 2022 have it on unless a registry setting turns it off.")
            .build(probe!(live::tls13)),
        s("os.crypto.dotnet_tls", ".NET strong cryptography", Severity::Low,
            "Without SchUseStrongCrypto and SystemDefaultTlsVersions, programs built for older .NET Framework versions may still use TLS 1.0 and weak ciphers.")
            .build(probe!(live::dotnet_tls)),
        s("os.crypto.kerberos_etypes", "Kerberos encryption types", Severity::Medium,
            "Kerberos tickets this computer requests or accepts with DES or RC4 encryption can be cracked offline; allow AES only.")
            .build(probe!(live::kerberos_etypes)),
    ]
}

// -------------------------------------------------------------- TLS 1.3

/// First Windows build with TLS 1.3 in Schannel (Server 2022; Windows 11 is 22000).
pub const TLS13_BUILD: u32 = 20348;

/// One `TLS 1.3\<side>` key: `Enabled` and `DisabledByDefault`, `None` when unset.
#[derive(Debug, Clone, PartialEq)]
pub struct Side {
    pub name: &'static str,
    pub enabled: Option<u32>,
    pub disabled_by_default: Option<u32>,
}

pub fn evaluate_tls13(meta: &CheckMeta, build: Option<u32>, sides: &[Side]) -> Finding {
    if build.is_some_and(|b| b < TLS13_BUILD) {
        return meta.not_applicable("This Windows version does not support TLS 1.3").key("sum.os.crypto.tls13.unsupported", &[]);
    }
    let off: Vec<&str> =
        sides.iter().filter(|s| s.enabled == Some(0) || s.disabled_by_default.is_some_and(|d| d != 0)).map(|s| s.name).collect();
    let f = if off.is_empty() {
        meta.pass("TLS 1.3 is available").key("sum.os.crypto.tls13.on", &[])
    } else {
        let list = off.join(", ");
        meta.warn(format!("TLS 1.3 is turned off in the registry: {list}"))
            .key("sum.os.crypto.tls13.off", &[("list", &list)])
            .remediation(r"Delete the Enabled and DisabledByDefault values under HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.3 (or set Enabled to 1), then restart.")
    };
    let detail = sides
        .iter()
        .map(|s| {
            let v = |x: Option<u32>| x.map_or("default".to_string(), |v| v.to_string());
            format!("{} Enabled={} DisabledByDefault={}", s.name, v(s.enabled), v(s.disabled_by_default))
        })
        .collect::<Vec<_>>()
        .join("; ");
    f.evidence("tls13", detail).evidence("build", build.map_or("unknown".into(), |b| b.to_string()))
}

// ------------------------------------------------------------ .NET TLS

/// One installed .NET Framework registry key, e.g. `v4.0.30319 (64-bit)`.
#[derive(Debug, Clone, PartialEq)]
pub struct DotNet {
    pub label: String,
    pub strong_crypto: Option<u32>,
    pub system_default_tls: Option<u32>,
}

pub fn evaluate_dotnet(meta: &CheckMeta, frameworks: &[DotNet]) -> Finding {
    if frameworks.is_empty() {
        return meta.not_applicable(".NET Framework is not installed").key("sum.os.crypto.dotnet_tls.absent", &[]);
    }
    let names = |pick: &dyn Fn(Option<u32>) -> bool| {
        frameworks
            .iter()
            .flat_map(|f| {
                [("SchUseStrongCrypto", f.strong_crypto), ("SystemDefaultTlsVersions", f.system_default_tls)]
                    .into_iter()
                    .filter(|(_, v)| pick(*v))
                    .map(|(n, _)| format!("{n} ({})", f.label))
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    // Unset is the stock state: programs built for .NET 4.7 and later already
    // use the system's TLS versions and strong ciphers. Only an explicit 0 opts out.
    let off = names(&|v| v == Some(0));
    let all_set = names(&|v| v.is_none()).is_empty();
    let f = if !off.is_empty() {
        meta.fail(format!(".NET strong cryptography is turned off: {off}"))
            .key("sum.os.crypto.dotnet_tls.off", &[("list", &off)])
            .remediation(r"Set SchUseStrongCrypto and SystemDefaultTlsVersions to 1 (DWORD), or delete them, under HKLM\SOFTWARE\Microsoft\.NETFramework\v4.0.30319 and v2.0.50727, and the same under WOW6432Node.")
    } else if all_set {
        meta.pass(".NET programs use the system's TLS versions and strong ciphers").key("sum.os.crypto.dotnet_tls.on", &[])
    } else {
        meta.pass(".NET strong cryptography is at the Windows default").key("sum.os.crypto.dotnet_tls.default", &[])
    };
    let v = |x: Option<u32>| x.map_or("not set".to_string(), |v| v.to_string());
    let detail = frameworks
        .iter()
        .map(|f| format!("{}: SchUseStrongCrypto={} SystemDefaultTlsVersions={}", f.label, v(f.strong_crypto), v(f.system_default_tls)))
        .collect::<Vec<_>>()
        .join("; ");
    f.evidence("frameworks", detail)
}

// ------------------------------------------------------------- Kerberos

const DES_CRC: u32 = 0x1;
const DES_MD5: u32 = 0x2;
const RC4: u32 = 0x4;

/// `SupportedEncryptionTypes` (policy value first, else the Lsa one); `None`
/// and 0 both mean the Windows default.
pub fn evaluate_kerberos(meta: &CheckMeta, types: Option<u32>) -> Finding {
    let types = types.filter(|t| *t != 0);
    let fix = "Set 'Network security: Configure encryption types allowed for Kerberos' to AES128_HMAC_SHA1, AES256_HMAC_SHA1 and Future encryption types only. Check that old service accounts have AES keys first.";
    let f = match types {
        None => meta.pass("Kerberos encryption types are left at the Windows default").key("sum.os.crypto.kerberos_etypes.default", &[]),
        Some(t) if t & (DES_CRC | DES_MD5) != 0 => {
            meta.fail("Kerberos still allows DES encryption").key("sum.os.crypto.kerberos_etypes.des", &[]).remediation(fix)
        }
        Some(t) if t & RC4 != 0 => with_severity(
            meta.warn("Kerberos still allows RC4 encryption").key("sum.os.crypto.kerberos_etypes.rc4", &[]).remediation(fix),
            Severity::Low,
        ),
        Some(_) => meta.pass("Kerberos allows AES encryption only").key("sum.os.crypto.kerberos_etypes.aes", &[]),
    };
    f.evidence("supported_encryption_types", types.map_or("not set (Windows default)".into(), |t| format!("0x{t:x}")))
}

#[cfg(windows)]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::*;
    use crate::util::win;

    const TLS13: &str = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.3";

    pub fn tls13(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let hklm = win::hklm();
        let mut sides = Vec::new();
        for name in ["Server", "Client"] {
            let path = format!(r"{TLS13}\{name}");
            sides.push(Side {
                name,
                enabled: win::dword_checked(&hklm, &path, "Enabled")?,
                disabled_by_default: win::dword_checked(&hklm, &path, "DisabledByDefault")?,
            });
        }
        Ok(vec![evaluate_tls13(meta, ctx.platform.build, &sides)])
    }

    pub fn dotnet_tls(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let hklm = win::hklm();
        let mut frameworks = Vec::new();
        for (root, bits) in [(r"SOFTWARE\Microsoft\.NETFramework", "64-bit"), (r"SOFTWARE\WOW6432Node\Microsoft\.NETFramework", "32-bit")] {
            for version in ["v4.0.30319", "v2.0.50727"] {
                let path = format!(r"{root}\{version}");
                if win::open(&hklm, &path).is_none() {
                    continue;
                }
                frameworks.push(DotNet {
                    label: format!("{version} {bits}"),
                    strong_crypto: win::dword_checked(&hklm, &path, "SchUseStrongCrypto")?,
                    system_default_tls: win::dword_checked(&hklm, &path, "SystemDefaultTlsVersions")?,
                });
            }
        }
        Ok(vec![evaluate_dotnet(meta, &frameworks)])
    }

    pub fn kerberos_etypes(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let hklm = win::hklm();
        let policy = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters";
        let lsa = r"SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters";
        let types = match win::dword_checked(&hklm, policy, "SupportedEncryptionTypes")? {
            Some(t) => Some(t),
            None => win::dword_checked(&hklm, lsa, "SupportedEncryptionTypes")?,
        };
        Ok(vec![evaluate_kerberos(meta, types)])
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;

    fn meta(i: usize) -> CheckMeta {
        checks()[i].meta().clone()
    }

    #[test]
    fn tls13() {
        let m = meta(0);
        let side = |name, enabled, dbd| Side { name, enabled, disabled_by_default: dbd };
        let default = [side("Server", None, None), side("Client", None, None)];
        assert_eq!(evaluate_tls13(&m, Some(26100), &default).status, Status::Pass);
        assert_eq!(evaluate_tls13(&m, Some(19045), &default).status, Status::NotApplicable);
        let f = evaluate_tls13(&m, Some(22631), &[side("Server", Some(0), None), side("Client", Some(1), Some(1))]);
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Low));
        assert_eq!(f.summary, "TLS 1.3 is turned off in the registry: Server, Client");
        assert_eq!(evaluate_tls13(&m, Some(22631), &[side("Server", Some(1), Some(0))]).status, Status::Pass);
    }

    #[test]
    fn dotnet() {
        let m = meta(1);
        let fw = |label: &str, s, d| DotNet { label: label.into(), strong_crypto: s, system_default_tls: d };
        assert_eq!(evaluate_dotnet(&m, &[]).status, Status::NotApplicable);
        let all = [fw("v4.0.30319 64-bit", Some(1), Some(1)), fw("v4.0.30319 32-bit", Some(1), Some(1))];
        assert_eq!(evaluate_dotnet(&m, &all).status, Status::Pass);
        // Stock Windows 11: nothing set is the safe default.
        let f = evaluate_dotnet(&m, &[fw("v4.0.30319 64-bit", None, None), fw("v4.0.30319 32-bit", None, Some(1))]);
        assert_eq!((f.status, f.summary.as_str()), (Status::Pass, ".NET strong cryptography is at the Windows default"));
        assert!(f.evidence["frameworks"].contains("SchUseStrongCrypto=not set"));
        let f = evaluate_dotnet(&m, &[fw("v2.0.50727 64-bit", Some(0), None)]);
        assert_eq!(
            (f.status, f.summary.as_str()),
            (Status::Fail, ".NET strong cryptography is turned off: SchUseStrongCrypto (v2.0.50727 64-bit)")
        );
    }

    #[test]
    fn kerberos() {
        let m = meta(2);
        assert_eq!(evaluate_kerberos(&m, None).status, Status::Pass);
        let zero = evaluate_kerberos(&m, Some(0));
        assert_eq!(zero.summary_key.unwrap().key, "sum.os.crypto.kerberos_etypes.default", "0 is the Windows default, not AES only");
        assert_eq!(evaluate_kerberos(&m, Some(0x18)).status, Status::Pass);
        assert_eq!(evaluate_kerberos(&m, Some(0x7fff_fff8)).status, Status::Pass, "AES plus future types");
        let f = evaluate_kerberos(&m, Some(0x1c));
        assert_eq!((f.status, f.severity, f.evidence["supported_encryption_types"].as_str()), (Status::Warn, Severity::Low, "0x1c"));
        assert_eq!(evaluate_kerberos(&m, Some(0x1f)).status, Status::Fail);
    }
}
