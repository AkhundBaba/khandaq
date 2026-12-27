//! `net.certs.roots`: a cheap audit of trusted root CAs. Counts the
//! `LocalMachine\Root` store, flags known HTTPS-interception roots, recently
//! issued self-signed roots and roots trusted only for one user account
//! (every user's when elevated or running as the service).
//! Findings stay at Info/Low/Medium: a new root is suspicious, not proof.

use std::time::Duration;

use khandaq_core::finding::Watched;
use khandaq_core::{CheckMeta, Domain, Finding, Severity};
use khandaq_time::UtcTimestamp;

use khandaq_os::users::{self, Coverage};

use crate::{NetCheck, WithSeverity, ctx_probe};

pub(crate) fn roots() -> NetCheck {
    NetCheck::with_context(
        CheckMeta {
            id: "net.certs.roots",
            title: "Trusted root certificates",
            domain: Domain::Network,
            targets: khandaq_core::Targets::WINDOWS,
            severity: Severity::Low,
            description: "An extra trusted root CA lets whoever holds its key impersonate any HTTPS site to this machine.",
            requires_admin: false,
            interval: Duration::from_secs(6 * 60 * 60),
        },
        ctx_probe!(sys::run),
    )
}

/// One certificate from a Root store.
#[derive(Debug, Clone)]
pub(crate) struct RootCert {
    pub subject: String,
    pub thumbprint: String,
    pub self_signed: bool,
    pub not_before: Option<UtcTimestamp>,
    /// When the certificate was written to the store (registry key time), if known.
    pub installed: Option<UtcTimestamp>,
    /// Trusted only via this user's `CurrentUser\Root`, not the machine store.
    pub user: Option<String>,
}

/// Subject fragments of roots installed by TLS interception / debugging proxies and known adware.
const INTERCEPTION: &[&str] = &[
    "do_not_trust",
    "fiddler",
    "mitmproxy",
    "portswigger",
    "burp",
    "charles proxy",
    "superfish",
    "edellroot",
    "komodia",
    "privdog",
    "httptoolkit",
    "proxyman",
];

pub(crate) fn interception_tool(subject: &str) -> bool {
    let s = subject.to_ascii_lowercase();
    INTERCEPTION.iter().any(|p| s.contains(p))
}

/// Self-signed roots issued within this window are unusual: public CAs are years old.
const RECENT: khandaq_time::TimeDelta = khandaq_time::TimeDelta::days(365);

fn date(d: Option<UtcTimestamp>) -> String {
    d.map(|d| d.strftime("%Y-%m-%d").to_string()).unwrap_or_else(|| "unknown".into())
}

/// By fingerprint: another certificate under a known name is a new one.
fn watched(c: &RootCert) -> Watched {
    let user = c.user.as_deref();
    Watched::new(format!("{}|{}", user.unwrap_or_default(), c.thumbprint), if c.subject.is_empty() { &c.thumbprint } else { &c.subject })
        .user(user)
        .state("thumbprint", &c.thumbprint)
}

fn describe(f: Finding, c: &RootCert) -> Finding {
    f.watch(watched(c))
        .evidence("subject", &c.subject)
        .evidence("thumbprint", &c.thumbprint)
        .evidence("not_before", date(c.not_before))
        .evidence("installed", date(c.installed))
        .evidence("store", if c.user.is_some() { r"CurrentUser\Root" } else { r"LocalMachine\Root" })
}

/// `user_only` holds the roots each user trusts beyond the machine store;
/// `coverage` says whether those are every user's or the current user's only.
pub(crate) fn assess(
    meta: &CheckMeta,
    machine: &[RootCert],
    user_only: &[RootCert],
    coverage: &Coverage,
    now: UtcTimestamp,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut ordinary = Vec::new();
    for c in machine.iter().chain(user_only) {
        let recent = c.self_signed && c.not_before.is_some_and(|nb| now - nb < RECENT);
        let f = if interception_tool(&c.subject) {
            meta.warn(format!("Trusted root '{}' belongs to an HTTPS interception tool", c.subject))
                .key("sum.net.certs.roots.interception", &[("subject", &c.subject)])
                .with_severity(Severity::Medium)
                .remediation("If you are not actively debugging HTTPS traffic, remove this certificate (certlm.msc / certmgr.msc > Trusted Root Certification Authorities).")
        } else if recent {
            meta.warn(format!("Self-signed root '{}' was issued recently ({})", c.subject, date(c.not_before)))
                .key("sum.net.certs.roots.recent", &[("subject", &c.subject), ("date", &date(c.not_before))])
                .remediation("Confirm you or your employer installed this root CA; otherwise remove it.")
        } else if let Some(user) = &c.user {
            let whose = if coverage.all_users { format!("user {user}") } else { "your user account".to_string() };
            let key = if coverage.all_users { "sum.net.certs.roots.user_only" } else { "sum.net.certs.roots.user_only.self" };
            meta.warn(format!("Root '{}' is trusted for {whose} only", c.subject))
                .key(key, &[("subject", &c.subject), ("user", user)])
                .remediation(
                    "User-only roots are uncommon; confirm the user installed it (certmgr.msc > Trusted Root Certification Authorities).",
                )
        } else {
            ordinary.push(watched(c));
            continue;
        };
        let f = describe(f, c);
        out.push(match &c.user {
            Some(user) => f.evidence("user", user).evidence("subject", users::subject(user, &c.subject)),
            None => f,
        });
    }
    let self_signed = machine.iter().filter(|c| c.self_signed).count();
    let summary = format!("{} trusted root certificates in LocalMachine\\Root, {} user-only", machine.len(), user_only.len());
    let mut total = meta
        .pass(summary)
        .key("sum.net.certs.roots.summary", &[("machine", &machine.len().to_string()), ("user_only", &user_only.len().to_string())])
        .with_severity(Severity::Info)
        .evidence("machine_roots", machine.len())
        .evidence("machine_self_signed", self_signed)
        .evidence("user_only_roots", user_only.len());
    total.watched = ordinary;
    out.push(total);
    out.into_iter().map(|f| coverage.annotate(f)).collect()
}

#[cfg(windows)]
mod sys {
    use std::collections::HashSet;

    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use khandaq_time::UtcTimestamp;
    use windows::Win32::Security::Cryptography::{
        CERT_CONTEXT, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_OPEN_STORE_FLAGS, CERT_SHA1_HASH_PROP_ID, CERT_STORE_OPEN_EXISTING_FLAG,
        CERT_STORE_PROV_REG, CERT_STORE_PROV_SYSTEM_W, CERT_STORE_READONLY_FLAG, CERT_SYSTEM_STORE_CURRENT_USER,
        CERT_SYSTEM_STORE_LOCAL_MACHINE, CertCloseStore, CertCompareCertificateName, CertEnumCertificatesInStore,
        CertGetCertificateContextProperty, CertGetNameStringW, CertOpenStore, HCERTSTORE, X509_ASN_ENCODING,
    };
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};

    use super::{RootCert, assess};
    use crate::win::{filetime_to_utc, from_wide, wide};

    const MACHINE_ROOT: &str = r"SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates";
    const USER_STORE: &str = r"SOFTWARE\Microsoft\SystemCertificates\Root";
    const USER_ROOT: &str = r"SOFTWARE\Microsoft\SystemCertificates\Root\Certificates";

    fn thumbprint(ctx: *const CERT_CONTEXT) -> String {
        let mut hash = [0u8; 20];
        let mut len = hash.len() as u32;
        match unsafe { CertGetCertificateContextProperty(ctx, CERT_SHA1_HASH_PROP_ID, Some(hash.as_mut_ptr().cast()), &mut len) } {
            Ok(()) => hash[..len as usize].iter().map(|b| format!("{b:02X}")).collect(),
            Err(_) => String::new(),
        }
    }

    fn filetime(ft: windows::Win32::Foundation::FILETIME) -> Option<khandaq_time::UtcTimestamp> {
        filetime_to_utc(((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64)
    }

    /// Registry write time of the certificate's key, i.e. roughly when it was added.
    fn installed(hive: &RegKey, base: &str, thumb: &str) -> Option<khandaq_time::UtcTimestamp> {
        let info = hive.open_subkey_with_flags(format!(r"{base}\{thumb}"), KEY_READ).ok()?.query_info().ok()?;
        let ft = info.last_write_time;
        filetime_to_utc(((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64)
    }

    /// Opens the Root system store at `location` (machine or current user).
    fn system_store(location: u32) -> Result<HCERTSTORE, CheckError> {
        let name = wide("ROOT");
        let flags = CERT_OPEN_STORE_FLAGS(location) | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG;
        unsafe { CertOpenStore(CERT_STORE_PROV_SYSTEM_W, Default::default(), None, flags, Some(name.as_ptr().cast())) }
            .map_err(|e| CheckError::Win32(format!("CertOpenStore(ROOT): {e}")))
    }

    /// Opens the registry-backed store under `key` (a user's `...\SystemCertificates\Root`).
    fn registry_store(key: &RegKey) -> Result<HCERTSTORE, CheckError> {
        let flags = CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG;
        unsafe { CertOpenStore(CERT_STORE_PROV_REG, Default::default(), None, flags, Some(key.raw_handle() as *const _)) }
            .map_err(|e| CheckError::Win32(format!("CertOpenStore(user Root): {e}")))
    }

    /// Reads `store` (and closes it), keeping certificates `keep` accepts by thumbprint.
    fn read_store(store: HCERTSTORE, user: Option<&str>, keep: impl Fn(&str) -> bool) -> Vec<RootCert> {
        let mut out = Vec::new();
        let mut ctx: *mut CERT_CONTEXT = std::ptr::null_mut();
        loop {
            ctx = unsafe { CertEnumCertificatesInStore(store, Some(ctx)) };
            if ctx.is_null() {
                break;
            }
            let thumb = thumbprint(ctx);
            if !keep(&thumb) {
                continue;
            }
            let info = unsafe { &*(*ctx).pCertInfo };
            let mut buf = [0u16; 512];
            unsafe { CertGetNameStringW(ctx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut buf)) };
            out.push(RootCert {
                subject: from_wide(&buf),
                self_signed: unsafe { CertCompareCertificateName(X509_ASN_ENCODING, &info.Subject, &info.Issuer) }.as_bool(),
                not_before: filetime(info.NotBefore),
                installed: None,
                user: user.map(str::to_string),
                thumbprint: thumb,
            });
        }
        // Enumeration ran to the end, so there is no context left to free.
        let _ = unsafe { CertCloseStore(Some(store), 0) };
        out
    }

    pub fn run(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);

        let mut machine = read_store(system_store(CERT_SYSTEM_STORE_LOCAL_MACHINE)?, None, |_| true);
        for c in &mut machine {
            c.installed = installed(&hklm, MACHINE_ROOT, &c.thumbprint);
        }
        let machine_thumbs: HashSet<String> = machine.iter().map(|c| c.thumbprint.clone()).collect();

        // Each user's own registry store holds their user-only roots. As the
        // service, CurrentUser is the SYSTEM profile, so every user's hive is read.
        let (people, coverage) = khandaq_os::users::users(ctx.is_elevated);
        let mut user_only = Vec::new();
        for person in &people {
            let Some(hive) = &person.hive else { continue };
            let Ok(root) = hive.open_subkey_with_flags(USER_STORE, KEY_READ) else { continue };
            let thumbs: HashSet<String> = root
                .open_subkey_with_flags("Certificates", KEY_READ)
                .map(|k| k.enum_keys().filter_map(Result::ok).map(|t| t.to_ascii_uppercase()).collect())
                .unwrap_or_default();
            if thumbs.is_empty() {
                continue;
            }
            let keep = |t: &str| thumbs.contains(t) && !machine_thumbs.contains(t);
            let store = if coverage.all_users { registry_store(&root)? } else { system_store(CERT_SYSTEM_STORE_CURRENT_USER)? };
            let mut certs = read_store(store, Some(&person.name), keep);
            for c in &mut certs {
                c.installed = installed(hive, USER_ROOT, &c.thumbprint);
            }
            user_only.extend(certs);
        }

        Ok(assess(meta, &machine, &user_only, &coverage, UtcTimestamp::now()))
    }
}

#[cfg(test)]
mod tests {

    use khandaq_core::Status;

    use super::*;
    use crate::test_meta;

    fn cert(subject: &str, self_signed: bool, issued: (i32, u32, u32), user: Option<&str>) -> RootCert {
        RootCert {
            subject: subject.into(),
            thumbprint: "AB".into(),
            self_signed,
            not_before: Some(UtcTimestamp::from_ymd_and_hms(issued.0, issued.1, issued.2, 0, 0, 0).unwrap()),
            installed: None,
            user: user.map(str::to_string),
        }
    }

    #[test]
    fn interception_names() {
        assert!(interception_tool("DO_NOT_TRUST_FiddlerRoot"));
        assert!(interception_tool("mitmproxy"));
        assert!(interception_tool("PortSwigger CA"));
        assert!(!interception_tool("DigiCert Global Root G2"));
    }

    #[test]
    fn findings() {
        let m = test_meta(Severity::Low);
        let now = UtcTimestamp::from_ymd_and_hms(2026, 10, 31, 0, 0, 0).unwrap();
        let machine = vec![
            cert("DigiCert Global Root G2", true, (2013, 8, 1), None),
            cert("Corp Internal Root", true, (2026, 5, 1), None),
            cert("DO_NOT_TRUST_FiddlerRoot", true, (2020, 1, 1), None),
            // Recent but not self-signed: cross-signed, not flagged.
            cert("Cross Root", false, (2026, 9, 1), None),
        ];
        let user = vec![cert("Old User Root", true, (2015, 1, 1), Some("me"))];
        let f = assess(&m, &machine, &user, &Coverage::current_user_only(), now);
        assert_eq!(f.len(), 4);
        assert!(f[0].summary.contains("Corp Internal Root"));
        assert_eq!((f[0].status, f[0].severity), (Status::Warn, Severity::Low));
        assert_eq!(f[1].severity, Severity::Medium);
        assert_eq!(f[2].evidence["store"], r"CurrentUser\Root");
        let summary = f.last().unwrap();
        assert_eq!((summary.status, summary.severity), (Status::Pass, Severity::Info));
        assert_eq!(summary.evidence["machine_roots"], "4");
        assert_eq!(summary.evidence["machine_self_signed"], "3");
    }

    /// Review P0-7: as SYSTEM only the SYSTEM profile's user store was read, so
    /// a root planted in a real user's store was missed. Each user is named.
    #[test]
    fn user_only_roots_are_reported_per_user() {
        let m = test_meta(Severity::Low);
        let now = UtcTimestamp::from_ymd_and_hms(2026, 10, 31, 0, 0, 0).unwrap();
        let user = vec![cert("Evil Root", true, (2016, 1, 1), Some("bob")), cert("mitmproxy", true, (2019, 1, 1), Some("Jürgen"))];
        let all = Coverage { all_users: true, hives_not_loaded: vec![], ..Default::default() };
        let f = assess(&m, &[], &user, &all, now);
        assert_eq!(f.len(), 3);
        assert_eq!(f[0].summary, "Root 'Evil Root' is trusted for user bob only");
        assert_eq!(f[0].evidence["subject"], r"bob\Evil Root");
        assert_eq!((f[1].severity, f[1].evidence["user"].as_str()), (Severity::Medium, "Jürgen"));
        assert!(f.iter().all(|f| f.evidence["scope"] == "all users"));
        let f = assess(&m, &[], &[], &Coverage::current_user_only(), now);
        assert_eq!(f[0].evidence["scope"], "current user only");
    }
}
