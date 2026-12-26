//! `net.proxy.settings`: WinHTTP and per-user WinINet proxy / PAC settings.
//! A proxy or PAC script sees (and, with a trusted root, can read) all web
//! traffic, so any configured one is reported for the user to confirm.

use std::time::Duration;

use khandaq_core::{CheckMeta, Domain, Finding, Severity};

use khandaq_os::users::{self, Coverage};

use crate::{NetCheck, WithSeverity, ctx_probe};

pub(crate) fn settings() -> NetCheck {
    NetCheck::with_context(
        CheckMeta {
            id: "net.proxy.settings",
            title: "Proxy settings",
            domain: Domain::Network,
            targets: khandaq_core::Targets::WINDOWS,
            severity: Severity::Medium,
            description: "Malware sets a proxy or PAC script to intercept web traffic; any configured proxy should be one you recognise.",
            requires_admin: false,
            interval: Duration::from_secs(15 * 60),
        },
        ctx_probe!(sys::run),
    )
}

/// One user's WinINet settings (their HKCU `Internet Settings`).
#[derive(Debug, Clone, Default)]
pub(crate) struct UserProxy {
    pub user: String,
    /// The user's SID, when every profile was read (the agent's scan).
    pub sid: Option<String>,
    /// `ProxyEnable` = 1.
    pub enabled: bool,
    pub server: Option<String>,
    pub pac: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ProxyConfig {
    /// Every user whose settings were read; see `coverage`.
    pub users: Vec<UserProxy>,
    pub coverage: Coverage,
    /// Machine-wide WinHTTP named proxy (`netsh winhttp show proxy`).
    pub winhttp_proxy: Option<String>,
    pub winhttp_bypass: Option<String>,
}

/// True when every proxy in a `host:port` or `http=host:port;https=...` list is on this machine.
pub(crate) fn is_local_proxy(server: &str) -> bool {
    server.split(';').filter(|s| !s.trim().is_empty()).all(|entry| {
        let target = entry.rsplit('=').next().unwrap_or(entry).trim();
        let target = target.split("://").last().unwrap_or(target);
        let host = if let Some(rest) = target.strip_prefix('[') {
            rest.split(']').next().unwrap_or(rest)
        } else {
            target.split(':').next().unwrap_or(target)
        };
        host.eq_ignore_ascii_case("localhost") || host.starts_with("127.") || host == "::1"
    })
}

pub(crate) fn assess(meta: &CheckMeta, c: &ProxyConfig) -> Vec<Finding> {
    let mut out = Vec::new();
    for u in &c.users {
        // Named users when every profile was read; "your user account" for an unelevated scan.
        let whose = if c.coverage.all_users { format!("user {}", u.user) } else { "your user account".to_string() };
        // Key suffix: the named user, or the account running the scan.
        let who = if c.coverage.all_users { "user" } else { "self" };
        let tag = |f: Finding, item: &str| {
            let f = f.evidence("user", &u.user).evidence("subject", users::subject(&u.user, item));
            match &u.sid {
                Some(sid) => f.evidence("sid", sid),
                None => f,
            }
        };
        if let Some(server) = u.server.as_deref().filter(|s| u.enabled && !s.trim().is_empty()) {
            let local = is_local_proxy(server);
            let f = meta
                .warn(format!("A proxy is set for {whose}: {server}"))
                .key(format!("sum.net.proxy.settings.proxy.{who}"), &[("user", &u.user), ("proxy", server)])
                .evidence("source", "WinINet (per user)")
                .evidence("proxy", server)
                .evidence("local", local)
                .remediation(if local {
                    "A proxy on this machine is usually a debugging or security tool; confirm you recognise it, otherwise turn it off in Settings > Network & internet > Proxy."
                } else {
                    "Confirm the proxy belongs to your employer or a tool you installed; otherwise turn it off in Settings > Network & internet > Proxy."
                });
            out.push(tag(f, "proxy"));
        }
        if let Some(pac) = u.pac.as_deref().filter(|s| !s.trim().is_empty()) {
            let plain_http = pac.to_ascii_lowercase().starts_with("http://");
            let f = meta
                .warn(format!("A proxy auto-config (PAC) script is set for {whose}: {pac}"))
                .key(format!("sum.net.proxy.settings.pac.{who}"), &[("user", &u.user), ("url", pac)])
                .evidence("source", "WinINet AutoConfigURL (per user)")
                .evidence("pac_url", pac)
                .evidence("plain_http", plain_http)
                .remediation("Confirm the PAC script belongs to your employer; otherwise turn off 'Use setup script' in Settings > Network & internet > Proxy.");
            // A PAC file fetched over plain HTTP can itself be swapped by anyone on the network.
            out.push(tag(if plain_http { f.with_severity(Severity::High) } else { f }, "pac"));
        }
    }
    if let Some(proxy) = c.winhttp_proxy.as_deref().filter(|s| !s.trim().is_empty()) {
        out.push(
            meta.warn(format!("A machine-wide WinHTTP proxy is set: {proxy}"))
                .key("sum.net.proxy.settings.winhttp", &[("proxy", proxy)])
                .evidence("source", "WinHTTP")
                .evidence("proxy", proxy)
                .evidence("bypass", c.winhttp_bypass.as_deref().unwrap_or(""))
                .evidence("local", is_local_proxy(proxy))
                .remediation("Confirm the proxy is expected; an administrator can clear it with 'netsh winhttp reset proxy'."),
        );
    }
    if out.is_empty() {
        out.push(
            meta.pass("No proxy or PAC script is configured")
                .key("sum.net.proxy.settings.none", &[])
                .evidence("users_checked", c.users.len()),
        );
    }
    out.into_iter().map(|f| c.coverage.annotate(f)).collect()
}

#[cfg(windows)]
mod sys {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use windows::Win32::Foundation::{GlobalFree, HGLOBAL};
    use windows::Win32::Networking::WinHttp::{WINHTTP_ACCESS_TYPE_NAMED_PROXY, WINHTTP_PROXY_INFO, WinHttpGetDefaultProxyConfiguration};
    use windows::core::PWSTR;
    use winreg::enums::KEY_READ;

    use super::{ProxyConfig, UserProxy, assess};
    use crate::win::pwstr;

    fn take(p: PWSTR) -> Option<String> {
        if p.is_null() {
            return None;
        }
        let s = pwstr(p);
        unsafe {
            let _ = GlobalFree(Some(HGLOBAL(p.0.cast())));
        }
        Some(s)
    }

    pub fn run(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        // As the service, HKCU is the SYSTEM profile; read every signed-in user's hive instead.
        let (people, coverage) = khandaq_os::users::users(ctx.is_elevated);
        let mut cfg = ProxyConfig { coverage, ..Default::default() };
        for person in people {
            let Some(key) = person
                .hive
                .as_ref()
                .and_then(|h| h.open_subkey_with_flags(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings", KEY_READ).ok())
            else {
                continue;
            };
            cfg.users.push(UserProxy {
                user: person.name,
                sid: person.sid,
                enabled: key.get_value::<u32, _>("ProxyEnable").is_ok_and(|v| v == 1),
                server: key.get_value("ProxyServer").ok(),
                pac: key.get_value("AutoConfigURL").ok(),
            });
        }

        let mut info = WINHTTP_PROXY_INFO::default();
        unsafe { WinHttpGetDefaultProxyConfiguration(&mut info) }
            .map_err(|e| CheckError::Win32(format!("WinHttpGetDefaultProxyConfiguration: {e}")))?;
        let proxy = take(info.lpszProxy);
        let bypass = take(info.lpszProxyBypass);
        if info.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY {
            cfg.winhttp_proxy = proxy;
            cfg.winhttp_bypass = bypass;
        }
        Ok(assess(meta, &cfg))
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;
    use crate::test_meta;

    #[test]
    fn local_proxy_detection() {
        assert!(is_local_proxy("127.0.0.1:8888"));
        assert!(is_local_proxy("http=127.0.0.1:8080;https=localhost:8080"));
        assert!(is_local_proxy("[::1]:3128"));
        assert!(!is_local_proxy("proxy.corp.example:3128"));
        assert!(!is_local_proxy("http=127.0.0.1:8080;https=10.0.0.5:8080"));
    }

    #[test]
    fn findings() {
        let m = test_meta(Severity::Medium);
        assert_eq!(assess(&m, &ProxyConfig::default())[0].status, Status::Pass);

        // A server left behind with ProxyEnable=0 is inactive.
        let me = |enabled, server: Option<&str>, pac: Option<&str>| UserProxy {
            user: "me".into(),
            sid: None,
            enabled,
            server: server.map(Into::into),
            pac: pac.map(Into::into),
        };
        let disabled = ProxyConfig { users: vec![me(false, Some("1.2.3.4:80"), None)], ..Default::default() };
        let f = assess(&m, &disabled);
        assert_eq!((f[0].status, f[0].evidence["scope"].as_str()), (Status::Pass, "current user only"));

        let all = ProxyConfig {
            users: vec![me(true, Some("evil.example:8080"), Some("http://wpad.example/proxy.pac"))],
            winhttp_proxy: Some("proxy:3128".into()),
            winhttp_bypass: Some("<local>".into()),
            ..Default::default()
        };
        let f = assess(&m, &all);
        assert_eq!(f.len(), 3);
        assert!(f.iter().all(|f| f.status == Status::Warn));
        assert_eq!(f[1].severity, Severity::High);
        assert_eq!(f[0].evidence["local"], "false");
        assert!(f[0].summary.contains("your user account"));
    }

    /// Review P0-7: as SYSTEM, HKCU is the SYSTEM profile, so a proxy set in a
    /// real user's hive was never seen. Each user is now read and named.
    #[test]
    fn every_users_proxy_is_reported() {
        let m = test_meta(Severity::Medium);
        let cfg = ProxyConfig {
            users: vec![
                UserProxy { user: "bob".into(), ..Default::default() },
                UserProxy { user: "سارة".into(), sid: None, enabled: true, server: Some("203.0.113.9:8080".into()), pac: None },
            ],
            coverage: Coverage { all_users: true, hives_not_loaded: vec!["carol".into()], ..Default::default() },
            ..Default::default()
        };
        let f = assess(&m, &cfg);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].status, Status::Warn);
        assert_eq!(f[0].evidence["subject"], r"سارة\proxy");
        assert!(f[0].summary.contains("for user سارة"));
        assert_eq!(f[0].evidence["scope"], "all users");
        assert_eq!(f[0].evidence["registry_not_read_for"], "carol");
    }
}
