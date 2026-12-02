//! `net.proxy.settings` on macOS: the system proxy that `scutil --proxy`
//! reports for the current network service (manual proxies, PAC, WPAD).

use std::collections::BTreeMap;

use khandaq_core::{CheckMeta, Finding, Severity};

use super::{MacCheck, check, probe};
use crate::WithSeverity;
use crate::linux::proxy::redact;
use crate::proxy::is_local_proxy;

pub(crate) fn settings() -> MacCheck {
    check(
        "net.proxy.settings",
        "Proxy settings",
        Severity::Medium,
        "A proxy sees (and for plain HTTP can change) traffic; malware sets one to intercept browsing.",
        15,
        probe!(live::run),
    )
}

/// Top-level `KEY : value` pairs of `scutil --proxy`; nested arrays are skipped.
pub(crate) fn parse_scutil(text: &str) -> BTreeMap<String, String> {
    let mut depth = 0usize;
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.ends_with('{') {
            depth += 1;
            continue;
        }
        if line == "}" {
            depth = depth.saturating_sub(1);
            continue;
        }
        if depth == 1
            && let Some((k, v)) = line.split_once(" : ")
        {
            out.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    out
}

pub(crate) fn assess(meta: &CheckMeta, keys: &BTreeMap<String, String>) -> Vec<Finding> {
    let on = |k: &str| keys.get(k).is_some_and(|v| v == "1");
    let get = |k: &str| keys.get(k).map(String::as_str).unwrap_or("");
    let fix = "Confirm the proxy belongs to your employer or a tool you installed; otherwise turn it off in System Settings > Network > (your network) > Details > Proxies.";
    let mut out = Vec::new();

    let manual: Vec<String> = [("HTTP", "HTTP"), ("HTTPS", "HTTPS"), ("SOCKS", "SOCKS")]
        .iter()
        .filter(|(_, prefix)| on(&format!("{prefix}Enable")))
        .map(|(name, prefix)| format!("{name}={}:{}", redact(get(&format!("{prefix}Proxy"))), get(&format!("{prefix}Port"))))
        .collect();
    if !manual.is_empty() {
        let local = manual.iter().all(|m| is_local_proxy(m.split_once('=').map_or(m.as_str(), |(_, v)| v)));
        out.push(
            meta.warn("A system proxy is set")
                .key("sum.net.proxy.settings.mac_proxy", &[])
                .evidence("source", "scutil --proxy")
                .evidence("proxy", manual.join(", "))
                .evidence("local", local)
                .remediation(fix),
        );
    }
    if on("ProxyAutoConfigEnable") {
        let url = get("ProxyAutoConfigURLString");
        let plain_http = url.to_ascii_lowercase().starts_with("http://");
        let f = meta
            .warn(format!("A proxy auto-config (PAC) script is set: {}", redact(url)))
            .key("sum.net.proxy.settings.pac", &[("url", &redact(url))])
            .evidence("source", "scutil --proxy")
            .evidence("pac_url", redact(url))
            .evidence("plain_http", plain_http)
            .remediation(fix);
        // A PAC file fetched over plain HTTP can itself be swapped by anyone on the network.
        out.push(if plain_http { f.with_severity(Severity::High) } else { f });
    }
    if on("ProxyAutoDiscoveryEnable") {
        out.push(
            meta.warn("Automatic proxy discovery (WPAD) is on")
                .key("sum.net.proxy.settings.mac_wpad", &[])
                .with_severity(Severity::Low)
                .evidence("source", "scutil --proxy")
                .remediation(
                    "Anyone on the local network can answer WPAD lookups; turn off Auto proxy discovery unless your employer requires it.",
                ),
        );
    }
    if out.is_empty() {
        out.push(meta.pass("No proxy or PAC script is configured").key("sum.net.proxy.settings.none", &[]));
    }
    out
}

#[cfg(target_os = "macos")]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::{assess, parse_scutil};
    use crate::macos::run_tool;

    pub(crate) fn run(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(match run_tool(meta, "scutil", &["--proxy"]) {
            Ok(out) => assess(meta, &parse_scutil(&out)),
            Err(finding) => vec![finding],
        })
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::{Check, Severity, Status};

    use super::*;

    // A Mac with no proxy set (default network settings).
    const NONE: &str = "<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n    1 : 169.254/16\n  }\n  FTPPassive : 1\n}\n";

    const SET: &str = "<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 8080\n  HTTPProxy : proxy.corp.example\n  HTTPSEnable : 0\n  ProxyAutoConfigEnable : 1\n  ProxyAutoConfigURLString : http://wpad.example/proxy.pac\n  ProxyAutoDiscoveryEnable : 1\n}\n";

    #[test]
    fn no_proxy() {
        let check = settings();
        let keys = parse_scutil(NONE);
        assert_eq!(keys.get("FTPPassive").map(String::as_str), Some("1"));
        assert!(!keys.contains_key("0"), "nested array entries are skipped");
        let f = assess(check.meta(), &keys);
        assert_eq!((f.len(), f[0].status), (1, Status::Pass));
    }

    #[test]
    fn proxies_set() {
        let check = settings();
        let f = assess(check.meta(), &parse_scutil(SET));
        assert_eq!(f.len(), 3);
        assert!(f.iter().all(|f| f.status == Status::Warn));
        assert_eq!(f[0].evidence["proxy"], "HTTP=proxy.corp.example:8080");
        assert_eq!(f[1].severity, Severity::High, "PAC over plain HTTP");
        assert_eq!(f[2].severity, Severity::Low);
    }
}
