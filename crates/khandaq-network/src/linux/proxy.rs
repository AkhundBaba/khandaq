//! `net.proxy.settings` on Linux: system-wide `*_proxy` variables, apt
//! proxies and the GNOME desktop proxy.

use khandaq_core::{CheckMeta, Finding, Severity, Targets};

use super::{LinuxCheck, check, probe};
use crate::WithSeverity;
use crate::proxy::is_local_proxy;

pub(crate) fn settings() -> LinuxCheck {
    check(
        "net.proxy.settings",
        "Proxy configuration",
        Targets::LINUX,
        Severity::Medium,
        "A proxy sees (and for plain HTTP can change) traffic; malware sets one to intercept browsing and package downloads.",
        15,
        probe!(sys::run),
    )
}

fn unquote(v: &str) -> &str {
    let v = v.trim();
    v.strip_prefix('"').and_then(|v| v.strip_suffix('"')).or_else(|| v.strip_prefix('\'').and_then(|v| v.strip_suffix('\''))).unwrap_or(v)
}

/// `(variable, value)` for every `*_proxy` setting in `/etc/environment` (except `no_proxy`).
pub(crate) fn parse_environment(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            let l = l.strip_prefix("export ").unwrap_or(l);
            let (k, v) = l.split_once('=')?;
            let k = k.trim();
            let lower = k.to_ascii_lowercase();
            let v = unquote(v);
            (!l.starts_with('#') && lower.ends_with("_proxy") && lower != "no_proxy" && !v.is_empty())
                .then(|| (k.to_string(), v.to_string()))
        })
        .collect()
}

/// `(option, value)` for apt `Acquire::...::Proxy` settings, skipping `DIRECT`/`false`.
pub(crate) fn parse_apt(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            // Only whole-line comments: proxy URLs contain "//" themselves.
            let l = l.trim();
            if l.starts_with("//") || l.starts_with('#') || !l.contains("Proxy") {
                return None;
            }
            let (key, rest) = l.split_once('"')?;
            let value = rest.split('"').next()?;
            let off = value.is_empty() || value.eq_ignore_ascii_case("DIRECT") || value.eq_ignore_ascii_case("false");
            (!off).then(|| (key.trim().trim_end_matches('{').trim().to_string(), value.to_string()))
        })
        .collect()
}

/// GNOME `org.gnome.system.proxy` settings as read with `gsettings get`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct GnomeProxy {
    pub mode: String,
    /// `host:port` per protocol that has a host set.
    pub servers: Vec<(String, String)>,
    pub autoconfig_url: String,
}

/// Strips GVariant string quoting: `'manual'` -> `manual`.
pub(crate) fn gvariant_str(v: &str) -> String {
    unquote(v).to_string()
}

/// Hides credentials in `scheme://user:pass@host:port`.
pub(crate) fn redact(url: &str) -> String {
    let (scheme, rest) = match url.split_once("://") {
        Some((s, r)) => (format!("{s}://"), r),
        None => (String::new(), url),
    };
    match rest.rsplit_once('@') {
        Some((_, host)) => format!("{scheme}***@{host}"),
        None => url.to_string(),
    }
}

fn is_local(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host = rest.rsplit_once('@').map_or(rest, |(_, h)| h);
    is_local_proxy(host.trim_end_matches('/'))
}

/// One place a proxy is configured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProxySource {
    pub source: String,
    pub settings: Vec<(String, String)>,
}

pub(crate) fn assess(meta: &CheckMeta, sources: &[ProxySource], gnome: Option<&GnomeProxy>) -> Vec<Finding> {
    let mut out = Vec::new();
    for s in sources.iter().filter(|s| !s.settings.is_empty()) {
        let list: Vec<String> = s.settings.iter().map(|(k, v)| format!("{k}={}", redact(v))).collect();
        let local = s.settings.iter().all(|(_, v)| is_local(v));
        let fix = if s.source.starts_with("/etc/apt") {
            format!("Confirm the proxy is your employer's or a package cache you run; otherwise remove the Proxy line from {}.", s.source)
        } else {
            format!(
                "Confirm the proxy belongs to your employer or a tool you installed; otherwise remove the *_proxy lines from {}.",
                s.source
            )
        };
        out.push(
            meta.warn(format!("A proxy is set in {}", s.source))
                .key("sum.net.proxy.settings.file", &[("path", &s.source)])
                .evidence("source", &s.source)
                .evidence("proxy", list.join(", "))
                .evidence("local", local)
                .remediation(fix),
        );
    }
    if let Some(g) = gnome {
        let fix = "Confirm the proxy belongs to your employer; otherwise set Settings > Network > Network Proxy to Disabled.";
        match g.mode.as_str() {
            "manual" if !g.servers.is_empty() => {
                let list: Vec<String> = g.servers.iter().map(|(k, v)| format!("{k}={}", redact(v))).collect();
                out.push(
                    meta.warn("A desktop (GNOME) proxy is set")
                        .key("sum.net.proxy.settings.gnome", &[])
                        .evidence("source", "gsettings org.gnome.system.proxy")
                        .evidence("proxy", list.join(", "))
                        .evidence("local", g.servers.iter().all(|(_, v)| is_local(v)))
                        .remediation(fix),
                );
            }
            "auto" if g.autoconfig_url.is_empty() => out.push(
                meta.warn("The desktop proxy is set to automatic discovery (WPAD)")
                    .key("sum.net.proxy.settings.wpad", &[])
                    .with_severity(Severity::Low)
                    .evidence("source", "gsettings org.gnome.system.proxy")
                    .remediation("Anyone on the local network can answer WPAD lookups; turn it off unless your employer requires it."),
            ),
            "auto" => {
                let plain_http = g.autoconfig_url.to_ascii_lowercase().starts_with("http://");
                let f = meta
                    .warn(format!("A proxy auto-config (PAC) script is set: {}", redact(&g.autoconfig_url)))
                    .key("sum.net.proxy.settings.pac", &[("url", &redact(&g.autoconfig_url))])
                    .evidence("source", "gsettings org.gnome.system.proxy")
                    .evidence("pac_url", redact(&g.autoconfig_url))
                    .evidence("plain_http", plain_http)
                    .remediation(fix);
                // A PAC file fetched over plain HTTP can itself be swapped by anyone on the network.
                out.push(if plain_http { f.with_severity(Severity::High) } else { f });
            }
            _ => {}
        }
    }
    if out.is_empty() {
        out.push(meta.pass("No proxy or PAC script is configured").key("sum.net.proxy.settings.none", &[]));
    }
    out
}

#[cfg(target_os = "linux")]
mod sys {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::{GnomeProxy, ProxySource, assess, gvariant_str, parse_apt, parse_environment};
    use crate::linux::{cmd, read_optional};

    fn gsettings(schema: &str, key: &str) -> Option<String> {
        cmd::run("gsettings", &["get", schema, key]).ok().map(|v| gvariant_str(&v))
    }

    /// The GNOME proxy of the user running the scan; `None` without gsettings or the schema.
    fn gnome() -> Option<GnomeProxy> {
        let mode = gsettings("org.gnome.system.proxy", "mode")?;
        let mut g = GnomeProxy { mode, ..Default::default() };
        match g.mode.as_str() {
            "manual" => {
                for proto in ["http", "https", "ftp", "socks"] {
                    let schema = format!("org.gnome.system.proxy.{proto}");
                    let host = gsettings(&schema, "host").unwrap_or_default();
                    if !host.is_empty() {
                        let port = gsettings(&schema, "port").unwrap_or_default();
                        g.servers.push((proto.to_string(), format!("{host}:{port}")));
                    }
                }
            }
            "auto" => g.autoconfig_url = gsettings("org.gnome.system.proxy", "autoconfig-url").unwrap_or_default(),
            _ => {}
        }
        Some(g)
    }

    pub fn run(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let mut sources =
            vec![ProxySource { source: "/etc/environment".into(), settings: parse_environment(&read_optional("/etc/environment")?) }];
        let mut apt_files = vec!["/etc/apt/apt.conf".to_string()];
        if let Ok(dir) = std::fs::read_dir("/etc/apt/apt.conf.d") {
            let mut names: Vec<String> = dir
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().to_ascii_lowercase().contains("proxy"))
                .map(|e| e.path().to_string_lossy().into_owned())
                .collect();
            names.sort();
            apt_files.extend(names);
        }
        for path in apt_files {
            let settings = parse_apt(&read_optional(&path)?);
            sources.push(ProxySource { source: path, settings });
        }
        Ok(assess(meta, &sources, gnome().as_ref()))
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;
    use crate::test_meta;

    #[test]
    fn environment() {
        let text = "PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin\"\nhttp_proxy=\"http://proxy.corp:3128/\"\nHTTPS_PROXY=http://user:s3cret@proxy.corp:3128\nno_proxy=localhost,127.0.0.1\n# ftp_proxy=http://old:21\nall_proxy=\n";
        let e = parse_environment(text);
        assert_eq!(e.len(), 2);
        assert_eq!(e[0], ("http_proxy".into(), "http://proxy.corp:3128/".into()));
        assert_eq!(e[1].0, "HTTPS_PROXY");
    }

    #[test]
    fn apt() {
        let text = "Acquire::http::Proxy \"http://10.0.0.5:3142\";\nAcquire::https::Proxy \"DIRECT\";\n// Acquire::ftp::Proxy \"ftp://x\";\nAcquire::http::Proxy::deb.example.org \"DIRECT\";\n";
        assert_eq!(parse_apt(text), vec![("Acquire::http::Proxy".to_string(), "http://10.0.0.5:3142".to_string())]);
        let nested = "Acquire {\n  http::Proxy \"http://cache:3142\";\n};\n";
        assert_eq!(parse_apt(nested)[0].1, "http://cache:3142");
    }

    #[test]
    fn redaction() {
        assert_eq!(redact("http://user:s3cret@proxy.corp:3128"), "http://***@proxy.corp:3128");
        assert_eq!(redact("proxy.corp:3128"), "proxy.corp:3128");
        assert!(is_local("http://u:p@127.0.0.1:8080/"));
        assert!(!is_local("http://proxy.corp:3128/"));
        assert_eq!(gvariant_str("'manual'\n"), "manual");
    }

    #[test]
    fn findings() {
        let m = test_meta(Severity::Medium);
        let env = ProxySource {
            source: "/etc/environment".into(),
            settings: parse_environment("https_proxy=http://user:s3cret@proxy.corp:3128\n"),
        };
        let apt = ProxySource {
            source: "/etc/apt/apt.conf.d/01proxy".into(),
            settings: parse_apt("Acquire::http::Proxy \"http://127.0.0.1:3142\";"),
        };
        let f = assess(&m, &[env, apt], None);
        assert_eq!(f.len(), 2);
        assert!(!f[0].evidence["proxy"].contains("s3cret"));
        assert_eq!(f[1].evidence["local"], "true");

        let pac = GnomeProxy { mode: "auto".into(), autoconfig_url: "http://wpad.example/proxy.pac".into(), ..Default::default() };
        let f = assess(&m, &[], Some(&pac));
        assert_eq!((f[0].status, f[0].severity), (Status::Warn, Severity::High));

        let manual = GnomeProxy { mode: "manual".into(), servers: vec![("http".into(), "proxy.corp:8080".into())], ..Default::default() };
        assert_eq!(assess(&m, &[], Some(&manual))[0].status, Status::Warn);

        let none = GnomeProxy { mode: "none".into(), ..Default::default() };
        assert_eq!(assess(&m, &[], Some(&none))[0].status, Status::Pass);
    }
}
