//! `net.hosts.redirects` on macOS: `/etc/hosts`, assessed by the shared rules
//! plus Apple's software-update servers (the shared lists only know Windows Update).

use khandaq_core::{CheckMeta, Finding, Severity};

use super::{MacCheck, check, probe};
use crate::WithSeverity;
use crate::hosts::{HostsEntry, assess, is_sink, parse};

pub(crate) fn redirects() -> MacCheck {
    check(
        "net.hosts.redirects",
        "Hosts file redirections",
        Severity::High,
        "Hosts file entries silently override DNS; malware uses them to send banking or update sites to fake servers, or to block security updates.",
        15,
        probe!(live::run),
    )
}

/// The `broadcasthost` line every Mac ships with.
fn is_macos_default(e: &HostsEntry) -> bool {
    e.name == "broadcasthost" && e.ip == "255.255.255.255"
}

/// Software Update, XProtect and recovery servers.
const APPLE_UPDATE: &[&str] = &[
    "swscan.apple.com",
    "swdist.apple.com",
    "swcdn.apple.com",
    "mesu.apple.com",
    "gdmf.apple.com",
    "xp.apple.com",
    "updates.cdn-apple.com",
    "osrecovery.apple.com",
];

fn is_apple_update(name: &str) -> bool {
    let name = name.trim_end_matches('.');
    APPLE_UPDATE.iter().any(|d| name == *d || name.ends_with(&format!(".{d}")))
}

pub(crate) fn assess_hosts(meta: &CheckMeta, text: &str) -> Vec<Finding> {
    let (updates, rest): (Vec<HostsEntry>, Vec<HostsEntry>) =
        parse(text).into_iter().filter(|e| !is_macos_default(e)).partition(|e| is_apple_update(&e.name));
    let mut out = Vec::new();
    for blocked in [false, true] {
        let es: Vec<String> = updates.iter().filter(|e| is_sink(&e.ip) == blocked).map(|e| format!("{} -> {}", e.name, e.ip)).collect();
        if es.is_empty() {
            continue;
        }
        out.push(if blocked {
            meta.warn(format!("Hosts file blocks {} Apple update {}", es.len(), khandaq_core::plural(es.len(), "domain", "domains")))
                .key("sum.net.hosts.redirects.block.apple_update", &[("n", &es.len().to_string())])
                .with_severity(Severity::Medium)
                .evidence("category", "Apple updates")
                .evidence("entries", es.join("; "))
                .remediation("If you did not add these, remove them from /etc/hosts; malware blocks security updates.")
        } else {
            meta.fail(format!(
                "Hosts file redirects {} Apple update {} to another server",
                es.len(),
                khandaq_core::plural(es.len(), "domain", "domains")
            ))
            .key("sum.net.hosts.redirects.redirect.apple_update", &[("n", &es.len().to_string())])
            .evidence("category", "Apple updates")
            .evidence("entries", es.join("; "))
            .remediation("Remove these lines from /etc/hosts unless they point at your own caching server, and scan for malware.")
        });
    }
    let shared = assess(meta, &rest, None);
    // Drop the shared "no custom entries" pass when the update entries already said something.
    if out.is_empty() || shared.iter().any(|f| f.is_problem()) {
        out.extend(shared);
    } else {
        khandaq_core::finding::watch_all(&mut out, shared.into_iter().flat_map(|f| f.watched));
    }
    out
}

#[cfg(target_os = "macos")]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::assess_hosts;

    pub(crate) fn run(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        match std::fs::read("/etc/hosts") {
            Ok(bytes) => Ok(assess_hosts(meta, &String::from_utf8_lossy(&bytes))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(assess_hosts(meta, "")),
            Err(e) => Err(CheckError::Io(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::{Check, Status};

    use super::*;

    // /etc/hosts as macOS ships it.
    const STOCK: &str = "##\n# Host Database\n##\n127.0.0.1\tlocalhost\n255.255.255.255\tbroadcasthost\n::1             localhost\n";

    #[test]
    fn stock_file_passes() {
        let check = redirects();
        let f = assess_hosts(check.meta(), STOCK);
        assert_eq!((f.len(), f[0].status), (1, Status::Pass));
    }

    #[test]
    fn update_servers() {
        let check = redirects();
        let text = format!("{STOCK}0.0.0.0 swscan.apple.com\n203.0.113.9 mesu.apple.com\n");
        let statuses: Vec<Status> = assess_hosts(check.meta(), &text).iter().map(|f| f.status).collect();
        assert_eq!(statuses, vec![Status::Fail, Status::Warn]);
    }
}
