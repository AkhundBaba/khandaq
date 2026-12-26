//! `net.hosts.redirects` on Linux: the shared hosts-file assessment applied to `/etc/hosts`.

use khandaq_core::{CheckMeta, Finding, Severity, Targets};

use super::{LinuxCheck, check, probe};
use crate::WithSeverity;
use crate::hosts::{HostsEntry, assess, is_sink, parse};

pub(crate) fn redirects() -> LinuxCheck {
    check(
        "net.hosts.redirects",
        "Hosts file redirections",
        Targets::LINUX,
        Severity::High,
        "Hosts file entries silently override DNS; malware uses them to send banking or update sites to fake servers, or to block security updates.",
        15,
        probe!(sys::run),
    )
}

/// Entries Ubuntu (and WSL) write themselves: the `127.0.1.1` hostname alias
/// and the `ip6-*` names.
fn is_distro_default(e: &HostsEntry) -> bool {
    e.ip == "127.0.1.1"
        || (e.name.starts_with("ip6-") && matches!(e.ip.as_str(), "::1" | "fe00::0" | "ff00::0" | "ff02::1" | "ff02::2" | "ff02::3"))
}

/// Ubuntu package, snap and livepatch update servers (the shared lists only know Windows Update).
const UBUNTU_UPDATE: &[&str] = &[
    "archive.ubuntu.com",
    "security.ubuntu.com",
    "ports.ubuntu.com",
    "esm.ubuntu.com",
    "changelogs.ubuntu.com",
    "keyserver.ubuntu.com",
    "launchpad.net",
    "launchpadcontent.net",
    "snapcraft.io",
    "snapcraftcontent.com",
    "livepatch.canonical.com",
    "contracts.canonical.com",
];

fn is_ubuntu_update(name: &str) -> bool {
    let name = name.trim_end_matches('.');
    UBUNTU_UPDATE.iter().any(|d| name == *d || name.ends_with(&format!(".{d}")))
}

pub(crate) fn assess_hosts(meta: &CheckMeta, text: &str) -> Vec<Finding> {
    let (updates, rest): (Vec<HostsEntry>, Vec<HostsEntry>) =
        parse(text).into_iter().filter(|e| !is_distro_default(e)).partition(|e| is_ubuntu_update(&e.name));
    let mut out = Vec::new();
    for blocked in [false, true] {
        let es: Vec<String> = updates.iter().filter(|e| is_sink(&e.ip) == blocked).map(|e| format!("{} -> {}", e.name, e.ip)).collect();
        if es.is_empty() {
            continue;
        }
        out.push(if blocked {
            meta.warn(format!("Hosts file blocks {} Ubuntu update {}", es.len(), khandaq_core::plural(es.len(), "domain", "domains")))
                .key("sum.net.hosts.redirects.block.ubuntu_update", &[("n", &es.len().to_string())])
                .with_severity(Severity::Medium)
                .evidence("category", "Ubuntu updates")
                .evidence("entries", es.join("; "))
                .remediation("If you did not add these, remove them from /etc/hosts; malware blocks security updates.")
        } else {
            meta.fail(format!(
                "Hosts file redirects {} Ubuntu update {} to another server",
                es.len(),
                khandaq_core::plural(es.len(), "domain", "domains")
            ))
            .key("sum.net.hosts.redirects.redirect.ubuntu_update", &[("n", &es.len().to_string())])
            .evidence("category", "Ubuntu updates")
            .evidence("entries", es.join("; "))
            .remediation("Remove these lines from /etc/hosts unless they point at your own mirror, and scan for malware.")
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

#[cfg(target_os = "linux")]
mod sys {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::assess_hosts;
    use crate::linux::read_optional;

    pub fn run(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(assess_hosts(meta, &read_optional("/etc/hosts")?))
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;
    use crate::test_meta;

    const UBUNTU: &str = "127.0.0.1 localhost
127.0.1.1 ubuntu-desktop

# The following lines are desirable for IPv6 capable hosts
::1     ip6-localhost ip6-loopback
fe00::0 ip6-localnet
ff00::0 ip6-mcastprefix
ff02::1 ip6-allnodes
ff02::2 ip6-allrouters
";

    #[test]
    fn stock_file_is_clean() {
        let m = test_meta(Severity::High);
        let f = assess_hosts(&m, UBUNTU);
        assert_eq!((f.len(), f[0].status), (1, Status::Pass));
    }

    #[test]
    fn redirect_is_flagged() {
        let m = test_meta(Severity::High);
        let f = assess_hosts(&m, &format!("{UBUNTU}203.0.113.7 www.paypal.com\n0.0.0.0 security.ubuntu.com\n"));
        let redirect = f.iter().find(|f| f.status == Status::Fail).unwrap();
        assert!(redirect.evidence["entries"].contains("www.paypal.com -> 203.0.113.7"));
        let blocked = f.iter().find(|f| f.evidence.get("category").is_some_and(|c| c == "Ubuntu updates")).unwrap();
        assert_eq!((blocked.status, blocked.severity), (Status::Warn, Severity::Medium));
        assert!(blocked.evidence["entries"].contains("security.ubuntu.com -> 0.0.0.0"));

        let mirror = assess_hosts(&m, &format!("{UBUNTU}10.0.0.9 archive.ubuntu.com\n"));
        assert_eq!(mirror.len(), 1);
        assert_eq!(mirror[0].status, Status::Fail);
    }
}
