//! Kernel hardening sysctls, read from `/proc/sys`. Expected values follow
//! the DISA Ubuntu STIG and Canonical's Ubuntu Security Guide; most are
//! already Ubuntu defaults, so a failure usually means someone loosened them.

use khandaq_core::finding::{Watch, Watched};
use khandaq_core::{Check, CheckMeta, Finding, Severity, Status};

use super::{Spec, probe};
use crate::util::with_severity;

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.hardening.sysctl",
            title: "Kernel hardening settings",
            severity: Severity::Medium,
            description: "Kernel sysctls that limit memory-layout leaks, unprivileged BPF, link tricks in shared directories and ICMP redirects.",
            requires_admin: false,
            interval_mins: 60,
            wsl_skip: None,
        }
        .build(probe!(live::sysctls)),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    Exactly(i64),
    AtLeast(i64),
}

impl Expect {
    fn ok(self, v: i64) -> bool {
        match self {
            Expect::Exactly(e) => v == e,
            Expect::AtLeast(e) => v >= e,
        }
    }

    fn describe(self) -> String {
        match self {
            Expect::Exactly(e) => format!("{e}"),
            Expect::AtLeast(e) => format!(">= {e}"),
        }
    }
}

pub struct Rule {
    pub key: &'static str,
    pub expect: Expect,
    pub severity: Severity,
    /// Severity on servers, where some settings are legitimately different.
    pub server_severity: Severity,
    pub why: &'static str,
}

const fn rule(key: &'static str, expect: Expect, severity: Severity, why: &'static str) -> Rule {
    Rule { key, expect, severity, server_severity: severity, why }
}

pub const RULES: &[Rule] = &[
    rule("kernel.randomize_va_space", Expect::Exactly(2), Severity::Medium, "full ASLR makes memory-corruption exploits unreliable"),
    rule("kernel.kptr_restrict", Expect::AtLeast(1), Severity::Low, "hides kernel addresses from unprivileged users"),
    rule("kernel.dmesg_restrict", Expect::Exactly(1), Severity::Low, "keeps the kernel log, which leaks addresses, root-only"),
    rule("kernel.unprivileged_bpf_disabled", Expect::AtLeast(1), Severity::Low, "unprivileged eBPF is a common kernel-exploit entry point"),
    rule("fs.protected_hardlinks", Expect::Exactly(1), Severity::Medium, "blocks hardlink attacks on files the user does not own"),
    rule(
        "fs.protected_symlinks",
        Expect::Exactly(1),
        Severity::Medium,
        "blocks symlink races in world-writable sticky directories such as /tmp",
    ),
    rule("fs.protected_fifos", Expect::AtLeast(1), Severity::Low, "blocks FIFO spoofing in world-writable sticky directories"),
    rule("fs.protected_regular", Expect::AtLeast(1), Severity::Low, "blocks regular-file spoofing in world-writable sticky directories"),
    rule("net.ipv4.conf.all.accept_redirects", Expect::Exactly(0), Severity::Low, "ICMP redirects let a local attacker reroute traffic"),
    Rule {
        key: "net.ipv4.ip_forward",
        expect: Expect::Exactly(0),
        severity: Severity::Low,
        // Routers, container and VM hosts forward on purpose.
        server_severity: Severity::Info,
        why: "a workstation should not route traffic between networks",
    },
];

/// `/proc/sys` path of a dotted sysctl key.
pub fn proc_path(key: &str) -> String {
    format!("/proc/sys/{}", key.replace('.', "/"))
}

pub fn evaluate(meta: &CheckMeta, rule: &Rule, value: Option<&str>, is_server: bool) -> Finding {
    let Some(raw) = value.map(str::trim) else {
        return meta
            .not_applicable(format!("{} is not available on this kernel", rule.key))
            .key("sum.os.hardening.sysctl.missing", &[("key", rule.key)])
            .evidence("key", rule.key);
    };
    let base = |status: Status, summary: String, key: &str, args: &[(&str, &str)]| {
        meta.finding(status, summary)
            .key(key, args)
            .evidence("key", rule.key)
            .evidence("value", raw)
            .evidence("expected", rule.expect.describe())
            .watch(Watched::new(rule.key, rule.key).state("value", raw).as_a(Watch::Setting))
    };
    let Ok(v) = raw.parse::<i64>() else {
        return base(
            Status::Error,
            format!("{} has an unexpected value", rule.key),
            "sum.os.hardening.sysctl.bad_value",
            &[("key", rule.key)],
        );
    };
    let value = v.to_string();
    if rule.expect.ok(v) {
        return base(Status::Pass, format!("{} = {v}", rule.key), "sum.os.hardening.sysctl.ok", &[("key", rule.key), ("value", &value)]);
    }
    let severity = if is_server { rule.server_severity } else { rule.severity };
    // `why` differs per setting, so each setting has its own sentence.
    let fail_key = format!("sum.os.hardening.sysctl.fail.{}", rule.key);
    let expected = rule.expect.describe();
    // The value to set, for the advice (`rem.os.hardening.sysctl`).
    let target = match rule.expect {
        Expect::Exactly(e) | Expect::AtLeast(e) => e,
    }
    .to_string();
    with_severity(
        base(
            Status::Fail,
            format!("{} = {v} (expected {}): {}", rule.key, rule.expect.describe(), rule.why),
            &fail_key,
            &[("key", rule.key), ("value", &value), ("expected", &expected), ("target", &target)],
        )
        .remediation(format!("Set `{} = {target}` in a file under /etc/sysctl.d/ and run `sudo sysctl --system`.", rule.key)),
        severity,
    )
}

/// [`evaluate`] on the result of reading the `/proc/sys` file: only a missing
/// file means the kernel lacks the setting; any other read error is unknown.
pub fn evaluate_read(meta: &CheckMeta, rule: &Rule, read: std::io::Result<String>, is_server: bool) -> Finding {
    match read {
        Ok(value) => evaluate(meta, rule, Some(&value), is_server),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => evaluate(meta, rule, None, is_server),
        Err(e) => meta
            .error(format!("Could not read {}: {e}", rule.key))
            .key("sum.os.hardening.sysctl.read_failed", &[("key", rule.key), ("error", &e.to_string())])
            .evidence("key", rule.key)
            .evidence("reason", "read_failed"),
    }
}

#[cfg(target_os = "linux")]
mod live {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::{RULES, proc_path};

    pub fn sysctls(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let server = ctx.platform.edition.is_server();
        Ok(RULES.iter().map(|r| super::evaluate_read(meta, r, std::fs::read_to_string(proc_path(r.key)), server)).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::tests::meta;

    fn rule_for(key: &str) -> &'static Rule {
        RULES.iter().find(|r| r.key == key).unwrap()
    }

    #[test]
    fn decisions() {
        let m = meta(Severity::Medium);
        assert_eq!(proc_path("net.ipv4.conf.all.accept_redirects"), "/proc/sys/net/ipv4/conf/all/accept_redirects");

        let aslr = rule_for("kernel.randomize_va_space");
        assert_eq!(evaluate(&m, aslr, Some("2\n"), false).status, Status::Pass);
        let f = evaluate(&m, aslr, Some("0\n"), false);
        assert_eq!((f.status, f.severity), (Status::Fail, Severity::Medium));

        // Ubuntu defaults: protected_regular = 2, unprivileged_bpf_disabled = 2.
        assert_eq!(evaluate(&m, rule_for("fs.protected_regular"), Some("2"), false).status, Status::Pass);
        assert_eq!(evaluate(&m, rule_for("kernel.unprivileged_bpf_disabled"), Some("2"), false).status, Status::Pass);
        assert_eq!(evaluate(&m, rule_for("kernel.unprivileged_bpf_disabled"), None, false).status, Status::NotApplicable);
        assert_eq!(evaluate(&m, aslr, Some("x"), false).status, Status::Error);

        // Re-review: an unreadable value was "not applicable"; only a missing one is.
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let f = evaluate_read(&m, aslr, Err(denied), false);
        assert_eq!((f.status, f.evidence["reason"].as_str()), (Status::Error, "read_failed"));
        let missing = std::io::Error::from(std::io::ErrorKind::NotFound);
        assert_eq!(evaluate_read(&m, aslr, Err(missing), false).status, Status::NotApplicable);
        assert_eq!(
            evaluate_read(
                &m,
                aslr,
                Ok("2
"
                .into()),
                false
            )
            .status,
            Status::Pass
        );

        let fwd = rule_for("net.ipv4.ip_forward");
        assert_eq!(evaluate(&m, fwd, Some("1"), false).severity, Severity::Low);
        let f = evaluate(&m, fwd, Some("1"), true);
        assert_eq!((f.status, f.severity), (Status::Fail, Severity::Info));
    }
}
