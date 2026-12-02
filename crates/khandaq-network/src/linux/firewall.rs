//! `net.firewall.profiles` on Linux: a host firewall (ufw, nftables or
//! iptables) is active and drops unsolicited inbound traffic by default,
//! for IPv6 as well as IPv4. The live rules need root; ufw's configuration
//! file alone is never taken as proof that the firewall is running.

use khandaq_core::{CheckMeta, Finding, PlatformInfo, Severity, Status, Targets};

use super::{LinuxCheck, check, probe};
use crate::WithSeverity;

pub(crate) fn host() -> LinuxCheck {
    check(
        "net.firewall.profiles",
        "Host firewall (ufw / nftables / iptables)",
        Targets::LINUX,
        Severity::High,
        "A host firewall should be active and drop unsolicited inbound connections by default.",
        15,
        probe!(sys::run),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Policy {
    Allow,
    Deny,
}

impl Policy {
    fn label(self) -> &'static str {
        match self {
            Policy::Allow => "allow",
            Policy::Deny => "deny",
        }
    }

    fn parse(word: &str) -> Option<Self> {
        match word.trim().trim_matches('"').to_ascii_lowercase().as_str() {
            "deny" | "drop" | "reject" => Some(Policy::Deny),
            "allow" | "accept" => Some(Policy::Allow),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FirewallState {
    pub backend: &'static str,
    pub active: bool,
    /// Default for inbound IPv4 traffic; `None` when it could not be told.
    pub default_incoming: Option<Policy>,
    /// Default for inbound IPv6 traffic, when the source distinguishes it.
    pub default_incoming_v6: Option<Policy>,
    /// Where the state was read from.
    pub source: &'static str,
    /// The host has IPv6 on a non-loopback interface; `None` when unknown.
    pub ipv6_enabled: Option<bool>,
}

/// Parses `ufw status verbose`.
pub(crate) fn parse_ufw_status(text: &str) -> Option<FirewallState> {
    let mut active = None;
    let mut incoming = None;
    for line in text.lines() {
        if let Some(status) = line.strip_prefix("Status:") {
            active = Some(status.trim() == "active");
        } else if let Some(defaults) = line.strip_prefix("Default:") {
            // "deny (incoming), allow (outgoing), disabled (routed)"
            incoming = defaults
                .split(',')
                .find(|part| part.contains("(incoming)"))
                .and_then(|part| part.split_whitespace().next())
                .and_then(Policy::parse);
        }
    }
    Some(FirewallState {
        backend: "ufw",
        active: active?,
        default_incoming: incoming,
        default_incoming_v6: incoming,
        source: "ufw status verbose",
        ipv6_enabled: None,
    })
}

fn conf_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .find(|(k, _)| k.trim() == key)
        .map(|(_, v)| v.trim().trim_matches('"').trim_matches('\''))
}

/// Reads `/etc/ufw/ufw.conf` and `/etc/default/ufw`, which are world-readable,
/// unlike the live rules. `None` when ufw is not installed.
pub(crate) fn parse_ufw_config(ufw_conf: &str, defaults: &str) -> Option<FirewallState> {
    let enabled = conf_value(ufw_conf, "ENABLED")?;
    let incoming = conf_value(defaults, "DEFAULT_INPUT_POLICY").and_then(Policy::parse);
    Some(FirewallState {
        backend: "ufw",
        active: enabled.eq_ignore_ascii_case("yes"),
        default_incoming: incoming,
        default_incoming_v6: incoming,
        source: "/etc/ufw/ufw.conf (configuration; live rules need root)",
        ipv6_enabled: None,
    })
}

/// `drop` or `reject ...` with no match in front of it, ignoring counters.
fn is_catch_all_deny(rule: &str) -> bool {
    let words: Vec<&str> = rule
        .split_whitespace()
        .filter(|w| !matches!(*w, "counter" | "packets" | "bytes") && !w.chars().all(|c| c.is_ascii_digit()))
        .collect();
    matches!(words.first(), Some(&"drop") | Some(&"reject"))
}

#[derive(Debug, Default)]
struct InputChain {
    family: String,
    policy: Option<Policy>,
    rules: Vec<String>,
}

impl InputChain {
    fn effective(&self) -> Policy {
        match self.policy {
            Some(Policy::Deny) => Policy::Deny,
            _ if self.rules.last().is_some_and(|r| is_catch_all_deny(r)) => Policy::Deny,
            _ => Policy::Allow,
        }
    }
}

/// Parses `nft list ruleset`, looking at base chains on the `input` hook.
pub(crate) fn parse_nft(text: &str) -> FirewallState {
    let mut chains: Vec<InputChain> = Vec::new();
    let mut family = String::new();
    let mut current: Option<InputChain> = None;
    let mut depth = 0usize;
    for line in text.lines() {
        let line = line.trim();
        let opens = line.matches('{').count();
        let closes = line.matches('}').count();
        if depth == 0 && line.starts_with("table ") {
            family = line.split_whitespace().nth(1).unwrap_or("").to_string();
        } else if depth == 1 && line.starts_with("chain ") {
            current = Some(InputChain { family: family.clone(), ..Default::default() });
        } else if depth == 2
            && opens == closes
            && let Some(chain) = current.as_mut()
        {
            if line.starts_with("type ") {
                if line.contains("hook input") {
                    // "type filter hook input priority filter; policy drop;"
                    chain.policy = Some(
                        line.split("policy").nth(1).and_then(|p| Policy::parse(p.trim().trim_end_matches(';'))).unwrap_or(Policy::Allow),
                    );
                }
            } else if !line.is_empty() && !line.starts_with('#') && !line.starts_with("comment ") {
                chain.rules.push(line.to_string());
            }
        }
        depth = (depth + opens).saturating_sub(closes);
        if depth <= 1
            && let Some(chain) = current.take()
        {
            // Only base chains on the input hook got a policy.
            if chain.policy.is_some() {
                chains.push(chain);
            }
        }
    }
    summarize("nftables", "nft list ruleset", &chains)
}

fn summarize(backend: &'static str, source: &'static str, chains: &[InputChain]) -> FirewallState {
    let active = chains.iter().any(|c| c.policy == Some(Policy::Deny) || !c.rules.is_empty());
    // A packet has to pass every base chain of its family, so one denying chain is enough.
    let default_for = |families: &[&str]| {
        let relevant: Vec<&InputChain> = chains.iter().filter(|c| families.contains(&c.family.as_str())).collect();
        if relevant.is_empty() {
            None
        } else if relevant.iter().any(|c| c.effective() == Policy::Deny) {
            Some(Policy::Deny)
        } else {
            Some(Policy::Allow)
        }
    };
    FirewallState {
        backend,
        active,
        default_incoming: default_for(&["ip", "inet"]).or(active.then_some(Policy::Allow)),
        default_incoming_v6: default_for(&["ip6", "inet"]),
        source,
        ipv6_enabled: None,
    }
}

/// Parses `iptables -S` (IPv4 only).
pub(crate) fn parse_iptables(text: &str) -> FirewallState {
    let mut state = parse_xtables(text, "ip", "iptables -S");
    state.default_incoming_v6 = None;
    state
}

/// Parses `ip6tables -S`; only `default_incoming_v6` is meaningful.
pub(crate) fn parse_ip6tables(text: &str) -> FirewallState {
    parse_xtables(text, "ip6", "ip6tables -S")
}

fn parse_xtables(text: &str, family: &str, source: &'static str) -> FirewallState {
    let mut chain = InputChain { family: family.into(), ..Default::default() };
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            ["-P", "INPUT", policy, ..] => chain.policy = Policy::parse(policy),
            ["-A", "INPUT", rest @ ..] => {
                // "-A INPUT -j DROP" is a catch-all; anything with a match before -j is not.
                let rule = match rest {
                    ["-j", target, ..] => target.to_ascii_lowercase(),
                    _ => rest.join(" "),
                };
                chain.rules.push(rule);
            }
            _ => {}
        }
    }
    if chain.policy.is_none() {
        chain.policy = Some(Policy::Allow);
    }
    summarize("iptables", source, &[chain])
}

/// `/etc/default/ufw` `IPV6=no` means ufw leaves IPv6 traffic alone.
pub(crate) fn ufw_manages_ipv6(defaults: &str) -> bool {
    conf_value(defaults, "IPV6").is_none_or(|v| v.eq_ignore_ascii_case("yes"))
}

/// Whether `/proc/net/if_inet6` lists an address on any interface but `lo`.
pub(crate) fn ipv6_in_use(if_inet6: &str) -> bool {
    if_inet6.lines().any(|l| l.split_whitespace().last().is_some_and(|dev| dev != "lo"))
}

/// What the probe could find out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reading {
    State(FirewallState),
    /// Only ufw's configuration file was readable: it says what should load
    /// at boot, not what is loaded now, so it decides nothing.
    ConfigOnly(FirewallState, String),
    /// Nothing was readable without root.
    NeedsRoot(String),
}

pub(crate) fn assess(meta: &CheckMeta, platform: &PlatformInfo, reading: &Reading) -> Vec<Finding> {
    if platform.wsl {
        return vec![meta
            .not_applicable(
                "Running under WSL: inbound traffic is filtered by the Windows firewall (and Hyper-V firewall), not inside the distribution",
            )
            .key("sum.net.firewall.profiles.wsl", &[])];
    }
    let server = platform.edition.is_server();
    let state = match reading {
        Reading::State(s) => s,
        Reading::NeedsRoot(detail) => {
            return vec![
                meta.error("Could not read the firewall rules without root")
                    .key("sum.net.firewall.profiles.needs_root", &[])
                    .evidence("detail", detail)
                    .remediation("Run the scan as root (sudo) to read ufw/nftables/iptables state."),
            ];
        }
        Reading::ConfigOnly(config, detail) => {
            return vec![
                meta.error("Could not read the live firewall rules without root (needs root)")
                    .key("sum.net.firewall.profiles.needs_root_live", &[])
                    .evidence("ufw_conf_enabled", config.active)
                    .evidence("source", config.source)
                    .evidence("detail", detail)
                    .remediation("Run the scan as root (sudo), or let the Al-Khandaq service run it, to read the loaded ufw/nftables/iptables rules."),
            ];
        }
    };
    let f = match (state.active, state.default_incoming) {
        (true, Some(Policy::Allow)) => {
            let f = meta
                .finding(
                    if server { Status::Warn } else { Status::Fail },
                    format!("Host firewall ({}) is active but allows incoming connections by default", state.backend),
                )
                .key("sum.net.firewall.profiles.linux_allow", &[("backend", state.backend)])
                .with_severity(if server { Severity::Low } else { Severity::Medium });
            f.remediation(if state.backend == "ufw" {
                "Set the default incoming policy to deny: sudo ufw default deny incoming, then allow only the services you need."
            } else {
                "Set the input chain policy to drop (or end it with a drop rule) and allow only the services you need."
            })
        }
        (true, _) if state.default_incoming_v6 == Some(Policy::Allow) && state.ipv6_enabled != Some(false) => meta
            .finding(
                if server { Status::Warn } else { Status::Fail },
                format!("Host firewall ({}) denies incoming IPv4 but allows incoming IPv6 by default", state.backend),
            )
            .key("sum.net.firewall.profiles.linux_allow_v6", &[("backend", state.backend)])
            .with_severity(if server { Severity::Low } else { Severity::Medium })
            .remediation(if state.backend == "ufw" {
                "Set IPV6=yes in /etc/default/ufw and reload ufw (sudo ufw reload) so its rules cover IPv6."
            } else {
                "Give the IPv6 input chain (ip6tables, or an nftables ip6/inet table) a drop policy, or disable IPv6 if it is unused."
            }),
        (true, _) if state.default_incoming_v6.is_none() && state.ipv6_enabled == Some(true) => meta
            .warn(format!("Host firewall ({}) denies incoming IPv4, but no IPv6 filtering was found", state.backend))
            .key("sum.net.firewall.profiles.linux_no_v6", &[("backend", state.backend)])
            .with_severity(Severity::Medium)
            .remediation(
                "Make sure IPv6 input is filtered too (ip6tables or an nftables inet/ip6 table), or disable IPv6 if it is unused.",
            ),
        (true, _) => meta
            .pass(format!("Host firewall ({}) is active and denies incoming connections by default", state.backend))
            .key("sum.net.firewall.profiles.linux_on", &[("backend", state.backend)]),
        (false, _) if server => meta
            .warn("No host firewall is active")
            .key("sum.net.firewall.profiles.linux_off", &[])
            .with_severity(Severity::Medium)
            .evidence(
                "note",
                "Servers often rely on a cloud security group or a network firewall instead; confirm one filters inbound traffic.",
            )
            .remediation("If nothing upstream filters traffic, enable ufw: sudo ufw allow OpenSSH && sudo ufw enable."),
        (false, _) => meta
            .fail("No host firewall is active")
            .key("sum.net.firewall.profiles.linux_off", &[])
            .remediation("Enable the firewall: sudo ufw enable (it denies incoming connections by default)."),
    };
    let label = |p: Option<Policy>| p.map(Policy::label).unwrap_or("unknown");
    vec![
        f.evidence("backend", state.backend)
            .evidence("active", state.active)
            .evidence("default_incoming", label(state.default_incoming))
            .evidence("default_incoming_ipv6", label(state.default_incoming_v6))
            .evidence("ipv6_in_use", state.ipv6_enabled.map_or("unknown".to_string(), |v| v.to_string()))
            .evidence("source", state.source),
    ]
}

#[cfg(target_os = "linux")]
mod sys {
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::{
        FirewallState, Reading, assess, ipv6_in_use, parse_ip6tables, parse_iptables, parse_nft, parse_ufw_config, parse_ufw_status,
        ufw_manages_ipv6,
    };
    use crate::linux::cmd::{self, CmdError};
    use crate::linux::read_optional;

    pub fn run(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        if ctx.platform.wsl {
            return Ok(assess(meta, &ctx.platform, &Reading::NeedsRoot(String::new())));
        }
        let defaults = read_optional("/etc/default/ufw")?;
        let mut states: Vec<FirewallState> = Vec::new();
        let mut errors: Vec<String> = Vec::new();
        let mut note = |name: &str, e: CmdError| {
            if !matches!(e, CmdError::NotFound) {
                errors.push(format!("{name}: {}", e.describe()));
            }
        };
        match cmd::run("ufw", &["status", "verbose"]) {
            Ok(out) => states.extend(parse_ufw_status(&out).map(|mut s| {
                if !ufw_manages_ipv6(&defaults) {
                    s.default_incoming_v6 = None;
                }
                s
            })),
            Err(e) => note("ufw", e),
        }
        // ufw itself is built on nftables/iptables; only look further when it is off.
        let mut nft = None;
        if !states.iter().any(|s| s.active) {
            match cmd::run("nft", &["list", "ruleset"]) {
                Ok(out) => {
                    let s = parse_nft(&out);
                    nft = Some(s.clone());
                    states.push(s);
                }
                Err(e) => note("nft", e),
            }
        }
        if !states.iter().any(|s| s.active) {
            match cmd::run("iptables", &["-S"]) {
                Ok(out) => states.push(parse_iptables(&out)),
                Err(e) => note("iptables", e),
            }
        }

        let chosen = states.iter().find(|s| s.active).cloned().or_else(|| states.first().cloned());
        let reading = match chosen {
            Some(mut state) => {
                // IPv6 may be filtered by a different table or tool than IPv4.
                if state.active && state.default_incoming_v6.is_none() {
                    let nft = nft.or_else(|| cmd::run("nft", &["list", "ruleset"]).ok().map(|o| parse_nft(&o)));
                    state.default_incoming_v6 = nft.and_then(|n| n.default_incoming_v6).or_else(|| {
                        let out = cmd::run("ip6tables", &["-S"]).ok()?;
                        parse_ip6tables(&out).default_incoming_v6
                    });
                }
                state.ipv6_enabled = Some(ipv6_in_use(&read_optional("/proc/net/if_inet6")?));
                Reading::State(state)
            }
            None => match parse_ufw_config(&read_optional("/etc/ufw/ufw.conf")?, &defaults) {
                // Without root ufw's config only says what is meant to load; nftables rules set by other tools stay unseen.
                Some(config) => Reading::ConfigOnly(config, errors.join("; ")),
                None => Reading::NeedsRoot(errors.join("; ")),
            },
        };
        Ok(assess(meta, &ctx.platform, &reading))
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Edition;

    use super::*;
    use crate::linux::test_platform as platform;
    use crate::test_meta;

    const UFW_ACTIVE: &str = "Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
22/tcp (v6)                ALLOW IN    Anywhere (v6)
";

    #[test]
    fn ufw_status() {
        let s = parse_ufw_status(UFW_ACTIVE).unwrap();
        assert!(s.active);
        assert_eq!(s.default_incoming, Some(Policy::Deny));
        let off = parse_ufw_status("Status: inactive\n").unwrap();
        assert!(!off.active);
        assert_eq!(off.default_incoming, None);
        let allow = parse_ufw_status("Status: active\nDefault: allow (incoming), allow (outgoing), deny (routed)\n").unwrap();
        assert_eq!(allow.default_incoming, Some(Policy::Allow));
        assert!(parse_ufw_status("ERROR: You need to be root to run this script\n").is_none());
    }

    #[test]
    fn ufw_config() {
        let conf = "# /etc/ufw/ufw.conf\n#\n\n# Set to yes to start on boot.\nENABLED=no\nLOGLEVEL=low\n";
        let defaults = "IPV6=yes\nDEFAULT_INPUT_POLICY=\"DROP\"\nDEFAULT_OUTPUT_POLICY=\"ACCEPT\"\n";
        let s = parse_ufw_config(conf, defaults).unwrap();
        assert!(!s.active);
        assert_eq!(s.default_incoming, Some(Policy::Deny));
        assert!(parse_ufw_config(&conf.replace("=no", "=yes"), defaults).unwrap().active);
        assert!(parse_ufw_config("", "").is_none());
    }

    const NFT_DROP: &str = "table inet filter {
	set allowed {
		type ipv4_addr
		elements = { 10.0.0.1, 10.0.0.2 }
	}

	chain input {
		type filter hook input priority filter; policy drop;
		ct state established,related accept
		iif \"lo\" accept
		tcp dport { 22, 443 } accept
	}

	chain forward {
		type filter hook forward priority filter; policy drop;
	}

	chain output {
		type filter hook output priority filter; policy accept;
	}
}
";

    // What Docker leaves behind on a machine with no firewall.
    const NFT_DOCKER_ONLY: &str = "table ip nat {
	chain DOCKER {
		iifname \"docker0\" counter packets 0 bytes 0 return
	}

	chain PREROUTING {
		type nat hook prerouting priority dstnat; policy accept;
		fib daddr type local counter packets 3 bytes 180 jump DOCKER
	}
}
table ip filter {
	chain FORWARD {
		type filter hook forward priority filter; policy drop;
		counter packets 0 bytes 0 jump DOCKER-USER
	}
}
";

    const NFT_ACCEPT_THEN_DROP: &str = "table ip filter {
	chain INPUT {
		type filter hook input priority filter; policy accept;
		ct state established,related counter packets 10 bytes 900 accept
		counter packets 4 bytes 240 drop
	}
}
";

    #[test]
    fn nft() {
        let s = parse_nft(NFT_DROP);
        assert!(s.active);
        assert_eq!(s.default_incoming, Some(Policy::Deny));
        assert_eq!(s.default_incoming_v6, Some(Policy::Deny));

        let docker = parse_nft(NFT_DOCKER_ONLY);
        assert!(!docker.active);
        assert_eq!(docker.default_incoming, None);

        let v4 = parse_nft(NFT_ACCEPT_THEN_DROP);
        assert!(v4.active);
        assert_eq!(v4.default_incoming, Some(Policy::Deny));
        assert_eq!(v4.default_incoming_v6, None);

        let empty = parse_nft("");
        assert!(!empty.active);
    }

    #[test]
    fn iptables() {
        let ufw = "-P INPUT DROP\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n-N ufw-before-input\n-A INPUT -j ufw-before-logging-input\n-A INPUT -j ufw-before-input\n";
        let s = parse_iptables(ufw);
        assert!(s.active);
        assert_eq!(s.default_incoming, Some(Policy::Deny));

        let open = parse_iptables("-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n");
        assert!(!open.active);

        let tail = parse_iptables(
            "-P INPUT ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\n",
        );
        assert_eq!((tail.active, tail.default_incoming), (true, Some(Policy::Deny)));

        let partial = parse_iptables("-P INPUT ACCEPT\n-A INPUT -p tcp --dport 23 -j DROP\n");
        assert_eq!((partial.active, partial.default_incoming), (true, Some(Policy::Allow)));
    }

    #[test]
    fn findings() {
        let m = test_meta(Severity::High);
        let desktop = platform(Edition::Workstation, false);
        let server = platform(Edition::Server, false);
        let on = Reading::State(parse_ufw_status(UFW_ACTIVE).unwrap());
        let off = Reading::State(parse_ufw_status("Status: inactive\n").unwrap());

        assert_eq!(assess(&m, &desktop, &on)[0].status, Status::Pass);

        let f = &assess(&m, &desktop, &off)[0];
        assert_eq!((f.status, f.severity), (Status::Fail, Severity::High));

        let f = &assess(&m, &server, &off)[0];
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Medium));
        assert!(f.evidence.contains_key("note"));

        let allow = Reading::State(parse_iptables("-P INPUT ACCEPT\n-A INPUT -p tcp --dport 23 -j DROP\n"));
        let f = &assess(&m, &desktop, &allow)[0];
        assert_eq!((f.status, f.severity), (Status::Fail, Severity::Medium));

        let wsl = platform(Edition::Workstation, true);
        assert_eq!(assess(&m, &wsl, &off)[0].status, Status::NotApplicable);

        assert_eq!(assess(&m, &desktop, &Reading::NeedsRoot("nft: denied".into()))[0].status, Status::Error);
    }

    const UFW_CONF_ON: &str = "# /etc/ufw/ufw.conf\nENABLED=yes\nLOGLEVEL=low\n";
    const UFW_DEFAULTS: &str = "IPV6=yes\nDEFAULT_INPUT_POLICY=\"DROP\"\nDEFAULT_OUTPUT_POLICY=\"ACCEPT\"\n";

    /// Review P0-7: without root it passed on `ufw.conf ENABLED=yes`, which is
    /// what should load at boot, not what is loaded.
    #[test]
    fn ufw_config_alone_is_unknown() {
        let m = test_meta(Severity::High);
        let desktop = platform(Edition::Workstation, false);
        let config = parse_ufw_config(UFW_CONF_ON, UFW_DEFAULTS).unwrap();
        let f = &assess(&m, &desktop, &Reading::ConfigOnly(config, "ufw: ERROR: You need to be root to run this script".into()))[0];
        assert_eq!(f.status, Status::Error);
        assert!(f.summary.contains("needs root"));
        assert_eq!(f.evidence["ufw_conf_enabled"], "true");
    }

    /// Review P0-7: IPv6 was ignored; iptables mode never looked at ip6tables.
    #[test]
    fn ipv6_is_evaluated() {
        let m = test_meta(Severity::High);
        let desktop = platform(Edition::Workstation, false);
        let server = platform(Edition::Server, false);

        // IPv4 locked down, IPv6 wide open.
        let mut s = parse_iptables("-P INPUT DROP\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n");
        s.default_incoming_v6 = parse_ip6tables("-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n").default_incoming_v6;
        s.ipv6_enabled = Some(true);
        let f = &assess(&m, &desktop, &Reading::State(s.clone()))[0];
        assert_eq!((f.status, f.severity), (Status::Fail, Severity::Medium));
        assert!(f.summary.contains("IPv6"));
        assert_eq!(f.evidence["default_incoming_ipv6"], "allow");
        assert_eq!(assess(&m, &server, &Reading::State(s.clone()))[0].status, Status::Warn);
        // IPv6 not in use on any interface: nothing to filter.
        s.ipv6_enabled = Some(false);
        assert_eq!(assess(&m, &desktop, &Reading::State(s.clone()))[0].status, Status::Pass);

        // ip6tables also dropping: pass.
        s.default_incoming_v6 = parse_ip6tables("-P INPUT DROP\n").default_incoming_v6;
        s.ipv6_enabled = Some(true);
        assert_eq!(assess(&m, &desktop, &Reading::State(s.clone()))[0].status, Status::Pass);

        // nftables `ip` table only: IPv6 unknown while IPv6 is up.
        let mut v4_only = parse_nft(NFT_ACCEPT_THEN_DROP);
        v4_only.ipv6_enabled = Some(true);
        let f = &assess(&m, &desktop, &Reading::State(v4_only))[0];
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Medium));
        // An inet table covers both.
        let mut inet = parse_nft(NFT_DROP);
        inet.ipv6_enabled = Some(true);
        assert_eq!(assess(&m, &desktop, &Reading::State(inet))[0].status, Status::Pass);

        assert!(ufw_manages_ipv6(UFW_DEFAULTS));
        assert!(!ufw_manages_ipv6("IPV6=no\n"));
        assert!(ipv6_in_use("00000000000000000000000000000001 01 80 10 80       lo\nfe800000000000000215 02 40 20 80     eth0\n"));
        assert!(!ipv6_in_use("00000000000000000000000000000001 01 80 10 80       lo\n"));
    }
}
