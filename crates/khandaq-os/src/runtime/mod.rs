//! Machine health while starting and running: `os.health.startup` (what
//! starts by itself and how long start-up takes, [`startup`]) and
//! `os.health.memory` (memory pressure and swap, [`memory`]).
//! `khandaq-ai` adds `os.health.leftovers` and the agent
//! `os.health.footprint`, both with the [`rules`] read here.
//!
//! Same honesty rules as the security checks: only what the operating system
//! measured is reported, a missing measurement says so, and nothing here
//! promises a speed-up. The checks only read; turning a start-up item off is
//! the existing `os.persistence.disable` action ([`crate::startup_items`]),
//! one approved, undoable item at a time.
//!
//! Thresholds and names are data (`data/runtime.json`); decisions are plain
//! functions over fixed inputs; live reads are in `windows.rs` and `unix.rs`.

use std::sync::OnceLock;
use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};
use serde::Deserialize;

pub mod memory;
pub mod startup;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as sys;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as sys;

pub const STARTUP_ID: &str = "os.health.startup";
pub const MEMORY_ID: &str = "os.health.memory";

const BUNDLED: &str = include_str!("../../data/runtime.json");

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rules {
    #[serde(rename = "_about")]
    pub about: Vec<String>,
    pub schema: u32,
    pub startup: StartupRules,
    pub protected: Protected,
    pub memory: MemoryRules,
    pub leftovers: LeftoverRules,
    pub footprint: FootprintRules,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartupRules {
    /// Boot (median of the last boots) at or above this is called slow.
    pub boot_warn_secs: u64,
    pub boots_considered: usize,
    /// A Windows program or service that delayed boot by this much.
    pub item_slow_ms: u64,
    /// A systemd unit that took this long to start.
    pub unit_slow_ms: u64,
    /// How far back boot events are read.
    pub event_days: u64,
}

/// What a person must never be offered to turn off or stop.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Protected {
    /// Signer or path fragments of security products.
    pub security_vendors: Vec<String>,
    /// Process names of security products.
    pub security_processes: Vec<String>,
    /// Process names of the operating system.
    pub os_processes: Vec<String>,
    /// Fragments that mean Al-Khandaq itself.
    pub own: Vec<String>,
}

impl Protected {
    /// A security product, from who signed it or what it runs.
    pub fn security(&self, vendor: Option<&str>, command: &str) -> bool {
        let hay = format!("{} {}", vendor.unwrap_or_default(), command).to_lowercase();
        // Whole words only: "eset" must not match "preset".
        let word = |i: usize, len: usize| {
            let edge = |c: Option<char>| !c.is_some_and(|c| c.is_ascii_alphanumeric());
            edge(hay[..i].chars().next_back()) && edge(hay[i + len..].chars().next())
        };
        self.security_vendors.iter().any(|v| hay.match_indices(v.as_str()).any(|(i, m)| word(i, m.len())))
    }

    pub fn own(&self, text: &str) -> bool {
        let t = text.to_lowercase();
        self.own.iter().any(|o| t.contains(o.as_str()))
    }

    /// A process (lowercase name without `.exe`) to leave alone: the system's, a security product's or ours.
    pub fn process(&self, stem: &str) -> bool {
        self.os_processes.iter().any(|n| n == stem) || self.security_processes.iter().any(|n| n == stem) || self.own(stem)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryRules {
    pub commit_warn_percent: u64,
    pub commit_fail_percent: u64,
    pub psi_some_avg60_warn: f64,
    pub psi_full_avg60_warn: f64,
    pub psi_full_avg60_fail: f64,
    pub swap_full_percent: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeftoverRules {
    /// Runtimes dev servers run in.
    pub dev_runtimes: Vec<String>,
    /// Processes that adopt orphans (init, `systemd --user`, launchd).
    pub adopters: Vec<String>,
    /// Command-line words of an MCP server.
    pub mcp_words: Vec<String>,
    /// Main classes of build daemons that detach on purpose and stop themselves when idle.
    pub daemons: Vec<String>,
    pub rss_warn_mb: u64,
    pub commit_warn_mb: u64,
    pub swap_warn_mb: u64,
    /// Average CPU since start, percent of one core.
    pub cpu_warn_percent: u64,
    pub cpu_min_age_mins: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FootprintRules {
    pub agent_rss_mb: u64,
    pub tray_rss_mb: u64,
    pub worker_rss_mb: u64,
    pub app_rss_mb: u64,
    /// Average CPU since start, percent of one core.
    pub cpu_avg_percent: u64,
    pub cpu_min_age_mins: u64,
    pub cache_mb: u64,
}

/// The bundled rules.
pub fn rules() -> &'static Rules {
    static RULES: OnceLock<Rules> = OnceLock::new();
    RULES.get_or_init(|| serde_json::from_str(BUNDLED).expect("data/runtime.json is valid (tested)"))
}

pub const MB: u64 = 1 << 20;

/// Bytes as "1.2 GB" or "340 MB".
pub fn size(bytes: u64) -> String {
    if bytes >= 1 << 30 { format!("{:.1} GB", bytes as f64 / (1u64 << 30) as f64) } else { format!("{} MB", bytes / MB) }
}

/// Seconds with one decimal, from milliseconds.
pub fn secs(ms: u64) -> String {
    format!("{:.1}", ms as f64 / 1000.0)
}

type Probe = fn(&CheckMeta, &CheckContext) -> Result<Vec<Finding>, CheckError>;

struct HealthCheck {
    meta: CheckMeta,
    probe: Probe,
}

impl Check for HealthCheck {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        (self.probe)(&self.meta, ctx)
    }
}

pub fn checks() -> Vec<Box<dyn Check>> {
    let check = |id, title, severity, description, requires_admin, mins: u64, probe| -> Box<dyn Check> {
        Box::new(HealthCheck {
            meta: CheckMeta {
                id,
                title,
                domain: Domain::Os,
                targets: Targets::EVERYWHERE,
                severity,
                description,
                requires_admin,
                interval: Duration::from_secs(mins * 60),
            },
            probe,
        })
    };
    vec![
        check(
            STARTUP_ID,
            "Start-up impact",
            Severity::Low,
            "How long the last boots took (as the operating system measured it), and start-up items that slowed boot, \
             run a program that is missing, or are not signed. Turning one off is a separate, approved and undoable step.",
            true,
            6 * 60,
            sys::startup as Probe,
        ),
        check(
            MEMORY_ID,
            "Memory pressure and swap",
            Severity::Low,
            "Whether programs are waiting for memory: commit charge against its limit and the page file on Windows, \
             pressure stall information and swap on Linux, the memory pressure level and swap on macOS.",
            false,
            30,
            sys::memory as Probe,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bundled_rules_parse_and_are_sane() {
        let r = rules();
        assert_eq!(r.schema, 1);
        assert!(r.memory.commit_warn_percent < r.memory.commit_fail_percent && r.memory.commit_fail_percent <= 100);
        assert!(r.memory.psi_full_avg60_warn < r.memory.psi_full_avg60_fail);
        assert!(r.startup.boots_considered >= 1 && r.startup.item_slow_ms > 0);
        for list in [&r.protected.security_processes, &r.protected.os_processes, &r.leftovers.dev_runtimes, &r.protected.security_vendors] {
            assert!(list.iter().all(|n| *n == n.to_lowercase() && !n.ends_with(".exe")), "{list:?}");
        }
    }

    #[test]
    fn protected_names() {
        let p = &rules().protected;
        assert!(p.process("msmpeng") && p.process("svchost") && p.process("khandaq-agent") && p.process("launchd"));
        assert!(!p.process("node") && !p.process("python"));
        assert!(p.security(Some("CrowdStrike, Inc."), "x.exe") && p.security(None, r"C:\Program Files\Sophos\x.exe"));
        assert!(!p.security(Some("ASUSTeK Computer Inc."), "hotplug.exe"));
        assert!(p.security(Some("ESET, spol. s r.o."), "x") && !p.security(None, r"C:\Program Files\Preset Studio\presets.exe"));
    }

    #[test]
    fn sizes_and_seconds() {
        assert_eq!(size(340 * MB), "340 MB");
        assert_eq!(size(3 << 29), "1.5 GB");
        assert_eq!(secs(12_345), "12.3");
    }
}
