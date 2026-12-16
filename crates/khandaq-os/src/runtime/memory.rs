//! `os.health.memory`: are programs waiting for memory?
//!
//! Each platform's own measure: on Windows the commit charge against the
//! commit limit (RAM plus page files; at the limit programs fail to get
//! memory) and whether there is a page file at all; on Linux pressure stall
//! information (`/proc/pressure/memory`, the share of time tasks waited for
//! memory) and how full swap is; on macOS the kernel's memory pressure level
//! and swap. Swap in use is not a problem by itself (idle pages are moved
//! out), so it only counts when it is nearly full. Hard faults, zram, zswap
//! and the compressor are evidence, not a verdict: one sample of them says
//! little on its own.

use khandaq_core::{CheckMeta, Finding, Severity};

use super::{MemoryRules, size};
use crate::util::with_severity;

/// Pressure stall averages over the last minute, percent.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Psi {
    pub some_avg60: f64,
    pub full_avg60: f64,
}

/// What the platform measured; `None` where it has no such measure.
#[derive(Debug, Clone, Default)]
pub struct State {
    pub total: u64,
    pub available: Option<u64>,
    /// Windows: commit charge and commit limit, bytes.
    pub commit: Option<(u64, u64)>,
    /// Windows: page files (`path (size)`); `Some(empty)` means none.
    pub pagefiles: Option<Vec<String>>,
    /// Windows: pages read from disk per second, one sample.
    pub hard_faults: Option<u64>,
    /// Swap used and total, bytes.
    pub swap: Option<(u64, u64)>,
    pub psi: Option<Psi>,
    pub zram: Option<bool>,
    pub zswap: Option<bool>,
    /// macOS `kern.memorystatus_vm_pressure_level`: 1 normal, 2 warning, 4 critical.
    pub mac_level: Option<u32>,
    /// macOS: bytes held by the compressor.
    pub compressed: Option<u64>,
}

fn percent(used: u64, total: u64) -> u64 {
    used.saturating_mul(100).checked_div(total).unwrap_or(0)
}

pub fn evaluate(meta: &CheckMeta, s: &State, r: &MemoryRules) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some((used, limit)) = s.commit {
        let p = percent(used, limit);
        let (pc, u, l) = (p.to_string(), size(used), size(limit));
        let text = format!("{p}% of the commit limit is in use ({u} of {l})");
        if p >= r.commit_fail_percent {
            out.push(meta.fail(text).key("sum.os.health.memory.commit_critical", &[("percent", &pc), ("used", &u), ("limit", &l)]));
        } else if p >= r.commit_warn_percent {
            out.push(with_severity(
                meta.warn(text).key("sum.os.health.memory.commit_high", &[("percent", &pc), ("used", &u), ("limit", &l)]),
                Severity::Low,
            ));
        }
    }
    if s.pagefiles.as_ref().is_some_and(Vec::is_empty) {
        out.push(with_severity(
            meta.warn("There is no page file: the commit limit is the installed memory, and crash dumps cannot be written")
                .key("sum.os.health.memory.no_pagefile", &[]),
            Severity::Low,
        ));
    }
    if let Some(psi) = s.psi {
        let full = format!("{:.1}", psi.full_avg60);
        let some = format!("{:.1}", psi.some_avg60);
        if psi.full_avg60 >= r.psi_full_avg60_fail {
            out.push(
                meta.fail(format!("All running programs were stalled waiting for memory {full}% of the last minute"))
                    .key("sum.os.health.memory.psi_full", &[("percent", &full)]),
            );
        } else if psi.full_avg60 >= r.psi_full_avg60_warn || psi.some_avg60 >= r.psi_some_avg60_warn {
            out.push(with_severity(
                meta.warn(format!("Programs waited for memory {some}% of the last minute"))
                    .key("sum.os.health.memory.psi_some", &[("percent", &some)]),
                Severity::Low,
            ));
        }
    }
    match s.mac_level {
        Some(4) => out.push(meta.fail("macOS reports critical memory pressure").key("sum.os.health.memory.mac_critical", &[])),
        Some(2) => {
            out.push(with_severity(meta.warn("macOS reports memory pressure").key("sum.os.health.memory.mac_warning", &[]), Severity::Low))
        }
        _ => {}
    }
    if let Some((used, total)) = s.swap
        && total > 0
        && percent(used, total) >= r.swap_full_percent
    {
        let p = percent(used, total).to_string();
        out.push(with_severity(
            meta.warn(format!("Swap is {p}% full ({} of {})", size(used), size(total)))
                .key("sum.os.health.memory.swap_full", &[("percent", &p), ("used", &size(used)), ("total", &size(total))]),
            Severity::Low,
        ));
    }
    if out.is_empty() {
        out.push(with_severity(meta.pass("Programs are not waiting for memory").key("sum.os.health.memory.ok", &[]), Severity::Info));
    }
    out.into_iter().map(|f| evidence(f, s)).collect()
}

fn evidence(mut f: Finding, s: &State) -> Finding {
    f = f.evidence("memory_total", size(s.total));
    if let Some(a) = s.available {
        f = f.evidence("memory_available", size(a));
    }
    if let Some((used, limit)) = s.commit {
        f = f.evidence("commit", format!("{} of {} ({}%)", size(used), size(limit), percent(used, limit)));
    }
    if let Some(p) = &s.pagefiles {
        f = f.evidence("pagefiles", if p.is_empty() { "(none)".to_string() } else { p.join("; ") });
    }
    if let Some(h) = s.hard_faults {
        f = f.evidence("hard_faults_per_sec", format!("{h} (one sample)"));
    }
    if let Some((used, total)) = s.swap {
        f = f.evidence("swap", format!("{} of {}", size(used), size(total)));
    }
    if let Some(p) = s.psi {
        f = f.evidence("psi_avg60", format!("some {:.1}%, full {:.1}%", p.some_avg60, p.full_avg60));
    }
    for (k, v) in [("zram", s.zram), ("zswap", s.zswap)] {
        if let Some(on) = v {
            f = f.evidence(k, if on { "on" } else { "off" });
        }
    }
    if let Some(l) = s.mac_level {
        f = f.evidence("pressure_level", l);
    }
    if let Some(c) = s.compressed {
        f = f.evidence("compressed", size(c));
    }
    f
}

// ---------------------------------------------------------------- parsers

/// `/proc/pressure/memory`: `some avg10=0.00 avg60=1.23 ...` and `full ...`.
pub fn parse_psi(text: &str) -> Option<Psi> {
    let avg60 = |kind: &str| {
        let line = text.lines().find(|l| l.starts_with(kind))?;
        line.split_whitespace().find_map(|w| w.strip_prefix("avg60="))?.parse::<f64>().ok()
    };
    Some(Psi { some_avg60: avg60("some")?, full_avg60: avg60("full").unwrap_or(0.0) })
}

/// A `/proc/meminfo` value in bytes (`SwapTotal:  2097148 kB`).
pub fn meminfo(text: &str, key: &str) -> Option<u64> {
    let line = text.lines().find(|l| l.split(':').next() == Some(key))?;
    let kb: u64 = line.split(':').nth(1)?.split_whitespace().next()?.parse().ok()?;
    Some(kb * 1024)
}

/// `/proc/swaps` lists a zram device.
pub fn has_zram(swaps: &str) -> bool {
    swaps.lines().skip(1).any(|l| l.split_whitespace().next().is_some_and(|d| d.starts_with("/dev/zram")))
}

/// `sysctl vm.swapusage`: `total = 2048.00M  used = 1024.50M  free = ...`, bytes.
pub fn parse_swapusage(text: &str) -> Option<(u64, u64)> {
    let value = |name: &str| -> Option<u64> {
        let rest = &text[text.find(&format!("{name} = "))? + name.len() + 3..];
        let word = rest.split_whitespace().next()?;
        let (num, unit) = word.split_at(word.len() - 1);
        let mult = match unit {
            "K" => 1u64 << 10,
            "M" => 1 << 20,
            "G" => 1 << 30,
            _ => return None,
        };
        Some((num.parse::<f64>().ok()? * mult as f64) as u64)
    };
    Some((value("used")?, value("total")?))
}

/// `vm_stat`: bytes in "Pages occupied by compressor", with the page size from its first line.
pub fn parse_vm_stat_compressed(text: &str) -> Option<u64> {
    let page: u64 = text.split("page size of ").nth(1)?.split_whitespace().next()?.parse().ok()?;
    let line = text.lines().find(|l| l.starts_with("Pages occupied by compressor"))?;
    let pages: u64 = line.rsplit(':').next()?.trim().trim_end_matches('.').parse().ok()?;
    Some(pages * page)
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;
    use crate::runtime::{MB, rules};

    fn meta() -> CheckMeta {
        crate::runtime::checks().into_iter().find(|c| c.meta().id == crate::runtime::MEMORY_ID).unwrap().meta().clone()
    }

    fn keys(f: &[Finding]) -> Vec<(&str, Status)> {
        f.iter().map(|x| (x.summary_key.as_ref().unwrap().key.as_str(), x.status)).collect()
    }

    const GB: u64 = 1 << 30;

    #[test]
    fn commit_thresholds() {
        let r = &rules().memory;
        let at = |p: u64| State {
            total: 16 * GB,
            commit: Some((p * GB, 100 * GB)),
            pagefiles: Some(vec!["C:\\pagefile.sys".into()]),
            ..State::default()
        };
        assert_eq!(keys(&evaluate(&meta(), &at(r.commit_warn_percent - 1), r)), [("sum.os.health.memory.ok", Status::Pass)]);
        assert_eq!(keys(&evaluate(&meta(), &at(r.commit_warn_percent), r)), [("sum.os.health.memory.commit_high", Status::Warn)]);
        let critical = evaluate(&meta(), &at(r.commit_fail_percent), r);
        assert_eq!(keys(&critical), [("sum.os.health.memory.commit_critical", Status::Fail)]);
        assert!(critical[0].evidence["commit"].contains("of 100.0 GB"));
        let none = State { pagefiles: Some(vec![]), ..at(10) };
        assert_eq!(keys(&evaluate(&meta(), &none, r)), [("sum.os.health.memory.no_pagefile", Status::Warn)]);
    }

    #[test]
    fn pressure_stall_thresholds() {
        let r = &rules().memory;
        let at = |some, full| State { total: 8 * GB, psi: Some(Psi { some_avg60: some, full_avg60: full }), ..State::default() };
        assert_eq!(keys(&evaluate(&meta(), &at(r.psi_some_avg60_warn - 0.5, 0.0), r))[0].0, "sum.os.health.memory.ok");
        assert_eq!(keys(&evaluate(&meta(), &at(r.psi_some_avg60_warn, 0.0), r)), [("sum.os.health.memory.psi_some", Status::Warn)]);
        assert_eq!(keys(&evaluate(&meta(), &at(1.0, r.psi_full_avg60_warn), r)), [("sum.os.health.memory.psi_some", Status::Warn)]);
        assert_eq!(keys(&evaluate(&meta(), &at(50.0, r.psi_full_avg60_fail), r)), [("sum.os.health.memory.psi_full", Status::Fail)]);
    }

    #[test]
    fn swap_in_use_is_fine_until_it_is_nearly_full() {
        let r = &rules().memory;
        let at = |used: u64| State { total: 8 * GB, swap: Some((used, 1000 * MB)), zram: Some(true), ..State::default() };
        let half = evaluate(&meta(), &at(500 * MB), r);
        assert_eq!(keys(&half)[0].0, "sum.os.health.memory.ok");
        assert_eq!(half[0].evidence["zram"], "on");
        assert_eq!(keys(&evaluate(&meta(), &at(r.swap_full_percent * 10 * MB), r)), [("sum.os.health.memory.swap_full", Status::Warn)]);
        // No swap at all is not "full".
        let none = State { total: 8 * GB, swap: Some((0, 0)), ..State::default() };
        assert_eq!(keys(&evaluate(&meta(), &none, r))[0].0, "sum.os.health.memory.ok");
    }

    #[test]
    fn macos_pressure_levels() {
        let r = &rules().memory;
        let at = |l| State { total: 8 * GB, mac_level: Some(l), ..State::default() };
        assert_eq!(keys(&evaluate(&meta(), &at(1), r))[0].0, "sum.os.health.memory.ok");
        assert_eq!(keys(&evaluate(&meta(), &at(2), r)), [("sum.os.health.memory.mac_warning", Status::Warn)]);
        assert_eq!(keys(&evaluate(&meta(), &at(4), r)), [("sum.os.health.memory.mac_critical", Status::Fail)]);
    }

    #[test]
    fn parsers() {
        let psi = "some avg10=0.00 avg60=12.50 avg300=3.00 total=123\nfull avg10=0.00 avg60=2.25 avg300=0.00 total=45\n";
        assert_eq!(parse_psi(psi), Some(Psi { some_avg60: 12.5, full_avg60: 2.25 }));
        assert_eq!(parse_psi("nonsense"), None);
        let mi = "MemTotal:       16314408 kB\nMemAvailable:    8000000 kB\nSwapTotal:       2097148 kB\nSwapFree:        2097148 kB\n";
        assert_eq!(meminfo(mi, "SwapTotal"), Some(2_097_148 * 1024));
        assert_eq!(meminfo(mi, "Swap"), None);
        assert!(has_zram("Filename\tType\tSize\tUsed\tPriority\n/dev/zram0 partition 4194300 0 100\n"));
        assert!(!has_zram("Filename\tType\tSize\tUsed\tPriority\n/swap.img file 2097148 0 -2\n"));
        assert_eq!(
            parse_swapusage("vm.swapusage: total = 2048.00M  used = 1024.50M  free = 1023.50M  (encrypted)"),
            Some((1_074_266_112, 2 << 30))
        );
        let vm = "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free: 3000.\nPages occupied by compressor: 100.\n";
        assert_eq!(parse_vm_stat_compressed(vm), Some(1_638_400));
    }
}
