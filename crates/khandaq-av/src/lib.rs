//! Antivirus for Al-Khandaq: YARA-X scanning, quarantine, real-time file
//! watch, Linux block-before-run, Microsoft Defender and clamd integration.
//!
//! | Kind    | Id                       | What |
//! |---------|--------------------------|------|
//! | Check   | `av.scan.detections`     | Flagged files still on disk (Critical/High, fix: `av.quarantine`) |
//! | Check   | `av.quarantine.items`    | What is in quarantine (Info) |
//! | Check   | `av.rules.status`        | Which rules are active and how old |
//! | Check   | `av.defender.detections` | Defender threats, last 30 days (Windows) |
//! | Check   | `av.persistence.targets` | Programs that start automatically: scanned, signer recorded |
//! | Check   | `av.folder_access`       | Controlled folder access keeps canaries out of protected folders (Windows) |
//! | Action  | `av.scan.quick` / `.full` / `.path` | On-demand scans |
//! | Action  | `av.quarantine` / `av.restore` / `av.delete` | Respond to a detection |
//! | Action  | `av.rules.update`        | Install the pinned YARA Forge core pack |
//! | Action  | `av.defender.scan` / `.full` / `.path` / `.offline` | Defender scans (Windows) |
//! | Action  | `av.iocs.update`         | Fresh SSL Blacklist / Feodo Tracker lists (CC0) |
//! | Action  | `av.settings.set`        | Schedule, automatic response, exclusions (audited) |
//! | Action  | `av.selftest`            | EICAR test: Al-Khandaq and Defender both catch it |
//! | Monitor | `av.realtime.files`      | Post-write scanning, wide folders, USB arrival scan |
//! | Monitor | `av.realtime.exec`       | fanotify block-before-run (Linux, root, opt-in) |
//! | Monitor | `av.behaviour`           | Behaviour layer: Sigma rules, ransomware heuristics and canaries, C2 lists, memory scans |
//! | Action  | `av.behaviour.contain` / `.release` | Stop a detected process tree (and quarantine its program) / false alarm |
//! | Action  | `av.net.block` / `.undo` | Firewall rule against a C2 address, and its rollback |
//! | Action  | `av.folder_access.allow` / `.undo` | This agent on or off Controlled folder access' allowed list (Windows) |
//! | Action  | `av.sysmon.enable`       | Install Sysmon with the recommended configuration (Windows, guided) |
//!
//! Rule attribution: every detection carries `rule`, `rule_source`,
//! `rule_author` and `rule_license` evidence (see [`rules`]).

use khandaq_core::{Action, Check, Monitor};

pub mod behaviour;
pub mod cache;
pub mod clamav;
pub mod config;
pub mod confirm;
pub mod content;
pub mod defender;
pub mod engine;
pub mod fanotify;
pub mod folder_access;
pub mod freshness;
pub mod hidden;
pub mod ioc;
#[cfg(target_os = "linux")]
pub mod linux;
pub mod locations;
pub mod motw;
pub mod persist;
pub mod procs;
pub mod quarantine;
pub mod realtime;
pub mod respond;
pub mod rules;
mod safefs;
pub mod scan;
pub mod schedule;
pub mod selftest;
pub mod settings;
pub mod state;
pub mod trust;
pub mod unpack;
pub mod updater;
pub mod worker;

pub use engine::{Detection, Engine, FileOutcome, FileReport, ScanOptions};

/// Longest evidence value kept on a finding.
pub const MAX_EVIDENCE: usize = 2048;

/// `s` cut to at most `max` bytes (on a character boundary), with a note of
/// the full size when it was cut. Command lines, resource lists and other
/// text from outside go through this before they reach a summary, evidence
/// or any CLI, JSON or report output.
pub fn clip(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{} … [truncated, {} bytes in all]", &s[..end], s.len())
}

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Box::new(scan::Detections::new()),
        Box::new(respond::QuarantineItems::new()),
        Box::new(updater::RulesStatus::new()),
        Box::new(freshness::ContentAge::new()),
        Box::new(defender::DefenderDetections::new()),
        Box::new(persist::PersistenceTargets::new()),
        Box::new(folder_access::FolderAccess::new()),
    ]
}

pub fn actions() -> Vec<Box<dyn Action>> {
    vec![
        Box::new(scan::ScanAction::quick()),
        Box::new(scan::ScanAction::full()),
        Box::new(scan::ScanAction::path()),
        Box::new(respond::QuarantineFile::new()),
        Box::new(respond::QuarantineItemAction::restore()),
        Box::new(respond::QuarantineItemAction::delete()),
        Box::new(updater::UpdateRules::new()),
        Box::new(defender::DefenderScan::new()),
        Box::new(defender::DefenderScan::of(defender::ScanKind::Full)),
        Box::new(defender::DefenderScan::of(defender::ScanKind::Path)),
        Box::new(defender::DefenderScan::of(defender::ScanKind::Offline)),
        Box::new(ioc::UpdateIocs::new()),
        Box::new(settings::SetSettings::new()),
        Box::new(selftest::SelfTest::new()),
        Box::new(behaviour::respond::Contain::new()),
        Box::new(behaviour::respond::Release::new()),
        Box::new(behaviour::respond::NetBlock::block()),
        Box::new(behaviour::respond::NetBlock::undo()),
        Box::new(folder_access::AllowAgent::allow()),
        Box::new(folder_access::AllowAgent::undo()),
        #[cfg(windows)]
        Box::new(behaviour::sources::sysmon::EnableSysmon::new()),
    ]
}

pub fn monitors() -> Vec<Box<dyn Monitor>> {
    vec![Box::new(realtime::FileWatch::new()), Box::new(fanotify::ExecGuard::new()), Box::new(behaviour::BehaviourMonitor::new())]
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    #[test]
    fn ids_are_unique_and_prefixed() {
        let mut seen = HashSet::new();
        let ids = super::checks()
            .iter()
            .map(|c| c.meta().id)
            .chain(super::actions().iter().map(|a| a.meta().id))
            .chain(super::monitors().iter().map(|m| m.meta().id))
            .collect::<Vec<_>>();
        for id in ids {
            assert!(id.starts_with("av."), "{id}");
            assert!(seen.insert(id), "duplicate {id}");
        }
    }
}
