//! `os.health.footprint`: what Al-Khandaq itself costs this machine.
//!
//! Measured, not estimated: the memory and average CPU (since each process
//! started) of the agent, trays, scan workers and the app, and the size of
//! each store the agent writes against its limit: logs (`log_days` ×
//! `log_file_mb`), `khandaq.db` (`db_max_mb`), the antivirus scan logs
//! (rotated by `khandaq-av`), the quarantine (`quarantine_mb`) and the cache.
//! An audit trail kept for ever (`audit_days = 0`, the default) is reported as
//! having no age limit. Thresholds are in `khandaq-os` `data/runtime.json`.
//! Nothing here deletes anything: a quarantined file may be a false positive.

use std::path::{Path, PathBuf};
use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};
use khandaq_os::runtime::{FootprintRules, MB, size};

use crate::config::RetentionConfig;
use crate::paths::Paths;

pub const ID: &str = "os.health.footprint";

/// One of our processes.
#[derive(Debug, Clone)]
pub struct Own {
    /// Program name without `.exe`: `khandaq-agent`, `khandaq-tray`, `khandaq-scan-worker`, `khandaq-app`.
    pub program: String,
    pub rss: u64,
    pub cpu_ms: u64,
    pub age_secs: u64,
}

impl Own {
    /// Average CPU since start, percent of one core.
    fn cpu_percent(&self) -> u64 {
        (self.cpu_ms / 10).checked_div(self.age_secs).unwrap_or(0)
    }
}

/// What we store and how big it may get.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Store {
    Logs,
    Database,
    ScanLogs,
    Quarantine,
    Cache,
}

impl Store {
    fn word(self) -> &'static str {
        match self {
            Store::Logs => "logs",
            Store::Database => "database",
            Store::ScanLogs => "scans",
            Store::Quarantine => "quarantine",
            Store::Cache => "cache",
        }
    }
}

/// A store's size and its limit.
#[derive(Debug, Clone)]
pub struct Usage {
    pub store: Store,
    pub path: PathBuf,
    pub bytes: u64,
    pub limit: u64,
}

fn rss_limit(program: &str, r: &FootprintRules) -> u64 {
    MB * match program {
        "khandaq-agent" => r.agent_rss_mb,
        "khandaq-tray" => r.tray_rss_mb,
        "khandaq-scan-worker" => r.worker_rss_mb,
        _ => r.app_rss_mb,
    }
}

fn low(mut f: Finding) -> Finding {
    f.severity = Severity::Low;
    f
}

pub fn assess(meta: &CheckMeta, procs: &[Own], stores: &[Usage], audit_days: u32, r: &FootprintRules) -> Vec<Finding> {
    let mut out = Vec::new();
    for p in procs {
        let name = p.program.as_str();
        let limit = rss_limit(name, r);
        let cpu = p.cpu_percent();
        if p.rss > limit {
            let (s, l) = (size(p.rss), size(limit));
            out.push(low(meta
                .warn(format!("{name} is using {s} of memory (expected under {l})"))
                .key("sum.os.health.footprint.memory", &[("name", name), ("size", &s), ("limit", &l)])));
        }
        if p.age_secs >= r.cpu_min_age_mins * 60 && cpu > r.cpu_avg_percent {
            let (pc, mins) = (cpu.to_string(), (p.age_secs / 60).to_string());
            out.push(low(meta
                .warn(format!("{name} has used {pc}% of a processor core on average for {mins} minutes"))
                .key("sum.os.health.footprint.cpu", &[("name", name), ("percent", &pc), ("minutes", &mins)])));
        }
    }
    for u in stores.iter().filter(|u| u.bytes > u.limit) {
        let (s, l) = (size(u.bytes), size(u.limit));
        let f = match u.store {
            Store::Logs => meta
                .warn(format!("Al-Khandaq's logs take {s}, more than their limit of {l}"))
                .key("sum.os.health.footprint.logs_over", &[("size", &s), ("limit", &l)]),
            Store::Database => meta
                .warn(format!("Al-Khandaq's database takes {s}, more than its limit of {l}"))
                .key("sum.os.health.footprint.database_over", &[("size", &s), ("limit", &l)]),
            Store::ScanLogs => meta
                .warn(format!("Antivirus scan logs take {s}, more than their limit of {l}"))
                .key("sum.os.health.footprint.scans_over", &[("size", &s), ("limit", &l)]),
            Store::Quarantine => meta
                .warn(format!("The quarantine takes {s}, more than its limit of {l}"))
                .key("sum.os.health.footprint.quarantine_over", &[("size", &s), ("limit", &l)]),
            Store::Cache => meta
                .warn(format!("Al-Khandaq's cache takes {s}, more than its limit of {l}"))
                .key("sum.os.health.footprint.cache_over", &[("size", &s), ("limit", &l)]),
        };
        out.push(low(f).evidence("subject", u.store.word()).evidence("folder", u.path.display()));
    }
    if audit_days == 0 {
        let mut f = meta.pass("The audit trail has no age limit: it is kept for ever").key("sum.os.health.footprint.audit_no_limit", &[]);
        f.severity = Severity::Info;
        out.push(f.evidence("setting", "[retention] audit_days = 0"));
    }
    let memory = size(procs.iter().map(|p| p.rss).sum());
    let disk = size(stores.iter().map(|u| u.bytes).sum());
    if !out.iter().any(|f| f.status != khandaq_core::Status::Pass) {
        let mut f = meta
            .pass(format!("Al-Khandaq uses {memory} of memory and {disk} on disk, within its limits"))
            .key("sum.os.health.footprint.ok", &[("memory", &memory), ("disk", &disk)]);
        f.severity = Severity::Info;
        out.insert(0, f);
    }
    out.into_iter()
        .map(|mut f| {
            for p in procs {
                let cpu = p.cpu_percent();
                f = f.evidence(format!("process.{}", p.program), format!("{}, {cpu}% CPU on average", size(p.rss)));
            }
            for u in stores {
                f = f.evidence(format!("store.{}", u.store.word()), format!("{} of {}", size(u.bytes), size(u.limit)));
            }
            f
        })
        .collect()
}

/// Bytes under `dir`, links not followed; stops counting after `cap` entries.
fn dir_bytes(dir: &Path, cap: usize) -> u64 {
    let mut total = 0;
    let mut seen = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(read) = std::fs::read_dir(&d) else { continue };
        for e in read.flatten() {
            seen += 1;
            if seen > cap {
                return total;
            }
            match std::fs::symlink_metadata(e.path()) {
                Ok(m) if m.is_dir() => stack.push(e.path()),
                Ok(m) if m.is_file() => total += m.len(),
                _ => {}
            }
        }
    }
    total
}

const PROGRAMS: &[&str] = &["khandaq-agent", "khandaq-tray", "khandaq-scan-worker", "khandaq-app"];

fn own_processes() -> Vec<Own> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
    let Ok(mut sys) = System::new() else { return Vec::new() };
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing().with_memory().with_cpu());
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let mut out: Vec<Own> = sys
        .processes()
        .values()
        .filter_map(|p| {
            let name = p.name().to_string_lossy().to_lowercase();
            let program = name.strip_suffix(".exe").unwrap_or(&name);
            PROGRAMS.contains(&program).then(|| Own {
                program: program.to_string(),
                rss: p.memory(),
                cpu_ms: p.accumulated_cpu_time(),
                age_secs: now.saturating_sub(p.start_time()),
            })
        })
        .collect();
    out.sort_by(|a, b| a.program.cmp(&b.program));
    out
}

pub struct Footprint {
    meta: CheckMeta,
    paths: Paths,
    retention: RetentionConfig,
}

impl Footprint {
    pub fn new(paths: &Paths, retention: &RetentionConfig) -> Self {
        Self {
            meta: CheckMeta {
                id: ID,
                title: "Al-Khandaq's own footprint",
                domain: Domain::Os,
                targets: Targets::EVERYWHERE,
                severity: Severity::Low,
                description: "Memory and CPU of Al-Khandaq's own programs, and the size of its logs, database, scan logs, \
                              quarantine and cache against their limits.",
                requires_admin: false,
                interval: Duration::from_secs(6 * 60 * 60),
            },
            paths: paths.clone(),
            retention: retention.clone(),
        }
    }

    fn stores(&self) -> Vec<Usage> {
        const CAP: usize = 200_000;
        let r = &self.retention;
        let db = self.paths.db();
        let db_bytes =
            ["", "-wal", "-shm"].iter().filter_map(|s| std::fs::metadata(format!("{}{s}", db.display())).ok()).map(|m| m.len()).sum();
        let log_limit = u64::from(r.log_days) * r.log_file_bytes();
        let logs = self.paths.logs();
        let cache = self.paths.cache();
        vec![
            Usage { store: Store::Logs, bytes: dir_bytes(&logs, CAP), path: logs, limit: log_limit },
            // The agent trims the file to its ceiling after every scan; what is written until the
            // next one, and SQLite's -wal and -shm files, come on top.
            Usage { store: Store::Database, path: db, bytes: db_bytes, limit: r.db_max_bytes() + 64 * MB },
            Usage {
                store: Store::ScanLogs,
                bytes: dir_bytes(&khandaq_av::config::scans_dir(), CAP),
                path: khandaq_av::config::scans_dir(),
                // The rotated logs plus the small history and detection files beside them.
                limit: khandaq_av::scan::SCAN_LOGS_MAX_BYTES + 64 * MB,
            },
            Usage {
                store: Store::Quarantine,
                bytes: dir_bytes(&khandaq_av::config::quarantine_dir(), CAP),
                path: khandaq_av::config::quarantine_dir(),
                limit: u64::from(r.quarantine_mb) * MB,
            },
            Usage {
                store: Store::Cache,
                bytes: dir_bytes(&cache, CAP),
                path: cache,
                limit: khandaq_os::runtime::rules().footprint.cache_mb * MB,
            },
        ]
    }
}

impl Check for Footprint {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let rules = &khandaq_os::runtime::rules().footprint;
        Ok(assess(&self.meta, &own_processes(), &self.stores(), self.retention.audit_days, rules))
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;

    fn meta() -> CheckMeta {
        Footprint::new(&Paths::new("unused"), &RetentionConfig::default()).meta
    }

    fn rules() -> &'static FootprintRules {
        &khandaq_os::runtime::rules().footprint
    }

    fn own(program: &str, rss: u64, cpu_percent: u64, age_secs: u64) -> Own {
        Own { program: program.into(), rss, cpu_ms: cpu_percent * 10 * age_secs, age_secs }
    }

    fn store(store: Store, bytes: u64, limit: u64) -> Usage {
        Usage { store, path: PathBuf::from("data"), bytes, limit }
    }

    fn keys(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|x| x.summary_key.as_ref().unwrap().key.as_str()).collect()
    }

    #[test]
    fn within_limits_is_one_pass_with_the_totals() {
        let r = rules();
        let procs = [own("khandaq-agent", 100 * MB, 1, 7200), own("khandaq-tray", 30 * MB, 0, 7200)];
        let stores = [store(Store::Logs, 10 * MB, 700 * MB), store(Store::Quarantine, 0, 2048 * MB)];
        let f = assess(&meta(), &procs, &stores, 365, r);
        assert_eq!(keys(&f), ["sum.os.health.footprint.ok"]);
        assert_eq!(f[0].summary_key.as_ref().unwrap().args["memory"], "130 MB");
        assert_eq!(f[0].evidence["store.logs"], "10 MB of 700 MB");
        assert_eq!(f[0].evidence["process.khandaq-agent"], "100 MB, 1% CPU on average");
    }

    #[test]
    fn memory_cpu_and_store_limits() {
        let r = rules();
        let old = r.cpu_min_age_mins * 60;
        let procs = [
            own("khandaq-agent", r.agent_rss_mb * MB + 1, 0, old),
            own("khandaq-scan-worker", r.agent_rss_mb * MB + 1, 0, old),
            own("khandaq-tray", MB, r.cpu_avg_percent + 1, old),
            own("khandaq-app", MB, 90, old - 1),
        ];
        let stores =
            [store(Store::Database, 600 * MB, 512 * MB), store(Store::ScanLogs, 10, 20), store(Store::Quarantine, 3 << 30, 2 << 30)];
        let f = assess(&meta(), &procs, &stores, 0, r);
        assert_eq!(
            keys(&f),
            [
                "sum.os.health.footprint.memory",
                "sum.os.health.footprint.cpu",
                "sum.os.health.footprint.database_over",
                "sum.os.health.footprint.quarantine_over",
                "sum.os.health.footprint.audit_no_limit"
            ],
            "the worker's larger allowance, and a CPU average over too short a time, are not reported"
        );
        assert!(f[..4].iter().all(|x| x.status == Status::Warn && x.severity == Severity::Low && x.fix.is_none()));
        assert_eq!(f[3].evidence["subject"], "quarantine");
        assert_eq!((f[4].status, f[4].severity), (Status::Pass, Severity::Info));
    }

    #[test]
    fn a_database_trimmed_to_its_ceiling_is_within_its_limit() {
        let retention = RetentionConfig::default();
        let stores = Footprint::new(&Paths::new("unused"), &retention).stores();
        let db = stores.into_iter().find(|u| u.store == Store::Database).unwrap();
        let over = |bytes| keys(&assess(&meta(), &[], &[Usage { bytes, ..db.clone() }], 365, rules()))[0].ends_with("database_over");
        assert!(!over(retention.db_max_bytes() + 5 * MB));
        assert!(over(retention.db_max_bytes() + 65 * MB), "trimming does not keep up");
    }

    #[test]
    fn folder_sizes_do_not_follow_links() {
        let dir = std::env::temp_dir().join(format!("kq-footprint-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a"), [0u8; 100]).unwrap();
        std::fs::write(dir.join("sub").join("b"), [0u8; 50]).unwrap();
        assert_eq!(dir_bytes(&dir, 100), 150);
        assert!(dir_bytes(&dir, 1) <= 100, "the entry cap stops the walk");
        assert_eq!(dir_bytes(&dir.join("missing"), 100), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
