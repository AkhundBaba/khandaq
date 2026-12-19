//! `os.search.dev_folders` and `os.defender.dev_load` (Windows): background
//! work that developer folders cause.
//!
//! - Windows Search indexes the user's folders. Inside projects, dependency
//!   and build folders (`node_modules`, `target`, `.git`, from
//!   `data/storage.json`) hold many small files nobody searches for, and
//!   indexing them costs disk and CPU. Each such folder that is in the
//!   index's scope is reported; the fix is the catalogue setting
//!   `win.search_exclude`, one folder per plan, which adds an exclusion rule
//!   through the Search crawl-scope API and is undone by removing that rule.
//! - Microsoft Defender scans files as they are opened and written. A busy
//!   `MsMpEng.exe` on a machine with projects is reported with advice only:
//!   Al-Khandaq never adds antivirus exclusions. Windows 11's Dev Drive is
//!   named honestly: files there are still scanned, in "performance mode",
//!   which scans after a file is opened instead of before.
//!
//! CPU use is the process's own CPU time since it started, averaged over
//! that time, as a percentage of one core: a measured average, not a guess
//! about what removing anything would save. Ubuntu's file indexer skips
//! folders that hold `.git` by default and Spotlight has no scope API to
//! check here, so both checks are Windows only.

// Off Windows only the decisions are reached, from tests.
#![cfg_attr(not(windows), allow(dead_code))]

use std::path::{Path, PathBuf};

use khandaq_core::{Check, CheckMeta, Finding, Severity};

use crate::storage::places::{self, Indexer};
use crate::storage::walk::Walker;
use crate::util::{Spec, probe};

pub const INDEX_ID: &str = "os.search.dev_folders";
pub const DEFENDER_ID: &str = "os.defender.dev_load";

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: INDEX_ID,
            title: "Search indexing of developer folders",
            severity: Severity::Low,
            description: "Whether Windows Search indexes dependency and build folders (node_modules, target, .git) inside projects, which costs disk and CPU time for files nobody searches for.",
            requires_admin: false,
            interval_mins: 12 * 60,
        }
        .build(probe!(live::index)),
        Spec {
            id: DEFENDER_ID,
            title: "Antivirus load from developer work",
            severity: Severity::Low,
            description: "How much CPU Microsoft Defender's engine has used on average, and what Windows offers for project folders. Advice only: Al-Khandaq never adds antivirus exclusions.",
            requires_admin: false,
            interval_mins: 12 * 60,
        }
        .build(probe!(live::defender)),
    ]
}

/// A process's CPU use averaged since it started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuUse {
    /// Percent of one core.
    pub percent: u32,
    pub hours: u64,
}

/// From CPU time in 100 ns units and seconds since the process started.
pub fn cpu_use(cpu_100ns: u64, age_secs: i64) -> Option<CpuUse> {
    (age_secs > 0).then(|| CpuUse { percent: (cpu_100ns as f64 / 1e5 / age_secs as f64).round() as u32, hours: age_secs as u64 / 3600 })
}

/// Unix seconds from a CIM datetime, `20261214211859.123456+060` (the offset is minutes).
pub fn parse_cim_time(s: &str) -> Option<i64> {
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<u32>().ok();
    let t = khandaq_time::UtcTimestamp::from_ymd_and_hms(n(0..4)? as i32, n(4..6)?, n(6..8)?, n(8..10)?, n(10..12)?, n(12..14)?)?;
    let sign = match s.get(21..22)? {
        "+" => 1,
        "-" => -1,
        _ => return None,
    };
    Some(t.timestamp() - sign * n(22..25)? as i64 * 60)
}

fn judged(cpu: Option<CpuUse>, l: &Indexer) -> Option<CpuUse> {
    cpu.filter(|c| c.hours >= l.min_hours)
}

fn with_cpu(f: Finding, cpu: Option<CpuUse>) -> Finding {
    match cpu {
        Some(c) => f.evidence("cpu_percent_of_one_core", c.percent).evidence("hours_running", c.hours),
        None => f,
    }
}

/// `running`: the Windows Search service; `indexed`: developer folders in the
/// index's scope; `found`: developer folders seen in all.
pub fn assess_index(
    meta: &CheckMeta,
    running: Option<bool>,
    indexed: &[String],
    found: usize,
    cpu: Option<CpuUse>,
    l: &Indexer,
) -> Finding {
    if running == Some(false) {
        return meta.pass("Windows Search indexing is off").key("sum.os.search.dev_folders.indexing_off", &[]);
    }
    let f = if !indexed.is_empty() {
        let n = indexed.len().to_string();
        let list = indexed.iter().take(5).map(String::as_str).collect::<Vec<_>>().join(", ");
        meta.warn(format!("Windows Search indexes developer folders ({n}): {list}"))
            .key("sum.os.search.dev_folders.indexed", &[("n", &n), ("list", &list)])
            // `|` cannot occur in a Windows path; the remedy offers one fix per folder.
            .evidence("folders", indexed.join("|"))
    } else if let Some(c) = judged(cpu, l).filter(|c| c.percent >= l.search_cpu_warn) {
        let (p, h) = (c.percent.to_string(), c.hours.to_string());
        meta.warn(format!("The Search indexer used {p}% of a processor core on average over {h} hours"))
            .key("sum.os.search.dev_folders.busy", &[("percent", &p), ("hours", &h)])
    } else if found == 0 {
        meta.pass("No developer folders found in the usual project folders").key("sum.os.search.dev_folders.none", &[])
    } else {
        let n = found.to_string();
        meta.pass(format!("Developer folders found: {n}; none of them is indexed")).key("sum.os.search.dev_folders.ok", &[("n", &n)])
    };
    with_cpu(f.evidence("developer_folders", found), cpu)
}

/// `cpu`: Defender's engine, `None` when it is not running; `dev_folders`: developer folders seen.
pub fn assess_defender(meta: &CheckMeta, cpu: Option<CpuUse>, dev_folders: usize, l: &Indexer) -> Finding {
    let Some(c) = cpu else {
        return meta
            .not_applicable("Microsoft Defender's engine is not running; another antivirus may be in charge")
            .key("sum.os.defender.dev_load.not_running", &[]);
    };
    let (p, h) = (c.percent.to_string(), c.hours.to_string());
    let f = match judged(cpu, l) {
        Some(c) if c.percent >= l.defender_cpu_warn && dev_folders > 0 => meta
            .warn(format!("Microsoft Defender used {p}% of a processor core on average over {h} hours on a computer used for development"))
            .key("sum.os.defender.dev_load.busy", &[("percent", &p), ("hours", &h)]),
        _ => meta
            .pass(format!("Microsoft Defender used {p}% of a processor core on average over {h} hours"))
            .key("sum.os.defender.dev_load.ok", &[("percent", &p), ("hours", &h)]),
    };
    with_cpu(f.evidence("developer_folders", dev_folders), cpu)
}

/// Developer folders (by name) under `root`, not descending into them, up to `max_depth`.
pub fn find_dev_folders(w: &mut Walker, root: &Path, l: &Indexer, out: &mut Vec<PathBuf>) {
    let p = &places::places().projects;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        for (path, m) in w.list(&dir) {
            if out.len() >= l.max_folders {
                return;
            }
            if !m.is_dir() {
                continue;
            }
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            if l.folders.iter().any(|f| f.eq_ignore_ascii_case(&name)) {
                out.push(path);
            } else if depth < p.max_depth && !p.skip.iter().any(|s| s.eq_ignore_ascii_case(&name)) {
                stack.push((path, depth + 1));
            }
        }
    }
}

/// Whether `item` is a folder `win.search_exclude` may act on: an absolute
/// local Windows path (`X:\...`, no `..`, no wildcards) whose last part is
/// one of the data's developer folder names.
pub fn excludable(item: &str) -> bool {
    let b = item.as_bytes();
    let path = item.trim_end_matches('\\');
    let last = path.rsplit('\\').next().unwrap_or("");
    b.len() > 3
        && item.len() <= 260
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && b[2] == b'\\'
        && !item.contains(['/', '*', '?', '"', '<', '>', '|'])
        && !item.chars().any(char::is_control)
        && !path.split('\\').any(|p| p == ".." || p == "." || p.is_empty())
        && places::places().indexer.folders.iter().any(|f| f.eq_ignore_ascii_case(last))
}

/// The Search crawl-scope URL of a folder: `file:///C:\dev\app\node_modules\`.
pub fn scope_url(folder: &str) -> String {
    format!("file:///{}\\", folder.trim_end_matches('\\'))
}

#[cfg(windows)]
pub use live::scope;

#[cfg(windows)]
mod live {
    use khandaq_core::{CheckContext, CheckError};
    use serde::Deserialize;

    use super::*;
    use crate::storage::dev::project_roots;
    use crate::storage::walk::Limits;
    use crate::util::win;

    /// The Windows Search crawl scope of the system catalogue.
    pub mod scope {
        use windows::Win32::System::Com::{CLSCTX_LOCAL_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize};
        use windows::Win32::System::Search::{CSearchManager, ISearchCrawlScopeManager, ISearchManager};
        use windows::core::{HSTRING, w};

        struct ComGuard(bool);
        impl Drop for ComGuard {
            fn drop(&mut self) {
                if self.0 {
                    unsafe { CoUninitialize() };
                }
            }
        }

        fn with<T>(f: impl FnOnce(&ISearchCrawlScopeManager) -> windows::core::Result<T>) -> Result<T, String> {
            let _com = ComGuard(unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }.is_ok());
            let run = || unsafe {
                let manager: ISearchManager = CoCreateInstance(&CSearchManager, None, CLSCTX_LOCAL_SERVER)?;
                let scope = manager.GetCatalog(w!("SystemIndex"))?.GetCrawlScopeManager()?;
                f(&scope)
            };
            run().map_err(|e| format!("Windows Search: {e}"))
        }

        /// Whether the folder is indexed now.
        pub fn included(folder: &str) -> Result<bool, String> {
            Ok(included_all(&[folder])?[0])
        }

        /// Whether each folder is indexed now, through one scope manager.
        pub fn included_all(folders: &[&str]) -> Result<Vec<bool>, String> {
            with(|s| {
                folders
                    .iter()
                    .map(|f| unsafe { s.IncludedInCrawlScope(&HSTRING::from(super::super::scope_url(f))) }.map(|b| b.as_bool()))
                    .collect()
            })
        }

        /// Adds a rule that keeps the folder and everything in it out of the index.
        pub fn exclude(folder: &str) -> Result<(), String> {
            with(|s| unsafe {
                s.AddUserScopeRule(&HSTRING::from(super::super::scope_url(folder)), false, true, 0)?;
                s.SaveAll()
            })
        }

        /// Removes the rule [`exclude`] added; the folder's indexing is then what the other rules say.
        pub fn remove_rule(folder: &str) -> Result<(), String> {
            with(|s| unsafe {
                s.RemoveScopeRule(&HSTRING::from(super::super::scope_url(folder)))?;
                s.SaveAll()
            })
        }
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Proc {
        kernel_mode_time: Option<u64>,
        user_mode_time: Option<u64>,
        creation_date: Option<String>,
    }

    /// CPU use of every running copy of `exe`, summed; `None` when none runs.
    fn process_cpu(exe: &str) -> Option<CpuUse> {
        let rows: Vec<Proc> =
            win::query(win::CIMV2, &format!("SELECT KernelModeTime, UserModeTime, CreationDate FROM Win32_Process WHERE Name='{exe}'"))
                .ok()?;
        let now = khandaq_time::UtcTimestamp::now().timestamp();
        let cpu: u64 = rows.iter().map(|r| r.kernel_mode_time.unwrap_or(0) + r.user_mode_time.unwrap_or(0)).sum();
        let start = rows.iter().filter_map(|r| r.creation_date.as_deref().and_then(parse_cim_time)).min()?;
        cpu_use(cpu, now - start)
    }

    fn dev_folders(l: &Indexer) -> Vec<PathBuf> {
        let mut w = Walker::new(Limits::for_check());
        let mut out = Vec::new();
        for root in project_roots() {
            find_dev_folders(&mut w, &root, l, &mut out);
        }
        out.sort();
        out.dedup();
        out
    }

    pub fn index(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let l = &places::places().indexer;
        let running = win::service_running("WSearch");
        if running == Some(false) {
            return Ok(vec![assess_index(meta, running, &[], 0, None, l)]);
        }
        let found = dev_folders(l);
        let paths: Vec<String> = found.iter().map(|f| f.to_string_lossy().into_owned()).collect();
        let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
        let flags = scope::included_all(&refs).map_err(CheckError::Other)?;
        let indexed: Vec<String> = paths.into_iter().zip(flags).filter(|(_, on)| *on).map(|(p, _)| p).collect();
        Ok(vec![assess_index(meta, running, &indexed, found.len(), process_cpu(&l.search_process), l)])
    }

    pub fn defender(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let l = &places::places().indexer;
        Ok(vec![assess_defender(meta, process_cpu(&l.defender_process), dev_folders(l).len(), l)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::walk::Limits;
    use khandaq_core::Status;

    fn meta(id: &str) -> CheckMeta {
        checks().into_iter().find(|c| c.meta().id == id).unwrap().meta().clone()
    }

    fn key(f: &Finding) -> &str {
        f.summary_key.as_ref().unwrap().key.as_str()
    }

    fn l() -> &'static Indexer {
        &places::places().indexer
    }

    #[test]
    fn cpu_and_times() {
        // 7178 s of CPU over 37.6 hours: 5% of one core.
        assert_eq!(cpu_use(71_788_000_000, 135_360), Some(CpuUse { percent: 5, hours: 37 }));
        assert_eq!(cpu_use(1, 0), None);
        let utc = parse_cim_time("20261214211859.000000+000").unwrap();
        assert_eq!(parse_cim_time("20261214221859.000000+060"), Some(utc));
        assert_eq!(parse_cim_time("20261214161859.000000-300"), Some(utc));
        assert_eq!(parse_cim_time("garbage"), None);
    }

    #[test]
    fn index_scope_rule() {
        let m = meta(INDEX_ID);
        assert_eq!(key(&assess_index(&m, Some(false), &[], 3, None, l())), "sum.os.search.dev_folders.indexing_off");
        let folders = vec![r"C:\Users\user\source\repos\app\node_modules".to_string(), r"C:\Users\user\source\repos\app\.git".to_string()];
        let f = assess_index(&m, Some(true), &folders, 4, None, l());
        assert_eq!((f.status, key(&f)), (Status::Warn, "sum.os.search.dev_folders.indexed"));
        assert_eq!(f.evidence["folders"].split('|').count(), 2);
        let busy = Some(CpuUse { percent: 25, hours: 10 });
        assert_eq!(key(&assess_index(&m, Some(true), &[], 4, busy, l())), "sum.os.search.dev_folders.busy");
        // A short-lived average is not judged.
        assert_eq!(assess_index(&m, Some(true), &[], 4, Some(CpuUse { percent: 90, hours: 0 }), l()).status, Status::Pass);
        assert_eq!(key(&assess_index(&m, None, &[], 0, None, l())), "sum.os.search.dev_folders.none");
        assert_eq!(key(&assess_index(&m, Some(true), &[], 4, None, l())), "sum.os.search.dev_folders.ok");
    }

    #[test]
    fn defender_rule_is_advice_only() {
        let m = meta(DEFENDER_ID);
        assert_eq!(assess_defender(&m, None, 3, l()).status, Status::NotApplicable);
        let busy = Some(CpuUse { percent: 30, hours: 5 });
        let f = assess_defender(&m, busy, 3, l());
        assert_eq!((f.status, key(&f)), (Status::Warn, "sum.os.defender.dev_load.busy"));
        assert!(f.fix.is_none(), "never a fix: no exclusions");
        assert_eq!(assess_defender(&m, busy, 0, l()).status, Status::Pass);
        assert_eq!(assess_defender(&m, Some(CpuUse { percent: 3, hours: 5 }), 3, l()).status, Status::Pass);
    }

    #[test]
    fn excludable_items() {
        for ok in [r"C:\dev\app\node_modules", r"D:\src\x\target\", r"C:\Users\user\repo\.git", r"C:\dev\NODE_MODULES"] {
            assert!(excludable(ok), "{ok}");
        }
        for bad in [
            r"C:\dev\app",
            r"\\host\share\node_modules",
            r"C:\dev\..\node_modules",
            r"C:\dev\*\node_modules",
            "node_modules",
            r"C:node_modules",
            "C:/dev/node_modules",
            r"C:\dev\\node_modules",
        ] {
            assert!(!excludable(bad), "{bad}");
        }
        assert_eq!(scope_url(r"C:\dev\app\node_modules\"), r"file:///C:\dev\app\node_modules\");
    }

    #[test]
    fn finds_folders_without_entering_them() {
        let root = std::env::temp_dir().join(format!("khandaq-search-{}", std::process::id()));
        for d in ["p1/node_modules/inner/node_modules", "p1/src", "p2/.git", "p2/target", "p3/deep/node_modules"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let mut out = Vec::new();
        find_dev_folders(&mut Walker::new(Limits::for_check()), &root, l(), &mut out);
        let _ = std::fs::remove_dir_all(&root);
        let mut names: Vec<String> = out.iter().map(|p| p.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/")).collect();
        names.sort();
        assert_eq!(names, ["p1/node_modules", "p2/.git", "p2/target", "p3/deep/node_modules"]);
    }
}
