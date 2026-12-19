//! `os.storage.dev`: developer leftovers. Package caches (npm, pnpm, Yarn,
//! pip, uv, Cargo), Docker's build cache, disk image and stopped containers,
//! and build folders in project folders (`target`, `node_modules`), each
//! with its tool's own clean command. Report only: Al-Khandaq deletes
//! nothing. A folder is offered only when it was measured completely, is
//! big enough, and nothing in it changed recently (newer means in use);
//! "reclaimable" counts only bytes with no hard link outside the folder.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use khandaq_core::safe::userfile::{self, Owner};
use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding, Severity};

use super::places::{self, CURRENT_OS, Places, Roots, applies, expand, is_user_path};
use super::walk::{self, Limits, Usage, Walker, days_since};
use super::{CACHES_WARN, gb};
use crate::util::with_severity;

/// Caches smaller than this are not worth a command.
const CACHE_MIN: u64 = 100 << 20;
/// Items smaller than this are left out of the evidence.
const SHOW_MIN: u64 = 10 << 20;
const SHOW_MAX: usize = 30;

/// One measured folder.
#[derive(Debug, Clone)]
pub struct Item {
    pub label: String,
    pub path: PathBuf,
    pub usage: Usage,
    pub clean: String,
    pub idle_days: u64,
    pub min_bytes: u64,
    pub self_cleans: Option<String>,
    /// `false`: its size is not what the clean command frees (a disk image).
    pub offer: bool,
    /// Measured in this scan; a size from the cache has an old "newest change".
    pub fresh: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Offer {
    Yes,
    /// Changed this many days ago, within the item's idle time.
    InUse(u64),
    /// Not measured completely: never offered on a guess.
    Partial,
    SelfCleans,
    Small,
    /// Reported with its command, never counted as reclaimable.
    ReportOnly,
    /// Size from an earlier scan: offered once measured again.
    Cached,
}

pub fn offer(i: &Item, now: SystemTime) -> Offer {
    let idle = days_since(i.usage.newest, now);
    if i.self_cleans.is_some() {
        Offer::SelfCleans
    } else if !i.offer {
        Offer::ReportOnly
    } else if !i.usage.complete {
        Offer::Partial
    } else if !i.fresh {
        Offer::Cached
    } else if i.usage.newest.is_none() || idle < i.idle_days {
        Offer::InUse(idle)
    } else if i.usage.reclaimable < i.min_bytes {
        Offer::Small
    } else {
        Offer::Yes
    }
}

/// What the check reports: every item, the stopped Docker containers
/// (`None`: not looked at), and how many found folders ran out of time.
pub fn evaluate_dev(meta: &CheckMeta, items: &[Item], stopped: Option<(usize, &str)>, unmeasured: usize, now: SystemTime) -> Finding {
    let total: u64 = items.iter().map(|i| i.usage.bytes).sum();
    let offered: Vec<&Item> = items.iter().filter(|i| offer(i, now) == Offer::Yes).collect();
    let reclaimable: u64 = offered.iter().map(|i| i.usage.reclaimable).sum();
    let stopped_n = stopped.map_or(0, |(n, _)| n);
    let (t, r) = (gb(total), gb(reclaimable));
    let f = if items.is_empty() && stopped_n == 0 {
        meta.pass("No developer caches or build folders found").key("sum.os.storage.dev.none", &[])
    } else if reclaimable >= CACHES_WARN {
        let mut advice: Vec<String> = Vec::new();
        for i in &offered {
            let line = format!("{}: {}", i.label, i.clean);
            if !advice.contains(&line) {
                advice.push(line);
            }
        }
        with_severity(
            meta.warn(format!("Developer caches and old build folders take {t}; {r} of it could come back"))
                .key("sum.os.storage.dev.large", &[("total", &t), ("reclaimable", &r)]),
            Severity::Low,
        )
        .remediation(format!(
            "Use each tool's own clean command; Al-Khandaq deletes nothing itself. {}",
            advice.into_iter().take(SHOW_MAX).collect::<Vec<_>>().join("; ")
        ))
    } else {
        meta.pass(format!("Developer caches and build folders take {t}; {r} could come back"))
            .key("sum.os.storage.dev.ok", &[("total", &t), ("reclaimable", &r)])
    };
    let mut shown: Vec<&Item> = items.iter().filter(|i| i.usage.bytes >= SHOW_MIN).collect();
    shown.sort_by_key(|i| std::cmp::Reverse(i.usage.bytes));
    let f = shown.iter().take(SHOW_MAX).fold(f, |f, i| f.evidence(i.path.display().to_string(), describe(i, now)));
    let f = match stopped {
        Some((n, clean)) if n > 0 => f.evidence("stopped_containers", format!("{n}: {clean}")),
        _ => f,
    };
    let f = if unmeasured > 0 { f.evidence("not_measured", format!("{unmeasured} (time limit)")) } else { f };
    f.evidence("reclaimable", r).evidence("deleted_by_khandaq", "nothing")
}

fn describe(i: &Item, now: SystemTime) -> String {
    let size = if i.usage.reclaimable == i.usage.bytes {
        gb(i.usage.bytes)
    } else {
        format!("{} ({} would come back)", gb(i.usage.bytes), gb(i.usage.reclaimable))
    };
    let idle = days_since(i.usage.newest, now);
    let why = match offer(i, now) {
        Offer::Yes => format!("unchanged for {idle} days; {}", i.clean),
        Offer::InUse(d) => format!("changed {d} days ago, within its {} idle days: not offered", i.idle_days),
        Offer::Partial => "only partly measured: not offered".into(),
        Offer::SelfCleans => i.self_cleans.clone().unwrap_or_default(),
        Offer::Small => "small: not offered".into(),
        Offer::ReportOnly => format!("not counted as reclaimable; {}", i.clean),
        Offer::Cached => "size from an earlier scan: offered once measured again".into(),
    };
    format!("{}: {size}, {why}", i.label)
}

/// Build folders change slowly and can be huge: their sizes are kept this long.
const FOLDER_TTL: Duration = Duration::from_secs(3 * 24 * 3600);

pub fn dev(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
    Ok(vec![measure(meta)])
}

fn measure(meta: &CheckMeta) -> Finding {
    let data = places::places();
    let roots = Roots::detect();
    let homes = userfile::homes();
    let mut w = Walker::new(Limits::for_check());
    let mut items = Vec::new();
    let mut unmeasured = 0;
    // Who may own a root: the user for their own folders; anyone with a home,
    // or root/an administrator, for machine-wide ones (`C:\dev` is made by a person).
    let everyone: Vec<Owner> = homes.iter().map(|h| h.owner.clone()).chain([Owner::Machine]).collect();
    let mut targets: Vec<(Option<&str>, PathBuf, Vec<Owner>)> = vec![(None, PathBuf::new(), everyone)];
    targets.extend(homes.iter().map(|h| (Some(h.name.as_str()), h.path.clone(), vec![h.owner.clone(), Owner::Machine])));
    // Places holding hard links last: on Windows each of their files costs an
    // open, and the order changes only where shared bytes are shown, never
    // the totals or what comes back.
    let mut caches: Vec<&places::Cache> = data.caches.iter().filter(|c| applies(&c.os, CURRENT_OS)).collect();
    caches.sort_by_key(|c| c.links);
    let mut folders = Vec::new();
    for dir in roots_of(data, &roots, &targets) {
        find_build_folders(&mut w, data, &dir, &mut folders);
    }
    let linked = |(p, i): &(PathBuf, usize)| data.projects.folders[*i].links_if.as_ref().is_some_and(|m| walk::present(&p.join(m)));
    folders.sort_by_key(|f| (linked(f), f.0.clone()));
    folders.dedup();
    for (path, i) in folders.iter().filter(|f| !linked(f)) {
        measure_folder(&mut w, data, path, *i, false, &mut items, &mut unmeasured);
    }
    for c in caches {
        for path in &c.paths {
            for (user, home, owners) in &targets {
                if is_user_path(path) != user.is_some() {
                    continue;
                }
                let Some(dir) = expand(path, CURRENT_OS, user.map(|_| home.as_path()), &roots) else { continue };
                if !walk::owned_by(&dir, owners) {
                    continue;
                }
                if w.exhausted() {
                    unmeasured += 1;
                    continue;
                }
                if let Some(usage) = w.measure(&dir, c.links) {
                    let label = user.map_or_else(|| c.name.clone(), |u| format!("{} ({u})", c.name));
                    items.push(Item {
                        label,
                        path: dir,
                        usage,
                        clean: c.clean.clone(),
                        idle_days: c.idle_days,
                        min_bytes: CACHE_MIN,
                        self_cleans: c.self_cleans.clone(),
                        offer: c.offer,
                        fresh: true,
                    });
                }
            }
        }
    }
    for (path, i) in folders.iter().filter(|f| linked(f)) {
        measure_folder(&mut w, data, path, *i, true, &mut items, &mut unmeasured);
    }
    let stopped = expand(&data.containers.path, CURRENT_OS, None, &roots).map(|d| stopped_containers(&mut w, &d, &data.containers.file));
    evaluate_dev(meta, &items, stopped.map(|n| (n, data.containers.clean.as_str())), unmeasured, SystemTime::now())
}

/// The data's project roots that exist here, each owned by the user whose
/// home it is in (or, machine-wide, by anyone with a home or the machine).
fn roots_of(data: &Places, roots: &Roots, targets: &[(Option<&str>, PathBuf, Vec<Owner>)]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for root in &data.projects.roots {
        for (user, home, owners) in targets {
            if is_user_path(root) != user.is_some() {
                continue;
            }
            if let Some(dir) = expand(root, CURRENT_OS, user.map(|_| home.as_path()), roots).filter(|d| walk::owned_by(d, owners)) {
                out.push(dir);
            }
        }
    }
    out
}

/// Every project root on this machine, as [`measure`] looks in them.
pub fn project_roots() -> Vec<PathBuf> {
    let homes = userfile::homes();
    let everyone: Vec<Owner> = homes.iter().map(|h| h.owner.clone()).chain([Owner::Machine]).collect();
    let mut targets: Vec<(Option<&str>, PathBuf, Vec<Owner>)> = vec![(None, PathBuf::new(), everyone)];
    targets.extend(homes.iter().map(|h| (Some(h.name.as_str()), h.path.clone(), vec![h.owner.clone(), Owner::Machine])));
    roots_of(places::places(), &Roots::detect(), &targets)
}

fn measure_folder(w: &mut Walker, data: &Places, path: &Path, i: usize, links: bool, items: &mut Vec<Item>, unmeasured: &mut usize) {
    let b = &data.projects.folders[i];
    let usage = if links {
        // Hard-link folders depend on what else was measured this run: never from the cache.
        if w.exhausted() { None } else { w.measure(path, true).map(|u| (u, true)) }
    } else {
        w.measure_cached(path, FOLDER_TTL)
    };
    let (usage, fresh) = match usage {
        Some((u, fresh)) => (Some(u), fresh),
        None => (None, false),
    };
    if usage.is_none() && w.exhausted() {
        *unmeasured += 1;
    }
    if let Some(usage) = usage {
        items.push(Item {
            label: b.name.clone(),
            path: path.to_path_buf(),
            usage,
            clean: b.clean.clone(),
            idle_days: b.idle_days,
            min_bytes: b.min_mb << 20,
            self_cleans: None,
            offer: true,
            fresh,
        });
    }
}

/// Build folders under `root`, up to the data's depth, as (path, folder rule index).
fn find_build_folders(w: &mut Walker, data: &Places, root: &Path, out: &mut Vec<(PathBuf, usize)>) {
    let p = &data.projects;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        for (path, m) in w.list(&dir) {
            if !m.is_dir() {
                continue;
            }
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            if p.skip.iter().any(|s| s.eq_ignore_ascii_case(&name)) {
                continue;
            }
            if let Some(i) = p.folders.iter().position(|b| is_build_folder(b, &name, &path)) {
                out.push((path, i));
            } else if depth < p.max_depth && !p.folders.iter().any(|b| b.name.eq_ignore_ascii_case(&name)) {
                stack.push((path, depth + 1));
            }
        }
    }
}

fn is_build_folder(b: &places::BuildFolder, name: &str, path: &Path) -> bool {
    b.name.eq_ignore_ascii_case(name)
        && b.marker.as_ref().is_none_or(|m| walk::is_file(&path.join(m)))
        && b.sibling.as_ref().is_none_or(|s| path.parent().is_some_and(|d| walk::is_file(&d.join(s))))
}

/// Containers whose `config.v2.json` says they are not running (Docker's own
/// folder, root only). Volumes are never counted or offered.
fn stopped_containers(w: &mut Walker, dir: &Path, file: &str) -> usize {
    w.list(dir)
        .into_iter()
        .filter(|(_, m)| m.is_dir())
        .filter_map(|(p, _)| userfile::read_text(&p.join(file), &Owner::Machine, 4 << 20))
        .filter(|text| is_stopped(text) == Some(true))
        .count()
}

/// `State.Running` of a Docker `config.v2.json`, negated.
pub fn is_stopped(config: &str) -> Option<bool> {
    let v: serde_json::Value = serde_json::from_str(config).ok()?;
    v.get("State")?.get("Running")?.as_bool().map(|r| !r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::GB;
    use khandaq_core::Status;

    fn meta() -> CheckMeta {
        crate::storage::checks().into_iter().find(|c| c.meta().id == crate::storage::DEV_ID).unwrap().meta().clone()
    }

    const DAY: Duration = Duration::from_secs(86_400);

    fn item(label: &str, bytes: u64, reclaimable: u64, idle: u64, complete: bool, now: SystemTime) -> Item {
        Item {
            label: label.into(),
            path: PathBuf::from(format!("/home/ann/dev/{label}")),
            usage: Usage { bytes, reclaimable, newest: Some(now - DAY * idle as u32), complete },
            clean: format!("clean {label}"),
            idle_days: 30,
            min_bytes: GB,
            self_cleans: None,
            offer: true,
            fresh: true,
        }
    }

    #[test]
    fn offers_only_complete_idle_big_items() {
        let now = SystemTime::UNIX_EPOCH + DAY * 20_000;
        assert_eq!(offer(&item("t", 4 * GB, 4 * GB, 120, true, now), now), Offer::Yes);
        assert_eq!(offer(&item("t", 4 * GB, 4 * GB, 2, true, now), now), Offer::InUse(2));
        assert_eq!(offer(&item("t", 4 * GB, 4 * GB, 120, false, now), now), Offer::Partial);
        // Big, but its files are hard links into a store: little comes back.
        assert_eq!(offer(&item("t", 4 * GB, GB / 2, 120, true, now), now), Offer::Small);
        let mut cargo = item("c", 4 * GB, 4 * GB, 120, true, now);
        cargo.self_cleans = Some("trims itself".into());
        assert_eq!(offer(&cargo, now), Offer::SelfCleans);
        let image = Item { offer: false, ..item("d", 20 * GB, 20 * GB, 30, true, now) };
        assert_eq!(offer(&image, now), Offer::ReportOnly);
        let old = Item { fresh: false, ..item("t", 4 * GB, 4 * GB, 120, true, now) };
        assert_eq!(offer(&old, now), Offer::Cached);
        cargo.usage.newest = None;
        cargo.self_cleans = None;
        assert_eq!(offer(&cargo, now), Offer::InUse(0));
    }

    #[test]
    fn warns_from_5_gb_that_really_come_back() {
        let now = SystemTime::UNIX_EPOCH + DAY * 20_000;
        let m = meta();
        let items = [item("a", 3 * GB, 3 * GB, 100, true, now), item("b", 3 * GB, 3 * GB, 100, true, now)];
        let f = evaluate_dev(&m, &items, None, 0, now);
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Low));
        assert!(f.remediation.as_deref().unwrap().contains("a: clean a"));
        assert_eq!(f.evidence["reclaimable"], "6.0 GB");
        // The same sizes in use: reported, not offered.
        let busy = [item("a", 3 * GB, 3 * GB, 1, true, now), item("b", 3 * GB, 3 * GB, 1, true, now)];
        let f = evaluate_dev(&m, &busy, Some((2, "docker container prune")), 3, now);
        assert_eq!(f.status, Status::Pass);
        assert_eq!(f.evidence["reclaimable"], "0.0 GB");
        assert!(f.evidence["/home/ann/dev/a"].contains("changed 1 days ago"));
        assert_eq!(f.evidence["stopped_containers"], "2: docker container prune");
        assert_eq!(f.evidence["not_measured"], "3 (time limit)");
        assert_eq!(evaluate_dev(&m, &[], Some((0, "")), 0, now).status, Status::Pass);
    }

    #[test]
    fn docker_container_state() {
        assert_eq!(is_stopped(r#"{"State":{"Running":false,"Paused":false}}"#), Some(true));
        assert_eq!(is_stopped(r#"{"State":{"Running":true}}"#), Some(false));
        assert_eq!(is_stopped("{}"), None);
        assert_eq!(is_stopped("not json"), None);
    }

    #[test]
    fn finds_build_folders_by_marker_and_sibling() {
        let root = std::env::temp_dir().join(format!("khandaq-dev-{}", std::process::id()));
        let rust = root.join("app").join("target");
        let node = root.join("web").join("node_modules");
        let plain = root.join("other").join("target");
        for d in [&rust, &node, &plain, &root.join(".git").join("target")] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(rust.join("CACHEDIR.TAG"), "Signature: 8a477f597d28d172789f06886806bc55").unwrap();
        std::fs::write(root.join("web").join("package.json"), "{}").unwrap();
        let mut found = Vec::new();
        find_build_folders(&mut Walker::new(Limits::for_check()), places::places(), &root, &mut found);
        found.sort();
        assert_eq!(found, vec![(rust, 0), (node, 1)]);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
