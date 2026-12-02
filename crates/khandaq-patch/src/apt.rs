//! `os.update.install` on Ubuntu: apt.
//!
//! Planning simulates `apt-get -s dist-upgrade` against the package lists
//! already on disk (no `apt update`). Applying first finishes any install
//! that was interrupted (`dpkg --configure -a`), refreshes the lists, then
//! upgrades every planned package in one `install --only-upgrade` transaction
//! that waits for the dpkg lock, keeps existing configuration files and
//! leaves dependency packages marked as automatically installed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use crate::cmd::{self, RunError};
use khandaq_core::updates::ItemState;

use crate::update::{Installed, Scope, Source, Tracker, Update};

const SIMULATE_TIMEOUT: Duration = Duration::from_secs(120);
const UPDATE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const INSTALL_TIMEOUT: Duration = Duration::from_secs(30 * 60);
pub const REBOOT_REQUIRED: &str = "/var/run/reboot-required";

/// What an `apt-get -s` simulation would do.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Simulation {
    pub upgrades: Vec<Update>,
    /// Packages the upgrade would newly install (e.g. a new kernel).
    pub new: Vec<String>,
    pub removed: Vec<String>,
}

/// Parses `LC_ALL=C apt-get -s upgrade|dist-upgrade` output:
///
/// ```text
/// Inst openssl [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64]) []
/// Inst libglapi-amber (21.3.9-0ubuntu3~24.04.2 Ubuntu:24.04/noble-updates [amd64])
/// Remv libglapi-mesa [24.2.8-1ubuntu1~24.04.1] []
/// ```
pub fn parse_simulation(output: &str) -> Simulation {
    let mut sim = Simulation::default();
    for line in output.lines().map(str::trim_end) {
        if let Some(rest) = line.strip_prefix("Remv ") {
            if let Some(name) = rest.split_whitespace().next() {
                sim.removed.push(name.to_string());
            }
            continue;
        }
        let Some(rest) = line.strip_prefix("Inst ") else { continue };
        let Some((name, rest)) = rest.split_once(' ') else { continue };
        let (from, rest) = match rest.strip_prefix('[').and_then(|r| r.split_once(']')) {
            Some((old, rest)) => (Some(old.to_string()), rest.trim_start()),
            None => (None, rest),
        };
        // "(new-version origin, origin [arch])"
        let paren = rest.strip_prefix('(').and_then(|r| r.split_once(')')).map(|(inside, _)| inside).unwrap_or("");
        let to = paren.split_whitespace().next().map(str::to_string);
        if from.is_none() {
            sim.new.push(name.to_string());
            continue;
        }
        let security = paren
            .split(',')
            .any(|origin| origin.split_whitespace().any(|w| w.split('/').nth(1).is_some_and(|pocket| pocket.ends_with("-security"))));
        sim.upgrades.push(Update {
            source: Source::Apt,
            name: name.to_string(),
            key: name.to_string(),
            from,
            to,
            kb: None,
            security,
            reboot: likely_reboot(name),
            definitions: false,
            size_bytes: None,
            scope: Scope::Machine,
        });
    }
    sim
}

/// Packages whose upgrade Ubuntu follows with a reboot-required notice.
fn likely_reboot(name: &str) -> bool {
    name.starts_with("linux-image-")
        || name.starts_with("linux-modules-")
        || name.starts_with("linux-generic")
        || ["libc6", "systemd", "dbus", "libssl3", "libssl3t64"].contains(&name)
}

const ENV: &[(&str, &str)] = &[("LC_ALL", "C"), ("DEBIAN_FRONTEND", "noninteractive")];
/// Wait up to 10 minutes for another package manager (unattended-upgrades,
/// a person's `apt`) instead of failing at once on the dpkg lock.
const LOCK_WAIT: [&str; 2] = ["-o", "DPkg::Lock::Timeout=600"];

/// A system tool by absolute path; as root it is never looked up through `$PATH`.
fn binary(name: &str) -> String {
    #[cfg(unix)]
    if let Some(p) = khandaq_core::safe::unix::system_binary(name) {
        return p.to_string_lossy().into_owned();
    }
    format!("/usr/bin/{name}")
}

fn apt_get() -> String {
    binary("apt-get")
}

/// Read-only: simulates a full upgrade. `Ok(None)` when apt-get is missing.
pub fn simulate() -> Result<Option<Simulation>, String> {
    match cmd::run(&apt_get(), &["-s", "-o", "Debug::NoLocking=1", "dist-upgrade"], ENV, SIMULATE_TIMEOUT) {
        Ok(out) if out.success() => Ok(Some(parse_simulation(&out.stdout))),
        Ok(out) => Err(format!("apt-get -s dist-upgrade failed: {}", out.tail(3))),
        Err(RunError::NotFound(_)) => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// Days since the package lists were last refreshed, if known.
pub fn lists_age_days() -> Option<u64> {
    let modified = std::fs::metadata("/var/lib/apt/lists").and_then(|m| m.modified()).ok()?;
    Some(modified.elapsed().ok()?.as_secs() / 86_400)
}

/// `dpkg --configure -a`: finishes an install that was interrupted (power
/// cut, killed apt), which otherwise blocks every later one.
pub fn recover() -> Result<(), String> {
    match cmd::run_change(&binary("dpkg"), &["--force-confdef", "--force-confold", "--configure", "-a"], ENV, UPDATE_TIMEOUT) {
        Ok(out) if out.success() => Ok(()),
        Ok(out) => Err(format!("dpkg could not finish an earlier installation: {}", out.tail(3))),
        Err(e) => Err(e.to_string()),
    }
}

/// `apt-get update`, run once before the upgrade.
pub fn refresh_lists() -> Result<String, String> {
    let args = [&LOCK_WAIT[..], &["update"]].concat();
    match cmd::run_change(&apt_get(), &args, ENV, UPDATE_TIMEOUT) {
        Ok(out) if out.success() => Ok(out.tail(2)),
        Ok(out) => Err(format!("apt-get update failed: {}", out.tail(3))),
        Err(e) => Err(e.to_string()),
    }
}

/// Arguments for upgrading `packages` in one transaction, waiting for the
/// dpkg lock and keeping locally changed config files. `--` ends the
/// options, so a package name can never be read as one.
pub fn install_args<'a>(packages: &[&'a str]) -> Vec<&'a str> {
    let mut args: Vec<&str> = LOCK_WAIT.to_vec();
    args.extend([
        "-o",
        "Dpkg::Options::=--force-confdef",
        "-o",
        "Dpkg::Options::=--force-confold",
        "install",
        "--only-upgrade",
        "-y",
        "--",
    ]);
    args.extend(packages);
    args
}

/// `apt-mark showauto`: packages installed only as dependencies.
pub fn parse_names(output: &str) -> BTreeSet<String> {
    output.lines().map(str::trim).filter(|l| !l.is_empty()).map(|l| l.split(':').next().unwrap_or(l).to_string()).collect()
}

/// `dpkg-query -W -f '${Package} ${Version}\n' …`: installed versions.
pub fn parse_versions(output: &str) -> BTreeMap<String, String> {
    output
        .lines()
        .filter_map(|l| {
            let (name, version) = l.trim().split_once(' ')?;
            Some((name.split(':').next().unwrap_or(name).to_string(), version.trim().to_string()))
        })
        .filter(|(_, v)| !v.is_empty())
        .collect()
}

/// Which package an apt/dpkg output line is about, and what it is doing:
/// `Get:1 http://… noble-security/main amd64 openssl amd64 3.0.13 [1 MB]`
/// is a download, `Unpacking openssl (…)` and `Setting up openssl (…)` install.
pub fn line_progress(line: &str) -> Option<(String, ItemState)> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let strip = |n: &str| n.split(':').next().unwrap_or(n).to_string();
    match words.as_slice() {
        [get, _, _, _, name, ..] if get.starts_with("Get:") => Some((strip(name), ItemState::Downloading)),
        ["Unpacking", name, ..] | ["Preparing", "to", "unpack", _, name, ..] => Some((strip(name), ItemState::Installing)),
        ["Setting", "up", name, ..] => Some((strip(name), ItemState::Installing)),
        _ => None,
    }
}

/// Upgrades `updates` in one locked transaction, reporting per-package
/// progress into `tracker`. A stop is honoured before the transaction
/// starts: stopping dpkg halfway would leave packages half-configured.
pub fn apply(updates: &[Update], tracker: &Tracker<'_>, cancelled: &dyn Fn() -> bool) -> (Vec<Option<Installed>>, bool) {
    let mut results: Vec<Option<Installed>> = vec![None; updates.len()];
    let fail_all = |results: &mut Vec<Option<Installed>>, why: &str| {
        for (i, r) in results.iter_mut().enumerate().filter(|(_, r)| r.is_none()) {
            tracker.set(i, ItemState::Failed, None, Some(why.into()));
            *r = Some(Installed::failed(why));
        }
    };
    for (i, u) in updates.iter().enumerate() {
        if !khandaq_core::safe::ids::dpkg_package(&u.key) {
            let why = format!("{:?} is not a valid package name", u.key);
            tracker.set(i, ItemState::Failed, None, Some(why.clone()));
            results[i] = Some(Installed::failed(why));
        }
    }
    if let Err(e) = recover() {
        fail_all(&mut results, &e);
        return (results, false);
    }
    if cancelled() {
        tracker.skip_rest(crate::update::NOT_STARTED);
        return (results, true);
    }
    // Old lists still install what was planned; newer ones are better.
    if let Err(e) = refresh_lists() {
        tracing::warn!(error = %e, "apt-get update failed; upgrading from the lists on disk");
    }
    if cancelled() {
        tracker.skip_rest(crate::update::NOT_STARTED);
        return (results, true);
    }
    let names: Vec<&str> = updates.iter().zip(&results).filter(|(_, r)| r.is_none()).map(|(u, _)| u.key.as_str()).collect();
    if names.is_empty() {
        return (results, false);
    }
    let auto_before =
        cmd::run(&binary("apt-mark"), &["showauto"], ENV, SIMULATE_TIMEOUT).map(|o| parse_names(&o.stdout)).unwrap_or_default();
    let index: BTreeMap<&str, usize> = updates.iter().enumerate().map(|(i, u)| (u.key.as_str(), i)).collect();
    // needrestart would otherwise restart services nobody approved.
    let env = [ENV, &[("NEEDRESTART_MODE", "l")]].concat();
    let mut command = std::process::Command::new(apt_get());
    command.args(install_args(&names)).envs(env.iter().copied());
    let mut on_line = |line: &str| {
        if let Some((name, state)) = line_progress(line)
            && let Some(&i) = index.get(name.as_str())
        {
            tracker.set(i, state, None, None);
        }
    };
    // Package installs write most of the OS tree: outside the agent's unit sandbox.
    let command = khandaq_core::host_exec::outside_agent_sandbox(command);
    let run = cmd::run_streaming(command, INSTALL_TIMEOUT, &mut on_line);
    // apt marks packages named on its command line as manually installed;
    // put back the ones that were dependencies, so autoremove still works.
    let remark: Vec<&str> = names.iter().copied().filter(|n| auto_before.contains(*n)).collect();
    if !remark.is_empty() {
        let args = [&["auto", "--"][..], &remark].concat();
        if let Err(e) = cmd::run_change(&binary("apt-mark"), &args, ENV, SIMULATE_TIMEOUT) {
            tracing::warn!(error = %e, "could not restore automatic-install marks");
        }
    }
    let tail = match &run {
        Ok(out) if out.success() => String::new(),
        Ok(out) => format!("apt-get exit code {:?}: {}", out.code, out.tail(3)),
        Err(e) => e.to_string(),
    };
    let query = [&["-W", "-f", "${Package} ${Version}\\n", "--"][..], &names].concat();
    let now = cmd::run(&binary("dpkg-query"), &query, ENV, SIMULATE_TIMEOUT).map(|o| parse_versions(&o.stdout)).unwrap_or_default();
    let reboot = reboot_required();
    for name in names {
        let i = index[name];
        let u = &updates[i];
        let r = match now.get(name) {
            Some(v) if Some(v) == u.to.as_ref() || (u.to.is_none() && Some(v) != u.from.as_ref()) => {
                Installed { succeeded: true, detail: format!("now {v}"), reboot_required: reboot && u.reboot }
            }
            Some(v) if Some(v) != u.from.as_ref() => {
                Installed { succeeded: true, detail: format!("now {v} (newer than planned)"), reboot_required: reboot && u.reboot }
            }
            _ if !tail.is_empty() => Installed::failed(tail.clone()),
            Some(v) => Installed::failed(format!("still {v}: apt held it back")),
            None => Installed::failed("no longer installed"),
        };
        tracker.set(i, if r.succeeded { ItemState::Succeeded } else { ItemState::Failed }, None, Some(r.detail.clone()));
        results[i] = Some(r);
    }
    if reboot && let Some(r) = results.iter_mut().flatten().find(|r| r.succeeded) {
        r.reboot_required = true;
    }
    (results, false)
}

pub fn reboot_required() -> bool {
    Path::new(REBOOT_REQUIRED).exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIST: &str = include_str!("../tests/fixtures/apt-dist-upgrade.txt");
    const UPGRADE: &str = include_str!("../tests/fixtures/apt-upgrade.txt");

    #[test]
    fn parses_real_dist_upgrade_simulation() {
        let sim = parse_simulation(DIST);
        // Footer: "222 upgraded, 1 newly installed, 1 to remove".
        assert_eq!(sim.upgrades.len(), 222);
        assert_eq!(sim.new, ["libglapi-amber"]);
        assert_eq!(sim.removed, ["libglapi-mesa"]);
        let base = sim.upgrades.iter().find(|u| u.name == "base-files").unwrap();
        assert_eq!(base.from.as_deref(), Some("13ubuntu10.3"));
        assert_eq!(base.to.as_deref(), Some("13ubuntu10.5"));
        assert!(!base.security);
    }

    #[test]
    fn marks_security_pocket() {
        let sim = parse_simulation(DIST);
        let amber = sim.upgrades.iter().find(|u| u.name == "libgl1-amber-dri").unwrap();
        assert!(amber.security, "noble-updates, noble-security origin");
        assert_eq!(amber.to.as_deref(), Some("21.3.9-0ubuntu3~24.04.2"));
        // The only other -security line installs a new package, not an upgrade.
        assert_eq!(sim.upgrades.iter().filter(|u| u.security).count(), 1);
    }

    #[test]
    fn upgrade_simulation_holds_back_new_packages() {
        let sim = parse_simulation(UPGRADE);
        assert!(sim.new.is_empty());
        assert!(sim.removed.is_empty());
        assert!(!sim.upgrades.is_empty());
    }

    #[test]
    fn synthetic_lines() {
        let sim = parse_simulation(
            "Inst linux-image-6.8.0-90-generic [6.8.0-88.89] (6.8.0-90.91 Ubuntu:24.04/noble-security [amd64])\n\
             Inst foo [1] (2 Ubuntu:24.04/noble-updates [amd64])\n\
             Conf foo (2 Ubuntu:24.04/noble-updates [amd64])\n",
        );
        assert_eq!(sim.upgrades.len(), 2);
        assert!(sim.upgrades[0].security && sim.upgrades[0].reboot);
        assert!(!sim.upgrades[1].security && !sim.upgrades[1].reboot);
    }

    #[test]
    fn one_transaction_waits_for_the_lock_and_keeps_config_files() {
        let args = install_args(&["openssl", "tmux"]);
        assert_eq!(args[..2], ["-o", "DPkg::Lock::Timeout=600"]);
        assert!(args.contains(&"--only-upgrade"));
        assert!(args.contains(&"Dpkg::Options::=--force-confold"));
        assert_eq!(args[args.len() - 3..], ["--", "openssl", "tmux"]);
    }

    #[test]
    fn reads_marks_versions_and_progress() {
        assert_eq!(parse_names("libssl3t64:amd64\nopenssl\n\n"), ["libssl3t64", "openssl"].map(String::from).into());
        let v = parse_versions("openssl 3.0.13-0ubuntu3.5\nlibssl3t64:amd64 3.0.13-0ubuntu3.5\nmissing \n");
        assert_eq!(v.get("libssl3t64").map(String::as_str), Some("3.0.13-0ubuntu3.5"));
        assert!(!v.contains_key("missing"));
        assert_eq!(
            line_progress("Get:2 http://security.ubuntu.com/ubuntu noble-security/main amd64 openssl amd64 3.0.13-0ubuntu3.5 [1,000 kB]"),
            Some(("openssl".into(), ItemState::Downloading))
        );
        assert_eq!(
            line_progress("Unpacking libssl3t64:amd64 (3.0.13-0ubuntu3.5) over (3.0.13-0ubuntu3.4) ..."),
            Some(("libssl3t64".into(), ItemState::Installing))
        );
        assert_eq!(line_progress("Setting up openssl (3.0.13-0ubuntu3.5) ..."), Some(("openssl".into(), ItemState::Installing)));
        assert_eq!(line_progress("Reading package lists..."), None);
    }

    #[test]
    fn invalid_names_fail_before_anything_runs() {
        let mut bad = crate::update::tests::upd(Source::Apt, "x", false, false);
        bad.key = "--allow-downgrades".into();
        let tracker = Tracker::new(std::slice::from_ref(&bad), &|_, _| {});
        // Cancelled right away: only the name check runs before stopping.
        let (results, _) = apply(std::slice::from_ref(&bad), &tracker, &|| true);
        let r = results[0].as_ref().unwrap();
        assert!(!r.succeeded && r.detail.contains("not a valid package name"), "{}", r.detail);
    }

    #[test]
    fn binaries_are_absolute() {
        assert!(apt_get().starts_with('/'));
        assert!(binary("dpkg").starts_with('/'));
    }
}
