//! The two actions. Each picks its backend from the platform:
//!
//! | id                   | Windows        | Ubuntu | macOS                     |
//! |----------------------|----------------|--------|---------------------------|
//! | `os.update.install`  | Windows Update | apt    | `softwareupdate`          |
//! | `sw.package.upgrade` | winget         | snap   | Homebrew, App Store (mas) |
//!
//! Planning reads the lists already on the machine and returns in seconds:
//! it never searches Windows Update online (the agent refreshes that list in
//! the background; the plan says how old it is). Ignored versions and pinned
//! apps are left out unless they are asked for by name.
//!
//! [`apply_reporting`] reports per-item progress; the agent's update service
//! calls it directly, and [`Action::apply`] wraps it for everyone else.

use std::collections::BTreeMap;

use khandaq_core::{Action, ActionMeta, ActionOutcome, ActionPlan, CheckContext, CheckError, Domain, Progress, Targets};
use khandaq_time::UtcTimestamp;

use crate::update::{self, Report, Source, Tracker, Update, apply_each, count, make_plan, outcome};
use crate::{apt, brew, procs, snap, softwareupdate, state, winget, wua};

pub const OS_UPDATE_INSTALL: &str = "os.update.install";
pub const SW_PACKAGE_UPGRADE: &str = "sw.package.upgrade";

/// Comma-separated KB numbers ("KB5066835,KB2267602"), WUA update ids, or apt package names.
pub const ARG_ONLY: &str = "only";
/// "true": only security updates.
pub const ARG_SECURITY_ONLY: &str = "security_only";
/// Comma-separated winget ids or snap names; empty or absent for all.
pub const ARG_PACKAGE: &str = "package";
/// winget: the version to install (an advisory's fixed version), for one package.
pub const ARG_VERSION: &str = "version";
/// winget: "true" allows moving to a new major version (MongoDB 8 → 9).
/// Without it an upgrade stays on the installed release line.
pub const ARG_ALLOW_MAJOR: &str = "allow_major";

/// What [`keep_release_line`] did with one winget upgrade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineChoice {
    /// Planned as listed (same major, or a new major that was asked for).
    AsListed,
    /// Pinned to the requested version on the installed line.
    Pinned(String),
    /// A new major that was not asked for: left out of the plan.
    Skipped,
}

/// Keeps a winget upgrade on its installed release line unless `allow_major`:
/// an advisory fixed in 8.2.13 must not turn into MongoDB 9. A requested
/// `version` on the installed line (and newer than it) replaces the listed one.
pub fn keep_release_line(u: &mut Update, version: Option<&str>, allow_major: bool) -> LineChoice {
    let Some(from) = u.from.clone() else { return LineChoice::AsListed };
    if let Some(v) = version.map(str::trim).filter(|v| !v.is_empty()) {
        let same_line = !winget::is_new_major(&from, v) && !winget::is_new_major(v, &from);
        let newer = crate::update::version_newer(v, &from);
        if newer && (same_line || allow_major) {
            u.to = Some(v.to_string());
            return LineChoice::Pinned(v.to_string());
        }
    }
    match &u.to {
        Some(to) if !allow_major && winget::is_new_major(&from, to) => LineChoice::Skipped,
        _ => LineChoice::AsListed,
    }
}

fn other(e: impl ToString) -> CheckError {
    CheckError::Other(e.to_string())
}

fn mb(bytes: u64) -> String {
    format!("{} MB", bytes.div_ceil(1_000_000))
}

fn list(args: &BTreeMap<String, String>, key: &str) -> Vec<String> {
    args.get(key).map(|s| s.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect()).unwrap_or_default()
}

/// Whether `u` is the update a person named: KB, update id or package name.
fn named(u: &Update, wanted: &str) -> bool {
    match u.source {
        Source::Wua => wua::matches_kb(u, wanted) || u.key.eq_ignore_ascii_case(wanted),
        _ => u.key.eq_ignore_ascii_case(wanted),
    }
}

/// Applies `only`/`package`, `security_only` and the ignore/pin settings.
/// Updates named explicitly are kept even when ignored (not when pinned).
pub fn select(updates: Vec<Update>, args: &BTreeMap<String, String>) -> Result<Vec<Update>, String> {
    let security_only = args.get(ARG_SECURITY_ONLY).is_some_and(|v| v == "true");
    let mut only = list(args, ARG_ONLY);
    only.extend(list(args, ARG_PACKAGE));
    let settings = state::settings();
    let selected: Vec<Update> =
        updates
            .into_iter()
            .filter(|u| !security_only || u.security)
            .filter(|u| !settings.is_pinned(u.source, &u.key))
            .filter(|u| {
                if only.is_empty() { !settings.is_ignored(u.source, &u.key, u.to.as_deref()) } else { only.iter().any(|w| named(u, w)) }
            })
            .collect();
    let missing: Vec<&String> = only.iter().filter(|w| !selected.iter().any(|u| named(u, w))).collect();
    if !missing.is_empty() {
        return Err(format!(
            "not pending{}: {}",
            if security_only { " as a security update" } else { "" },
            missing.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
        ));
    }
    Ok(selected)
}

/// Kept for callers of the old name.
pub fn select_os_updates(updates: Vec<Update>, args: &BTreeMap<String, String>) -> Result<Vec<Update>, String> {
    select(updates, args)
}

/// "3 hours", "2 days": how old a list is.
fn age(at: khandaq_time::UtcTimestamp) -> String {
    let d = UtcTimestamp::now() - at;
    match (d.num_days(), d.num_hours()) {
        (n, _) if n >= 1 => count(n as usize, "day"),
        (_, n) if n >= 1 => count(n as usize, "hour"),
        _ => count(d.num_minutes().max(0) as usize, "minute"),
    }
}

/// How old a cached Windows Update list may be and still be offered for a plan.
/// Windows Update searches again before installing, so an older list only
/// risks showing updates that are no longer needed.
pub const CACHED_WUA_PLAN_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(14 * 24 * 3600);

/// The last Windows Update list read successfully (by a scan or the agent), and its age.
fn cached_wua_list() -> Option<(Vec<Update>, std::time::Duration)> {
    khandaq_core::lastgood::load::<Vec<Update>>(crate::check::WUA_LAST_GOOD, CACHED_WUA_PLAN_MAX_AGE)
}

/// The plan warning for a list taken from the cache because Windows Update did not answer.
fn cached_list_warning(err: &str, list_age: std::time::Duration) -> String {
    format!(
        "Windows Update did not answer in time ({err}), so this plan uses the list read {} ago;          Windows Update searches again before installing.",
        khandaq_core::lastgood::age_words(list_age)
    )
}

pub struct OsUpdateInstall {
    meta: ActionMeta,
}

impl OsUpdateInstall {
    pub fn new() -> Self {
        Self {
            meta: ActionMeta {
                id: OS_UPDATE_INSTALL,
                title: "Install system updates",
                domain: Domain::Os,
                targets: Targets::EVERYWHERE,
                description: "Windows Update on Windows, apt on Ubuntu, softwareupdate on macOS. Args: `only` (KB numbers, update ids or apt \
                              package names, comma-separated), `security_only` (\"true\"). Never restarts the machine.",
                requires_admin: true,
                reversible: false,
            },
        }
    }

    fn plan_windows(&self, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        if let Some(by) = wua::managed_by(&wua::policy_values()) {
            return Ok(make_plan(
                OS_UPDATE_INSTALL,
                args.clone(),
                &[],
                format!("Windows updates here are managed by {by}"),
                vec![format!("Al-Khandaq does not install Windows updates on a computer managed by {by}; they install from there.")],
            ));
        }
        let agent = crate::wua_agent();
        let mut warnings = Vec::new();
        // The offline list is as new as the last online search. Planning does
        // not search online (minutes); it says how old the list is instead.
        let last = agent.history().ok().and_then(|h| h.last_search).max(crate::refresh::last_success());
        match last {
            Some(at) if crate::check::wua_list_is_stale(agent.as_ref(), UtcTimestamp::now()) => warnings.push(format!(
                "This list is from Windows Update's check {} ago; newer updates may be waiting. Windows Update \
                 searches again before installing.",
                age(at)
            )),
            None => warnings.push("Windows Update has not checked online yet; newer updates may be waiting.".into()),
            Some(_) => {}
        }
        let (all, eula) = match wua::pending(agent.as_ref()) {
            Ok(all) => {
                let eula: Vec<String> = agent.search().unwrap_or_default().into_iter().filter(|u| u.needs_eula).map(|u| u.title).collect();
                (all, eula)
            }
            // Windows Update is busy (its offline search can take minutes):
            // plan from the last list read, as the scan does, and say how old it is.
            Err(e) => {
                let (all, list_age) = cached_wua_list().ok_or_else(|| other(e.clone()))?;
                warnings.retain(|w| !w.starts_with("This list is from"));
                warnings.push(cached_list_warning(&e, list_age));
                (all, Vec::new())
            }
        };
        let ups = select(all, args).map_err(other)?;
        if agent.reboot_pending().unwrap_or(false) && ups.iter().any(|u| u.reboot) {
            warnings.push(
                "Windows is waiting for a restart from earlier updates. Updates that need a restart wait until then; \
                 restart first to install them now."
                    .into(),
            );
        }
        let security = ups.iter().filter(|u| u.security).count();
        let bytes: u64 = ups.iter().filter_map(|u| u.size_bytes).sum();
        if let Some(u) = ups.iter().find(|u| u.reboot) {
            warnings.push(format!("Restart needed: {} · we'll ask before restarting", u.name));
        }
        for title in eula.iter().filter(|t| ups.iter().any(|u| &&u.name == t)) {
            warnings.push(format!("{title} has licence terms; approving this plan accepts them."));
        }
        if bytes > 0 {
            warnings.push(format!("Windows downloads up to {}.", mb(bytes)));
        }
        let summary = if ups.is_empty() {
            "Windows is up to date".into()
        } else {
            format!("Install {} ({security} security)", count(ups.len(), "Windows update"))
        };
        Ok(make_plan(OS_UPDATE_INSTALL, args.clone(), &ups, summary, warnings))
    }

    fn plan_linux(&self, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let sim = apt::simulate().map_err(other)?.ok_or_else(|| other("apt-get is not available"))?;
        let ups = select(sim.upgrades, args).map_err(other)?;
        let security = ups.iter().filter(|u| u.security).count();
        let mut warnings = vec!["Package lists are refreshed first, so some versions may be newer than shown.".into()];
        if let Some(days) = apt::lists_age_days().filter(|d| *d >= 7) {
            warnings.push(format!("Package lists are {days} days old."));
        }
        if !sim.new.is_empty() {
            warnings.push(format!("Upgrades may pull in new packages: {}.", sim.new.join(", ")));
        }
        if !sim.removed.is_empty() {
            warnings.push(format!("A full upgrade would remove {}; this plan does not remove packages.", sim.removed.join(", ")));
        }
        if apt::reboot_required() {
            warnings.push("The computer is already waiting for a restart from earlier updates.".into());
        }
        if ups.iter().any(|u| u.reboot) {
            warnings.push("A restart will probably be needed (kernel or core library); we'll ask first.".into());
        }
        let summary = if ups.is_empty() {
            "No package upgrades pending".into()
        } else {
            format!("Upgrade {} ({security} security)", count(ups.len(), "package"))
        };
        Ok(make_plan(OS_UPDATE_INSTALL, args.clone(), &ups, summary, warnings))
    }

    fn plan_macos(&self, ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let (all, majors) =
            softwareupdate::pending(&ctx.platform.version).map_err(other)?.ok_or_else(|| other("softwareupdate is not available"))?;
        let ups = select(all, args).map_err(other)?;
        let security = ups.iter().filter(|u| u.security).count();
        let bytes: u64 = ups.iter().filter_map(|u| u.size_bytes).sum();
        let mut warnings = Vec::new();
        if !majors.is_empty() {
            warnings.push(format!(
                "Not part of this plan: {} (a new macOS version; upgrade from System Settings when you are ready).",
                majors.join(", ")
            ));
        }
        if ups.iter().any(|u| u.reboot) {
            warnings.push("A restart will be needed; we'll ask before restarting.".into());
        }
        if ups.iter().any(|u| u.name.starts_with("macOS")) {
            warnings.push(
                "On Macs with Apple silicon, macOS itself may ask for an administrator's password; if so, finish it in System Settings."
                    .into(),
            );
        }
        if bytes > 0 {
            warnings.push(format!("macOS downloads up to {}.", mb(bytes)));
        }
        let summary = if ups.is_empty() {
            "macOS is up to date".into()
        } else {
            format!("Install {} ({security} security)", count(ups.len(), "macOS update"))
        };
        Ok(make_plan(OS_UPDATE_INSTALL, args.clone(), &ups, summary, warnings))
    }
}

impl Default for OsUpdateInstall {
    fn default() -> Self {
        Self::new()
    }
}

impl Action for OsUpdateInstall {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        if ctx.platform.is_windows() {
            self.plan_windows(args)
        } else if ctx.platform.is_linux() {
            self.plan_linux(args)
        } else if ctx.platform.is_macos() {
            self.plan_macos(ctx, args)
        } else {
            Err(other("unsupported platform"))
        }
    }

    fn apply(
        &self,
        ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        progress: &dyn Fn(Progress),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        apply_reporting(ctx, plan, approved_by, &|p, _| progress(p), cancelled)
    }
}

pub struct PackageUpgrade {
    meta: ActionMeta,
}

impl PackageUpgrade {
    pub fn new() -> Self {
        Self {
            meta: ActionMeta {
                id: SW_PACKAGE_UPGRADE,
                title: "Update apps",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                description: "winget on Windows, snap on Ubuntu, Homebrew and mas (as the person at the Mac) on macOS, one package at a time. Arg: `package` (winget ids \
                              or snap names, comma-separated), empty for all; winget also takes `version` (one package) and `allow_major`                               (\"true\" to move to a new major version; otherwise upgrades stay on the installed release line).                               snap refresh needs root.",
                requires_admin: false,
                reversible: false,
            },
        }
    }

    fn plan_windows(&self, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let mut only = list(args, ARG_ONLY);
        only.extend(list(args, ARG_PACKAGE));
        let table = winget::pending_for_plan(&only).map_err(other)?.ok_or_else(|| other("winget is not available for this account"))?;
        let scope = winget::own_scope().unwrap_or_default();
        let all: Vec<Update> = table.upgrades.iter().map(|u| winget::to_update(u, scope)).collect();
        let selected = select(all, args).map_err(other)?;
        let allow_major = args.get(ARG_ALLOW_MAJOR).is_some_and(|v| v == "true");
        // A version applies to one package only: the advisory's fixed version.
        let version = args.get(ARG_VERSION).filter(|_| selected.len() == 1).map(String::as_str);
        let mut ups = Vec::new();
        let mut line_notes = Vec::new();
        for mut u in selected {
            let listed = u.to.clone().unwrap_or_default();
            let from = u.from.clone().unwrap_or_default();
            match keep_release_line(&mut u, version, allow_major) {
                LineChoice::AsListed => {
                    if winget::is_new_major(&from, &listed) {
                        line_notes.push(format!("{}: new major version {from} → {listed}, as asked", u.name));
                    }
                    ups.push(u);
                }
                LineChoice::Pinned(v) => {
                    if v != listed && winget::is_new_major(&from, &listed) {
                        line_notes.push(format!(
                            "{}: stays on its release line ({from} → {v}); {listed} is a new major version,                              plan with allow_major=true to move to it",
                            u.name
                        ));
                    }
                    ups.push(u);
                }
                LineChoice::Skipped => line_notes.push(format!(
                    "{}: left out; {listed} is a new major version ({from} installed). Major upgrades only on request:                      plan with allow_major=true, or version=<a {}.x release>.",
                    u.name,
                    from.split('.').next().unwrap_or(&from)
                )),
            }
        }
        let mut warnings = running_warnings(&ups, winget::process_names);
        warnings.extend(line_notes);
        if let Some(secs) = table.stale_secs {
            let age = khandaq_core::lastgood::age_words(std::time::Duration::from_secs(secs));
            warnings.push(match &table.stale_why {
                Some(why) => format!("winget did not answer ({why}), so this is the list from {age} ago."),
                None => format!("This is the app list from {age} ago; each app is checked again when it is installed."),
            });
        }
        if !table.truncated.is_empty() {
            warnings
                .push(format!("winget shortened the id of {}, so it cannot be updated by exact id from here.", table.truncated.join(", ")));
        }
        if !ups.is_empty() {
            warnings.push("App sizes are known once winget starts.".into());
        }
        let summary = if ups.is_empty() { "All apps are up to date".into() } else { format!("Update {}", count(ups.len(), "app")) };
        Ok(make_plan(SW_PACKAGE_UPGRADE, args.clone(), &ups, summary, warnings))
    }

    fn plan_linux(&self, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let snaps = snap::pending().map_err(other)?;
        let flatpaks = crate::linux::flatpak::pending();
        if snaps.is_none() && matches!(flatpaks, Ok(None)) {
            return Err(other("neither snap nor Flatpak is installed"));
        }
        let mut list = Vec::new();
        let mut warnings = Vec::new();
        if let Some((snaps, held)) = snaps {
            list.extend(snaps);
            if !held.is_empty() {
                warnings.push(format!("Held in snap, so left as they are: {}.", held.join(", ")));
            }
        }
        match flatpaks {
            Ok(Some((apps, masked))) => {
                list.extend(apps);
                if !masked.is_empty() {
                    warnings.push(format!("Masked in Flatpak, so left as they are: {}.", masked.join(", ")));
                }
            }
            Ok(None) => {}
            Err(e) => warnings.push(format!("Flatpak: {e}")),
        }
        let ups = select(list, args).map_err(other)?;
        // A running Flatpak app keeps its old files until it is closed, so
        // only snaps need closing first.
        let snaps_only: Vec<Update> = ups.iter().filter(|u| u.source == Source::Snap).cloned().collect();
        warnings.splice(0..0, running_warnings(&snaps_only, |name| vec![name.to_string()]));
        let summary =
            if ups.is_empty() { "All snaps and Flatpak apps are up to date".into() } else { format!("Update {}", count(ups.len(), "app")) };
        Ok(make_plan(SW_PACKAGE_UPGRADE, args.clone(), &ups, summary, warnings))
    }

    fn plan_macos(&self, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let mut all = Vec::new();
        let mut warnings = Vec::new();
        for (what, listed) in [("Homebrew", brew::pending_brew()), ("App Store", brew::pending_mas())] {
            match listed {
                Ok(Some((ups, _))) => all.extend(ups),
                Ok(None) => {}
                Err(e) => warnings.push(format!("{what}: {e}")),
            }
        }
        let ups = select(all, args).map_err(other)?;
        warnings.extend(running_warnings(&ups, |key| vec![key.rsplit(':').next().unwrap_or(key).to_string()]));
        let summary = if ups.is_empty() {
            "All Homebrew and App Store apps are up to date".into()
        } else {
            format!("Update {}", count(ups.len(), "app"))
        };
        Ok(make_plan(SW_PACKAGE_UPGRADE, args.clone(), &ups, summary, warnings))
    }
}

impl Default for PackageUpgrade {
    fn default() -> Self {
        Self::new()
    }
}

/// "Close Excel first (it is running)" for each planned app that is running.
fn running_warnings(ups: &[Update], names: impl Fn(&str) -> Vec<String>) -> Vec<String> {
    let running = procs::running();
    ups.iter()
        .filter_map(|u| {
            let candidates = names(&u.key);
            procs::first_running(&running, &candidates).map(|p| format!("Close {} first ({p} is running)", u.name))
        })
        .collect()
}

impl Action for PackageUpgrade {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        if ctx.platform.is_windows() {
            self.plan_windows(args)
        } else if ctx.platform.is_linux() {
            self.plan_linux(args)
        } else if ctx.platform.is_macos() {
            self.plan_macos(args)
        } else {
            Err(other("unsupported platform"))
        }
    }

    fn apply(
        &self,
        ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        progress: &dyn Fn(Progress),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        apply_reporting(ctx, plan, approved_by, &|p, _| progress(p), cancelled)
    }
}

/// Whether this crate runs `action_id` (and [`apply_reporting`] can apply it).
pub fn handles(action_id: &str) -> bool {
    action_id == OS_UPDATE_INSTALL || action_id == SW_PACKAGE_UPGRADE
}

/// Applies an update plan with per-item progress. Afterwards the installed
/// updates leave the pending lists at once and the cached package-manager
/// listing is dropped, so the next scan lists afresh.
pub fn apply_reporting(
    ctx: &CheckContext,
    plan: &ActionPlan,
    approved_by: &str,
    report: Report<'_>,
    cancelled: &dyn Fn() -> bool,
) -> Result<ActionOutcome, CheckError> {
    check_plan(plan, &plan.action_id)?;
    let windows = ctx.platform.is_windows();
    let out = match plan.action_id.as_str() {
        OS_UPDATE_INSTALL => {
            if !ctx.is_elevated {
                return Err(other(if windows {
                    "Installing Windows updates requires administrator rights"
                } else {
                    "Installing package updates requires root"
                }));
            }
            if windows && let Some(by) = wua::managed_by(&wua::policy_values()) {
                return Err(other(format!("Windows updates here are managed by {by}; nothing was installed")));
            }
            if ctx.platform.is_macos() {
                apply_each(plan, approved_by, report, cancelled, softwareupdate::install).map_err(other)?
            } else {
                let started_at = UtcTimestamp::now();
                let ups = update::planned_updates(plan).map_err(other)?;
                let tracker = Tracker::new(&ups, report);
                let (results, was_cancelled) = if windows {
                    wua::apply(crate::wua_agent().as_ref(), &ups, &tracker, cancelled)
                } else {
                    apt::apply(&ups, &tracker, cancelled)
                };
                outcome(plan, approved_by, started_at, &ups, &results, was_cancelled)
            }
        }
        SW_PACKAGE_UPGRADE if windows => apply_each(plan, approved_by, report, cancelled, winget::upgrade).map_err(other)?,
        SW_PACKAGE_UPGRADE if ctx.platform.is_macos() => apply_each(plan, approved_by, report, cancelled, brew::upgrade).map_err(other)?,
        SW_PACKAGE_UPGRADE => {
            if !ctx.is_elevated {
                return Err(other("Updating snaps and Flatpak apps requires root"));
            }
            apply_each(plan, approved_by, report, cancelled, |u, stage| match u.source {
                Source::Flatpak => crate::linux::flatpak::update(u, stage),
                _ => snap::refresh(u, stage),
            })
            .map_err(other)?
        }
        id => return Err(other(format!("{id} is not an update action"))),
    };
    let planned = update::planned_updates(plan).unwrap_or_default();
    let installed: Vec<Update> = planned.into_iter().filter(|u| out.items.iter().any(|i| i.succeeded && i.name == u.name)).collect();
    state::forget_installed(&installed);
    state::invalidate();
    Ok(out)
}

/// Refuses plans made by another action or for another package manager.
fn check_plan(plan: &ActionPlan, id: &str) -> Result<(), CheckError> {
    if plan.action_id != id {
        return Err(other(format!("plan is for {}, not {id}", plan.action_id)));
    }
    use khandaq_core::OsFamily;
    let expected: &[Source] = match (id, OsFamily::CURRENT) {
        (OS_UPDATE_INSTALL, OsFamily::Windows) => &[Source::Wua],
        (OS_UPDATE_INSTALL, OsFamily::MacOS) => &[Source::SoftwareUpdate],
        (OS_UPDATE_INSTALL, _) => &[Source::Apt],
        (_, OsFamily::Windows) => &[Source::Winget],
        (_, OsFamily::MacOS) => &[Source::Brew, Source::Mas],
        (_, _) => &[Source::Snap, Source::Flatpak],
    };
    let ups = update::planned_updates(plan).map_err(other)?;
    match ups.iter().find(|u| !expected.contains(&u.source)) {
        Some(u) => Err(other(format!("plan item {} comes from {}, which this machine does not use", u.name, u.source.label()))),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::update::tests::upd;
    use crate::wua::tests::{cumulative, defender, dotnet};

    fn args(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn windows_updates() -> Vec<Update> {
        [cumulative(), defender(), dotnet()].iter().map(wua::to_update).collect()
    }

    fn winget(from: &str, to: &str) -> Update {
        let mut u = upd(Source::Winget, "MongoDB.Server", true, false);
        (u.from, u.to) = (Some(from.into()), Some(to.into()));
        u
    }

    #[test]
    fn upgrade_stays_on_the_release_line_the_advisory_names() {
        let mut u = winget("8.2.4", "9.0.4");
        assert_eq!(keep_release_line(&mut u, Some("8.2.13"), false), LineChoice::Pinned("8.2.13".into()));
        assert_eq!(u.to.as_deref(), Some("8.2.13"));
        let mut node = winget("24.11.0", "26.1.0");
        assert_eq!(keep_release_line(&mut node, Some("24.22.1"), false), LineChoice::Pinned("24.22.1".into()));
    }

    #[test]
    fn new_major_only_on_request() {
        let mut u = winget("8.2.4", "9.0.4");
        assert_eq!(keep_release_line(&mut u, None, false), LineChoice::Skipped);
        // An advisory naming another major is not a request to change major.
        assert_eq!(keep_release_line(&mut u, Some("9.0.1"), false), LineChoice::Skipped);
        assert_eq!(keep_release_line(&mut u, None, true), LineChoice::AsListed);
        assert_eq!(u.to.as_deref(), Some("9.0.4"));
        let mut same = winget("2.45.0", "2.46.1");
        assert_eq!(keep_release_line(&mut same, None, false), LineChoice::AsListed);
        // A version that is not newer than the installed one is ignored.
        assert_eq!(keep_release_line(&mut same, Some("2.44.0"), false), LineChoice::AsListed);
        assert_eq!(same.to.as_deref(), Some("2.46.1"));
    }

    #[test]
    fn cached_list_warning_says_how_old() {
        let w = cached_list_warning("did not finish within 20 s", std::time::Duration::from_secs(5 * 3600));
        assert!(w.contains("5 hours ago") && w.contains("within 20 s"), "{w}");
    }

    #[test]
    fn selects_kbs_ids_and_security() {
        let _s = crate::state::tests::serial();
        assert_eq!(select(windows_updates(), &args(&[])).unwrap().len(), 3);
        assert_eq!(select(windows_updates(), &args(&[(ARG_SECURITY_ONLY, "true")])).unwrap().len(), 2);
        let one = select(windows_updates(), &args(&[(ARG_ONLY, "KB5066131")])).unwrap();
        assert_eq!(one[0].kb.as_deref(), Some("5066131"));
        let by_id = select(windows_updates(), &args(&[(ARG_ONLY, "b2")])).unwrap();
        assert_eq!(by_id[0].key, "b2");
        let err = select(windows_updates(), &args(&[(ARG_ONLY, "KB5066131"), (ARG_SECURITY_ONLY, "true")])).unwrap_err();
        assert_eq!(err, "not pending as a security update: KB5066131");
    }

    #[test]
    fn selects_several_packages() {
        let _s = crate::state::tests::serial();
        let ups = vec![
            upd(Source::Winget, "Git.Git", false, false),
            upd(Source::Winget, "Microsoft.Edge", false, false),
            upd(Source::Winget, "Zoom.Zoom", false, false),
        ];
        let two = select(ups.clone(), &args(&[(ARG_PACKAGE, "microsoft.edge, Zoom.Zoom")])).unwrap();
        assert_eq!(two.len(), 2);
        assert_eq!(select(ups.clone(), &args(&[(ARG_PACKAGE, "")])).unwrap().len(), 3);
        assert!(select(ups, &args(&[(ARG_PACKAGE, "Nope")])).is_err());
    }

    #[test]
    fn ignored_and_pinned_are_left_out() {
        let _s = crate::state::tests::serial();
        let mut settings = khandaq_core::updates::UpdateSettings::default();
        settings.ignored.insert("winget:git.git".into(), "2".into());
        settings.pinned.insert("winget:zoom.zoom".into());
        state::set_settings(settings);
        let ups = vec![
            upd(Source::Winget, "Git.Git", false, false),
            upd(Source::Winget, "Zoom.Zoom", false, false),
            upd(Source::Winget, "Edge", false, false),
        ];
        let all: Vec<String> = select(ups.clone(), &args(&[])).unwrap().into_iter().map(|u| u.key).collect();
        assert_eq!(all, ["edge"]);
        // Asked for by name: an ignored version is installed, a pinned app never.
        assert_eq!(select(ups.clone(), &args(&[(ARG_PACKAGE, "git.git")])).unwrap().len(), 1);
        assert!(select(ups, &args(&[(ARG_PACKAGE, "zoom.zoom")])).is_err());
    }

    #[test]
    fn refuses_foreign_plans() {
        let plan = make_plan(OS_UPDATE_INSTALL, BTreeMap::new(), &windows_updates(), "x".into(), vec![]);
        assert!(check_plan(&plan, SW_PACKAGE_UPGRADE).is_err());
        assert_eq!(check_plan(&plan, OS_UPDATE_INSTALL).is_ok(), cfg!(windows));
    }

    #[test]
    fn apply_needs_elevation_and_runs_nothing_without_it() {
        let ctx = CheckContext { is_elevated: false, platform: khandaq_core::PlatformInfo::detect() };
        let src = match khandaq_core::OsFamily::CURRENT {
            khandaq_core::OsFamily::Windows => Source::Wua,
            khandaq_core::OsFamily::MacOS => Source::SoftwareUpdate,
            _ => Source::Apt,
        };
        let plan = make_plan(OS_UPDATE_INSTALL, BTreeMap::new(), &[upd(src, "x", true, false)], "x".into(), vec![]);
        let err = OsUpdateInstall::new().apply(&ctx, &plan, "amr", &|_| {}, &|| false).unwrap_err();
        assert!(err.to_string().contains("requires"));
    }

    #[test]
    fn mb_rounds_up() {
        assert_eq!(mb(900_000_001), "901 MB");
    }
}
