//! `os.update.pending`: what is waiting to install, per source, with a fix
//! pointing at the action that installs it. Read-only.

use std::sync::Mutex;
use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, FixRef, Severity, Status, Targets};
use khandaq_time::{TimeDelta, UtcTimestamp};

use crate::actions::{ARG_SECURITY_ONLY, OS_UPDATE_INSTALL, SW_PACKAGE_UPGRADE};
use crate::update::{Source, Update, count};
use crate::wua::UpdateAgent;
use crate::{apt, refresh, snap, state, winget, wua};

/// An offline Windows Update list whose last successful online search is
/// older than this is out of date: "nothing waiting" from it is not a pass.
pub const WUA_STALE_AFTER: TimeDelta = TimeDelta::days(3);

/// This check's runner limit, above the default 30 s: a cold winget
/// refreshes its source first, and the offline Windows Update search can
/// take tens of seconds. The two run at the same time.
pub const CHECK_TIMEOUT: Duration = Duration::from_secs(60);

/// Whether a last-search date `at` is recent enough to trust a list from it.
/// A date in the future (a bad clock, or a forged value) is not.
fn fresh(at: UtcTimestamp, now: UtcTimestamp) -> bool {
    at <= now && now - at <= WUA_STALE_AFTER
}

/// Disk copy of the last good Windows Update list ([`khandaq_core::lastgood`]).
pub(crate) const WUA_LAST_GOOD: &str = "wua-pending";

/// The last offline Windows Update list read successfully, and when, so a
/// busy Windows Update shows that list with its age instead of an error.
/// Served for at most [`WUA_STALE_AFTER`]: after that it is out of date.
static LAST_WUA_LIST: Mutex<Option<(UtcTimestamp, Vec<Update>)>> = Mutex::new(None);

pub struct PendingUpdates {
    meta: CheckMeta,
}

impl PendingUpdates {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "os.update.pending",
                title: "Pending updates",
                domain: Domain::Os,
                targets: Targets::EVERYWHERE,
                severity: Severity::Medium,
                description: "Summarises updates waiting in Windows Update and winget, or apt, snap and Flatpak. \
                              Uses the update lists already on disk (the agent refreshes Windows Update's \
                              in the background); never downloads or installs.",
                requires_admin: false,
                interval: Duration::from_secs(6 * 60 * 60),
            },
        }
    }

    /// One finding for one source's pending list.
    pub fn summarise(&self, source: Source, ups: &[Update]) -> Finding {
        let (action, domain, noun) = match source {
            Source::Wua => (OS_UPDATE_INSTALL, Domain::Os, "Windows update"),
            Source::Apt => (OS_UPDATE_INSTALL, Domain::Os, "package update"),
            Source::Winget => (SW_PACKAGE_UPGRADE, Domain::Software, "app update"),
            Source::Snap => (SW_PACKAGE_UPGRADE, Domain::Software, "snap update"),
            Source::SoftwareUpdate => (OS_UPDATE_INSTALL, Domain::Os, "macOS update"),
            Source::Brew => (SW_PACKAGE_UPGRADE, Domain::Software, "Homebrew update"),
            Source::Mas => (SW_PACKAGE_UPGRADE, Domain::Software, "App Store update"),
            Source::Flatpak => (SW_PACKAGE_UPGRADE, Domain::Software, "Flatpak update"),
        };
        // Ignored versions and pinned apps are left alone on purpose.
        let settings = state::settings();
        // Definition updates are graded by `os.defender.signatures` (by age);
        // counting them here too made every routine definitions release a High.
        let definitions = ups.iter().filter(|u| u.is_definitions()).count();
        let ups: Vec<Update> = ups.iter().filter(|u| !u.is_definitions()).cloned().collect();
        let ups = ups.as_slice();
        let held = ups.iter().filter(|u| settings.holds(u.source, &u.key, u.to.as_deref())).count();
        let ups: Vec<&Update> = ups.iter().filter(|u| !settings.holds(u.source, &u.key, u.to.as_deref())).collect();
        let security = ups.iter().filter(|u| u.security).count();
        let mut f = if ups.is_empty() {
            self.meta
                .pass(format!("No {}s waiting ({})", noun, source.label()))
                .key(format!("sum.os.update.pending.{}.none", source.id()), &[])
        } else if security > 0 {
            let mut f = self
                .meta
                .fail(format!("{} waiting, {security} for security ({})", count(ups.len(), noun), source.label()))
                .key(
                    format!("sum.os.update.pending.{}.security", source.id()),
                    &[("n", &ups.len().to_string()), ("security", &security.to_string())],
                )
                .remediation("Install the security updates.")
                .fix(FixRef::new(action).arg(ARG_SECURITY_ONLY, "true"));
            f.severity = Severity::High;
            f
        } else {
            let mut f = self
                .meta
                .warn(format!("{} waiting ({})", count(ups.len(), noun), source.label()))
                .key(format!("sum.os.update.pending.{}.waiting", source.id()), &[("n", &ups.len().to_string())])
                .remediation("Install the updates.")
                .fix(FixRef::new(action));
            f.severity = Severity::Low;
            f
        };
        f.domain = domain;
        // One problem per source: 31 updates turning into 35 is the same problem.
        f = f
            .evidence("source", source.label())
            .evidence("subject", source.label())
            .evidence("pending", ups.len())
            .evidence("security", security);
        if ups.iter().any(|u| u.reboot) {
            f = f.evidence("restart_likely", "true");
        }
        if definitions > 0 {
            f = f.evidence("definitions_not_counted", definitions);
        }
        if held > 0 {
            f = f.evidence("held", held);
        }
        // The list itself is served as `pending_updates`, not as evidence.
        f
    }

    /// The Windows Update finding: the offline list (or the last good one if
    /// Windows Update is busy), never a pass when the list is out of date.
    pub fn wua_finding(&self, agent: &dyn UpdateAgent, now: UtcTimestamp, managed: Option<String>) -> Finding {
        let history = agent.history();
        let last_search = newest(history.as_ref().ok().and_then(|h| h.last_search), refresh::last_success());
        let mut cache = LAST_WUA_LIST.lock().unwrap_or_else(|e| e.into_inner());
        // A new process (the CLI, a restarted agent) starts from the list the last one read.
        if cache.is_none()
            && let Some((ups, age)) =
                khandaq_core::lastgood::load::<Vec<Update>>(WUA_LAST_GOOD, WUA_STALE_AFTER.to_std().unwrap_or_default())
        {
            *cache = Some((now - TimeDelta::from_std(age).unwrap_or_default(), ups));
        }
        let (ups, cached_at) = match wua::pending(agent) {
            Ok(ups) => {
                *cache = Some((now, ups.clone()));
                khandaq_core::lastgood::save(WUA_LAST_GOOD, &ups);
                (ups, None)
            }
            Err(e) => match cache.as_ref() {
                Some((at, _)) if !fresh(*at, now) => {
                    let at = *at;
                    drop(cache);
                    let mut st = state::source_state(Source::Wua, at);
                    (st.refreshed_at, st.stale, st.error, st.managed_by) = (last_search, true, Some(e.clone()), managed);
                    state::record(st, Vec::new(), now);
                    return self
                        .meta
                        .warn(format!(
                            "Windows Update list is out of date: Windows Update has been busy since the list was last read {}",
                            at.strftime("%Y-%m-%d")
                        ))
                        .key("sum.os.update.pending.wua_busy_stale", &[("date", &at.strftime("%Y-%m-%d").to_string())])
                        .remediation("Restart the computer, then open Settings > Windows Update and select Check for updates.")
                        .fix(FixRef::new(OS_UPDATE_INSTALL))
                        .evidence("source", Source::Wua.label())
                        .evidence("listed_at", at.to_rfc3339())
                        .evidence("busy", e)
                        .evidence("stale", "true");
                }
                Some((at, ups)) => {
                    tracing::info!(error = %e, "Windows Update search failed; showing the last list read");
                    (ups.clone(), Some((*at, e)))
                }
                None => {
                    let mut st = state::source_state(Source::Wua, now);
                    (st.listed_at, st.error, st.managed_by) = (None, Some(e.clone()), managed);
                    state::record(st, Vec::new(), now);
                    return self.error(Source::Wua, e);
                }
            },
        };
        drop(cache);
        let mut st = state::source_state(Source::Wua, cached_at.as_ref().map_or(now, |(at, _)| *at));
        st.refreshed_at = last_search;
        st.stale = !last_search.is_some_and(|at| fresh(at, now));
        st.error = cached_at.as_ref().map(|(_, why)| why.clone());
        st.managed_by = managed;
        state::record(st, ups.clone(), now);

        let mut f = self.summarise(Source::Wua, &ups);
        if let Some((at, why)) = cached_at {
            f.summary += &format!(" as of {} ago; Windows Update is busy", age(now - at));
            // Each pending sentence has a `.busy` twin with the list's age.
            if let Some(m) = f.summary_key.as_mut() {
                m.key.push_str(".busy");
                m.args.insert("age".into(), age(now - at));
            }
            f = f.evidence("listed_at", at.to_rfc3339()).evidence("busy", why);
        }
        f = f.evidence("list_last_checked", last_search.map_or_else(|| "never".into(), |at| at.to_rfc3339()));
        if let Some(at) = history.as_ref().ok().and_then(|h| h.last_install) {
            f = f.evidence("last_install", at.to_rfc3339());
        }
        let checked = match (&history, last_search) {
            (_, Some(at)) if fresh(at, now) => return f,
            (_, Some(at)) if at > now => format!("its last check is dated in the future, {}", at.strftime("%Y-%m-%d")),
            (_, Some(at)) => format!("last checked {} ago, {}", age(now - at), at.strftime("%Y-%m-%d")),
            (Ok(_), None) => "never checked online".into(),
            (Err(e), None) => {
                f = f.evidence("history_error", e.clone());
                "could not tell when it was last checked".into()
            }
        };
        if f.status == Status::Pass {
            // An old list being empty says nothing about today.
            let mut stale = self
                .meta
                .warn(format!("Windows Update list is out of date ({checked}); updates may be waiting"))
                .key("sum.os.update.pending.wua_stale", &[("checked", &checked)])
                .remediation(
                    "Open Settings > Windows Update and select Check for updates. Installing updates from \
                     Al-Khandaq refreshes the list first.",
                )
                .fix(FixRef::new(OS_UPDATE_INSTALL));
            stale.evidence = f.evidence;
            f = stale;
        } else {
            f.summary += &format!("; the list is out of date ({checked}), so more may be waiting");
            // And a `.stale` twin saying when the list was last checked.
            if let Some(m) = f.summary_key.as_mut() {
                m.key.push_str(".stale");
                m.args.insert("checked".into(), checked.clone());
            }
        }
        f.evidence("stale", "true")
    }

    fn error(&self, source: Source, err: String) -> Finding {
        self.meta
            .error(format!("Could not list {} updates: {err}", source.label()))
            .key("sum.os.update.pending.error", &[("source", source.label()), ("error", &err)])
            .evidence("source", source.label())
    }

    /// Records one source's list for `pending_updates` and summarises it.
    /// `unreadable`: rows the package manager listed with shortened values.
    fn listed(&self, source: Source, result: crate::update::Pending, now: UtcTimestamp) -> Option<Finding> {
        let mut st = state::source_state(source, now);
        match result {
            Ok(Some((ups, unreadable))) => {
                st.unreadable = unreadable;
                let f = self.summarise(source, &ups);
                state::record(st, ups, now);
                Some(f)
            }
            Ok(None) => None, // That package manager is not installed.
            Err(e) => {
                st.error = Some(e.clone());
                state::record(st, Vec::new(), now);
                Some(self.error(source, e))
            }
        }
    }
}

/// A source that could not be listed, next to another that has updates
/// waiting, is evidence on that finding rather than a finding of its own:
/// one check was both "couldn't check" and a problem (launch audit S6).
/// With nothing else to report, the error stays as it is.
fn fold_source_errors(findings: Vec<Finding>) -> Vec<Finding> {
    if !findings.iter().any(|f| f.status == Status::Error) {
        return findings;
    }
    let (errors, mut rest): (Vec<Finding>, Vec<Finding>) = findings.into_iter().partition(|f| f.status == Status::Error);
    let Some(target) = rest.iter().position(Finding::is_problem) else {
        rest.extend(errors);
        return rest;
    };
    let sources: Vec<String> = errors.iter().filter_map(|e| e.evidence.get("source").cloned()).collect();
    let why: Vec<String> = errors.iter().map(|e| e.summary.clone()).collect();
    let f = &mut rest[target];
    f.summary += &format!("; {} could not be checked", if sources.is_empty() { "another source".to_string() } else { sources.join(", ") });
    f.evidence.insert("unchecked_sources".into(), sources.join(", "));
    f.evidence.insert("unchecked_why".into(), why.join("; "));
    rest
}

/// Updates are managed elsewhere: say so, and offer no install from here.
fn managed_finding(mut f: Finding, by: &str) -> Finding {
    f.fix = None;
    f.summary += &format!(" · managed by {by}");
    // Every Windows Update sentence has a `.managed` twin naming who manages it.
    if let Some(m) = f.summary_key.as_mut() {
        m.key.push_str(".managed");
        m.args.insert("by".into(), by.to_string());
    }
    f.remediation = Some(format!(
        "Windows updates on this computer are managed by {by}, so Al-Khandaq does not install them. \
         Ask whoever runs it, or open Settings > Windows Update."
    ));
    f.evidence("managed_by", by)
}

fn newest(a: Option<UtcTimestamp>, b: Option<UtcTimestamp>) -> Option<UtcTimestamp> {
    a.max(b)
}

/// Whether the offline Windows Update list is out of date (or its age unknown).
pub fn wua_list_is_stale(agent: &dyn UpdateAgent, now: UtcTimestamp) -> bool {
    let last = newest(agent.history().ok().and_then(|h| h.last_search), refresh::last_success());
    last.is_none_or(|at| !fresh(at, now))
}

/// "5 days", "3 hours", "12 minutes".
fn age(d: TimeDelta) -> String {
    let plural = |n: i64, unit: &str| format!("{n} {unit}{}", if n == 1 { "" } else { "s" });
    match (d.num_days(), d.num_hours()) {
        (days, _) if days >= 1 => plural(days, "day"),
        (_, hours) if hours >= 1 => plural(hours, "hour"),
        _ => plural(d.num_minutes().max(0), "minute"),
    }
}

impl Default for PendingUpdates {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for PendingUpdates {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn timeout(&self) -> Option<Duration> {
        Some(CHECK_TIMEOUT)
    }

    fn run(&self, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let mut findings = Vec::new();
        if ctx.platform.is_windows() {
            let now = UtcTimestamp::now();
            // winget lists while Windows Update searches; each has its own limit.
            let apps = std::thread::Builder::new().name("winget list".into()).spawn(winget::pending);
            let managed = wua::managed_by(&wua::policy_values());
            let f = self.wua_finding(crate::wua_agent().as_ref(), now, managed.clone());
            findings.push(match &managed {
                Some(by) => managed_finding(f, by),
                None => f,
            });
            let scope = winget::own_scope().unwrap_or_default();
            let apps = match apps {
                Ok(handle) => handle.join().unwrap_or_else(|_| Err("listing winget upgrades crashed".into())),
                Err(_) => winget::pending(),
            };
            // winget did not answer this time: the last good list, marked stale.
            let stale = apps.as_ref().ok().and_then(|o| o.as_ref()).and_then(|t| t.stale_secs.map(|s| (s, t.stale_why.clone())));
            let apps = apps.map(|o| o.map(|t| (t.upgrades.iter().map(|u| winget::to_update(u, scope)).collect(), t.truncated)));
            let mut f = self.listed(Source::Winget, apps, now);
            if let Some((secs, why)) = stale {
                f = f.map(|f| {
                    let f = f.evidence("stale", "true").evidence("listed_secs_ago", secs);
                    match &why {
                        Some(why) => f.evidence("winget_error", why),
                        None => f,
                    }
                });
                state::mark_stale(Source::Winget, secs, why);
            }
            findings.extend(f);
        } else if ctx.platform.is_linux() {
            let now = UtcTimestamp::now();
            let apt = apt::simulate().map(|o| o.map(|s| (s.upgrades, Vec::new())));
            let mut f = self.listed(Source::Apt, apt, now);
            if let (Some(f), Some(days)) = (f.as_mut(), apt::lists_age_days()) {
                f.evidence.insert("lists_age_days".into(), days.to_string());
            }
            findings.extend(f);
            // Held snaps are left out on purpose; they are not "unreadable".
            let snaps = snap::pending().map(|o| o.map(|(ups, _held)| (ups, Vec::new())));
            findings.extend(self.listed(Source::Snap, snaps, now));
            // Masked refs are left out on purpose, like held snaps.
            let flatpaks = crate::linux::flatpak::pending().map(|o| o.map(|(ups, _masked)| (ups, Vec::new())));
            findings.extend(self.listed(Source::Flatpak, flatpaks, now));
        } else if ctx.platform.is_macos() {
            let now = UtcTimestamp::now();
            // The list feeds the Updates screen; os.update.pending_security
            // (khandaq-os) already scores macOS's own updates, so no second finding.
            let os = crate::softwareupdate::pending(&ctx.platform.version).map(|o| o.map(|(ups, _majors)| (ups, Vec::new())));
            let _ = self.listed(Source::SoftwareUpdate, os, now);
            findings.extend(self.listed(Source::Brew, crate::brew::pending_brew(), now));
            findings.extend(self.listed(Source::Mas, crate::brew::pending_mas(), now));
            if findings.is_empty() {
                findings.push(self.meta.pass("No Homebrew or App Store updates waiting").key("sum.os.update.pending.none_mac", &[]));
            }
        }
        if findings.is_empty() {
            findings
                .push(self.meta.not_applicable("No supported update source on this machine").key("sum.os.update.pending.no_source", &[]));
        }
        Ok(fold_source_errors(findings))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::update::tests::upd;
    use crate::wua::tests::{FakeAgent, cumulative, dotnet};
    use crate::wua::{BatchEvent, WuHistory, WuInstallResult, WuUpdate};

    /// A Windows Update whose offline list and history the test sets.
    struct Wu {
        list: Result<Vec<WuUpdate>, String>,
        history: Result<WuHistory, String>,
    }

    impl UpdateAgent for Wu {
        fn search(&self) -> Result<Vec<WuUpdate>, String> {
            self.list.clone()
        }
        fn install_batch(&self, _: &[String], _: &dyn Fn(BatchEvent), _: &dyn Fn() -> bool) -> Result<Vec<WuInstallResult>, String> {
            Err("not in tests".into())
        }
        fn history(&self) -> Result<WuHistory, String> {
            self.history.clone()
        }
    }

    fn now() -> UtcTimestamp {
        "2026-10-31T12:00:00Z".parse().unwrap()
    }

    fn searched(days_ago: i64) -> Result<WuHistory, String> {
        Ok(WuHistory { last_search: Some(now() - TimeDelta::days(days_ago)), last_install: None })
    }

    /// The Windows Update tests share `LAST_WUA_LIST`.
    fn serial() -> std::sync::MutexGuard<'static, ()> {
        crate::state::tests::serial()
    }

    /// Launch audit S6: "Could not list Windows Update updates" and "32 app
    /// updates waiting (winget)" made one check both unchecked and a problem.
    #[test]
    fn a_source_error_is_evidence_on_the_problem_finding() {
        let c = PendingUpdates::new();
        let winget = c.summarise(Source::Winget, &[upd(Source::Winget, "Git", false, false)]);
        let wua_error = c.error(Source::Wua, "Windows Update search did not finish within 25 s".into());
        let out = fold_source_errors(vec![wua_error.clone(), winget.clone()]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].status, Status::Warn);
        assert_eq!(out[0].evidence["unchecked_sources"], Source::Wua.label());
        assert!(out[0].evidence["unchecked_why"].contains("did not finish"));
        assert!(out[0].summary.ends_with("could not be checked"), "{}", out[0].summary);
        // Nothing waiting elsewhere: the error stays, so the check reads as unchecked.
        let none = c.summarise(Source::Winget, &[]);
        let out = fold_source_errors(vec![wua_error.clone(), none]);
        assert_eq!(out.iter().filter(|f| f.status == Status::Error).count(), 1);
        assert_eq!(fold_source_errors(vec![wua_error]).len(), 1);
    }

    #[test]
    fn definition_updates_are_left_to_the_defender_check() {
        let c = PendingUpdates::new();
        let defs = wua::to_update(&crate::wua::tests::defender());
        assert!(defs.is_definitions() && defs.security);
        let f = c.summarise(Source::Wua, std::slice::from_ref(&defs));
        assert_eq!(f.status, Status::Pass, "{}", f.summary);
        assert_eq!(f.evidence["definitions_not_counted"], "1");
        // Lists cached before the field existed: known by title.
        let mut old = defs.clone();
        old.definitions = false;
        old.name = "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602".into();
        assert!(old.is_definitions());
        let f = c.summarise(Source::Wua, &[defs, wua::to_update(&cumulative())]);
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.evidence["pending"], "1");
    }

    #[test]
    fn empty_fresh_wua_list_passes() {
        let _s = serial();
        let f = PendingUpdates::new().wua_finding(&Wu { list: Ok(vec![]), history: searched(1) }, now(), None);
        assert_eq!(f.status, Status::Pass);
        assert_eq!(f.evidence["list_last_checked"], "2026-10-30T12:00:00+00:00");
    }

    /// The re-review's false pass: an empty list from a cache nobody refreshed.
    #[test]
    fn empty_stale_wua_list_is_a_warning_not_a_pass() {
        let _s = serial();
        let c = PendingUpdates::new();
        let f = c.wua_finding(&Wu { list: Ok(vec![]), history: searched(5) }, now(), None);
        assert_eq!(f.status, Status::Warn);
        assert_eq!(f.summary, "Windows Update list is out of date (last checked 5 days ago, 2026-10-26); updates may be waiting");
        assert_eq!(f.fix, Some(FixRef::new(OS_UPDATE_INSTALL)));
        assert_eq!(f.evidence["stale"], "true");

        let never = c.wua_finding(&Wu { list: Ok(vec![]), history: Ok(WuHistory::default()) }, now(), None);
        assert_eq!(never.status, Status::Warn);
        assert!(never.summary.contains("never checked online"), "{}", never.summary);

        let unknown = c.wua_finding(&Wu { list: Ok(vec![]), history: Err("COM said no".into()) }, now(), None);
        assert_eq!(unknown.status, Status::Warn, "an unknown age is not a pass either");
        assert_eq!(unknown.evidence["history_error"], "COM said no");
    }

    #[test]
    fn stale_list_with_updates_keeps_its_status_and_says_so() {
        let _s = serial();
        let f = PendingUpdates::new().wua_finding(&Wu { list: Ok(vec![cumulative()]), history: searched(10) }, now(), None);
        assert_eq!(f.status, Status::Fail);
        assert!(
            f.summary.ends_with("the list is out of date (last checked 10 days ago, 2026-10-21), so more may be waiting"),
            "{}",
            f.summary
        );
    }

    #[test]
    fn busy_windows_update_shows_the_last_list_with_its_age() {
        let _s = serial();
        let c = PendingUpdates::new();
        c.wua_finding(&Wu { list: Ok(vec![dotnet()]), history: searched(1) }, now() - TimeDelta::hours(3), None);
        let f = c.wua_finding(&Wu { list: Err("did not finish within 20 s".into()), history: searched(1) }, now(), None);
        assert_eq!(f.status, Status::Warn);
        assert_eq!(f.summary, "1 Windows update waiting (Windows Update) as of 3 hours ago; Windows Update is busy");
        assert_eq!(f.evidence["busy"], "did not finish within 20 s");
    }

    /// Second re-review: with Windows Update busy (a hung search), an old
    /// empty cached list read "No Windows updates waiting … as of N days ago"
    /// as a Pass forever. Past 3 days it is out of date instead.
    #[test]
    fn busy_windows_update_with_an_old_empty_cache_is_out_of_date() {
        let _s = serial();
        let c = PendingUpdates::new();
        c.wua_finding(&Wu { list: Ok(vec![]), history: searched(1) }, now() - TimeDelta::days(4), None);
        let f = c.wua_finding(&Wu { list: Err("an earlier search has not finished".into()), history: searched(1) }, now(), None);
        assert_eq!(f.status, Status::Warn);
        assert_eq!(f.summary, "Windows Update list is out of date: Windows Update has been busy since the list was last read 2026-10-27");
        assert_eq!((f.evidence["stale"].as_str(), f.evidence["busy"].as_str()), ("true", "an earlier search has not finished"));
        // Within 3 days the cached list is still shown, with its age.
        c.wua_finding(&Wu { list: Ok(vec![]), history: searched(1) }, now() - TimeDelta::days(2), None);
        let f = c.wua_finding(&Wu { list: Err("busy".into()), history: searched(1) }, now(), None);
        assert_eq!(f.status, Status::Pass, "{}", f.summary);
        assert!(f.summary.ends_with("as of 2 days ago; Windows Update is busy"), "{}", f.summary);
    }

    #[test]
    fn a_last_search_in_the_future_is_stale() {
        let _s = serial();
        let future = Ok(WuHistory { last_search: Some(now() + TimeDelta::days(2)), last_install: None });
        let f = PendingUpdates::new().wua_finding(&Wu { list: Ok(vec![]), history: future.clone() }, now(), None);
        assert_eq!(f.status, Status::Warn, "{}", f.summary);
        assert!(f.summary.contains("dated in the future, 2026-11-02"), "{}", f.summary);
        assert!(wua_list_is_stale(&Wu { list: Ok(vec![]), history: future }, now()));
        assert!(!wua_list_is_stale(&Wu { list: Ok(vec![]), history: searched(1) }, now()));
    }

    /// Second re-review: winget's cold source refresh (about 23 s) ran
    /// against a 25 s inner limit inside a 30 s runner limit.
    #[test]
    fn winget_list_has_time_to_refresh_its_source() {
        assert_eq!(PendingUpdates::new().timeout(), Some(CHECK_TIMEOUT));
        assert!(CHECK_TIMEOUT > khandaq_core::runner::CHECK_TIMEOUT);
        // In parallel: each limit on its own stays under the check's.
        assert!(winget::LIST_TIMEOUT >= Duration::from_secs(35) && winget::LIST_TIMEOUT < CHECK_TIMEOUT);
    }

    #[test]
    fn agent_without_history_never_passes() {
        let _s = serial();
        let agent = FakeAgent::new(vec![]);
        assert_ne!(PendingUpdates::new().wua_finding(&agent, now(), None).status, Status::Pass);
    }

    #[test]
    fn security_pending_fails_with_fix() {
        let _s = serial();
        let c = PendingUpdates::new();
        let f = c.summarise(Source::Apt, &[upd(Source::Apt, "openssl", true, false), upd(Source::Apt, "tmux", false, true)]);
        assert_eq!(f.status, Status::Fail);
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.summary, "2 package updates waiting, 1 for security (apt)");
        assert_eq!(f.fix, Some(FixRef::new(OS_UPDATE_INSTALL).arg(ARG_SECURITY_ONLY, "true")));
        assert_eq!(f.evidence["restart_likely"], "true");
        assert!(!f.evidence.keys().any(|k| k.starts_with("update.")), "no per-update evidence for the UI to parse");
    }

    #[test]
    fn app_updates_warn_in_software_domain() {
        // `summarise` reads the shared settings, which other tests change.
        let _s = serial();
        let c = PendingUpdates::new();
        let f = c.summarise(Source::Winget, &[upd(Source::Winget, "Git.Git", false, false)]);
        assert_eq!((f.status, f.severity, f.domain), (Status::Warn, Severity::Low, Domain::Software));
        assert_eq!(f.fix, Some(FixRef::new(SW_PACKAGE_UPGRADE)));
        assert_eq!(f.summary, "1 app update waiting (winget)");
    }

    #[test]
    fn nothing_pending_passes() {
        let f = PendingUpdates::new().summarise(Source::Wua, &[]);
        assert_eq!(f.status, Status::Pass);
        assert_eq!(f.fix, None);
    }
}
