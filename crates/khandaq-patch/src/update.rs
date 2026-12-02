//! The update model shared by every source, and how it travels in a plan.
//!
//! [`PlanItem`] only carries name/from/to. Applying needs more (the winget id,
//! the WUA update id, whether the item is a security fix), so the full list of
//! [`Update`]s is stored as JSON under the reserved plan argument
//! [`ITEMS_ARG`]. `apply` reads it back and touches only those entries.

use std::collections::BTreeMap;

use std::cell::RefCell;

use khandaq_core::updates::{ItemProgress, ItemState};
use khandaq_core::{ActionOutcome, ActionPlan, ItemOutcome, OutcomeStatus, PlanItem, Progress};
use khandaq_time::UtcTimestamp;
use serde::{Deserialize, Serialize};

/// Plan argument holding the JSON list of planned [`Update`]s.
pub const ITEMS_ARG: &str = "_items";

pub use khandaq_core::updates::{Scope, Source};

/// A source's pending updates and the rows it listed but could not read,
/// `Ok(None)` when the source is not installed.
pub type Pending = Result<Option<(Vec<Update>, Vec<String>)>, String>;

/// One pending update from any source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Update {
    pub source: Source,
    /// What the user sees: "Microsoft Edge", "2026-10 Cumulative Update … (KB5066835)", "openssl".
    pub name: String,
    /// What the package manager needs: winget id, WUA UpdateID, apt or snap package name.
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    /// Windows KB number without the "KB" prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kb: Option<String>,
    /// Fixes a security issue (WUA security/definition category, apt `-security` pocket).
    #[serde(default)]
    pub security: bool,
    /// Installing it will probably require a restart.
    #[serde(default)]
    pub reboot: bool,
    /// A Defender (or other antimalware) definition update. Counted for
    /// installs, but not by `os.update.pending`: `os.defender.signatures`
    /// already grades definition age.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub definitions: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default)]
    pub scope: Scope,
}

impl Update {
    /// A Windows definition update. The title is checked too, for lists
    /// cached before the category was recorded.
    pub fn is_definitions(&self) -> bool {
        self.definitions
            || (self.source == Source::Wua && {
                let n = self.name.to_ascii_lowercase();
                n.contains("security intelligence update") || n.contains("definition update")
            })
    }

    pub fn plan_item(&self) -> PlanItem {
        PlanItem { name: self.name.clone(), from: self.from.clone(), to: self.to.clone() }
    }
}

/// Builds a plan for `updates`, recording them under [`ITEMS_ARG`].
pub fn make_plan(
    action_id: &str,
    mut args: BTreeMap<String, String>,
    updates: &[Update],
    summary: String,
    warnings: Vec<String>,
) -> ActionPlan {
    args.insert(ITEMS_ARG.into(), serde_json::to_string(updates).unwrap_or_else(|_| "[]".into()));
    ActionPlan {
        action_id: action_id.into(),
        args,
        summary,
        items: updates.iter().map(Update::plan_item).collect(),
        reboot_may_be_required: updates.iter().any(|u| u.reboot),
        warnings,
        planned_at: UtcTimestamp::now(),
    }
}

/// Planned updates in plan order, restricted to the items still listed in
/// `plan.items` (a UI or policy may have removed some).
pub fn planned_updates(plan: &ActionPlan) -> Result<Vec<Update>, String> {
    let raw = plan.args.get(ITEMS_ARG).ok_or("plan has no item list; plan again")?;
    let all: Vec<Update> = serde_json::from_str(raw).map_err(|e| format!("plan item list is unreadable: {e}"))?;
    Ok(plan.items.iter().filter_map(|item| all.iter().find(|u| u.name == item.name && u.to == item.to).cloned()).collect())
}

/// Returns `plan` restricted to `keep`, with summary and reboot flag recomputed.
pub fn restrict_plan(plan: &ActionPlan, keep: &[Update], summary: String) -> ActionPlan {
    let mut args = plan.args.clone();
    args.remove(ITEMS_ARG);
    let mut out = make_plan(&plan.action_id, args, keep, summary, plan.warnings.clone());
    out.planned_at = plan.planned_at;
    out
}

/// "3 Windows updates", "1 app update".
pub fn count(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

/// Result of installing one update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    pub succeeded: bool,
    pub detail: String,
    pub reboot_required: bool,
}

impl Installed {
    pub fn failed(detail: impl Into<String>) -> Self {
        Self { succeeded: false, detail: detail.into(), reboot_required: false }
    }
}

/// Where progress goes: the coarse [`Progress`] every action reports, and
/// the per-item list the update screens show.
pub type Report<'a> = &'a dyn Fn(Progress, &[ItemProgress]);

/// Per-item state of one run, reported on every change.
pub struct Tracker<'a> {
    items: RefCell<Vec<ItemProgress>>,
    report: Report<'a>,
}

impl<'a> Tracker<'a> {
    pub fn new(updates: &[Update], report: Report<'a>) -> Self {
        let items =
            updates.iter().map(|u| ItemProgress { name: u.name.clone(), state: ItemState::Pending, percent: None, detail: None }).collect();
        let t = Self { items: RefCell::new(items), report };
        t.send();
        t
    }

    /// Moves item `i` to `state`; `percent` replaces the old one, `detail`
    /// too when given (or when the item finishes).
    pub fn set(&self, i: usize, state: ItemState, percent: Option<u8>, detail: Option<String>) {
        if let Some(item) = self.items.borrow_mut().get_mut(i) {
            item.state = state;
            item.percent = percent.map(|p| p.min(100));
            if detail.is_some() || state.finished() {
                item.detail = detail.filter(|d| !d.is_empty());
            }
        }
        self.send();
    }

    /// Items not finished yet become Skipped with `why`.
    pub fn skip_rest(&self, why: &str) {
        for item in self.items.borrow_mut().iter_mut().filter(|i| !i.state.finished()) {
            item.state = ItemState::Skipped;
            item.percent = None;
            item.detail = Some(why.into());
        }
        self.send();
    }

    fn send(&self) {
        let items = self.items.borrow();
        let current = items
            .iter()
            .find(|i| matches!(i.state, ItemState::Downloading | ItemState::Installing))
            .map(|i| i.name.clone())
            .unwrap_or_default();
        let done = items.iter().filter(|i| i.state.finished()).count();
        (self.report)(Progress { current, done, total: items.len() }, &items);
    }
}

/// Detail of an item that never ran because the run was stopped.
pub const NOT_STARTED: &str = "not started: the run was stopped";

/// What a run of `updates` came to. `results[i]` is `None` for an item that
/// never ran (the run was stopped first).
pub fn outcome(
    plan: &ActionPlan,
    approved_by: &str,
    started_at: UtcTimestamp,
    updates: &[Update],
    results: &[Option<Installed>],
    was_cancelled: bool,
) -> ActionOutcome {
    let mut items = Vec::with_capacity(updates.len());
    let mut ran = Vec::new();
    let mut reboot_required = false;
    for (i, u) in updates.iter().enumerate() {
        match results.get(i).cloned().flatten() {
            Some(r) => {
                reboot_required |= r.reboot_required;
                let item = ItemOutcome { name: u.name.clone(), succeeded: r.succeeded, detail: (!r.detail.is_empty()).then_some(r.detail) };
                ran.push(item.clone());
                items.push(item);
            }
            None if was_cancelled => items.push(ItemOutcome { name: u.name.clone(), succeeded: false, detail: Some(NOT_STARTED.into()) }),
            None => {}
        }
    }
    ActionOutcome {
        action_id: plan.action_id.clone(),
        status: if was_cancelled { OutcomeStatus::Cancelled } else { ActionOutcome::status_from(&ran) },
        started_at,
        finished_at: UtcTimestamp::now(),
        items,
        reboot_required,
        approved_by: approved_by.into(),
    }
}

/// Runs `install` for each planned update in order, reporting per-item
/// progress and stopping between items once `cancelled` returns true.
/// `install` gets a callback for its own stage and percent.
pub fn apply_each(
    plan: &ActionPlan,
    approved_by: &str,
    report: Report<'_>,
    cancelled: &dyn Fn() -> bool,
    mut install: impl FnMut(&Update, &dyn Fn(ItemState, Option<u8>)) -> Installed,
) -> Result<ActionOutcome, String> {
    let started_at = UtcTimestamp::now();
    let updates = planned_updates(plan)?;
    let tracker = Tracker::new(&updates, report);
    let mut results = Vec::with_capacity(updates.len());
    let mut was_cancelled = false;
    for (i, update) in updates.iter().enumerate() {
        if cancelled() {
            was_cancelled = true;
            tracker.skip_rest(NOT_STARTED);
            break;
        }
        tracker.set(i, ItemState::Installing, None, None);
        let stage = |state: ItemState, percent: Option<u8>| tracker.set(i, state, percent, None);
        let result = install(update, &stage);
        let state = if result.succeeded { ItemState::Succeeded } else { ItemState::Failed };
        tracker.set(i, state, None, Some(result.detail.clone()));
        results.push(Some(result));
    }
    Ok(outcome(plan, approved_by, started_at, &updates, &results, was_cancelled))
}

/// Whether dotted version `a` is newer than `b`, comparing the numbers part
/// by part ("8.2.13" > "8.2.4"); a part that is not a number compares as text.
pub fn version_newer(a: &str, b: &str) -> bool {
    use std::cmp::Ordering;
    let parts = |v: &str| v.trim().trim_start_matches('v').split(['.', '-', '+']).map(str::to_string).collect::<Vec<_>>();
    let (pa, pb) = (parts(a), parts(b));
    for i in 0..pa.len().max(pb.len()) {
        let (x, y) = (pa.get(i).map_or("0", String::as_str), pb.get(i).map_or("0", String::as_str));
        let o = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(x), Ok(y)) => x.cmp(&y),
            _ => x.cmp(y),
        };
        if o != Ordering::Equal {
            return o == Ordering::Greater;
        }
    }
    false
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::Cell;

    use super::*;

    pub fn upd(source: Source, name: &str, security: bool, reboot: bool) -> Update {
        Update {
            source,
            name: name.into(),
            key: name.to_lowercase(),
            from: Some("1".into()),
            to: Some("2".into()),
            kb: None,
            security,
            reboot,
            definitions: false,
            size_bytes: None,
            scope: Scope::Machine,
        }
    }

    #[test]
    fn versions_compare_by_number() {
        assert!(version_newer("8.2.13", "8.2.4"));
        assert!(!version_newer("8.2.4", "8.2.13"));
        assert!(!version_newer("1.0", "1.0.0"));
        assert!(version_newer("24.22.1", "24.11.0"));
    }

    fn ok() -> Installed {
        Installed { succeeded: true, detail: String::new(), reboot_required: false }
    }

    #[test]
    fn plan_round_trips_items() {
        let ups = vec![upd(Source::Apt, "openssl", true, false), upd(Source::Apt, "linux-image", false, true)];
        let plan = make_plan("os.update.install", BTreeMap::new(), &ups, "x".into(), vec![]);
        assert!(plan.reboot_may_be_required);
        assert_eq!(planned_updates(&plan).unwrap(), ups);
    }

    #[test]
    fn removed_plan_items_are_not_applied() {
        let ups = vec![upd(Source::Snap, "a", false, false), upd(Source::Snap, "b", false, false)];
        let mut plan = make_plan("sw.package.upgrade", BTreeMap::new(), &ups, "x".into(), vec![]);
        plan.items.remove(0);
        let seen = RefCell::new(Vec::new());
        let out = apply_each(&plan, "amr", &|_, _| {}, &|| false, |u, _| {
            seen.borrow_mut().push(u.key.clone());
            ok()
        })
        .unwrap();
        assert_eq!(*seen.borrow(), vec!["b"]);
        assert_eq!(out.status, OutcomeStatus::Succeeded);
    }

    #[test]
    fn cancel_stops_between_items_and_lists_the_rest_as_not_started() {
        let ups: Vec<Update> = ["a", "b", "c"].iter().map(|n| upd(Source::Winget, n, false, false)).collect();
        let plan = make_plan("sw.package.upgrade", BTreeMap::new(), &ups, "x".into(), vec![]);
        let calls = Cell::new(0);
        let last = RefCell::new(Vec::new());
        let report = |_: Progress, items: &[ItemProgress]| *last.borrow_mut() = items.to_vec();
        let out = apply_each(&plan, "amr", &report, &|| calls.get() == 1, |_, stage| {
            calls.set(calls.get() + 1);
            stage(ItemState::Downloading, Some(40));
            Installed { succeeded: true, detail: "ok".into(), reboot_required: true }
        })
        .unwrap();
        assert_eq!(out.status, OutcomeStatus::Cancelled);
        assert_eq!(out.items.len(), 3);
        assert_eq!(out.items[1].detail.as_deref(), Some(NOT_STARTED));
        assert!(out.reboot_required);
        assert_eq!(out.approved_by, "amr");
        let states: Vec<ItemState> = last.borrow().iter().map(|i| i.state).collect();
        assert_eq!(states, [ItemState::Succeeded, ItemState::Skipped, ItemState::Skipped]);
    }

    #[test]
    fn progress_follows_each_item() {
        let ups: Vec<Update> = ["a", "b"].iter().map(|n| upd(Source::Winget, n, false, false)).collect();
        let plan = make_plan("sw.package.upgrade", BTreeMap::new(), &ups, "x".into(), vec![]);
        type Seen = (String, usize, Vec<(ItemState, Option<u8>)>);
        let seen: RefCell<Vec<Seen>> = RefCell::new(Vec::new());
        let report = |p: Progress, items: &[ItemProgress]| {
            seen.borrow_mut().push((p.current, p.done, items.iter().map(|i| (i.state, i.percent)).collect()))
        };
        let out = apply_each(&plan, "amr", &report, &|| false, |u, stage| {
            stage(ItemState::Downloading, Some(50));
            if u.key == "b" { Installed::failed("0x8A150101: the app is running") } else { ok() }
        })
        .unwrap();
        assert_eq!(out.status, OutcomeStatus::Partial);
        let seen = seen.borrow();
        assert_eq!(seen[0], (String::new(), 0, vec![(ItemState::Pending, None), (ItemState::Pending, None)]));
        assert!(seen.contains(&("a".into(), 0, vec![(ItemState::Downloading, Some(50)), (ItemState::Pending, None)])));
        assert_eq!(seen.last().unwrap(), &(String::new(), 2, vec![(ItemState::Succeeded, None), (ItemState::Failed, None)]));
    }

    #[test]
    fn plan_without_item_list_is_refused() {
        let mut plan = make_plan("x", BTreeMap::new(), &[upd(Source::Apt, "a", false, false)], "x".into(), vec![]);
        plan.args.clear();
        assert!(apply_each(&plan, "amr", &|_, _| {}, &|| false, |_, _| unreachable!()).is_err());
    }
}
