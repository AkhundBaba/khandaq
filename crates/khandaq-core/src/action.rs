//! Actions: the only code allowed to change the machine.
//!
//! Checks are strictly read-only. Anything that fixes a finding (installing
//! updates, quarantining a file, turning a setting on) is an [`Action`]. An
//! action always runs in two steps so the user sees exactly what will happen:
//!
//! 1. [`Action::plan`] inspects the machine and returns an [`ActionPlan`]
//!    (what will change, from what to what, whether a reboot may follow).
//!    Planning is read-only.
//! 2. [`Action::apply`] executes that plan after the user (or a policy the
//!    user set) approved it, reporting progress and returning an
//!    [`ActionOutcome`] that the agent writes to its audit log.
//!
//! Findings point at the action that fixes them through [`FixRef`].

use std::collections::BTreeMap;

use khandaq_time::UtcTimestamp;
use serde::{Deserialize, Serialize};

use crate::check::{CheckContext, CheckError};
use crate::finding::Domain;
use crate::platform::Targets;

/// Static description of an action.
#[derive(Debug, Clone)]
pub struct ActionMeta {
    /// Stable dotted id, e.g. `os.update.install`, `sw.package.upgrade`, `av.quarantine`.
    pub id: &'static str,
    /// Verb + object, as shown on the button: "Install Windows updates".
    pub title: &'static str,
    pub domain: Domain,
    pub targets: Targets,
    pub description: &'static str,
    pub requires_admin: bool,
    /// Whether [`Action::apply`] can be undone (quarantine can, an OS update usually cannot).
    pub reversible: bool,
}

/// Points from a finding to the action that fixes it, with the arguments it
/// needs (e.g. `{"package": "Microsoft.Edge"}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixRef {
    pub action_id: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub args: BTreeMap<String, String>,
}

impl FixRef {
    pub fn new(action_id: impl Into<String>) -> Self {
        Self { action_id: action_id.into(), args: BTreeMap::new() }
    }

    pub fn arg(mut self, key: impl Into<String>, value: impl ToString) -> Self {
        self.args.insert(key.into(), value.to_string());
        self
    }
}

/// One thing a plan will change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanItem {
    /// What changes, in plain words: "Microsoft Edge", "KB5048685", "C:\\Users\\a\\Downloads\\x.exe".
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
}

/// What an action would do if approved. Produced without changing anything.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionPlan {
    pub action_id: String,
    pub args: BTreeMap<String, String>,
    /// One sentence: "Install 3 Windows updates and 41 app updates".
    pub summary: String,
    pub items: Vec<PlanItem>,
    pub reboot_may_be_required: bool,
    /// Anything the user should know first, e.g. "Close Excel; it is running".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub planned_at: UtcTimestamp,
}

impl ActionPlan {
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeStatus {
    Succeeded,
    /// Some items succeeded, some failed.
    Partial,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ItemOutcome {
    pub name: String,
    pub succeeded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Result of applying a plan; persisted to the audit log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionOutcome {
    pub action_id: String,
    pub status: OutcomeStatus,
    pub started_at: UtcTimestamp,
    pub finished_at: UtcTimestamp,
    pub items: Vec<ItemOutcome>,
    pub reboot_required: bool,
    /// Who approved it: a user name, or "policy:<name>" for automatic runs.
    pub approved_by: String,
}

impl ActionOutcome {
    /// Derives the overall status from per-item results.
    pub fn status_from(items: &[ItemOutcome]) -> OutcomeStatus {
        match (items.iter().filter(|i| i.succeeded).count(), items.len()) {
            (_, 0) => OutcomeStatus::Succeeded,
            (ok, n) if ok == n => OutcomeStatus::Succeeded,
            (0, _) => OutcomeStatus::Failed,
            _ => OutcomeStatus::Partial,
        }
    }
}

/// Progress reported while an action runs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Progress {
    /// Item currently being worked on.
    pub current: String,
    pub done: usize,
    pub total: usize,
}

/// Something that changes the machine to fix findings. See the module docs.
pub trait Action: Send + Sync {
    fn meta(&self) -> &ActionMeta;

    /// Read-only: works out what `apply` would change for these arguments.
    fn plan(&self, ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError>;

    /// Executes an approved plan. Must only touch what the plan lists.
    /// `cancelled` is polled between items; stop cleanly when it returns true.
    fn apply(
        &self,
        ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        progress: &dyn Fn(Progress),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(ok: bool) -> ItemOutcome {
        ItemOutcome { name: "x".into(), succeeded: ok, detail: None }
    }

    #[test]
    fn outcome_status() {
        assert_eq!(ActionOutcome::status_from(&[]), OutcomeStatus::Succeeded);
        assert_eq!(ActionOutcome::status_from(&[item(true), item(true)]), OutcomeStatus::Succeeded);
        assert_eq!(ActionOutcome::status_from(&[item(true), item(false)]), OutcomeStatus::Partial);
        assert_eq!(ActionOutcome::status_from(&[item(false)]), OutcomeStatus::Failed);
    }

    #[test]
    fn fix_ref_round_trips() {
        let f = FixRef::new("sw.package.upgrade").arg("package", "Microsoft.Edge");
        let json = serde_json::to_string(&f).unwrap();
        assert_eq!(serde_json::from_str::<FixRef>(&json).unwrap(), f);
    }
}
