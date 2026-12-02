//! Core types for Al-Khandaq, the continuous endpoint security posture agent.
//!
//! Every domain crate (`khandaq-hardware`, `khandaq-os`, `khandaq-network`,
//! `khandaq-software`) exposes `pub fn checks() -> Vec<Box<dyn Check>>`.
//! The agent and CLI collect those, hand them to [`runner::run_checks`], and
//! turn the resulting [`Report`] into notifications.
//!
//! Conventions for check authors:
//! - Check ids are dotted, lowercase and stable: `<domain>.<area>.<name>`,
//!   e.g. `hw.tpm.present`, `os.defender.realtime`, `net.wifi.encryption`.
//!   Ids are persisted, so never rename one after it ships.
//! - Checks are read-only. They never change system state.
//! - A check returns one finding per thing it inspected (e.g. one per open
//!   port). Return a single `Pass` finding when nothing is wrong so the user
//!   can see the check actually ran.
//! - When data is unavailable (missing privileges, API absent), return a
//!   finding with [`Status::Error`] or [`Status::NotApplicable`] instead of
//!   guessing. Return `Err` only for unexpected failures.

pub mod action;
pub mod adaptive;
pub mod agent_link;
pub mod cache;
pub mod check;
pub mod controls;
pub mod document;
pub mod expert;
pub mod finding;
pub mod frameworks;
pub mod host_exec;
pub mod ipc;
pub mod lastgood;
pub mod managed;
pub mod monitor;
pub mod notify_prefs;
pub mod par;
pub mod platform;
pub mod privacy;
pub mod remedies;
pub mod resources;
pub mod runner;
pub mod safe;
pub mod score;
pub mod selfupdate;
pub mod sigcache;
pub mod updates;
pub mod winget;

pub use action::{Action, ActionMeta, ActionOutcome, ActionPlan, FixRef, ItemOutcome, OutcomeStatus, PlanItem, Progress};
pub use check::{Check, CheckContext, CheckError, CheckMeta};
pub use finding::{Domain, Finding, Message, Remediation, Severity, Status, Step, Tier, count, plural};
pub use monitor::{EventSink, Monitor, MonitorMeta, StopToken};
pub use platform::{Edition, OsFamily, PlatformInfo, Targets};
pub use runner::{CheckRun, Report, ScanProgress, run_checks, run_checks_reporting, run_checks_with};
pub use score::{Score, Verdict};
