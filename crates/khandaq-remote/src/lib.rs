//! Remote-access, RMM, employee-monitoring and stalkerware detection.
//!
//! Catalogue: LOLRMM (Apache-2.0), Echap stalkerware indicators (CC BY 4.0)
//! and our own curated rules; see `data/NOTICE.md`.

use khandaq_core::{Action, Check, Monitor};

pub mod actions;
pub mod catalogue;
pub mod checks;
mod collect;
pub mod detect;
#[cfg(target_os = "linux")]
mod linux;
pub mod monitor;
mod procs;
pub mod sessions;
pub mod snapshot;
mod state;
#[cfg(windows)]
mod win;

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![Box::new(checks::Installed::new()), Box::new(checks::Sessions::new())]
}

pub fn actions() -> Vec<Box<dyn Action>> {
    vec![Box::new(actions::Disable::new()), Box::new(actions::Enable::new()), Box::new(actions::Uninstall::new())]
}

pub fn monitors() -> Vec<Box<dyn Monitor>> {
    vec![Box::new(monitor::Started::new())]
}
