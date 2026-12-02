//! Patching: installs OS updates and app upgrades as approved [`Action`]s.
//!
//! - `os.update.install`: Windows Update (WUA COM API), apt, or macOS
//!   `softwareupdate`.
//! - `sw.package.upgrade`: winget, snap and Flatpak, or Homebrew and the App Store (`mas`)
//!   as the person signed in at the Mac.
//! - `os.update.pending` (check): what is waiting, with fixes pointing at the above.
//!
//! Planning is read-only and quick (lists already on the machine). Applying
//! touches only the planned items, reports per-item progress, stops when
//! cancelled (between items, or by aborting a Windows Update batch), and never
//! restarts the machine. [`policy::due_automatic`] decides what the agent may
//! install unasked; [`state`] holds the settings and the pending lists the
//! agent serves to the Updates screen.

pub mod actions;
pub mod apt;
pub mod brew;
pub mod check;
pub mod cmd;
pub mod linux;
pub mod policy;
pub mod procs;
pub mod refresh;
pub mod snap;
pub mod softwareupdate;
pub mod state;
pub mod update;
pub mod winget;
pub mod wua;
#[cfg(windows)]
mod wua_com;

use khandaq_core::{Action, Check, Monitor};

pub use actions::{apply_reporting, handles};
pub use policy::{APPROVER, UpdatePolicy, due_automatic};

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![Box::new(check::PendingUpdates::new())]
}

pub fn actions() -> Vec<Box<dyn Action>> {
    vec![Box::new(actions::OsUpdateInstall::new()), Box::new(actions::PackageUpgrade::new())]
}

/// The agent filters these by platform: the refresh only runs on Windows.
pub fn monitors() -> Vec<Box<dyn Monitor>> {
    vec![Box::new(refresh::WuaRefresh::new())]
}

/// Windows waits for a restart before it installs more updates.
pub fn wua_reboot_pending() -> bool {
    cfg!(windows) && wua_agent().reboot_pending().unwrap_or(false)
}

/// The connection is metered (Windows' own view; false elsewhere or unknown).
pub fn wua_metered() -> bool {
    cfg!(windows) && wua_agent().metered().unwrap_or(false)
}

/// The Windows Update Agent, or one that reports it is missing elsewhere.
pub(crate) fn wua_agent() -> Box<dyn wua::UpdateAgent> {
    #[cfg(windows)]
    {
        Box::new(wua_com::ComAgent)
    }
    #[cfg(not(windows))]
    {
        struct Missing;
        impl wua::UpdateAgent for Missing {
            fn search(&self) -> Result<Vec<wua::WuUpdate>, String> {
                Err("Windows Update is only available on Windows".into())
            }
            fn install_batch(
                &self,
                _: &[String],
                _: &dyn Fn(wua::BatchEvent),
                _: &dyn Fn() -> bool,
            ) -> Result<Vec<wua::WuInstallResult>, String> {
                Err("Windows Update is only available on Windows".into())
            }
        }
        Box::new(Missing)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn exposes_one_check_and_two_actions() {
        assert_eq!(super::checks().len(), 1);
        let ids: Vec<&str> = super::actions().iter().map(|a| a.meta().id).collect();
        assert_eq!(ids, ["os.update.install", "sw.package.upgrade"]);
        let monitors: Vec<&str> = super::monitors().iter().map(|m| m.meta().id).collect();
        assert_eq!(monitors, ["os.update.refresh"]);
    }

    /// Live, on a real Windows machine: `cargo test -p khandaq-patch -- --ignored live_ --nocapture`.
    #[test]
    #[ignore]
    #[cfg(windows)]
    fn live_windows_update_and_winget() {
        let agent = super::wua_agent();
        let started = std::time::Instant::now();
        let pending = super::wua::pending(agent.as_ref());
        eprintln!(
            "WUA offline search ({:?}): {:?}",
            started.elapsed(),
            pending.as_ref().map(|p| p.iter().map(|u| u.name.clone()).collect::<Vec<_>>())
        );
        eprintln!("WUA history: {:?}", agent.history());
        eprintln!("restart pending: {:?}", agent.reboot_pending());
        eprintln!("metered: {:?}", agent.metered());
        eprintln!("managed by: {:?}", super::wua::managed_by(&super::wua::policy_values()));
        for scope in [Some(super::update::Scope::Machine), Some(super::update::Scope::User), None] {
            let started = std::time::Instant::now();
            let listed = super::winget::list(scope).map(|r| r.map(|raw| khandaq_core::winget::read(&raw)));
            match listed {
                Ok(Some(Ok(t))) => eprintln!(
                    "winget {scope:?} ({:?}): {} upgrades, truncated {:?}: {:?}",
                    started.elapsed(),
                    t.upgrades.len(),
                    t.truncated,
                    t.upgrades.iter().map(|u| format!("{} {} -> {}", u.id, u.installed, u.available)).collect::<Vec<_>>()
                ),
                other => eprintln!("winget {scope:?}: {other:?}"),
            }
        }
        assert!(pending.is_ok());
    }

    /// Live: upgrades one user-scope app the way the per-user helper does.
    /// `KQ_LIVE_UPGRADE=<winget id> cargo test -p khandaq-patch -- --ignored live_user_upgrade --nocapture`
    #[test]
    #[ignore]
    #[cfg(windows)]
    fn live_user_upgrade() {
        use super::update::{Scope, apply_each, make_plan};
        let Ok(id) = std::env::var("KQ_LIVE_UPGRADE") else { return };
        let table = super::winget::pending_for_user().unwrap().unwrap();
        let ups: Vec<_> = table.upgrades.iter().filter(|u| u.id == id).map(|u| super::winget::to_update(u, Scope::User)).collect();
        assert_eq!(ups.len(), 1, "{id} is not waiting in user scope");
        let plan = make_plan("sw.package.upgrade", Default::default(), &ups, "live".into(), vec![]);
        let started = std::time::Instant::now();
        let report = |p: khandaq_core::Progress, items: &[khandaq_core::updates::ItemProgress]| {
            eprintln!(
                "{:>6.1}s {} {}/{} {:?}",
                started.elapsed().as_secs_f32(),
                p.current,
                p.done,
                p.total,
                items.iter().map(|i| (i.state, i.percent)).collect::<Vec<_>>()
            )
        };
        let out = apply_each(&plan, "live-test", &report, &|| false, super::winget::upgrade).unwrap();
        eprintln!("outcome: {:?}", out);
        let after = super::winget::pending_for_user().unwrap().unwrap();
        eprintln!("still listed after: {}", after.upgrades.iter().any(|u| u.id == id));
    }
}
