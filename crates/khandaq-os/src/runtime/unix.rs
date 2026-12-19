//! Linux and macOS reads. Linux: `systemd-analyze time` and `blame`,
//! `/proc/meminfo`, `/proc/pressure/memory`, `/proc/swaps`, zswap's switch.
//! macOS: the launchd jobs' plists, `sysctl` and `vm_stat`.

use std::time::Duration;

use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

#[cfg(target_os = "linux")]
use crate::linux::sys;
#[cfg(target_os = "macos")]
use crate::macos::sys;

use super::memory::{self, State};
use super::rules;
use super::startup::{self, Boot, Item, Maker};
use crate::startup_items::{ItemRef, Kind, system_backend};

const TIMEOUT: Duration = Duration::from_secs(20);

fn run(name: &str, args: &[&str]) -> Option<String> {
    sys::run(name, args, TIMEOUT).ok().filter(|o| o.ok()).map(|o| o.stdout)
}

/// What the item backend says about one item, as a start-up [`Item`].
fn inspected(kind: Kind, id: &str, slow_ms: Option<u64>) -> Option<Item> {
    let r = ItemRef { kind, id: id.to_string() };
    let found = system_backend().inspect(&r).ok()??;
    // shortcut: the program is the command's first word, so a path with spaces is not checked; quote-aware parsing if that matters.
    let program = found.command.split_whitespace().next().unwrap_or_default();
    let missing = kind == Kind::LaunchAgent && program.starts_with('/') && !std::path::Path::new(program).exists();
    let maker = match (&found.vendor, found.os_owned) {
        _ if missing => Maker::Missing,
        (_, true) => Maker::Os,
        (Some(v), false) => Maker::Vendor(v.clone()),
        // A launchd job's program without a signature; a unit no package installed.
        (None, false) if kind == Kind::LaunchAgent => Maker::Unsigned,
        (None, false) => Maker::Unknown,
    };
    Some(Item {
        kind,
        id: id.to_string(),
        name: crate::startup_items::display_name(&r),
        command: found.command,
        maker,
        enabled: found.enabled,
        slow_ms,
    })
}

#[cfg(target_os = "linux")]
pub fn startup(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
    let r = rules();
    let boot = match run("systemd-analyze", &["time"]) {
        None => Boot::Unmeasured("systemd-analyze could not be run (no systemd, or a container)"),
        Some(text) => match startup::systemd_total(&text) {
            Some(ms) => Boot::Measured(vec![ms]),
            None => Boot::Unmeasured("systemd has not finished starting, so there is no total yet"),
        },
    };
    let units = run("systemd-analyze", &["blame", "--no-pager"]).map(|t| startup::systemd_blame(&t)).unwrap_or_default();
    // Only the slow ones are looked at closely (one systemctl call each).
    let items: Vec<Item> = units
        .iter()
        .filter(|(unit, ms)| *ms >= r.startup.unit_slow_ms && crate::startup_items::unit_name_ok(unit))
        .filter_map(|(unit, ms)| inspected(Kind::SystemdUnit, unit, Some(*ms)))
        .collect();
    // blame also lists mounts, devices and sockets; only services count as things that start.
    let services = units.iter().filter(|(u, _)| u.ends_with(".service")).count();
    Ok(startup::evaluate(meta, &items, services, &boot, &r.startup, &r.protected))
}

#[cfg(target_os = "macos")]
pub fn startup(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
    use crate::macos::persistence::{LAUNCH_DIRS, user_agent_dirs};
    let r = rules();
    let users = sys::list_dir("/Users");
    let home = std::env::var("HOME").ok();
    let mut dirs: Vec<String> = LAUNCH_DIRS.iter().map(|d| d.to_string()).collect();
    dirs.extend(user_agent_dirs(ctx.is_elevated, &users, home.as_deref()));
    let mut items = Vec::new();
    for dir in &dirs {
        for name in sys::list_dir(dir).into_iter().filter(|n| n.ends_with(".plist")) {
            items.extend(inspected(Kind::LaunchAgent, &format!("{dir}/{name}"), None));
        }
    }
    let boot = Boot::Unmeasured("macOS does not record how long each start-up took");
    Ok(startup::evaluate(meta, &items, items.len(), &boot, &r.startup, &r.protected))
}

#[cfg(target_os = "linux")]
pub fn memory(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
    let mi = sys::read("/proc/meminfo").ok_or_else(|| CheckError::Other("/proc/meminfo could not be read".into()))?;
    let v = |k| memory::meminfo(&mi, k);
    let swap = match (v("SwapTotal"), v("SwapFree")) {
        (Some(t), Some(f)) => Some((t.saturating_sub(f), t)),
        _ => None,
    };
    let state = State {
        total: v("MemTotal").unwrap_or(0),
        available: v("MemAvailable"),
        swap,
        // Kernels without PSI (or with it switched off) have no such file: no verdict from it.
        psi: sys::read("/proc/pressure/memory").and_then(|t| memory::parse_psi(&t)),
        zram: sys::read("/proc/swaps").map(|t| memory::has_zram(&t)),
        zswap: sys::read("/sys/module/zswap/parameters/enabled").map(|t| t.trim() == "Y"),
        ..State::default()
    };
    Ok(memory::evaluate(meta, &state, &rules().memory))
}

#[cfg(target_os = "macos")]
pub fn memory(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
    let num = |name: &str| run("sysctl", &["-n", name]).and_then(|t| t.trim().parse::<u64>().ok());
    let state = State {
        total: num("hw.memsize").unwrap_or(0),
        mac_level: num("kern.memorystatus_vm_pressure_level").map(|l| l as u32),
        swap: run("sysctl", &["vm.swapusage"]).and_then(|t| memory::parse_swapusage(&t)),
        compressed: run("vm_stat", &[]).and_then(|t| memory::parse_vm_stat_compressed(&t)),
        ..State::default()
    };
    Ok(memory::evaluate(meta, &state, &rules().memory))
}
