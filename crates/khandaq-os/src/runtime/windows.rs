//! Windows reads: boot performance events, start-up items with their
//! signers, automatic services, memory status, page files.

use std::path::Path;

use khandaq_core::safe::windows::{Signature, file_signature_cached};
use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
use serde::Deserialize;
use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

use super::memory::{self, State};
use super::startup::{self, Boot, Delay, Item, Maker, slow_for};
use super::{rules, size};
use crate::persistence::{entry_fix, live as persistence};
use crate::startup_items::{Kind, display_name};
use crate::util::win;

const PERF_LOG: &str = "Microsoft-Windows-Diagnostics-Performance/Operational";

fn system_root() -> String {
    std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())
}

/// `""C:\x.exe"" -arg` (seen in vendor tasks) read as `"C:\x.exe" -arg`.
fn unquote(command: &str) -> &str {
    let c = command.trim();
    if c.starts_with("\"\"") { &c[1..] } else { c }
}

fn maker(kind: Kind, command: &str) -> Maker {
    // A COM handler (no program to check) or a shortcut (its target is not read).
    if command.starts_with('(') || command.to_ascii_lowercase().ends_with(".lnk") {
        return Maker::Unknown;
    }
    // A Startup-folder item is the file itself, whatever its name holds.
    let file = if kind == Kind::StartupFile { command.to_string() } else { crate::autoruns::resolve(unquote(command), &system_root()) };
    match file_signature_cached(Path::new(&file)) {
        Signature::Signed { microsoft: true, .. } => Maker::Os,
        Signature::Signed { signer, .. } => Maker::Vendor(signer),
        // A batch file cannot carry a signature, so "not signed" would say nothing about it.
        Signature::Unsigned if startup::is_batch(&file) => Maker::Unknown,
        Signature::Unsigned | Signature::Invalid(_) => Maker::Unsigned,
        Signature::Missing => Maker::Missing,
    }
}

fn file_name(command: &str) -> String {
    let file = crate::autoruns::resolve(unquote(command), &system_root());
    file.rsplit(['\\', '/']).next().unwrap_or(&file).to_ascii_lowercase()
}

/// Boot durations (event 100) and what slowed boot (101 programs, 103 services) in the last `days`.
fn boot_events(days: u64, boots: usize) -> Result<(Vec<u64>, Vec<Delay>), CheckError> {
    let ms = days * 86_400_000;
    let xpath = format!("*[System[(EventID=100 or EventID=101 or EventID=103) and TimeCreated[timediff(@SystemTime) <= {ms}]]]");
    let mut totals = Vec::new();
    let mut slow = Vec::new();
    for xml in win::events(PERF_LOG, &xpath, 500)? {
        if xml.contains(">100</EventID>") {
            if totals.len() < boots
                && let Some(t) = startup::event_data(&xml, "BootTime").and_then(|v| v.parse().ok())
            {
                totals.push(t);
            }
        } else if let Some(d) = startup::event_data(&xml, "DegradationTime").and_then(|v| v.parse().ok()) {
            let name = startup::event_data(&xml, "Name").unwrap_or_default().to_lowercase();
            let friendly = startup::event_data(&xml, "FriendlyName").unwrap_or_default().to_lowercase();
            slow.push((name, friendly, d));
        }
    }
    Ok((totals, slow))
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ServiceRow {
    name: String,
    display_name: Option<String>,
    path_name: Option<String>,
}

pub fn startup(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
    let r = rules();
    let (boot, slow) = match boot_events(r.startup.event_days, r.startup.boots_considered) {
        Ok((totals, slow)) if !totals.is_empty() => (Boot::Measured(totals), slow),
        Ok((_, slow)) => {
            (Boot::Unmeasured("Windows has recorded no boot performance events lately (the Diagnostics-Performance log may be off)"), slow)
        }
        Err(_) => (Boot::Unmeasured("the boot performance log could not be read (it needs administrator rights)"), Vec::new()),
    };

    let mut items = Vec::new();
    let (runs, _) = persistence::run_key_entries(ctx);
    let (files, _) = persistence::startup_folder_entries(ctx);
    // shortcut: every enabled non-Microsoft task counts, whatever its trigger; read the triggers if logon/boot-only matters.
    let tasks = persistence::tasks::non_microsoft().unwrap_or_default();
    let sources = [("os.persistence.run_keys", runs), ("os.persistence.startup_folders", files), ("os.persistence.scheduled_tasks", tasks)];
    for (check, entries) in sources {
        for e in entries {
            let Some(fix) = entry_fix(check, &e) else { continue };
            let (Some(kind), Some(id)) = (fix.args.get("kind").and_then(|k| Kind::parse(k)), fix.args.get("id")) else { continue };
            let item_ref = crate::startup_items::ItemRef { kind, id: id.clone() };
            let file = file_name(&e.command);
            let slow_ms = slow_for(&slow, &[&file, &e.name.to_lowercase()]);
            items.push(Item {
                kind,
                id: id.clone(),
                name: display_name(&item_ref),
                maker: maker(kind, &e.command),
                command: e.command,
                enabled: true,
                slow_ms,
            });
        }
    }
    let services: Vec<ServiceRow> =
        win::query(win::CIMV2, "SELECT Name, DisplayName, PathName FROM Win32_Service WHERE StartMode = 'Auto'")?;
    for s in services {
        let command = s.path_name.unwrap_or_default();
        let display = s.display_name.unwrap_or_else(|| s.name.clone());
        // Services that share svchost.exe are matched by name only, never by the host's file name.
        let file = file_name(&command);
        let mut keys = vec![s.name.to_lowercase(), display.to_lowercase()];
        if file != "svchost.exe" {
            keys.push(file);
        }
        let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
        items.push(Item {
            kind: Kind::Service,
            maker: maker(Kind::Service, &command),
            slow_ms: slow_for(&slow, &keys),
            id: s.name,
            name: display,
            command,
            enabled: true,
        });
    }
    khandaq_core::sigcache::flush();
    Ok(startup::evaluate(meta, &items, items.len(), &boot, &r.startup, &r.protected))
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct PageFile {
    name: String,
    allocated_base_size: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct PerfMemory {
    pages_input_persec: Option<u32>,
}

pub fn memory(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
    let mut status = MEMORYSTATUSEX { dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32, ..Default::default() };
    // SAFETY: `status` is a valid MEMORYSTATUSEX with dwLength set, as the API requires.
    unsafe { GlobalMemoryStatusEx(&mut status) }.map_err(|e| CheckError::Win32(format!("GlobalMemoryStatusEx: {e}")))?;
    // ullTotalPageFile is the commit limit; what is left of it is ullAvailPageFile.
    let commit = (status.ullTotalPageFile.saturating_sub(status.ullAvailPageFile), status.ullTotalPageFile);
    let pagefiles = win::query::<PageFile>(win::CIMV2, "SELECT Name, AllocatedBaseSize FROM Win32_PageFileUsage").ok().map(|rows| {
        rows.into_iter().map(|p| format!("{} ({})", p.name, size(u64::from(p.allocated_base_size.unwrap_or(0)) << 20))).collect()
    });
    let hard_faults = win::query::<PerfMemory>(win::CIMV2, "SELECT PagesInputPersec FROM Win32_PerfFormattedData_PerfOS_Memory")
        .ok()
        .and_then(|rows| rows.into_iter().next())
        .and_then(|m| m.pages_input_persec)
        .map(u64::from);
    let state = State {
        total: status.ullTotalPhys,
        available: Some(status.ullAvailPhys),
        commit: Some(commit),
        pagefiles,
        hard_faults,
        ..State::default()
    };
    Ok(memory::evaluate(meta, &state, &rules().memory))
}
