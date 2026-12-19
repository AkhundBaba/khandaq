//! Windows: scheduled tasks (Task Scheduler), Run-key values, Startup-folder files,
//! automatic services (`sc.exe config start=`).

use std::path::{Path, PathBuf};

use khandaq_core::safe::userfile;
use khandaq_core::safe::windows::{Signature, file_signature_cached};
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, RegType};
use winreg::{RegKey, RegValue};

use super::{Backend, Inspected, ItemRef, Kind, OFF_SUFFIX, Undo, run_key_allowed, service_name_ok, startup_file_allowed, task_path_ok};
use crate::persistence::live::tasks;

pub struct System;

fn system_root() -> String {
    std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())
}

/// (vendor, operating-system-owned, note) for what `command` runs.
fn who_made(command: &str) -> (Option<String>, bool, Option<String>) {
    let file = crate::autoruns::resolve(command, &system_root());
    match file_signature_cached(Path::new(&file)) {
        Signature::Signed { signer, microsoft, .. } => (Some(signer), microsoft, None),
        Signature::Unsigned => (None, false, None),
        Signature::Invalid(_) => (None, false, Some("its signature does not verify".into())),
        Signature::Missing => (None, false, Some("the program it runs is missing".into())),
    }
}

fn reg_type_number(t: &RegType) -> u32 {
    match t {
        RegType::REG_NONE => 0,
        RegType::REG_SZ => 1,
        RegType::REG_EXPAND_SZ => 2,
        RegType::REG_BINARY => 3,
        RegType::REG_DWORD => 4,
        RegType::REG_DWORD_BIG_ENDIAN => 5,
        RegType::REG_LINK => 6,
        RegType::REG_MULTI_SZ => 7,
        RegType::REG_RESOURCE_LIST => 8,
        RegType::REG_FULL_RESOURCE_DESCRIPTOR => 9,
        RegType::REG_RESOURCE_REQUIREMENTS_LIST => 10,
        RegType::REG_QWORD => 11,
    }
}

fn reg_type(n: u32) -> RegType {
    match n {
        1 => RegType::REG_SZ,
        2 => RegType::REG_EXPAND_SZ,
        3 => RegType::REG_BINARY,
        4 => RegType::REG_DWORD,
        5 => RegType::REG_DWORD_BIG_ENDIAN,
        6 => RegType::REG_LINK,
        7 => RegType::REG_MULTI_SZ,
        11 => RegType::REG_QWORD,
        _ => RegType::REG_NONE,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// Run-key text of a value.
fn value_text(v: &RegValue) -> String {
    match v.vtype {
        RegType::REG_SZ | RegType::REG_EXPAND_SZ => {
            let u: Vec<u16> = v.bytes.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
            String::from_utf16_lossy(&u).trim_end_matches('\0').to_string()
        }
        _ => "(not a command)".to_string(),
    }
}

/// `scope|subkey|value` of a Run-key id, the hive to use, and the pieces.
struct RunId<'a> {
    scope: &'a str,
    subkey: &'a str,
    value: &'a str,
}

fn run_id(id: &str) -> Result<RunId<'_>, String> {
    let mut p = id.splitn(3, '|');
    match (p.next(), p.next(), p.next()) {
        (Some(scope), Some(subkey), Some(value)) if !value.is_empty() && run_key_allowed(subkey) => Ok(RunId { scope, subkey, value }),
        _ => Err("not a start-up entry in a Run key".into()),
    }
}

fn hive(scope: &str) -> Result<RegKey, String> {
    if scope == "HKLM" {
        return Ok(RegKey::predef(HKEY_LOCAL_MACHINE));
    }
    let user = scope.strip_prefix("HKCU:").ok_or("unknown registry scope")?;
    let (people, _) = crate::users::users(true);
    people
        .into_iter()
        .find(|u| u.name.eq_ignore_ascii_case(user))
        .and_then(|u| u.hive)
        .ok_or_else(|| format!("the registry of {user} is not loaded (they are not signed in)"))
}

/// A service's start settings from `Win32_Service`.
#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ServiceRow {
    path_name: Option<String>,
    start_mode: Option<String>,
    delayed_auto_start: Option<bool>,
}

fn service(name: &str) -> Result<Option<ServiceRow>, String> {
    if !service_name_ok(name) {
        return Err("not a service name".into());
    }
    // The name is checked above: letters, digits and - _ . $ @ only, so it cannot break the query.
    let rows: Vec<ServiceRow> = crate::util::win::query(
        crate::util::win::CIMV2,
        &format!("SELECT PathName, StartMode, DelayedAutoStart FROM Win32_Service WHERE Name='{name}'"),
    )
    .map_err(|e| e.to_string())?;
    Ok(rows.into_iter().next())
}

/// The `sc.exe config <name> start= <start>` arguments; only the three start types this feature uses.
pub(crate) fn sc_start_args<'a>(name: &'a str, start: &'a str) -> Result<[&'a str; 4], String> {
    if !service_name_ok(name) || !matches!(start, "auto" | "delayed-auto" | "demand") {
        return Err("not a service start change this feature makes".into());
    }
    Ok(["config", name, "start=", start])
}

fn sc(name: &str, start: &str) -> Result<(), String> {
    let args = sc_start_args(name, start)?;
    let exe = PathBuf::from(system_root()).join(r"System32\sc.exe");
    let out = std::process::Command::new(exe).args(args).output().map_err(|e| format!("sc.exe: {e}"))?;
    if out.status.success() { Ok(()) } else { Err(format!("sc.exe: {}", String::from_utf8_lossy(&out.stdout).trim())) }
}

impl Backend for System {
    fn inspect(&self, item: &ItemRef) -> Result<Option<Inspected>, String> {
        match item.kind {
            Kind::ScheduledTask => {
                if !task_path_ok(&item.id) {
                    return Err("not a scheduled task path".into());
                }
                let Some((command, enabled)) = tasks::get(&item.id).map_err(|e| format!("Task Scheduler: {e}"))? else { return Ok(None) };
                let (vendor, mut os_owned, note) = who_made(&command);
                // Tasks Windows itself registers live in \Microsoft\.
                os_owned |= item.id.to_ascii_lowercase().starts_with(r"\microsoft\");
                Ok(Some(Inspected { command, enabled, vendor, os_owned, note }))
            }
            Kind::RunKey => {
                let id = run_id(&item.id)?;
                let key = hive(id.scope)?.open_subkey_with_flags(id.subkey, KEY_READ).map_err(|e| format!("{}: {e}", id.subkey));
                let Ok(key) = key else { return Ok(None) };
                let Ok(value) = key.get_raw_value(id.value) else { return Ok(None) };
                let command = value_text(&value);
                let (vendor, os_owned, note) = who_made(&command);
                Ok(Some(Inspected { command, enabled: true, vendor, os_owned, note }))
            }
            Kind::StartupFile => {
                if !startup_file_allowed(&item.id) {
                    return Err("not a file in a Startup folder".into());
                }
                let path = PathBuf::from(&item.id);
                // Probed without following a link, even one partway along the user's profile.
                if userfile::kind(&path) != Some(userfile::Kind::File) {
                    return Ok(None);
                }
                let (vendor, os_owned, note) = if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("lnk")) {
                    (None, false, Some("it is a shortcut; what it starts is not checked".to_string()))
                } else {
                    who_made(&item.id)
                };
                Ok(Some(Inspected { command: item.id.clone(), enabled: true, vendor, os_owned, note }))
            }
            Kind::Service => {
                let Some(row) = service(&item.id)? else { return Ok(None) };
                let command = row.path_name.unwrap_or_default();
                let (vendor, os_owned, note) = who_made(&command);
                let enabled = row.start_mode.as_deref().is_some_and(|m| m.eq_ignore_ascii_case("Auto"));
                Ok(Some(Inspected { command, enabled, vendor, os_owned, note }))
            }
            _ => Err("this kind of item does not exist on Windows".into()),
        }
    }

    fn disable(&self, item: &ItemRef) -> Result<Undo, String> {
        match item.kind {
            Kind::ScheduledTask => {
                tasks::set_enabled(&item.id, false).map_err(|e| format!("Task Scheduler: {e}"))?;
                Ok(Undo::TaskWasEnabled)
            }
            Kind::RunKey => {
                let id = run_id(&item.id)?;
                let key =
                    hive(id.scope)?.open_subkey_with_flags(id.subkey, KEY_READ | KEY_WRITE).map_err(|e| format!("{}: {e}", id.subkey))?;
                let value = key.get_raw_value(id.value).map_err(|e| format!("{}: {e}", id.value))?;
                let undo = Undo::RunValue { vtype: reg_type_number(&value.vtype), data_hex: hex(&value.bytes) };
                key.delete_value(id.value).map_err(|e| format!("could not remove {}: {e}", id.value))?;
                Ok(undo)
            }
            Kind::StartupFile => {
                if !startup_file_allowed(&item.id) {
                    return Err("not a file in a Startup folder".into());
                }
                let from = PathBuf::from(&item.id);
                let mut to = from.clone().into_os_string();
                to.push(OFF_SUFFIX);
                let to = PathBuf::from(to);
                if userfile::kind(&from) != Some(userfile::Kind::File) {
                    return Err(format!("{} is not a plain file, or has a link partway along its path", from.display()));
                }
                if userfile::kind(&to).is_some() {
                    return Err(format!("{} already exists", to.display()));
                }
                rename_beneath(&from, &to)?;
                Ok(Undo::Renamed { from, to })
            }
            Kind::Service => {
                let row = service(&item.id)?.ok_or("the service no longer exists")?;
                if !row.start_mode.as_deref().is_some_and(|m| m.eq_ignore_ascii_case("Auto")) {
                    return Err("the service does not start automatically".into());
                }
                let start = if row.delayed_auto_start == Some(true) { "delayed-auto" } else { "auto" };
                sc(&item.id, "demand")?;
                Ok(Undo::ServiceStart { start: start.into() })
            }
            _ => Err("this kind of item does not exist on Windows".into()),
        }
    }

    fn restore(&self, item: &ItemRef, undo: &Undo) -> Result<(), String> {
        match (item.kind, undo) {
            (Kind::ScheduledTask, Undo::TaskWasEnabled) => tasks::set_enabled(&item.id, true).map_err(|e| format!("Task Scheduler: {e}")),
            (Kind::RunKey, Undo::RunValue { vtype, data_hex }) => {
                let id = run_id(&item.id)?;
                let bytes = unhex(data_hex).ok_or("the recorded value is damaged")?;
                let key =
                    hive(id.scope)?.open_subkey_with_flags(id.subkey, KEY_READ | KEY_WRITE).map_err(|e| format!("{}: {e}", id.subkey))?;
                key.set_raw_value(id.value, &RegValue { bytes: bytes.into(), vtype: reg_type(*vtype) })
                    .map_err(|e| format!("could not restore {}: {e}", id.value))
            }
            (Kind::StartupFile, Undo::Renamed { from, to }) => {
                // Only a rename this feature made, inside a Startup folder.
                if !startup_file_allowed(&from.to_string_lossy()) || to.as_os_str() != format!("{}{OFF_SUFFIX}", from.display()).as_str() {
                    return Err("the recorded file does not look like one this feature renamed".into());
                }
                if userfile::kind(to) != Some(userfile::Kind::File) {
                    return Err(format!("{} is not a plain file, or has a link partway along its path", to.display()));
                }
                if userfile::kind(from).is_some() {
                    return Err(format!("{} exists again; not overwriting it", from.display()));
                }
                rename_beneath(to, from)
            }
            (Kind::Service, Undo::ServiceStart { start }) if start == "auto" || start == "delayed-auto" => {
                // Only over what this feature set: a start type someone chose since is theirs.
                let row = service(&item.id)?.ok_or("the service no longer exists")?;
                let now = row.start_mode.unwrap_or_default();
                if !now.eq_ignore_ascii_case("Manual") {
                    return Err(format!("the service now starts as \"{now}\", not as Al-Khandaq left it; not changing it"));
                }
                sc(&item.id, start)
            }
            _ => Err("the recorded undo does not match this item".into()),
        }
    }
}

/// Renames the plain file `from` to `to` in the same folder through handles:
/// the folder is opened from the drive root down and the file relative to
/// it, so a junction swapped in after the checks above is never followed,
/// and an existing `to` is never replaced.
fn rename_beneath(from: &Path, to: &Path) -> Result<(), String> {
    use khandaq_core::safe::windows as w;
    // DELETE | FILE_READ_ATTRIBUTES: enough to rename and to check what it is.
    const ACCESS: u32 = 0x0001_0000 | 0x0080;
    let fail = |e: std::io::Error| format!("could not rename {}: {e}", from.display());
    let (Some(dir), Some(name), Some(new)) = (from.parent(), from.file_name(), to.file_name()) else {
        return Err(format!("{} has no folder", from.display()));
    };
    if to.parent() != Some(dir) {
        return Err(format!("{} is not in the same folder", to.display()));
    }
    let d = w::open_dir_beneath(dir).map_err(fail)?;
    let f = w::open_in(&d, name, ACCESS).map_err(fail)?;
    if !matches!(w::kind(&f).map_err(fail)?, (w::Reparse::None | w::Reparse::Data, false)) {
        return Err(format!("{} is not a plain file", from.display()));
    }
    w::rename_in(&f, &d, new).map_err(fail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_data_round_trips_through_hex() {
        let bytes = [0x41u8, 0, 0x42, 0, 0, 0];
        assert_eq!(unhex(&hex(&bytes)).unwrap(), bytes);
        assert!(unhex("abc").is_none() && unhex("zz").is_none());
        for n in [1u32, 2, 3, 4, 7, 11] {
            assert_eq!(reg_type_number(&reg_type(n)), n);
        }
    }

    #[test]
    fn service_changes_are_only_the_three_start_types() {
        assert_eq!(sc_start_args("VendorUpdater", "demand").unwrap(), ["config", "VendorUpdater", "start=", "demand"]);
        assert!(sc_start_args("VendorUpdater", "delayed-auto").is_ok());
        assert!(sc_start_args("VendorUpdater", "disabled").is_err(), "never disabled: something may need it");
        assert!(sc_start_args("a b", "auto").is_err() && sc_start_args("x' OR 1=1", "auto").is_err());
        let item = ItemRef { kind: Kind::Service, id: "VendorUpdater".into() };
        assert!(System.restore(&item, &Undo::ServiceStart { start: "disabled".into() }).is_err());
    }

    #[test]
    fn run_ids_are_checked() {
        let ok = run_id(r"HKLM|SOFTWARE\Microsoft\Windows\CurrentVersion\Run|SecurityHealth").unwrap();
        assert_eq!((ok.scope, ok.value), ("HKLM", "SecurityHealth"));
        assert!(run_id(r"HKLM|SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon|Shell").is_err(), "only Run keys");
        assert!(run_id(r"HKLM|SOFTWARE\Microsoft\Windows\CurrentVersion\Run|").is_err());
        assert!(run_id("nonsense").is_err());
    }

    /// A Startup file is renamed, recorded and put back; nothing outside a Startup folder is touched.
    #[test]
    fn startup_files_are_renamed_and_restored() {
        let dir = std::env::temp_dir().join(format!("kq-su-{}", std::process::id())).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("helper.lnk");
        std::fs::write(&file, b"x").unwrap();
        let item = ItemRef { kind: Kind::StartupFile, id: file.display().to_string() };
        let undo = System.disable(&item).unwrap();
        assert!(!file.exists() && dir.join("helper.lnk.khandaq-off").exists());
        System.restore(&item, &undo).unwrap();
        assert!(file.exists());
        std::fs::write(dir.join("helper.lnk.khandaq-off"), b"y").unwrap();
        let outside = ItemRef { kind: Kind::StartupFile, id: r"C:\Windows\System32\drivers\etc\hosts".into() };
        assert!(System.disable(&outside).is_err());
        std::fs::remove_dir_all(dir.ancestors().nth(5).unwrap()).unwrap();
    }

    /// The rename goes through handles: never through a junction partway, never over an existing file.
    #[test]
    fn renames_never_pass_a_junction_or_replace() {
        let base = std::env::temp_dir().join(format!("kq-su-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::fs::write(base.join("real").join("a.lnk"), b"x").unwrap();
        std::fs::write(base.join("real").join("taken"), b"keep").unwrap();
        std::fs::create_dir(base.join("link")).unwrap();
        khandaq_core::safe::windows::set_mount_point(&base.join("link"), &base.join("real")).unwrap();
        let via = base.join("link");
        assert!(via.join("a.lnk").exists(), "the junction works");
        assert!(rename_beneath(&via.join("a.lnk"), &via.join("a.off")).is_err());
        assert!(rename_beneath(&base.join("real").join("a.lnk"), &base.join("real").join("taken")).is_err());
        assert_eq!(std::fs::read(base.join("real").join("taken")).unwrap(), b"keep");
        rename_beneath(&base.join("real").join("a.lnk"), &base.join("real").join("a.off")).unwrap();
        assert!(base.join("real").join("a.off").exists() && !base.join("real").join("a.lnk").exists());
        let _ = std::fs::remove_dir(&via);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Needs a real task: `cargo test -p khandaq-os live_task -- --ignored` as administrator.
    #[test]
    #[ignore = "reads the live Task Scheduler"]
    fn live_task_inspect() {
        let found =
            System.inspect(&ItemRef { kind: Kind::ScheduledTask, id: r"\Microsoft\Windows\Defrag\ScheduledDefrag".into() }).unwrap();
        assert!(found.is_some_and(|f| f.os_owned));
    }
}
