//! Programs that start on their own, resolved to the files they run, so
//! the quick scan and the `av.persistence.targets` check scan them and
//! record who signed them.
//!
//! Windows: Run and RunOnce keys (machine, 32-bit view, and every loaded
//! user hive), services (image and `ServiceDll`), scheduled tasks (the XML
//! under `System32\Tasks`), WMI command-line and script consumers.
//! Linux: systemd units (`ExecStart` and friends), cron tables, XDG
//! autostart entries, `/etc/rc.local`.
//!
//! This is separate from the posture checks in `khandaq-os/src/persistence.rs`
//! (which list autostart entries for review): here only the files matter.
//! [`binaries_of`] turns a command line into the files worth scanning: the
//! program, plus the DLL a `rundll32`/`regsvr32` loads and the script a
//! script host runs.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Status, Targets};
use serde::Serialize;

use crate::config::AvConfig;
use crate::engine::{self, FileOutcome, ScanOptions};
use crate::scan::DetectionRecord;

/// One thing that starts automatically, and a file it runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Entry {
    /// "run key", "service", "scheduled task", "WMI consumer", "systemd unit", "cron", "autostart".
    pub kind: &'static str,
    /// Value, service, task or unit name.
    pub name: String,
    pub command: String,
    pub binary: PathBuf,
}

/// `%VAR%` from the agent's environment; `\SystemRoot\` and `\??\` prefixes.
pub fn expand(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s.trim();
    if let Some(r) = rest.strip_prefix(r"\??\") {
        rest = r;
    }
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let lower = rest.to_ascii_lowercase();
    if lower.starts_with(r"\systemroot\") {
        out.push_str(&root);
        rest = &rest[r"\SystemRoot".len()..];
    } else if lower.starts_with(r"system32\") {
        out.push_str(&root);
        out.push('\\');
    }
    let mut chars = rest.split('%');
    if let Some(first) = chars.next() {
        out.push_str(first);
    }
    let parts: Vec<&str> = chars.collect();
    let mut i = 0;
    while i < parts.len() {
        if i + 1 < parts.len() || rest.ends_with('%') {
            match std::env::var(parts[i]) {
                Ok(v) if !parts[i].is_empty() => out.push_str(&v),
                _ => {
                    out.push('%');
                    out.push_str(parts[i]);
                    out.push('%');
                }
            }
            if let Some(next) = parts.get(i + 1) {
                out.push_str(next);
            }
            i += 2;
        } else {
            out.push('%');
            out.push_str(parts[i]);
            i += 1;
        }
    }
    out
}

/// Splits a command line into words, honouring double quotes.
pub fn words(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for c in cmd.chars() {
        match c {
            '"' => quoted = !quoted,
            c if c.is_whitespace() && !quoted => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

const SCRIPT_HOSTS: &[&str] = &["wscript", "cscript", "powershell", "pwsh", "mshta", "cmd", "sh", "bash", "python3", "python", "perl"];
const DLL_LOADERS: &[&str] = &["rundll32", "regsvr32"];
const SCRIPT_EXTS: &[&str] = &["ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "hta", "bat", "cmd", "sh", "py", "pl"];

/// The files a command line runs, as given (not checked for existence).
/// `exists` decides how far an unquoted path with spaces reaches.
pub fn binaries_of(command: &str, exists: &dyn Fn(&Path) -> bool) -> Vec<PathBuf> {
    let expanded = expand(command);
    let w = words(&expanded);
    let Some(first) = w.first() else { return Vec::new() };
    // Unquoted "C:\Program Files\App\app.exe -x": grow the program word until it exists.
    let mut program = PathBuf::from(first);
    let mut used = 1;
    if !command.trim_start().starts_with('"') && !exists(&program) {
        for n in 2..=w.len().min(8) {
            let candidate = PathBuf::from(w[..n].join(" "));
            if exists(&candidate) {
                program = candidate;
                used = n;
                break;
            }
        }
    }
    let mut out = vec![program.clone()];
    let name = program.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    let name = name.strip_suffix(".exe").unwrap_or(&name).to_string();
    let args = &w[used.min(w.len())..];
    if DLL_LOADERS.contains(&name.as_str()) {
        // rundll32 "C:\x\a.dll",Entry  /  regsvr32 /s C:\x\a.dll
        if let Some(a) = args.iter().find(|a| !a.starts_with('/') && !a.starts_with('-')) {
            out.push(PathBuf::from(a.split(',').next().unwrap_or(a)));
        }
    } else if SCRIPT_HOSTS.contains(&name.as_str()) || name.starts_with("python") {
        for a in args {
            let a = a.trim_matches(['\'', '"']);
            let ext = Path::new(a).extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
            if SCRIPT_EXTS.contains(&ext.as_str()) {
                out.push(PathBuf::from(a));
            }
        }
    }
    out
}

/// Every automatic-start entry with an existing file, one per (kind, name, file).
pub fn targets() -> Vec<Entry> {
    let mut seen = BTreeSet::new();
    let exists = |p: &Path| p.is_file();
    let mut out = Vec::new();
    for (kind, name, command) in os::raw_entries() {
        for b in binaries_of(&command, &exists) {
            let b = if b.is_relative() && cfg!(windows) { resolve_relative(&b) } else { b };
            if b.is_file() && seen.insert((kind, name.clone(), b.clone())) {
                out.push(Entry { kind, name: name.clone(), command: command.clone(), binary: b });
            }
        }
    }
    out
}

/// `foo.exe` without a folder: System32 is where Windows looks first.
fn resolve_relative(p: &Path) -> PathBuf {
    let root = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()));
    for dir in [root.join("System32"), root.clone()] {
        let c = dir.join(p);
        if c.is_file() {
            return c;
        }
        if p.extension().is_none() {
            let c = dir.join(format!("{}.exe", p.display()));
            if c.is_file() {
                return c;
            }
        }
    }
    p.to_path_buf()
}

#[cfg(windows)]
mod os {
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_32KEY};

    const RUN: &[&str] = &[r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"];

    fn values(key: &RegKey) -> Vec<(String, String)> {
        key.enum_values().flatten().map(|(n, v)| (n, v.to_string())).collect()
    }

    pub fn raw_entries() -> Vec<(&'static str, String, String)> {
        let mut out = Vec::new();
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        for path in RUN {
            for flags in [KEY_READ, KEY_READ | KEY_WOW64_32KEY] {
                if let Ok(k) = hklm.open_subkey_with_flags(path, flags) {
                    out.extend(values(&k).into_iter().map(|(n, v)| ("run key", format!(r"HKLM\{path}\{n}"), v)));
                }
            }
        }
        let hku = RegKey::predef(HKEY_USERS);
        for sid in hku.enum_keys().flatten().filter(|s| s.starts_with("S-1-5-21-") && !s.ends_with("_Classes")) {
            for path in RUN {
                if let Ok(k) = hku.open_subkey(format!(r"{sid}\{path}")) {
                    out.extend(values(&k).into_iter().map(|(n, v)| ("run key", format!(r"HKU\{sid}\{path}\{n}"), v)));
                }
            }
        }
        if let Ok(services) = hklm.open_subkey(r"SYSTEM\CurrentControlSet\Services") {
            for name in services.enum_keys().flatten() {
                let Ok(svc) = services.open_subkey(&name) else { continue };
                if let Ok(image) = svc.get_value::<String, _>("ImagePath") {
                    out.push(("service", name.clone(), image));
                }
                if let Ok(dll) = svc.open_subkey("Parameters").and_then(|p| p.get_value::<String, _>("ServiceDll")) {
                    out.push(("service", name.clone(), format!("\"{dll}\"")));
                }
            }
        }
        out.extend(tasks());
        out.extend(wmi_consumers());
        out
    }

    /// `<Exec><Command>` and `<Arguments>` of every task file.
    fn tasks() -> Vec<(&'static str, String, String)> {
        let root = std::path::PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join(r"System32\Tasks");
        let mut out = Vec::new();
        for e in walkdir::WalkDir::new(&root).max_depth(6).into_iter().flatten().filter(|e| e.file_type().is_file()).take(5_000) {
            let Ok(bytes) = std::fs::read(e.path()) else { continue };
            let text = super::task_xml_text(&bytes);
            for (cmd, args) in super::task_commands(&text) {
                let name = e.path().strip_prefix(&root).map(|p| p.display().to_string()).unwrap_or_default();
                out.push(("scheduled task", name, if args.is_empty() { format!("\"{cmd}\"") } else { format!("\"{cmd}\" {args}") }));
            }
        }
        out
    }

    fn wmi_consumers() -> Vec<(&'static str, String, String)> {
        use std::collections::HashMap;
        let Ok(con) = wmi::WMIConnection::with_namespace_path(r"root\subscription") else { return Vec::new() };
        let mut out = Vec::new();
        let rows: Vec<HashMap<String, wmi::Variant>> =
            con.raw_query("SELECT Name, CommandLineTemplate, ExecutablePath FROM CommandLineEventConsumer").unwrap_or_default();
        let s = |r: &HashMap<String, wmi::Variant>, k: &str| match r.get(k) {
            Some(wmi::Variant::String(v)) => v.clone(),
            _ => String::new(),
        };
        for r in &rows {
            let cmd = if s(r, "ExecutablePath").is_empty() {
                s(r, "CommandLineTemplate")
            } else {
                format!("\"{}\" {}", s(r, "ExecutablePath"), s(r, "CommandLineTemplate"))
            };
            out.push(("WMI consumer", s(r, "Name"), cmd));
        }
        let rows: Vec<HashMap<String, wmi::Variant>> =
            con.raw_query("SELECT Name, ScriptFileName FROM ActiveScriptEventConsumer").unwrap_or_default();
        for r in &rows {
            if !s(r, "ScriptFileName").is_empty() {
                out.push(("WMI consumer", s(r, "Name"), format!("\"{}\"", s(r, "ScriptFileName"))));
            }
        }
        out
    }
}

#[cfg(not(windows))]
mod os {
    use std::path::{Path, PathBuf};

    pub fn raw_entries() -> Vec<(&'static str, String, String)> {
        let mut out = Vec::new();
        let mut unit_dirs: Vec<PathBuf> =
            ["/etc/systemd/system", "/run/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"].map(PathBuf::from).into();
        let mut autostart: Vec<PathBuf> = vec![PathBuf::from("/etc/xdg/autostart")];
        if let Ok(rd) = std::fs::read_dir("/home") {
            for h in rd.flatten() {
                unit_dirs.push(h.path().join(".config/systemd/user"));
                autostart.push(h.path().join(".config/autostart"));
            }
        }
        for dir in unit_dirs {
            for e in walkdir::WalkDir::new(&dir)
                .max_depth(2)
                .into_iter()
                .flatten()
                .filter(|e| e.path().extension().is_some_and(|x| x == "service"))
            {
                let Ok(text) = std::fs::read_to_string(e.path()) else { continue };
                for cmd in super::unit_commands(&text) {
                    out.push(("systemd unit", e.path().display().to_string(), cmd));
                }
            }
        }
        for dir in autostart {
            for e in walkdir::WalkDir::new(&dir)
                .max_depth(1)
                .into_iter()
                .flatten()
                .filter(|e| e.path().extension().is_some_and(|x| x == "desktop"))
            {
                let Ok(text) = std::fs::read_to_string(e.path()) else { continue };
                if let Some(cmd) = text.lines().find_map(|l| l.strip_prefix("Exec=")) {
                    out.push(("autostart", e.path().display().to_string(), cmd.to_string()));
                }
            }
        }
        let mut crons: Vec<PathBuf> = vec![PathBuf::from("/etc/crontab")];
        for d in ["/etc/cron.d", "/var/spool/cron/crontabs", "/var/spool/cron"] {
            if let Ok(rd) = std::fs::read_dir(d) {
                crons.extend(rd.flatten().map(|e| e.path()).filter(|p| p.is_file()));
            }
        }
        for c in crons {
            let Ok(text) = std::fs::read_to_string(&c) else { continue };
            let system = c.starts_with("/etc");
            for cmd in super::cron_commands(&text, system) {
                out.push(("cron", c.display().to_string(), cmd));
            }
        }
        if Path::new("/etc/rc.local").is_file() {
            out.push(("autostart", "/etc/rc.local".into(), "/etc/rc.local".into()));
        }
        #[cfg(target_os = "macos")]
        out.extend(launchd_entries());
        out
    }

    /// macOS: launchd agents and daemons (system and per user) and the
    /// crontabs in /usr/lib/cron/tabs. Plists are XML or binary; plutil reads both.
    #[cfg(target_os = "macos")]
    fn launchd_entries() -> Vec<(&'static str, String, String)> {
        let mut dirs: Vec<PathBuf> = ["/Library/LaunchAgents", "/Library/LaunchDaemons"].map(PathBuf::from).into();
        if let Ok(rd) = std::fs::read_dir("/Users") {
            dirs.extend(rd.flatten().map(|h| h.path().join("Library/LaunchAgents")));
        }
        let mut out = Vec::new();
        // plutil is a process per plist: at most 400 of them, four at a time.
        let plists: Vec<PathBuf> = dirs
            .iter()
            .flat_map(|dir| walkdir::WalkDir::new(dir).max_depth(1).into_iter().flatten())
            .filter(|e| e.path().extension().is_some_and(|x| x == "plist"))
            .map(|e| e.path().to_path_buf())
            .take(400)
            .collect();
        let read = khandaq_core::par::map(&plists, 4, |path| {
            let o = std::process::Command::new("/usr/bin/plutil").args(["-convert", "json", "-o", "-", "--"]).arg(path).output().ok()?;
            let json = serde_json::from_slice::<serde_json::Value>(&o.stdout).ok()?;
            super::launchd_command(&json).map(|cmd| ("launchd job", path.display().to_string(), cmd))
        });
        out.extend(read.into_iter().flatten());
        if let Ok(rd) = std::fs::read_dir("/usr/lib/cron/tabs") {
            for c in rd.flatten().map(|e| e.path()).filter(|p| p.is_file()) {
                let Ok(text) = std::fs::read_to_string(&c) else { continue };
                for cmd in super::cron_commands(&text, false) {
                    out.push(("cron", c.display().to_string(), cmd));
                }
            }
        }
        out
    }
}

/// The command line of a launchd job (its plist as JSON): `Program`, else
/// `ProgramArguments` quoted like a shell line; `None` for a disabled job.
pub fn launchd_command(job: &serde_json::Value) -> Option<String> {
    if job["Disabled"].as_bool() == Some(true) {
        return None;
    }
    let args: Vec<&str> =
        job["ProgramArguments"].as_array().map(|a| a.iter().filter_map(serde_json::Value::as_str).collect()).unwrap_or_default();
    let program = job["Program"].as_str().or_else(|| args.first().copied())?;
    let quote = |s: &str| if s.contains(' ') { format!("\"{s}\"") } else { s.to_string() };
    let rest = if job["Program"].is_string() { &args[..] } else { args.get(1..).unwrap_or(&[]) };
    // With Program set, ProgramArguments[0] is argv[0], not a separate argument.
    let rest = if job["Program"].is_string() { rest.get(1..).unwrap_or(&[]) } else { rest };
    Some(std::iter::once(quote(program)).chain(rest.iter().map(|a| quote(a))).collect::<Vec<_>>().join(" "))
}

/// Task files are UTF-16 LE with a BOM, sometimes UTF-8.
pub fn task_xml_text(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let u: Vec<u16> = bytes[2..].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&u)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

/// (Command, Arguments) of each `<Exec>` action in a task's XML.
pub fn task_commands(xml: &str) -> Vec<(String, String)> {
    let tag = |s: &str, name: &str| -> Option<String> {
        let open = format!("<{name}>");
        let start = s.find(&open)? + open.len();
        let end = s[start..].find(&format!("</{name}>"))? + start;
        Some(unescape(s[start..end].trim()))
    };
    xml.split("<Exec>")
        .skip(1)
        .filter_map(|block| {
            let block = block.split("</Exec>").next().unwrap_or(block);
            Some((tag(block, "Command")?, tag(block, "Arguments").unwrap_or_default()))
        })
        .collect()
}

fn unescape(s: &str) -> String {
    s.replace("&quot;", "\"").replace("&apos;", "'").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
}

/// `ExecStart=`, `ExecStartPre=`, `ExecStartPost=`, `ExecReload=` commands, without their `-@+!:` prefixes.
pub fn unit_commands(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            let (k, v) = l.split_once('=')?;
            matches!(k.trim(), "ExecStart" | "ExecStartPre" | "ExecStartPost" | "ExecReload")
                .then(|| v.trim().trim_start_matches(['-', '@', '+', '!', ':']).to_string())
        })
        .filter(|c| !c.is_empty())
        .collect()
}

/// Commands of a crontab. System tables (`/etc/crontab`, `/etc/cron.d`) have a user column.
pub fn cron_commands(text: &str, system: bool) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.contains('=') || l.starts_with('@'))
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let skip = if l.starts_with('@') { 1 } else { 5 } + usize::from(system);
            (w.len() > skip).then(|| w[skip..].join(" "))
        })
        .collect()
}

// ---------------------------------------------------------------------------

/// `av.persistence.targets`: scans what starts automatically and records signers.
pub struct PersistenceTargets {
    meta: CheckMeta,
}

impl PersistenceTargets {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "av.persistence.targets",
                title: "Programs that start automatically",
                domain: Domain::Software,
                targets: Targets::ALL,
                severity: Severity::High,
                description: "Scans the programs that Run keys, services, scheduled tasks, WMI consumers, systemd units and cron start, and records who signed them.",
                requires_admin: false,
                interval: Duration::from_secs(6 * 3600),
            },
        }
    }
}

impl Default for PersistenceTargets {
    fn default() -> Self {
        Self::new()
    }
}

/// Files scanned per run (the cache makes later runs cheap).
const MAX_TARGETS: usize = 800;
/// Time this scan gets at least; more when the check has been slow before.
const SCAN_BUDGET: Duration = Duration::from_secs(20);
/// Files scanned at the same time.
const SCAN_THREADS: usize = 3;

impl Check for PersistenceTargets {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let entries = targets();
        let engine = engine::shared()?;
        let cfg = AvConfig::load();
        let opts = ScanOptions::from(&cfg);
        // The time this scan may spend scales with what the check took before,
        // so a loaded machine gets more time instead of a time-out. What is not
        // reached is scanned first next time (finished files are in the verdict
        // cache), and the summary says how many are left.
        let started = std::time::Instant::now();
        let deadline = started + khandaq_core::adaptive::soft_budget(self.meta.id, SCAN_BUDGET);
        let mut files_seen = BTreeSet::new();
        let todo: Vec<&Entry> = entries.iter().take(MAX_TARGETS).filter(|e| files_seen.insert(e.binary.clone())).collect();
        let next = std::sync::atomic::AtomicUsize::new(0);
        type Done = (usize, engine::FileReport, Option<String>);
        let done: std::sync::Mutex<Vec<Done>> = std::sync::Mutex::new(Vec::new());
        std::thread::scope(|scope| {
            for _ in 0..SCAN_THREADS.min(todo.len().max(1)) {
                scope.spawn(|| {
                    // Each thread has its own scanner (and so its own scan worker).
                    let mut scanner = engine.scanner(opts.clone());
                    loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(e) = todo.get(i) else { break };
                        if std::time::Instant::now() > deadline {
                            break;
                        }
                        let FileOutcome::Scanned(r) = scanner.scan_path(&e.binary) else { continue };
                        let signer = if r.trusted {
                            Some("trusted publisher".to_string())
                        } else {
                            r.signer.clone().or_else(|| crate::trust::signer(&e.binary).map(|s| s.label()))
                        };
                        done.lock().unwrap_or_else(|p| p.into_inner()).push((i, r, signer));
                    }
                });
            }
        });
        khandaq_core::sigcache::flush();
        let mut done = done.into_inner().unwrap_or_else(|p| p.into_inner());
        done.sort_by_key(|(i, _, _)| *i);
        let reached = next.load(std::sync::atomic::Ordering::Relaxed).min(todo.len());
        let not_reached = todo.len() - reached;
        let mut findings = Vec::new();
        let mut records = Vec::new();
        let (mut scanned, mut signed, mut unsigned) = (0usize, 0usize, Vec::new());
        for (i, mut r, signer) in done {
            let e = todo[i];
            scanned += 1;
            match &signer {
                Some(_) => signed += 1,
                None => unsigned.push(format!("{} ({}: {})", e.binary.display(), e.kind, e.name)),
            }
            r.signer = signer.clone();
            if !r.detections.is_empty() {
                let notes = crate::confirm::apply(&mut r, &cfg);
                for d in &r.detections {
                    let rec = DetectionRecord::new(&r, d, self.meta.id, &notes);
                    findings.push(
                        rec.finding(self.meta.id)
                            .evidence("starts_from", crate::clip(&format!("{}: {}", e.kind, e.name), 400))
                            .evidence("command", crate::clip(&e.command, crate::MAX_EVIDENCE)),
                    );
                    records.push(rec);
                }
            }
        }
        if let Err(e) = crate::scan::record_detections(records) {
            tracing::warn!("cannot record detections: {e}");
        }
        crate::cache::persist();
        let mut summary = self
            .meta
            .finding(Status::Pass, format!("{scanned} programs that start automatically were scanned; {signed} are signed"))
            .key("sum.av.persistence.targets.scanned", &[("n", &scanned.to_string()), ("signed", &signed.to_string())])
            .evidence("scanned", scanned)
            .evidence("signed", signed)
            .evidence("unsigned", unsigned.len());
        if not_reached > 0 {
            summary = summary
                .evidence("not_scanned_yet", not_reached)
                .evidence("stale", "true")
                .evidence("note", "the time for this scan ran out; the rest are scanned next time (finished files are cached)");
        }
        if !unsigned.is_empty() {
            summary = summary.evidence("unsigned_files", unsigned.iter().take(25).cloned().collect::<Vec<_>>().join("; "));
        }
        if findings.is_empty() {
            findings.push(summary);
        } else {
            findings.insert(0, summary);
        }
        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn launchd_job_commands() {
        let args = serde_json::json!({"Label": "com.x", "ProgramArguments": ["/Users/a/Library/Application Support/x/run", "--daemon"]});
        assert_eq!(launchd_command(&args).as_deref(), Some("\"/Users/a/Library/Application Support/x/run\" --daemon"));
        let program = serde_json::json!({"Program": "/usr/local/bin/y", "ProgramArguments": ["y", "-q"]});
        assert_eq!(launchd_command(&program).as_deref(), Some("/usr/local/bin/y -q"));
        assert_eq!(launchd_command(&serde_json::json!({"Program": "/x", "Disabled": true})), None);
        assert_eq!(launchd_command(&serde_json::json!({"Label": "empty"})), None);
    }

    use super::*;

    fn yes(_: &Path) -> bool {
        true
    }

    #[test]
    fn command_lines_to_files() {
        let no = |_: &Path| false;
        assert_eq!(binaries_of(r#""C:\Program Files\App\app.exe" --tray"#, &no), [PathBuf::from(r"C:\Program Files\App\app.exe")]);
        let pf = |p: &Path| p == Path::new(r"C:\Program Files\App\app.exe");
        assert_eq!(
            binaries_of(r"C:\Program Files\App\app.exe /background", &pf),
            [PathBuf::from(r"C:\Program Files\App\app.exe")],
            "unquoted spaces"
        );
        assert_eq!(
            binaries_of(r#"rundll32.exe "C:\Users\a\AppData\Roaming\x.dll",Start"#, &no),
            [PathBuf::from("rundll32.exe"), PathBuf::from(r"C:\Users\a\AppData\Roaming\x.dll")]
        );
        assert_eq!(binaries_of(r"regsvr32 /s /u C:\x\y.dll", &no)[1], PathBuf::from(r"C:\x\y.dll"));
        assert_eq!(
            binaries_of(r#"powershell.exe -nop -w hidden -File "C:\ProgramData\u.ps1""#, &no),
            [PathBuf::from("powershell.exe"), PathBuf::from(r"C:\ProgramData\u.ps1")]
        );
        assert_eq!(binaries_of(r"wscript.exe //B C:\Users\Public\a.vbs", &no)[1], PathBuf::from(r"C:\Users\Public\a.vbs"));
        assert_eq!(binaries_of("/usr/bin/python3 /opt/x/agent.py --daemon", &yes)[1], PathBuf::from("/opt/x/agent.py"));
        assert!(binaries_of("   ", &no).is_empty());
    }

    #[test]
    fn expands_system_prefixes() {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        assert_eq!(expand(r"\SystemRoot\System32\drivers\x.sys"), format!(r"{root}\System32\drivers\x.sys"));
        assert_eq!(expand(r"System32\drivers\x.sys"), format!(r"{root}\System32\drivers\x.sys"));
        assert_eq!(expand(r"\??\C:\x\y.sys"), r"C:\x\y.sys");
        assert_eq!(expand("%KQ_NOT_SET_VAR%\\a.exe"), "%KQ_NOT_SET_VAR%\\a.exe");
        // SAFETY of the test: a variable only this test reads.
        unsafe { std::env::set_var("KQ_PERSIST_TEST", r"C:\T") };
        assert_eq!(expand(r"%KQ_PERSIST_TEST%\a.exe"), r"C:\T\a.exe");
    }

    #[test]
    fn task_xml_and_units_and_cron() {
        let xml = "<Task><Actions Context=\"Author\"><Exec><Command>%windir%\\system32\\cmd.exe</Command><Arguments>/c &quot;C:\\x\\run.bat&quot;</Arguments></Exec><Exec><Command>C:\\y.exe</Command></Exec></Actions></Task>";
        let mut utf16 = vec![0xFF, 0xFE];
        utf16.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
        let cmds = task_commands(&task_xml_text(&utf16));
        assert_eq!(
            cmds,
            [(r"%windir%\system32\cmd.exe".to_string(), "/c \"C:\\x\\run.bat\"".to_string()), (r"C:\y.exe".to_string(), String::new())]
        );

        let unit = "[Service]\nExecStartPre=-/usr/bin/mkdir -p /run/x\nExecStart=/opt/x/bin/agent --serve\nUser=x\n";
        assert_eq!(unit_commands(unit), ["/usr/bin/mkdir -p /run/x", "/opt/x/bin/agent --serve"]);

        let system = "SHELL=/bin/sh\n# m h dom mon dow user command\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n@reboot root /usr/local/bin/x\n";
        assert_eq!(cron_commands(system, true), ["cd / && run-parts --report /etc/cron.hourly", "/usr/local/bin/x"]);
        assert_eq!(cron_commands("*/5 * * * * /home/a/.x/miner -B\n", false), ["/home/a/.x/miner -B"]);
    }

    #[test]
    fn finds_some_targets_on_this_machine() {
        let t = targets();
        // Every Windows and Ubuntu machine has services or units with files.
        assert!(!t.is_empty(), "no automatic-start entries found");
        assert!(t.iter().all(|e| e.binary.is_file()));
    }
}
