//! Less common Windows persistence locations: image hijacks (IFEO and
//! SilentProcessExit), AppInit_DLLs, the Winlogon shell, per-user COM
//! overrides of machine classes, LSA packages, netsh helpers and print
//! monitors.
//!
//! Every entry becomes one finding with the file it loads, its signer (from
//! WinVerifyTrust, embedded or catalog) and whether it is unsigned in a
//! folder ordinary users can write to. Signed entries are listed as Info
//! (`Pass`) so the drift engine baselines them and reports a new one; the
//! red flags are warnings. Nothing is changed.

use khandaq_core::finding::Watched;
use khandaq_core::{Check, CheckMeta, Finding, Severity, Status};

use crate::util::{Spec, probe, with_severity};

pub fn checks() -> Vec<Box<dyn Check>> {
    let s = |id, title, severity, description| Spec { id, title, severity, description, requires_admin: false, interval_mins: 60 };
    vec![
        s("os.persistence.ifeo", "Image hijacks (IFEO and silent process exit)", Severity::Medium,
            "A Debugger or SilentProcessExit monitor under Image File Execution Options runs another program whenever the named one starts or exits.")
            .build(probe!(live::ifeo)),
        s("os.persistence.appinit_dlls", "AppInit_DLLs", Severity::Medium, "DLLs listed in AppInit_DLLs load into every program that uses user32.dll.")
            .build(probe!(live::appinit)),
        s("os.persistence.winlogon", "Winlogon shell and userinit", Severity::Medium,
            "Winlogon starts the Userinit and Shell programs at every sign-in; extra programs there run for everyone.")
            .build(probe!(live::winlogon)),
        s("os.persistence.com_hijack", "Per-user COM overrides", Severity::Medium,
            "A per-user COM class with the same id as a Windows class replaces it for that user, so its DLL loads into Explorer and other programs.")
            .build(probe!(live::com_hijack)),
        s("os.persistence.lsa_packages", "LSA security, authentication and notification packages", Severity::Medium,
            "DLLs loaded by LSASS see every password and sign-in.")
            .build(probe!(live::lsa_packages)),
        s("os.persistence.netsh_helpers", "Netsh helper DLLs", Severity::Low, "Netsh loads every helper DLL each time it runs.")
            .build(probe!(live::netsh_helpers)),
        s("os.persistence.print_monitors", "Print monitors", Severity::Low, "The print spooler loads every port monitor DLL as SYSTEM at start-up.")
            .build(probe!(live::print_monitors)),
    ]
}

/// The signer of a file, as far as these checks care.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signer {
    Microsoft(String),
    Other(String),
    Unsigned,
    Invalid(String),
    Missing,
}

impl Signer {
    pub fn label(&self) -> String {
        match self {
            Signer::Microsoft(s) | Signer::Other(s) => s.clone(),
            Signer::Unsigned => "unsigned".into(),
            Signer::Invalid(s) => format!("invalid signature ({s})"),
            Signer::Missing => "file missing".into(),
        }
    }
}

/// One loaded file, wherever it was registered.
#[derive(Debug, Clone)]
pub struct Item {
    /// Registry location, e.g. `HKLM\...\Winlogon`.
    pub location: String,
    /// Entry name: the value name, image name, CLSID or package.
    pub name: String,
    /// The registered command or DLL as written.
    pub command: String,
    /// The file it resolves to, when it could be resolved.
    pub file: Option<String>,
    pub signer: Signer,
    pub user_writable: bool,
    /// The user whose hive it is in; `None` for machine-wide entries.
    pub user: Option<String>,
}

/// How strongly the location itself suggests abuse, before the signer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Rare outside attacks and debugging (IFEO Debugger, AppInit, Winlogon extras).
    Rare,
    /// Common for legitimate software (COM classes, print monitors, LSA plug-ins).
    Common,
}

/// Images an attacker replaces to get a SYSTEM shell at the sign-in screen.
const ACCESSIBILITY: &[&str] = &[
    "sethc.exe",
    "utilman.exe",
    "osk.exe",
    "narrator.exe",
    "magnify.exe",
    "displayswitch.exe",
    "atbroker.exe",
    "editionupgrademanager.exe",
];

/// The finding for one item: Info when signed and nothing else stands out,
/// a warning naming the red flag otherwise.
pub fn judge(meta: &CheckMeta, kind: Kind, item: &Item) -> Finding {
    let who = item.user.as_deref().map(|u| format!(" for user {u}")).unwrap_or_default();
    let label = format!("'{}'{who}", item.name);
    let signer = item.signer.label();
    let (status, sev, key, text) = match (&item.signer, item.user_writable) {
        _ if meta.id == "os.persistence.ifeo" && ACCESSIBILITY.contains(&item.name.to_ascii_lowercase().as_str()) => (
            Status::Fail,
            Severity::High,
            "accessibility",
            format!("{label}: an accessibility program at the sign-in screen is redirected to {}", item.command),
        ),
        (Signer::Unsigned, true) => {
            (Status::Warn, Severity::High, "unsigned_writable", format!("{label} loads an unsigned file from a folder users can write to"))
        }
        (Signer::Invalid(_), _) => {
            (Status::Warn, Severity::High, "invalid", format!("{label} loads a file whose signature does not verify"))
        }
        (Signer::Unsigned, false) => {
            // Printer and VPN vendors often ship unsigned DLLs into System32.
            let sev = if kind == Kind::Rare { Severity::Medium } else { Severity::Low };
            (Status::Warn, sev, "unsigned", format!("{label} loads an unsigned file"))
        }
        (Signer::Missing, _) => (Status::Warn, Severity::Low, "missing", format!("{label} points at a file that does not exist")),
        (Signer::Other(_), true) if kind == Kind::Rare => (
            Status::Warn,
            Severity::Medium,
            "rare_writable",
            format!("{label} loads a file from a folder users can write to (signed by {signer})"),
        ),
        (Signer::Other(_), _) if kind == Kind::Rare => (
            Status::Warn,
            Severity::Low,
            "rare",
            format!("{label} is set (signed by {signer}); this location is rarely used by normal software"),
        ),
        _ => (Status::Pass, Severity::Info, "listed", format!("{label} (signed by {signer})")),
    };
    let mut f = with_severity(
        meta.finding(status, text)
            .key(format!("sum.persistence.{key}"), &[("name", &item.name), ("signer", &signer), ("command", &item.command)]),
        sev,
    )
    .evidence("location", &item.location)
    .evidence("entry", &item.name)
    .evidence("command", &item.command)
    .evidence("file", item.file.as_deref().unwrap_or("(unresolved)"))
    .evidence("signer", &signer)
    .evidence("unsigned_in_user_writable_path", matches!(item.signer, Signer::Unsigned) && item.user_writable)
    .evidence(
        "subject",
        match &item.user {
            Some(u) => crate::users::subject(u, &item.name),
            None => item.name.clone(),
        },
    );
    if let Some(u) = &item.user {
        f = f.evidence("user", u);
    }
    f = f.watch(
        Watched::new(format!("{}|{}|{}", item.user.as_deref().unwrap_or_default(), item.location, item.name), &item.name)
            .user(item.user.as_deref())
            .state("command", &item.command)
            .state("signer", &signer),
    );
    if status == Status::Pass {
        f.severity = Severity::Info;
    }
    f
}

/// `none` is the passing summary when nothing is found, `key` its translation key.
pub fn list(meta: &CheckMeta, kind: Kind, items: &[Item], none: &str, key: &str) -> Vec<Finding> {
    if items.is_empty() {
        return vec![meta.pass(none.to_string()).key(key, &[])];
    }
    items.iter().map(|i| judge(meta, kind, i)).collect()
}

/// `Userinit` as Windows sets it, with or without the trailing comma.
pub fn userinit_extras(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(|s| s.trim().trim_matches('"'))
        .filter(|s| !s.is_empty())
        .filter(|s| {
            let l = s.to_ascii_lowercase().replace('/', "\\");
            !(l == "userinit.exe" || l == "userinit" || l.ends_with("\\system32\\userinit.exe"))
        })
        .map(str::to_string)
        .collect()
}

/// Programs in `Shell` other than Explorer (and the Server Core shells).
pub fn shell_extras(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(|s| s.trim().trim_matches('"'))
        .filter(|s| !s.is_empty())
        .filter(|s| {
            let l = s.to_ascii_lowercase();
            let exe = l.rsplit('\\').next().unwrap_or(&l);
            !matches!(exe, "explorer.exe" | "explorer" | "sconfig.cmd" | "cmd.exe")
        })
        .map(str::to_string)
        .collect()
}

/// LSA packages every Windows install has; anything else is listed with its signer.
pub const LSA_DEFAULTS: &[&str] =
    &["msv1_0", "kerberos", "schannel", "wdigest", "tspkg", "pku2u", "cloudap", "negoexts", "scecli", "rassfm", "\"\"", ""];

/// Package names from a REG_MULTI_SZ value, without Windows' own.
pub fn lsa_extras(values: &[String]) -> Vec<String> {
    values
        .iter()
        .map(|v| v.trim().to_string())
        .filter(|v| !LSA_DEFAULTS.contains(&v.to_ascii_lowercase().trim_end_matches(".dll")))
        .collect()
}

/// A registered DLL or program as a full path: environment variables
/// expanded, bare names looked up in System32.
pub fn resolve(command: &str, system_root: &str) -> String {
    let exe = crate::persistence::executable_of(command).trim().trim_matches('"').to_string();
    let expanded = expand(&exe, system_root);
    if expanded.contains('\\') || expanded.contains('/') {
        return expanded;
    }
    let name = if expanded.contains('.') { expanded } else { format!("{expanded}.dll") };
    format!(r"{system_root}\System32\{name}")
}

fn expand(s: &str, system_root: &str) -> String {
    let drive = system_root.get(..2).unwrap_or("C:").to_string();
    let mut out = s.to_string();
    for (var, val) in [("%systemroot%", system_root.to_string()), ("%windir%", system_root.to_string()), ("%systemdrive%", drive)] {
        while let Some(i) = out.to_ascii_lowercase().find(var) {
            out.replace_range(i..i + var.len(), &val);
        }
    }
    for var in ["%programfiles%", "%programfiles(x86)%", "%programdata%", "%localappdata%", "%appdata%", "%userprofile%"] {
        if let Some(i) = out.to_ascii_lowercase().find(var) {
            let name = &var[1..var.len() - 1];
            if let Ok(val) = std::env::var(name) {
                out.replace_range(i..i + var.len(), &val);
            }
        }
    }
    out
}

/// Adds `signer` and `unsigned_in_user_writable_path` to findings that
/// carry a `command` (the Run key, Startup, task and service checks), and
/// turns a listed entry into a Low warning when it is unsigned in a
/// user-writable folder. `sign` maps a resolved path to its signer.
pub fn add_signers(findings: Vec<Finding>, system_root: &str, sign: impl Fn(&str) -> (Signer, bool) + Sync) -> Vec<Finding> {
    // Each distinct file is asked once, four at a time: WinVerifyTrust is the
    // slow part and a hundred entries often share a few dozen files.
    let mut files: Vec<String> = Vec::new();
    for f in &findings {
        let Some(command) = f.evidence.get("command").or_else(|| f.evidence.get("path")) else { continue };
        if command.to_ascii_lowercase().ends_with(".lnk") || command.starts_with('(') {
            continue;
        }
        let file = resolve(command, system_root);
        if !files.contains(&file) {
            files.push(file);
        }
    }
    let answers: std::collections::HashMap<String, (Signer, bool)> =
        files.iter().cloned().zip(khandaq_core::par::map(&files, 4, |file| sign(file))).collect();
    findings
        .into_iter()
        .map(|mut f| {
            let Some(command) = f.evidence.get("command").or_else(|| f.evidence.get("path")).cloned() else { return f };
            if command.to_ascii_lowercase().ends_with(".lnk") || command.starts_with('(') {
                f.evidence.insert("signer".into(), "shortcut or non-file action (not checked)".into());
                return f;
            }
            let file = resolve(&command, system_root);
            let (signer, writable) = answers.get(&file).cloned().unwrap_or_else(|| sign(&file));
            let flagged = signer == Signer::Unsigned && writable;
            f.evidence.insert("file".into(), file);
            f.evidence.insert("signer".into(), signer.label());
            // A finding about one entry; the services check carries all of them in one.
            if let [item] = f.watched.as_mut_slice() {
                item.state.insert("signer".into(), signer.label());
            }
            f.evidence.insert("unsigned_in_user_writable_path".into(), flagged.to_string());
            if flagged && f.status == Status::Pass {
                f.status = Status::Warn;
                f.severity = Severity::Low;
                f.summary = format!("{} runs an unsigned program from a folder users can write to", f.summary);
                let name = f.evidence.get("subject").cloned().unwrap_or_default();
                f = f.key("sum.persistence.unsigned_writable", &[("name", &name), ("signer", "unsigned"), ("command", &command)]);
            }
            f
        })
        .collect()
}

#[cfg(windows)]
pub(crate) use live::signers;

#[cfg(windows)]
mod live {
    use khandaq_core::safe::windows::{Signature, file_signature_cached as file_signature, in_user_writable_path};
    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use winreg::RegKey;

    use super::*;
    use crate::users;
    use crate::util::win;

    fn system_root() -> String {
        std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())
    }

    fn signer_of(path: &str) -> Signer {
        match file_signature(std::path::Path::new(path)) {
            Signature::Signed { signer, microsoft: true, .. } => Signer::Microsoft(signer),
            Signature::Signed { signer, .. } => Signer::Other(signer),
            Signature::Unsigned => Signer::Unsigned,
            Signature::Invalid(code) => Signer::Invalid(format!("0x{code:08X}")),
            Signature::Missing => Signer::Missing,
        }
    }

    /// [`add_signers`] with the live WinVerifyTrust lookup.
    pub fn signers(findings: Vec<Finding>) -> Vec<Finding> {
        let out = add_signers(findings, &system_root(), |file| (signer_of(file), in_user_writable_path(file)));
        khandaq_core::sigcache::flush();
        out
    }

    fn item(location: String, name: String, command: String, user: Option<String>) -> Item {
        let file = resolve(&command, &system_root());
        let signer = signer_of(&file);
        Item { location, name, command, user_writable: in_user_writable_path(&file), signer, file: Some(file), user }
    }

    const IFEO: &[&str] = &[
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    ];
    const SILENT_EXIT: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit";
    /// FLG_MONITOR_SILENT_PROCESS_EXIT in GlobalFlag.
    const MONITOR_SILENT_EXIT: u32 = 0x200;

    pub fn ifeo(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let hklm = win::hklm();
        let mut items = Vec::new();
        for base in IFEO {
            let Some(root) = win::open(&hklm, base) else { continue };
            for image in root.enum_keys().filter_map(Result::ok) {
                let Ok(k) = root.open_subkey(&image) else { continue };
                if let Ok(debugger) = k.get_value::<String, _>("Debugger")
                    && !debugger.trim().is_empty()
                {
                    items.push(item(format!(r"HKLM\{base}\{image}"), image.clone(), debugger, None));
                }
                let flags = k.get_value::<u32, _>("GlobalFlag").ok().or_else(|| {
                    k.get_value::<String, _>("GlobalFlag").ok().and_then(|s| u32::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                });
                if flags.is_some_and(|g| g & MONITOR_SILENT_EXIT != 0)
                    && let Some(monitor) = win::string(&hklm, &format!(r"{SILENT_EXIT}\{image}"), "MonitorProcess")
                    && !monitor.trim().is_empty()
                {
                    items.push(item(format!(r"HKLM\{SILENT_EXIT}\{image}"), image.clone(), monitor, None));
                }
            }
        }
        Ok(list(meta, Kind::Rare, &items, "No image hijacks (Debugger or SilentProcessExit) are set", "sum.os.persistence.ifeo.none"))
    }

    pub fn appinit(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let hklm = win::hklm();
        let mut items = Vec::new();
        let mut inactive = Vec::new();
        for key in
            [r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows"]
        {
            let dlls = win::string(&hklm, key, "AppInit_DLLs").unwrap_or_default();
            let load = win::dword(&hklm, key, "LoadAppInit_DLLs") == Some(1);
            for dll in dlls.split([',', ' ']).map(str::trim).filter(|d| !d.is_empty()) {
                if load {
                    items.push(item(format!(r"HKLM\{key}"), dll.to_string(), dll.to_string(), None));
                } else {
                    inactive.push(dll.to_string());
                }
            }
        }
        let mut out = list(meta, Kind::Rare, &items, "No AppInit_DLLs are loaded", "sum.os.persistence.appinit_dlls.none");
        if !inactive.is_empty() && items.is_empty() {
            out = vec![
                meta.pass(format!("AppInit_DLLs lists {} but loading is off", inactive.join(", ")))
                    .key("sum.os.persistence.appinit_dlls.inactive", &[])
                    .evidence("listed_inactive", inactive.join("; ")),
            ];
        }
        Ok(out)
    }

    const WINLOGON: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";

    pub fn winlogon(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let hklm = win::hklm();
        let mut items = Vec::new();
        let userinit = win::string_checked(&hklm, WINLOGON, "Userinit")?.unwrap_or_default();
        for extra in userinit_extras(&userinit) {
            items.push(item(format!(r"HKLM\{WINLOGON}\Userinit"), "Userinit".into(), extra, None));
        }
        let shell = win::string_checked(&hklm, WINLOGON, "Shell")?.unwrap_or_default();
        for extra in shell_extras(&shell) {
            items.push(item(format!(r"HKLM\{WINLOGON}\Shell"), "Shell".into(), extra, None));
        }
        let (people, coverage) = users::users(ctx.is_elevated);
        for u in &people {
            let Some(hive) = &u.hive else { continue };
            for name in ["Shell", "Userinit"] {
                let Some(v) = win::string(hive, r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", name) else { continue };
                let extras = if name == "Shell" { shell_extras(&v) } else { userinit_extras(&v) };
                for extra in extras {
                    items.push(item(format!(r"HKCU\{WINLOGON}\{name}"), name.into(), extra, Some(u.name.clone())));
                }
            }
        }
        let out =
            list(meta, Kind::Rare, &items, "Winlogon starts only Windows' own userinit and Explorer", "sum.os.persistence.winlogon.none");
        Ok(coverage.report_gap(meta, out.into_iter().map(|f| coverage.annotate(f)).collect()))
    }

    fn default_value(key: &RegKey) -> Option<String> {
        key.get_value::<String, _>("").ok().filter(|s| !s.trim().is_empty())
    }

    pub fn com_hijack(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let machine = win::open(&win::hklm(), r"SOFTWARE\Classes\CLSID")
            .ok_or_else(|| CheckError::Registry(r"HKLM\SOFTWARE\Classes\CLSID".into()))?;
        let (people, coverage) = users::users(ctx.is_elevated);
        let mut items = Vec::new();
        for u in &people {
            let Some(hive) = &u.hive else { continue };
            // Loaded as HKEY_USERS\<sid>, a user's classes are in the _Classes hive;
            // through HKCU they are under Software\Classes.
            let Some(classes) = win::open(hive, r"Software\Classes\CLSID") else { continue };
            for clsid in classes.enum_keys().filter_map(Result::ok) {
                let Ok(user_server) = classes.open_subkey(format!(r"{clsid}\InprocServer32")) else { continue };
                let Some(dll) = default_value(&user_server) else { continue };
                // Only overrides of a class the machine defines are hijacks.
                let Ok(machine_server) = machine.open_subkey(format!(r"{clsid}\InprocServer32")) else { continue };
                let machine_dll = default_value(&machine_server).unwrap_or_default();
                if machine_dll.eq_ignore_ascii_case(&dll) {
                    continue;
                }
                let mut it = item(format!(r"HKCU\Software\Classes\CLSID\{clsid}\InprocServer32"), clsid.clone(), dll, Some(u.name.clone()));
                it.location = format!("{} (overrides {machine_dll})", it.location);
                items.push(it);
            }
        }
        let out = list(meta, Kind::Common, &items, "No per-user COM class overrides a machine class", "sum.os.persistence.com_hijack.none");
        Ok(coverage.report_gap(meta, out.into_iter().map(|f| coverage.annotate(f)).collect()))
    }

    const LSA: &str = r"SYSTEM\CurrentControlSet\Control\Lsa";

    pub fn lsa_packages(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let hklm = win::hklm();
        win::open(&hklm, LSA).ok_or_else(|| CheckError::Registry(LSA.into()))?;
        let os_config = format!(r"{LSA}\OSConfig");
        let mut items = Vec::new();
        let mut seen = Vec::new();
        for (key, value) in [
            (LSA, "Security Packages"),
            (LSA, "Authentication Packages"),
            (LSA, "Notification Packages"),
            (os_config.as_str(), "Security Packages"),
        ] {
            let Some(k) = win::open(&hklm, key) else { continue };
            let names: Vec<String> = k.get_value::<Vec<String>, _>(value).unwrap_or_default();
            for name in lsa_extras(&names) {
                let id = format!("{value}: {name}");
                if seen.contains(&id) {
                    continue;
                }
                seen.push(id);
                items.push(item(format!(r"HKLM\{key}\{value}"), name.clone(), name, None));
            }
        }
        // Default packages are Microsoft-signed; extra Microsoft ones pass on their signer.
        Ok(list(meta, Kind::Common, &items, "LSA loads only Windows' own packages", "sum.os.persistence.lsa_packages.none"))
    }

    pub fn netsh_helpers(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let key = r"SOFTWARE\Microsoft\NetSh";
        let Some(k) = win::open(&win::hklm(), key) else {
            return Ok(vec![meta.pass("No netsh helpers are registered").key("sum.os.persistence.netsh_helpers.none", &[])]);
        };
        let items: Vec<Item> = k
            .enum_values()
            .filter_map(Result::ok)
            .map(|(name, v)| item(format!(r"HKLM\{key}"), name, v.to_string(), None))
            .filter(|i| !matches!(i.signer, Signer::Microsoft(_)) || i.user_writable)
            .collect();
        let total = k.enum_values().count();
        let mut out =
            list(meta, Kind::Common, &items, "Every netsh helper is a Windows component", "sum.os.persistence.netsh_helpers.none");
        for f in &mut out {
            f.evidence.insert("helpers_registered".into(), total.to_string());
        }
        Ok(out)
    }

    pub fn print_monitors(meta: &CheckMeta, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let key = r"SYSTEM\CurrentControlSet\Control\Print\Monitors";
        let Some(k) = win::open(&win::hklm(), key) else {
            return Ok(vec![meta.pass("No print monitors are registered").key("sum.os.persistence.print_monitors.none", &[])]);
        };
        let mut items = Vec::new();
        for name in k.enum_keys().filter_map(Result::ok) {
            let Some(driver) = win::string(&k, &name, "Driver") else { continue };
            items.push(item(format!(r"HKLM\{key}\{name}"), name, driver, None));
        }
        Ok(list(meta, Kind::Common, &items, "No print monitors are registered", "sum.os.persistence.print_monitors.none"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(id: &str) -> CheckMeta {
        checks().into_iter().find(|c| c.meta().id == id).unwrap().meta().clone()
    }

    fn it(name: &str, signer: Signer, writable: bool) -> Item {
        Item {
            location: "HKLM\\x".into(),
            name: name.into(),
            command: "c:\\x.dll".into(),
            file: Some("c:\\x.dll".into()),
            signer,
            user_writable: writable,
            user: None,
        }
    }

    #[test]
    fn judging() {
        let m = meta("os.persistence.print_monitors");
        let f = judge(&m, Kind::Common, &it("Local Port", Signer::Microsoft("Microsoft Windows".into()), false));
        assert_eq!((f.status, f.severity), (Status::Pass, Severity::Info));
        assert_eq!(f.evidence["signer"], "Microsoft Windows");
        assert_eq!(f.evidence["unsigned_in_user_writable_path"], "false");
        let f = judge(&m, Kind::Common, &it("evil", Signer::Unsigned, true));
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::High));
        assert_eq!(f.evidence["unsigned_in_user_writable_path"], "true");
        assert_eq!(judge(&m, Kind::Common, &it("vendor", Signer::Other("HP Inc.".into()), false)).status, Status::Pass);
        assert_eq!(judge(&m, Kind::Common, &it("gone", Signer::Missing, false)).severity, Severity::Low);

        let m = meta("os.persistence.ifeo");
        let f = judge(&m, Kind::Rare, &it("sethc.exe", Signer::Microsoft("Microsoft Windows".into()), false));
        assert_eq!((f.status, f.severity), (Status::Fail, Severity::High), "cmd.exe as sethc debugger is the classic backdoor");
        let f = judge(&m, Kind::Rare, &it("taskmgr.exe", Signer::Other("Sysinternals".into()), false));
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Low));
        let f = judge(&m, Kind::Rare, &it("notepad.exe", Signer::Microsoft("Microsoft Corporation".into()), false));
        assert_eq!(f.status, Status::Pass);
        assert_eq!(list(&m, Kind::Rare, &[], "none", "sum.os.persistence.ifeo.none")[0].status, Status::Pass);
    }

    #[test]
    fn signers_on_old_checks() {
        let m = meta("os.persistence.print_monitors");
        let f = |cmd: &str| m.pass("Run entry 'x'").evidence("command", cmd).evidence("subject", "bob\\x");
        let sign = |file: &str| {
            if file.contains("Public") { (Signer::Unsigned, true) } else { (Signer::Other("Vendor".into()), false) }
        };
        let out = add_signers(
            vec![f(r"C:\Users\Public\u.exe"), f(r#""C:\Program Files\V\v.exe" /bg"#), f(r"C:\Users\bob\Start Menu\Startup\a.lnk")],
            r"C:\Windows",
            sign,
        );
        assert_eq!((out[0].status, out[0].evidence["unsigned_in_user_writable_path"].as_str()), (Status::Warn, "true"));
        assert_eq!((out[1].status, out[1].evidence["signer"].as_str()), (Status::Pass, "Vendor"));
        assert_eq!(out[1].evidence["file"], r"C:\Program Files\V\v.exe");
        assert!(out[2].evidence["signer"].starts_with("shortcut"));
    }

    #[test]
    fn winlogon_values() {
        assert!(userinit_extras(r"C:\Windows\system32\userinit.exe,").is_empty());
        assert!(userinit_extras("userinit.exe").is_empty());
        assert_eq!(userinit_extras(r"C:\Windows\system32\userinit.exe,C:\Users\Public\x.exe,"), vec![r"C:\Users\Public\x.exe"]);
        assert!(shell_extras("explorer.exe").is_empty());
        assert!(shell_extras(r"C:\Windows\explorer.exe").is_empty());
        assert_eq!(shell_extras("explorer.exe, evil.exe"), vec!["evil.exe"]);
    }

    #[test]
    fn lsa_values() {
        let v: Vec<String> =
            ["kerberos", "msv1_0", "schannel", "wdigest", "tspkg", "pku2u", "\"\""].iter().map(|s| s.to_string()).collect();
        assert!(lsa_extras(&v).is_empty());
        let v = vec!["scecli".to_string(), "mimilib".to_string(), "rassfm".to_string()];
        assert_eq!(lsa_extras(&v), vec!["mimilib"]);
    }

    #[test]
    fn resolving() {
        let root = r"C:\Windows";
        assert_eq!(resolve("mimilib", root), r"C:\Windows\System32\mimilib.dll");
        assert_eq!(resolve("localspl.dll", root), r"C:\Windows\System32\localspl.dll");
        assert_eq!(resolve(r"%SystemRoot%\System32\x.dll", root), r"C:\Windows\System32\x.dll");
        assert_eq!(resolve(r#""C:\Tools\dbg.exe" -p"#, root), r"C:\Tools\dbg.exe");
        assert_eq!(resolve("cmd.exe", root), r"C:\Windows\System32\cmd.exe");
    }
}
