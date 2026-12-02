//! `sw.remote.disable`, `sw.remote.enable` and `sw.remote.uninstall`.
//!
//! Every action takes `app` (a catalogue name, as in the finding's `subject`).
//! Plans list exactly the services or uninstallers they will touch and carry
//! them in `plan.args`; `apply` re-detects the app and refuses anything the
//! fresh detection does not confirm, so an edited plan cannot run other
//! commands.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use khandaq_core::{
    Action, ActionMeta, ActionOutcome, ActionPlan, CheckContext, CheckError, Domain, ItemOutcome, PlanItem, Progress, Targets,
};
use khandaq_time::UtcTimestamp;

use crate::catalogue::{App, catalogue};
use crate::detect::{Detection, detect_app};
use crate::procs::ProcessTable;
use crate::snapshot::{InstallSource, Installed, Service, ServiceKind, StartType};
use crate::state::{self, Previous};

/// Separates list values inside one `plan.args` entry.
const SEP: char = '\n';

fn app_arg(args: &BTreeMap<String, String>) -> Result<&'static App, CheckError> {
    let name = args.get("app").ok_or_else(|| CheckError::Other("missing argument: app".into()))?;
    catalogue().get(name).ok_or_else(|| CheckError::Other(format!("{name} is not in the catalogue")))
}

/// Detects one app on this machine; `None` when nothing of it is found.
fn detect_one(app: &'static App) -> Option<Detection<'static>> {
    let snap = crate::collect::snapshot(catalogue(), &mut ProcessTable::new());
    detect_app(app, &snap)
}

fn listed(plan: &ActionPlan, key: &str) -> Vec<String> {
    plan.args.get(key).map(|v| v.split(SEP).filter(|s| !s.is_empty()).map(String::from).collect()).unwrap_or_default()
}

fn plan(
    action_id: &str,
    app: &App,
    summary: String,
    items: Vec<PlanItem>,
    args: BTreeMap<String, String>,
    warnings: Vec<String>,
) -> ActionPlan {
    let mut all = args;
    all.insert("app".into(), app.name.clone());
    ActionPlan {
        action_id: action_id.into(),
        args: all,
        summary,
        items,
        reboot_may_be_required: false,
        warnings,
        planned_at: UtcTimestamp::now(),
    }
}

fn outcome(
    plan: &ActionPlan,
    started: khandaq_time::UtcTimestamp,
    items: Vec<ItemOutcome>,
    reboot: bool,
    approved_by: &str,
) -> ActionOutcome {
    ActionOutcome {
        action_id: plan.action_id.clone(),
        status: ActionOutcome::status_from(&items),
        started_at: started,
        finished_at: UtcTimestamp::now(),
        items,
        reboot_required: reboot,
        approved_by: approved_by.into(),
    }
}

fn item(name: &str, result: Result<(), String>) -> ItemOutcome {
    ItemOutcome { name: name.into(), succeeded: result.is_ok(), detail: result.err() }
}

fn state_label(s: &Service) -> String {
    format!("{}, {}", s.start.label(), if s.running { "running" } else { "stopped" })
}

fn previous_label(p: &Previous) -> String {
    let start = match (p.kind, p.start, p.enabled.as_deref()) {
        (ServiceKind::Windows, Some(raw), _) if raw <= 2 && p.delayed => "starts automatically (delayed)".to_string(),
        (ServiceKind::Windows, Some(raw), _) if raw <= 2 => "starts automatically".to_string(),
        (ServiceKind::Windows, Some(3), _) => "starts on demand".to_string(),
        (ServiceKind::Systemd, _, Some(e)) => e.to_string(),
        _ => "starts on demand".to_string(),
    };
    if p.was_running { format!("{start}, running") } else { start }
}

fn require_admin(ctx: &CheckContext) -> Result<(), CheckError> {
    if ctx.is_elevated { Ok(()) } else { Err(CheckError::Other("needs administrator rights".into())) }
}

pub struct Disable {
    meta: ActionMeta,
}

impl Disable {
    pub fn new() -> Self {
        Self {
            meta: ActionMeta {
                id: "sw.remote.disable",
                title: "Stop and disable",
                domain: Domain::Software,
                targets: Targets::ALL,
                description: "Stops the app's services and sets them to Disabled so they do not start again. \
                              The previous start type is recorded so it can be switched back on.",
                requires_admin: true,
                reversible: true,
            },
        }
    }
}

impl Default for Disable {
    fn default() -> Self {
        Self::new()
    }
}

impl Action for Disable {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, _ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let app = app_arg(args)?;
        let det = detect_one(app);
        let services: Vec<&Service> = det.iter().flat_map(|d| d.controllable_services()).filter(|s| !s.name.ends_with('@')).collect();
        let items = services
            .iter()
            .map(|s| PlanItem { name: s.name.clone(), from: Some(state_label(s)), to: Some("disabled, stopped".into()) })
            .collect();
        let mut warnings = Vec::new();
        if services.is_empty() {
            warnings
                .push(format!("{} has no service to disable. It runs only when someone opens it; uninstall it to remove it.", app.name));
        }
        if let Some(d) = &det {
            let service_bins: Vec<String> = d.services.iter().filter_map(|s| s.image_path.as_deref()).map(|p| p.to_lowercase()).collect();
            let loose: Vec<&str> = d
                .processes
                .iter()
                .filter(|p| !p.exe.as_deref().is_some_and(|e| service_bins.iter().any(|b| b.contains(&e.to_lowercase()))))
                .map(|p| p.name.as_str())
                .collect();
            if !loose.is_empty() && !services.is_empty() {
                warnings.push(format!(
                    "{} also runs outside its service; that copy stops when the user signs out or restarts.",
                    loose.join(", ")
                ));
            }
        }
        let mut extra = BTreeMap::new();
        extra.insert("services".into(), services.iter().map(|s| s.name.as_str()).collect::<Vec<_>>().join(&SEP.to_string()));
        let n = services.len();
        let summary = format!("Stop and disable {n} service{} of {}", if n == 1 { "" } else { "s" }, app.name);
        Ok(plan(self.meta.id, app, summary, items, extra, warnings))
    }

    fn apply(
        &self,
        ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        progress: &dyn Fn(Progress),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        require_admin(ctx)?;
        let started = UtcTimestamp::now();
        let app = app_arg(&plan.args)?;
        let det = detect_one(app);
        let names = listed(plan, "services");
        let mut records = state::load();
        let mut items = Vec::new();
        for (done, name) in names.iter().enumerate() {
            if cancelled() {
                break;
            }
            progress(Progress { current: name.clone(), done, total: names.len() });
            let service = det.as_ref().and_then(|d| d.services.iter().find(|s| &s.name == name));
            let result = match service {
                None => Err(format!("{name} is no longer a service of {}", app.name)),
                Some(s) => disable_service(&app.name, s, &mut records),
            };
            items.push(item(name, result));
            state::save(&records).map_err(CheckError::Other)?;
        }
        Ok(outcome(plan, started, items, false, approved_by))
    }
}

fn disable_service(app: &str, s: &Service, records: &mut state::Records) -> Result<(), String> {
    match s.kind {
        #[cfg(windows)]
        ServiceKind::Windows => {
            let (raw, delayed, running) = crate::win::service_config(&s.name)?;
            if raw != crate::win::START_DISABLED {
                state::remember(
                    records,
                    app,
                    Previous {
                        service: s.name.clone(),
                        kind: s.kind,
                        start: Some(raw),
                        delayed,
                        enabled: None,
                        was_running: running,
                        disabled_at: UtcTimestamp::now(),
                    },
                );
            }
            crate::win::stop_and_set_start(&s.name, crate::win::START_DISABLED, false, true)
        }
        #[cfg(target_os = "linux")]
        ServiceKind::Systemd => {
            let (enabled, active) = crate::linux::unit_state(&s.name);
            if enabled != "masked" && enabled != "disabled" {
                state::remember(
                    records,
                    app,
                    Previous {
                        service: s.name.clone(),
                        kind: s.kind,
                        start: None,
                        delayed: false,
                        enabled: Some(enabled),
                        was_running: active,
                        disabled_at: UtcTimestamp::now(),
                    },
                );
            }
            crate::linux::systemctl(&["disable", "--now"], &s.name)
        }
        #[allow(unreachable_patterns)]
        _ => {
            let _ = (app, records);
            Err("not supported on this platform".into())
        }
    }
}

pub struct Enable {
    meta: ActionMeta,
}

impl Enable {
    pub fn new() -> Self {
        Self {
            meta: ActionMeta {
                id: "sw.remote.enable",
                title: "Switch back on",
                domain: Domain::Software,
                targets: Targets::ALL,
                description: "Restores the start type the app's services had before they were disabled, and starts \
                              the ones that were running.",
                requires_admin: true,
                reversible: true,
            },
        }
    }
}

impl Default for Enable {
    fn default() -> Self {
        Self::new()
    }
}

impl Action for Enable {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, _ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let app = app_arg(args)?;
        let records = state::load().remove(&app.name).unwrap_or_default();
        let mut items: Vec<PlanItem> = records
            .iter()
            .map(|p| PlanItem { name: p.service.clone(), from: Some("disabled".into()), to: Some(previous_label(p)) })
            .collect();
        let mut warnings = Vec::new();
        if items.is_empty() {
            // Disabled some other way: offer to set them to start on demand.
            let det = detect_one(app);
            items = det
                .iter()
                .flat_map(|d| d.services.iter())
                .filter(|s| s.start == StartType::Disabled)
                .map(|s| PlanItem { name: s.name.clone(), from: Some("disabled".into()), to: Some("starts on demand".into()) })
                .collect();
            if !items.is_empty() {
                warnings.push("Al-Khandaq did not disable these, so their earlier setting is unknown; they will start on demand.".into());
            }
        }
        let mut extra = BTreeMap::new();
        extra.insert("services".into(), items.iter().map(|i| i.name.as_str()).collect::<Vec<_>>().join(&SEP.to_string()));
        let n = items.len();
        let summary = format!("Switch {n} service{} of {} back on", if n == 1 { "" } else { "s" }, app.name);
        Ok(plan(self.meta.id, app, summary, items, extra, warnings))
    }

    fn apply(
        &self,
        ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        progress: &dyn Fn(Progress),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        require_admin(ctx)?;
        let started = UtcTimestamp::now();
        let app = app_arg(&plan.args)?;
        let det = detect_one(app);
        let names = listed(plan, "services");
        let mut records = state::load();
        let mut items = Vec::new();
        for (done, name) in names.iter().enumerate() {
            if cancelled() {
                break;
            }
            progress(Progress { current: name.clone(), done, total: names.len() });
            let previous = records.get(&app.name).and_then(|l| l.iter().find(|p| &p.service == name)).cloned();
            let service = det.as_ref().and_then(|d| d.services.iter().find(|s| &s.name == name));
            let result = match (service, previous) {
                (None, _) => Err(format!("{name} is no longer a service of {}", app.name)),
                (Some(s), prev) => enable_service(s, prev.as_ref()),
            };
            if result.is_ok() {
                state::forget(&mut records, &app.name, name);
            }
            items.push(item(name, result));
            state::save(&records).map_err(CheckError::Other)?;
        }
        Ok(outcome(plan, started, items, false, approved_by))
    }
}

fn enable_service(s: &Service, prev: Option<&Previous>) -> Result<(), String> {
    match s.kind {
        #[cfg(windows)]
        ServiceKind::Windows => {
            let start = prev.and_then(|p| p.start).unwrap_or(crate::win::START_MANUAL);
            let delayed = prev.is_some_and(|p| p.delayed);
            crate::win::stop_and_set_start(&s.name, start, delayed, false)?;
            if prev.is_some_and(|p| p.was_running) {
                crate::win::start_service(&s.name)?;
            }
            Ok(())
        }
        #[cfg(target_os = "linux")]
        ServiceKind::Systemd => {
            if prev.is_none_or(|p| p.enabled.as_deref() == Some("enabled")) {
                crate::linux::systemctl(&["enable"], &s.name)?;
            }
            if prev.is_some_and(|p| p.was_running) {
                crate::linux::systemctl(&["start"], &s.name)?;
            }
            Ok(())
        }
        #[allow(unreachable_patterns)]
        _ => {
            let _ = prev;
            Err("not supported on this platform".into())
        }
    }
}

pub struct Uninstall {
    meta: ActionMeta,
}

impl Uninstall {
    pub fn new() -> Self {
        Self {
            meta: ActionMeta {
                id: "sw.remote.uninstall",
                title: "Uninstall",
                domain: Domain::Software,
                targets: Targets::ALL,
                description: "Runs the app's own uninstaller (from its Windows Uninstall entry) or removes its package \
                              with apt-get, snap or flatpak. Runs silently only when the vendor provides a quiet uninstall.",
                requires_admin: true,
                reversible: false,
            },
        }
    }
}

impl Default for Uninstall {
    fn default() -> Self {
        Self::new()
    }
}

/// One uninstall command: an absolute program and its argument list, never a
/// string for a shell or a `PATH` lookup.
#[derive(Debug, Clone, PartialEq)]
pub struct Uninstaller {
    pub program: PathBuf,
    pub args: Vec<String>,
    /// Windows: the vendor's argument text, passed verbatim instead of
    /// `args` (see `win::Command::raw`).
    pub raw: Option<String>,
    /// Runs without prompts (no window to answer).
    pub quiet: bool,
}

impl Uninstaller {
    /// Exactly what runs, for the plan and the apply-time comparison.
    pub fn display(&self) -> String {
        let program = format!("\"{}\"", self.program.display());
        if let Some(raw) = &self.raw {
            return if raw.is_empty() { program } else { format!("{program} {raw}") };
        }
        let quote = |s: &str| if s.is_empty() || s.contains(char::is_whitespace) { format!("\"{s}\"") } else { s.to_string() };
        std::iter::once(program).chain(self.args.iter().map(|a| quote(a))).collect::<Vec<_>>().join(" ")
    }
}

/// apt-get, snap or flatpak by absolute path, with `--` before a validated id.
fn package_tool(tool: &str, valid: fn(&str) -> bool, args: &[&str], i: &Installed) -> Result<Uninstaller, String> {
    if !valid(&i.name) {
        return Err(format!("{:?} is not a valid {tool} package name; refusing to pass it to {tool}.", i.name));
    }
    #[cfg(unix)]
    let program = khandaq_core::safe::unix::system_binary(tool).unwrap_or_else(|| PathBuf::from(format!("/usr/bin/{tool}")));
    #[cfg(not(unix))]
    let program = PathBuf::from(format!("/usr/bin/{tool}"));
    let args = args.iter().copied().chain(["--", i.name.as_str()]).map(String::from).collect();
    Ok(Uninstaller { program, args, raw: None, quiet: true })
}

/// Why a per-user install is not removed with administrator rights.
fn per_user_refusal(i: &Installed, owner: &str) -> String {
    match i.source {
        InstallSource::Flatpak => format!(
            "{} is a flatpak installed for one user only ({owner}). That user controls it, so Al-Khandaq will not remove it as root. \
             Ask them to run: flatpak uninstall --user {}",
            i.name, i.name
        ),
        _ => {
            #[cfg(windows)]
            let owner = crate::win::account_label(owner);
            format!(
                "{} is installed for one user only ({owner}). That user controls its uninstaller, so Al-Khandaq will not run it \
                 with administrator rights. Sign in as that user and remove it from Settings > Apps.",
                i.name
            )
        }
    }
}

/// What removes one installed entry, or why Al-Khandaq refuses to.
pub fn uninstall_command(i: &Installed) -> Result<Uninstaller, String> {
    use khandaq_core::safe::ids;
    if let Some(owner) = &i.per_user {
        return Err(per_user_refusal(i, owner));
    }
    match i.source {
        #[cfg(windows)]
        InstallSource::Registry => {
            crate::win::uninstaller(i).map(|c| Uninstaller { program: c.program, args: c.args, raw: c.raw, quiet: c.quiet })
        }
        #[cfg(not(windows))]
        InstallSource::Registry => Err("Windows uninstall entries can only be removed on Windows.".into()),
        InstallSource::Dpkg => package_tool("apt-get", ids::dpkg_package, &["remove", "-y"], i),
        InstallSource::Snap => package_tool("snap", ids::snap_name, &["remove"], i),
        InstallSource::Flatpak => package_tool("flatpak", ids::flatpak_app, &["uninstall", "-y", "--noninteractive", "--system"], i),
    }
}

impl Action for Uninstall {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, _ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let app = app_arg(args)?;
        let det = detect_one(app);
        let mut items = Vec::new();
        let mut extra = BTreeMap::new();
        let mut warnings = Vec::new();
        let entries: Vec<&Installed> = det.iter().flat_map(|d| d.installed.iter()).collect();
        for (n, i) in entries.iter().enumerate() {
            let un = match uninstall_command(i) {
                Ok(un) => un,
                Err(reason) => {
                    warnings.push(reason);
                    continue;
                }
            };
            let command = un.display();
            let label = match &i.version {
                Some(v) => format!("{} {v}", i.name),
                None => i.name.clone(),
            };
            items.push(PlanItem { name: label, from: Some("installed".into()), to: Some(format!("removed by running {command}")) });
            warnings.push(format!("Runs: {command}"));
            if !un.quiet {
                warnings.push(format!("{}'s uninstaller opens its own window; follow its steps there.", i.name));
                if interactive_blocked() {
                    warnings.push(
                        "That window cannot appear from the background service. Start the uninstall from Settings > Apps instead.".into(),
                    );
                }
            }
            extra.insert(format!("cmd.{n}"), command);
            extra.insert(format!("key.{n}"), i.key.clone());
        }
        if app.category == crate::catalogue::Category::Stalkerware {
            warnings
                .push("Whoever installed this app may notice that it is gone. If you feel unsafe, talk to a support service first.".into());
        }
        if items.is_empty() && warnings.is_empty() {
            warnings.push(format!("{} is not installed through Windows or a package manager; nothing to uninstall.", app.name));
        }
        if app.session_log.is_some() && !items.is_empty() {
            // Its connection log may stay behind: the sessions finding changes
            // from a warning to a leftover note, so read it again too.
            extra.insert("rescan".into(), "sw.remote.sessions".into());
        }
        let summary = format!("Uninstall {}", app.name);
        let mut p = plan(self.meta.id, app, summary, items, extra, warnings);
        p.reboot_may_be_required = cfg!(windows) && !p.items.is_empty();
        Ok(p)
    }

    fn apply(
        &self,
        ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        progress: &dyn Fn(Progress),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        require_admin(ctx)?;
        let started = UtcTimestamp::now();
        let app = app_arg(&plan.args)?;
        let det = detect_one(app);
        // Commands the fresh detection would produce, by installed key.
        let current: BTreeMap<String, (Result<Uninstaller, String>, String)> =
            det.iter().flat_map(|d| d.installed.iter()).map(|i| (i.key.clone(), (uninstall_command(i), i.name.clone()))).collect();
        let jobs: Vec<(String, String)> = plan
            .args
            .iter()
            .filter_map(|(k, v)| {
                k.strip_prefix("cmd.").map(|n| (v.clone(), plan.args.get(&format!("key.{n}")).cloned().unwrap_or_default()))
            })
            .collect();
        let mut items = Vec::new();
        let mut reboot = false;
        for (done, (command, key)) in jobs.iter().enumerate() {
            if cancelled() {
                break;
            }
            let Some((fresh, name)) = current.get(key) else {
                items.push(item(key, Err("no longer installed".into())));
                continue;
            };
            progress(Progress { current: name.clone(), done, total: jobs.len() });
            // Validated again now; the plan's text is only compared, never run.
            let result = match fresh {
                Err(reason) => Err(reason.clone()),
                Ok(un) if &un.display() != command => Err("the uninstall command changed since the plan; plan again".into()),
                Ok(un) if !un.quiet && interactive_blocked() => {
                    Err("needs a desktop session to show the uninstaller; use Settings > Apps".into())
                }
                Ok(un) => run_uninstall(un, cancelled).map(|r| reboot |= r),
            };
            items.push(item(name, result));
        }
        Ok(outcome(plan, started, items, reboot, approved_by))
    }
}

fn interactive_blocked() -> bool {
    #[cfg(windows)]
    return crate::win::in_service_session();
    #[cfg(not(windows))]
    false
}

/// Runs one uninstall command; `Ok(true)` when it asks for a restart.
fn run_uninstall(un: &Uninstaller, cancelled: &dyn Fn() -> bool) -> Result<bool, String> {
    let timeout = Duration::from_secs(if un.quiet { 30 * 60 } else { 60 * 60 });
    let mut cmd = std::process::Command::new(&un.program);
    match &un.raw {
        // Verbatim, as the vendor wrote it; `args` would re-quote it.
        #[cfg(windows)]
        Some(raw) => {
            if !raw.is_empty() {
                std::os::windows::process::CommandExt::raw_arg(&mut cmd, raw);
            }
        }
        _ => {
            cmd.args(&un.args);
        }
    }
    #[cfg(not(windows))]
    cmd.env("DEBIAN_FRONTEND", "noninteractive");
    // apt-get/flatpak removals write the OS tree: outside the agent's unit sandbox (Linux).
    let mut cmd = khandaq_core::host_exec::outside_agent_sandbox(cmd);
    let status = crate::procs::run(&mut cmd, timeout, cancelled)?;
    match status.code() {
        Some(0) => Ok(false),
        // MSI: restart required / restart started.
        Some(3010) | Some(1641) => Ok(true),
        Some(code) => Err(format!("uninstaller exited with code {code}")),
        None => Err("uninstaller was terminated".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(name: &str, source: InstallSource) -> Installed {
        Installed {
            name: name.into(),
            version: None,
            publisher: None,
            location: None,
            uninstall: None,
            quiet_uninstall: None,
            source,
            key: name.into(),
            product_code: None,
            per_user: None,
        }
    }

    /// Regression for P0-5: ids are validated and follow `--`, as an argv.
    #[test]
    fn linux_removals_end_options_and_validate_ids() {
        let un = uninstall_command(&package("anydesk", InstallSource::Dpkg)).unwrap();
        assert!(un.program.to_string_lossy().starts_with('/'));
        assert_eq!(un.args, ["remove", "-y", "--", "anydesk"]);
        let un = uninstall_command(&package("com.anydesk.Anydesk", InstallSource::Flatpak)).unwrap();
        assert_eq!(un.args, ["uninstall", "-y", "--noninteractive", "--system", "--", "com.anydesk.Anydesk"]);
        assert_eq!(uninstall_command(&package("anydesk", InstallSource::Snap)).unwrap().args, ["remove", "--", "anydesk"]);
        let evil = package("com.anydesk.Anydesk --all --delete-data", InstallSource::Flatpak);
        assert!(uninstall_command(&evil).unwrap_err().contains("not a valid flatpak"));
        assert!(uninstall_command(&package("--purge", InstallSource::Dpkg)).is_err());
        assert!(uninstall_command(&package("-h", InstallSource::Snap)).is_err());
    }

    /// Regression for P0-1 and P0-5: per-user installs never run as SYSTEM or root.
    #[test]
    fn per_user_installs_are_refused() {
        let mut flatpak = package("com.anydesk.Anydesk", InstallSource::Flatpak);
        flatpak.per_user = Some("/home/bob".into());
        let err = uninstall_command(&flatpak).unwrap_err();
        assert!(err.contains("flatpak uninstall --user com.anydesk.Anydesk"), "{err}");
        let mut hku = package("AnyDesk", InstallSource::Registry);
        hku.quiet_uninstall = Some(r#""C:\Users\bob\x.exe" /S"#.into());
        hku.per_user = Some("S-1-5-21-1-2-3-1001".into());
        assert!(uninstall_command(&hku).unwrap_err().contains("installed for one user only"));
    }

    #[test]
    fn display_quotes_what_runs() {
        let un =
            Uninstaller { program: PathBuf::from("/usr/bin/apt-get"), args: vec!["remove".into(), "a b".into()], raw: None, quiet: true };
        assert_eq!(un.display(), r#""/usr/bin/apt-get" remove "a b""#);
        let nsis = Uninstaller {
            program: PathBuf::from(r"C:\Program Files\A\uninst.exe"),
            args: vec!["/S".into(), r"_?=C:\Program".into(), r"Files\A".into()],
            raw: Some(r"/S _?=C:\Program Files\A".into()),
            quiet: true,
        };
        assert_eq!(nsis.display(), r#""C:\Program Files\A\uninst.exe" /S _?=C:\Program Files\A"#, "never re-quoted");
    }

    #[test]
    fn previous_labels() {
        let p = Previous {
            service: "TeamViewer".into(),
            kind: ServiceKind::Windows,
            start: Some(2),
            delayed: true,
            enabled: None,
            was_running: true,
            disabled_at: UtcTimestamp::now(),
        };
        assert_eq!(previous_label(&p), "starts automatically (delayed), running");
    }

    #[test]
    fn unknown_app_is_an_error() {
        let ctx = CheckContext::detect();
        let mut args = BTreeMap::new();
        args.insert("app".to_string(), "No Such App".to_string());
        assert!(Disable::new().plan(&ctx, &args).is_err());
        assert!(Uninstall::new().plan(&ctx, &BTreeMap::new()).is_err());
    }
}
