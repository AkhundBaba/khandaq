//! `os.persistence.disable` and `os.persistence.enable`: turn one start-up
//! item off and back on.
//!
//! The persistence checks list what starts by itself (scheduled tasks, Run
//! keys, Startup-folder files, systemd units, autostart entries, launch
//! agents). Almost all of it is legitimate vendor software, so nothing here
//! acts in a batch and nothing is deleted:
//!
//! - one item per plan (`kind` + `id`, a single value), approved by an
//!   administrator like every action;
//! - items that belong to the operating system (signed by Microsoft, shipped
//!   by the distribution's packages, Apple's own) and Al-Khandaq's own are
//!   refused with a reason;
//! - the plan says what the item is ("probably legitimate: signed by ASUSTeK
//!   Computer Inc.") and points at the other route, "this is expected"
//!   (accepting the finding), which leaves it running;
//! - before anything changes, what is needed to put it back is written to a
//!   journal (`startup-disabled.json` in the agent's state folder);
//!   `os.persistence.enable` reads it and restores exactly that;
//! - both are audited like every action.
//!
//! What "off" means per kind: a scheduled task is set disabled; a Run-key
//! value is removed (its type and data are in the journal); a Startup-folder
//! file or a user autostart entry is renamed to `<name>.khandaq-off`; a
//! systemd unit is disabled with `systemctl disable` (a running instance is
//! left running); a launchd job is disabled with `launchctl disable`; a
//! Windows service set to start automatically is set to start manually
//! (`sc.exe config`; a running service is left running, and anything that
//! needs it can still start it).

use std::collections::BTreeMap;
use std::path::PathBuf;

use khandaq_core::{
    Action, ActionMeta, ActionOutcome, ActionPlan, CheckContext, CheckError, Domain, ItemOutcome, PlanItem, Progress, Targets,
};
use khandaq_time::UtcTimestamp;
use serde::{Deserialize, Serialize};

#[cfg(unix)]
mod unix;
#[cfg(target_os = "macos")]
pub(crate) use unix::mac;
#[cfg(windows)]
mod windows;

pub const DISABLE_ID: &str = "os.persistence.disable";
pub const ENABLE_ID: &str = "os.persistence.enable";
/// Suffix of a file or entry turned off by renaming.
pub const OFF_SUFFIX: &str = ".khandaq-off";

/// What kind of start-up item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    ScheduledTask,
    RunKey,
    StartupFile,
    SystemdUnit,
    Autostart,
    LaunchAgent,
    /// A Windows service that starts automatically.
    Service,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::ScheduledTask => "scheduled_task",
            Kind::RunKey => "run_key",
            Kind::StartupFile => "startup_file",
            Kind::SystemdUnit => "systemd_unit",
            Kind::Autostart => "autostart",
            Kind::LaunchAgent => "launch_agent",
            Kind::Service => "service",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Kind::ScheduledTask, Kind::RunKey, Kind::StartupFile, Kind::SystemdUnit, Kind::Autostart, Kind::LaunchAgent, Kind::Service]
            .into_iter()
            .find(|k| k.as_str() == s)
    }

    /// Words for messages.
    fn noun(self) -> &'static str {
        match self {
            Kind::ScheduledTask => "scheduled task",
            Kind::RunKey => "start-up entry",
            Kind::StartupFile => "Startup-folder item",
            Kind::SystemdUnit => "systemd unit",
            Kind::Autostart => "autostart entry",
            Kind::LaunchAgent => "launch agent",
            Kind::Service => "service",
        }
    }

    /// Whether this kind exists on `family`.
    pub fn on(self, windows: bool, macos: bool) -> bool {
        match self {
            Kind::ScheduledTask | Kind::RunKey | Kind::StartupFile | Kind::Service => windows,
            Kind::SystemdUnit => !windows && !macos,
            Kind::Autostart => !windows && !macos,
            Kind::LaunchAgent => macos,
        }
    }
}

/// One item: its kind and the id the persistence checks give it.
///
/// `id` by kind: scheduled task `\Folder\Name`; Run key `HKLM|<subkey>|<value>`
/// or `HKCU:<user>|<subkey>|<value>`; Startup file and autostart entry the
/// full path; systemd unit `name.service`; launch agent the plist path;
/// Windows service its service name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemRef {
    pub kind: Kind,
    pub id: String,
}

impl ItemRef {
    pub fn from_args(args: &BTreeMap<String, String>) -> Result<Self, CheckError> {
        let kind = args.get("kind").ok_or_else(|| CheckError::Other("missing argument: kind".into()))?;
        let kind = Kind::parse(kind).ok_or_else(|| CheckError::Other(format!("unknown kind {kind:?}")))?;
        let id = args.get("id").ok_or_else(|| CheckError::Other("missing argument: id".into()))?.trim().to_string();
        // One item at a time: no lists, no wildcards, no control characters.
        if id.is_empty() || id.contains(['\n', '\r', '\0', '*', '?']) {
            return Err(CheckError::Other("one start-up item at a time: the id must name a single item".into()));
        }
        Ok(Self { kind, id })
    }

    pub fn key(&self) -> String {
        format!("{}|{}", self.kind.as_str(), self.id)
    }
}

/// What a backend found about an item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inspected {
    /// What it runs.
    pub command: String,
    /// Currently starts by itself.
    pub enabled: bool,
    /// Who signed (or, on Linux, which package owns) the program, when known.
    pub vendor: Option<String>,
    /// The operating system's own (Microsoft-signed, a distribution package, Apple's).
    pub os_owned: bool,
    /// Short note for the plan, e.g. "from a user-writable folder".
    pub note: Option<String>,
}

/// What it takes to put an item back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "how", rename_all = "snake_case")]
pub enum Undo {
    /// A scheduled task that was enabled.
    TaskWasEnabled,
    /// A registry value that was removed: its type number and data as hex.
    RunValue { vtype: u32, data_hex: String },
    /// A file renamed from `from` to `to`.
    Renamed { from: PathBuf, to: PathBuf },
    /// A systemd unit that was `enabled` (or another state to restore with `enable`).
    UnitWasEnabled,
    /// A launchd job in `domain` (`system` or `gui/<uid>`) with this label.
    JobWasEnabled { domain: String, label: String },
    /// A Windows service that started `auto` or `delayed-auto` (the `sc.exe config start=` word).
    ServiceStart { start: String },
}

/// The operations on the real machine, behind a trait so the rules above are
/// tested with fixtures.
pub trait Backend: Send + Sync {
    /// `Ok(None)`: no such item.
    fn inspect(&self, item: &ItemRef) -> Result<Option<Inspected>, String>;
    /// Turns the item off; returns what puts it back.
    fn disable(&self, item: &ItemRef) -> Result<Undo, String>;
    /// Puts it back.
    fn restore(&self, item: &ItemRef, undo: &Undo) -> Result<(), String>;
}

/// The backend for this machine.
pub fn system_backend() -> Box<dyn Backend> {
    #[cfg(windows)]
    return Box::new(windows::System);
    #[cfg(unix)]
    return Box::new(unix::System);
}

/// One recorded change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub kind: Kind,
    pub id: String,
    /// What a person calls it.
    pub name: String,
    pub undo: Undo,
    pub disabled_at: UtcTimestamp,
    pub approved_by: String,
}

/// The journal of items turned off, as JSON.
#[derive(Debug, Clone)]
pub struct Journal {
    path: PathBuf,
}

impl Journal {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// `state/startup-disabled.json` in the agent's data folder.
    pub fn standard() -> Self {
        #[cfg(windows)]
        let root =
            std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData")).join("Al-Khandaq");
        #[cfg(target_os = "macos")]
        let root = PathBuf::from("/Library/Application Support/Al-Khandaq");
        #[cfg(all(unix, not(target_os = "macos")))]
        let root = PathBuf::from("/var/lib/khandaq");
        Self::new(root.join("state").join("startup-disabled.json"))
    }

    pub fn load(&self) -> BTreeMap<String, Record> {
        // path-ok: the agent's own undo records.
        std::fs::read_to_string(&self.path).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }

    pub fn save(&self, records: &BTreeMap<String, Record>) -> Result<(), String> {
        if let Some(dir) = self.path.parent() {
            // path-ok: the agent's own state folder (SYSTEM/root only).
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let text = serde_json::to_string_pretty(records).map_err(|e| e.to_string())?;
        let tmp = self.path.with_extension("json.tmp");
        // path-ok: the agent's own state folder (SYSTEM/root only).
        std::fs::write(&tmp, text).map_err(|e| format!("{}: {e}", tmp.display()))?;
        // path-ok: the agent's own state folder (SYSTEM/root only).
        std::fs::rename(&tmp, &self.path).map_err(|e| format!("{}: {e}", self.path.display()))
    }
}

/// Why an item must not be turned off from here, if so.
pub fn refusal(item: &ItemRef, found: &Inspected) -> Option<String> {
    if found.os_owned {
        let who = found.vendor.as_deref().map(|v| format!(" ({v})")).unwrap_or_default();
        return Some(format!(
            "This {} belongs to the operating system{who}. Turning it off can break sign-in, updates or security, so Al-Khandaq does not offer it. If you do not expect it, look at what it runs instead: {}",
            item.kind.noun(),
            found.command
        ));
    }
    if crate::runtime::rules().protected.security(found.vendor.as_deref(), &found.command) {
        return Some(format!(
            "This {} belongs to security software{}. Turning it off could leave this computer unprotected, so Al-Khandaq does not offer it.",
            item.kind.noun(),
            found.vendor.as_deref().map(|v| format!(" ({v})")).unwrap_or_default()
        ));
    }
    let c = found.command.to_ascii_lowercase();
    if c.contains("khandaq") {
        return Some(
            "This is Al-Khandaq itself; turning it off would stop the protection. Uninstall it from the installer if you want it gone."
                .into(),
        );
    }
    None
}

/// The plan's text: what it is, whether it is probably legitimate, what turning it off does, and the other route.
pub fn explanation(item: &ItemRef, name: &str, found: &Inspected) -> Vec<String> {
    let mut out = Vec::new();
    out.push(match &found.vendor {
        Some(v) => format!("Probably legitimate: {} is provided by {v}.", quote(name)),
        None => format!(
            "Nobody could be identified as the maker of {}: it is not signed. Check where it came from before keeping it.",
            quote(name)
        ),
    });
    if let Some(n) = &found.note {
        out.push(format!("Note: {n}."));
    }
    out.push(format!(
        "Turning it off only stops this {} from starting by itself; nothing is deleted. \"Turn back on\" restores exactly what is recorded.",
        item.kind.noun()
    ));
    out.push(format!(
        "If you expect {} (it is part of software you use), choose \"This is expected\" instead: it keeps running and stops being listed as a concern.",
        quote(name)
    ));
    out
}

fn quote(s: &str) -> String {
    format!("'{s}'")
}

/// A short, human name for an id: the last path or value part.
pub fn display_name(item: &ItemRef) -> String {
    let id = &item.id;
    let last = match item.kind {
        Kind::RunKey => id.rsplit('|').next().unwrap_or(id),
        _ => id.rsplit(['\\', '/']).next().unwrap_or(id),
    };
    last.to_string()
}

fn require_admin(ctx: &CheckContext) -> Result<(), CheckError> {
    if ctx.is_elevated { Ok(()) } else { Err(CheckError::Other("needs administrator rights".into())) }
}

fn applicable(item: &ItemRef) -> Result<(), CheckError> {
    let p = khandaq_core::PlatformInfo::detect();
    if item.kind.on(p.is_windows(), p.is_macos()) {
        Ok(())
    } else {
        Err(CheckError::Other(format!("a {} does not exist on this operating system", item.kind.noun())))
    }
}

fn outcome(plan: &ActionPlan, started: UtcTimestamp, items: Vec<ItemOutcome>, approved_by: &str) -> ActionOutcome {
    ActionOutcome {
        action_id: plan.action_id.clone(),
        status: ActionOutcome::status_from(&items),
        started_at: started,
        finished_at: UtcTimestamp::now(),
        items,
        reboot_required: false,
        approved_by: approved_by.into(),
    }
}

fn pass_args(args: &BTreeMap<String, String>, item: &ItemRef) -> BTreeMap<String, String> {
    let mut out = args.clone();
    out.insert("kind".into(), item.kind.as_str().into());
    out.insert("id".into(), item.id.clone());
    out
}

fn backend_and_journal() -> (Box<dyn Backend>, Journal) {
    (system_backend(), Journal::standard())
}

/// `os.persistence.disable`.
pub struct Disable {
    meta: ActionMeta,
    parts: Option<(Box<dyn Backend>, Journal)>,
}

impl Disable {
    pub fn new() -> Self {
        Self {
            meta: ActionMeta {
                id: DISABLE_ID,
                title: "Turn off this start-up item",
                domain: Domain::Os,
                targets: Targets::ALL,
                description: "Stops one scheduled task, start-up entry, Startup-folder item, automatic service, systemd unit, autostart entry or launch agent from starting by itself. \
                              One item at a time; nothing is deleted; what is needed to put it back is recorded. Operating-system items, security software \
                              (recognised by its signer or folder name, so a vendor's other products are refused too) and Al-Khandaq itself are refused.",
                requires_admin: true,
                reversible: true,
            },
            parts: None,
        }
    }

    #[cfg(test)]
    fn with(backend: Box<dyn Backend>, journal: Journal) -> Self {
        Self { parts: Some((backend, journal)), ..Self::new() }
    }
}

impl Default for Disable {
    fn default() -> Self {
        Self::new()
    }
}

fn plan_disable(backend: &dyn Backend, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
    let item = ItemRef::from_args(args)?;
    applicable(&item)?;
    let found = backend
        .inspect(&item)
        .map_err(CheckError::Other)?
        .ok_or_else(|| CheckError::Other(format!("{} no longer exists", quote(&display_name(&item)))))?;
    if let Some(why) = refusal(&item, &found) {
        return Err(CheckError::Other(why));
    }
    let name = display_name(&item);
    if !found.enabled {
        return Ok(ActionPlan {
            action_id: DISABLE_ID.into(),
            args: pass_args(args, &item),
            summary: format!("{} is already off", quote(&name)),
            items: Vec::new(),
            reboot_may_be_required: false,
            warnings: Vec::new(),
            planned_at: UtcTimestamp::now(),
        });
    }
    Ok(ActionPlan {
        action_id: DISABLE_ID.into(),
        args: pass_args(args, &item),
        summary: format!("Turn off the {} {}", item.kind.noun(), quote(&name)),
        items: vec![PlanItem {
            name: name.clone(),
            from: Some(format!("starts by itself: {}", found.command)),
            to: Some("does not start by itself".into()),
        }],
        reboot_may_be_required: false,
        warnings: explanation(&item, &name, &found),
        planned_at: UtcTimestamp::now(),
    })
}

fn apply_disable(
    backend: &dyn Backend,
    journal: &Journal,
    plan: &ActionPlan,
    approved_by: &str,
    cancelled: &dyn Fn() -> bool,
) -> Result<ActionOutcome, CheckError> {
    let started = UtcTimestamp::now();
    if plan.items.is_empty() || cancelled() {
        return Ok(outcome(plan, started, Vec::new(), approved_by));
    }
    // The plan is only a request: what it names is looked at again, with the same refusals.
    let item = ItemRef::from_args(&plan.args)?;
    applicable(&item)?;
    let name = display_name(&item);
    let found = backend
        .inspect(&item)
        .map_err(CheckError::Other)?
        .ok_or_else(|| CheckError::Other(format!("{} no longer exists", quote(&name))))?;
    if let Some(why) = refusal(&item, &found) {
        return Err(CheckError::Other(why));
    }
    let result = (|| {
        let mut records = journal.load();
        if records.contains_key(&item.key()) {
            return Err("this item is already turned off from here; turn it back on first".to_string());
        }
        let undo = backend.disable(&item)?;
        records.insert(
            item.key(),
            Record {
                kind: item.kind,
                id: item.id.clone(),
                name: name.clone(),
                undo: undo.clone(),
                disabled_at: UtcTimestamp::now(),
                approved_by: approved_by.into(),
            },
        );
        if let Err(e) = journal.save(&records) {
            // Without the record the change could not be undone: put it back at once.
            let back = backend.restore(&item, &undo);
            return Err(format!(
                "could not record how to undo it ({e}); {}",
                if back.is_ok() { "nothing was changed" } else { "and putting it back failed too" }
            ));
        }
        Ok(())
    })();
    Ok(outcome(plan, started, vec![ItemOutcome { name, succeeded: result.is_ok(), detail: result.err() }], approved_by))
}

impl Action for Disable {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, _ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        match &self.parts {
            Some((b, _)) => plan_disable(b.as_ref(), args),
            None => plan_disable(system_backend().as_ref(), args),
        }
    }

    fn apply(
        &self,
        ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        _progress: &dyn Fn(Progress),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        require_admin(ctx)?;
        match &self.parts {
            Some((b, j)) => apply_disable(b.as_ref(), j, plan, approved_by, cancelled),
            None => {
                let (b, j) = backend_and_journal();
                apply_disable(b.as_ref(), &j, plan, approved_by, cancelled)
            }
        }
    }
}

/// `os.persistence.enable`: puts back what `os.persistence.disable` turned off.
pub struct Enable {
    meta: ActionMeta,
    parts: Option<(Box<dyn Backend>, Journal)>,
}

impl Enable {
    pub fn new() -> Self {
        Self {
            meta: ActionMeta {
                id: ENABLE_ID,
                title: "Turn back on",
                domain: Domain::Os,
                targets: Targets::ALL,
                description: "Puts back a start-up item that Al-Khandaq turned off, exactly as recorded when it was turned off.",
                requires_admin: true,
                reversible: true,
            },
            parts: None,
        }
    }

    #[cfg(test)]
    fn with(backend: Box<dyn Backend>, journal: Journal) -> Self {
        Self { parts: Some((backend, journal)), ..Self::new() }
    }
}

impl Default for Enable {
    fn default() -> Self {
        Self::new()
    }
}

fn plan_enable(journal: &Journal, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
    let item = ItemRef::from_args(args)?;
    let records = journal.load();
    let rec = records.get(&item.key()).ok_or_else(|| {
        CheckError::Other(format!("Al-Khandaq has not turned off {}; there is nothing to put back", quote(&display_name(&item))))
    })?;
    Ok(ActionPlan {
        action_id: ENABLE_ID.into(),
        args: pass_args(args, &item),
        summary: format!("Turn the {} {} back on", rec.kind.noun(), quote(&rec.name)),
        items: vec![PlanItem {
            name: rec.name.clone(),
            from: Some("does not start by itself".into()),
            to: Some(format!("starts by itself again (turned off {} by {})", rec.disabled_at.strftime("%Y-%m-%d"), rec.approved_by)),
        }],
        reboot_may_be_required: false,
        warnings: Vec::new(),
        planned_at: UtcTimestamp::now(),
    })
}

fn apply_enable(
    backend: &dyn Backend,
    journal: &Journal,
    plan: &ActionPlan,
    approved_by: &str,
    cancelled: &dyn Fn() -> bool,
) -> Result<ActionOutcome, CheckError> {
    let started = UtcTimestamp::now();
    if plan.items.is_empty() || cancelled() {
        return Ok(outcome(plan, started, Vec::new(), approved_by));
    }
    let item = ItemRef::from_args(&plan.args)?;
    let mut records = journal.load();
    let rec = records.get(&item.key()).cloned().ok_or_else(|| CheckError::Other("nothing recorded to put back".into()))?;
    let result = backend.restore(&item, &rec.undo).and_then(|()| {
        records.remove(&item.key());
        journal.save(&records)
    });
    Ok(outcome(plan, started, vec![ItemOutcome { name: rec.name, succeeded: result.is_ok(), detail: result.err() }], approved_by))
}

impl Action for Enable {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, _ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        match &self.parts {
            Some((_, j)) => plan_enable(j, args),
            None => plan_enable(&Journal::standard(), args),
        }
    }

    fn apply(
        &self,
        ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        _progress: &dyn Fn(Progress),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        require_admin(ctx)?;
        match &self.parts {
            Some((b, j)) => apply_enable(b.as_ref(), j, plan, approved_by, cancelled),
            None => {
                let (b, j) = backend_and_journal();
                apply_enable(b.as_ref(), &j, plan, approved_by, cancelled)
            }
        }
    }
}

/// Both actions.
pub fn actions() -> Vec<Box<dyn Action>> {
    vec![Box::new(Disable::new()), Box::new(Enable::new())]
}

/// A `FixRef` offering to turn off one item, for the persistence checks to attach.
pub fn fix_for(kind: Kind, id: &str) -> khandaq_core::FixRef {
    khandaq_core::FixRef::new(DISABLE_ID).arg("kind", kind.as_str()).arg("id", id)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use khandaq_core::{Edition, OsFamily, PlatformInfo};

    #[derive(Default)]
    struct Fake {
        items: Mutex<BTreeMap<String, Inspected>>,
        log: Mutex<Vec<String>>,
    }

    impl Fake {
        fn with(id: &str, found: Inspected) -> Self {
            let f = Self::default();
            f.items.lock().unwrap().insert(id.into(), found);
            f
        }
    }

    impl Backend for std::sync::Arc<Fake> {
        fn inspect(&self, item: &ItemRef) -> Result<Option<Inspected>, String> {
            Ok(self.items.lock().unwrap().get(&item.id).cloned())
        }
        fn disable(&self, item: &ItemRef) -> Result<Undo, String> {
            self.log.lock().unwrap().push(format!("disable {}", item.id));
            self.items.lock().unwrap().get_mut(&item.id).unwrap().enabled = false;
            Ok(Undo::TaskWasEnabled)
        }
        fn restore(&self, item: &ItemRef, _undo: &Undo) -> Result<(), String> {
            self.log.lock().unwrap().push(format!("restore {}", item.id));
            self.items.lock().unwrap().get_mut(&item.id).unwrap().enabled = true;
            Ok(())
        }
    }

    fn asus() -> Inspected {
        Inspected {
            command: r"C:\Program Files\ASUS\Hotplug\hotplug.exe".into(),
            enabled: true,
            vendor: Some("ASUSTeK Computer Inc.".into()),
            os_owned: false,
            note: None,
        }
    }

    fn args(kind: &str, id: &str) -> BTreeMap<String, String> {
        BTreeMap::from([("kind".to_string(), kind.to_string()), ("id".to_string(), id.to_string())])
    }

    fn ctx(elevated: bool) -> CheckContext {
        // The kinds used in these tests exist on the running OS.
        CheckContext { is_elevated: elevated, platform: PlatformInfo::detect() }
    }

    /// The kind and id of an item that exists on every OS the tests run on.
    fn own_kind() -> (&'static str, &'static str) {
        let p = PlatformInfo::detect();
        if p.is_windows() {
            ("scheduled_task", r"\ASUS Hotplug Controller")
        } else if p.is_macos() {
            ("launch_agent", "/Library/LaunchAgents/com.asus.hotplug.plist")
        } else {
            ("systemd_unit", "asus-hotplug.service")
        }
    }

    fn temp_journal(name: &str) -> Journal {
        let dir = std::env::temp_dir().join(format!("kq-startup-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Journal::new(dir.join("state").join("startup-disabled.json"))
    }

    #[test]
    fn a_plan_says_what_it_is_and_offers_the_other_route() {
        let (kind, id) = own_kind();
        let fake = std::sync::Arc::new(Fake::with(id, asus()));
        let plan = plan_disable(&fake, &args(kind, id)).unwrap();
        assert_eq!(plan.items.len(), 1);
        assert!(
            plan.summary.contains("Hotplug Controller") || plan.summary.contains("hotplug") || plan.summary.contains("asus"),
            "{}",
            plan.summary
        );
        let text = plan.warnings.join("\n");
        assert!(text.contains("Probably legitimate") && text.contains("ASUSTeK Computer Inc."), "{text}");
        assert!(text.contains("This is expected"), "the acceptance route is named: {text}");
        assert!(text.contains("nothing is deleted"));
        assert!(fake.log.lock().unwrap().is_empty(), "planning changes nothing");
    }

    #[test]
    fn an_unsigned_item_is_called_out() {
        let (kind, id) = own_kind();
        let mut unknown = asus();
        unknown.vendor = None;
        let fake = std::sync::Arc::new(Fake::with(id, unknown));
        let text = plan_disable(&fake, &args(kind, id)).unwrap().warnings.join("\n");
        assert!(text.contains("not signed"), "{text}");
    }

    #[test]
    fn operating_system_items_and_ourselves_are_refused() {
        let (kind, id) = own_kind();
        let mut os = asus();
        os.os_owned = true;
        os.vendor = Some("Microsoft Windows".into());
        let e = plan_disable(&std::sync::Arc::new(Fake::with(id, os)), &args(kind, id)).unwrap_err().to_string();
        assert!(e.contains("belongs to the operating system") && e.contains("Microsoft Windows"), "{e}");
        let mut own = asus();
        own.command = r"C:\Program Files\Al-Khandaq\khandaq-tray.exe".into();
        let e = plan_disable(&std::sync::Arc::new(Fake::with(id, own)), &args(kind, id)).unwrap_err().to_string();
        assert!(e.contains("Al-Khandaq itself"), "{e}");
        let mut av = asus();
        av.vendor = Some("CrowdStrike, Inc.".into());
        let e = plan_disable(&std::sync::Arc::new(Fake::with(id, av)), &args(kind, id)).unwrap_err().to_string();
        assert!(e.contains("security software") && e.contains("CrowdStrike"), "{e}");
    }

    /// A Windows service goes through the same plan, record and undo as every kind.
    #[cfg(windows)]
    #[test]
    fn an_automatic_service_is_set_to_manual_and_back() {
        struct Svc(std::sync::Mutex<String>);
        impl Backend for Svc {
            fn inspect(&self, _: &ItemRef) -> Result<Option<Inspected>, String> {
                let start = self.0.lock().unwrap().clone();
                Ok(Some(Inspected { enabled: start != "demand", ..asus() }))
            }
            fn disable(&self, _: &ItemRef) -> Result<Undo, String> {
                let was = std::mem::replace(&mut *self.0.lock().unwrap(), "demand".into());
                Ok(Undo::ServiceStart { start: was })
            }
            fn restore(&self, _: &ItemRef, undo: &Undo) -> Result<(), String> {
                let Undo::ServiceStart { start } = undo else { return Err("wrong undo".into()) };
                *self.0.lock().unwrap() = start.clone();
                Ok(())
            }
        }
        let svc = Svc(std::sync::Mutex::new("delayed-auto".into()));
        let journal = temp_journal("service");
        let a = args("service", "VendorUpdater");
        let plan = plan_disable(&svc, &a).unwrap();
        assert!(plan.summary.contains("service") && plan.summary.contains("VendorUpdater"), "{}", plan.summary);
        assert_eq!(apply_disable(&svc, &journal, &plan, "PC\\admin", &|| false).unwrap().status, khandaq_core::OutcomeStatus::Succeeded);
        assert_eq!(*svc.0.lock().unwrap(), "demand");
        let rec = journal.load().into_values().next().unwrap();
        assert_eq!(rec.undo, Undo::ServiceStart { start: "delayed-auto".into() });
        let eplan = plan_enable(&journal, &a).unwrap();
        assert_eq!(apply_enable(&svc, &journal, &eplan, "PC\\admin", &|| false).unwrap().status, khandaq_core::OutcomeStatus::Succeeded);
        assert_eq!(*svc.0.lock().unwrap(), "delayed-auto", "the exact start type comes back");
        let _ = std::fs::remove_dir_all(journal.path.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn one_item_at_a_time() {
        let (kind, _) = own_kind();
        for bad in ["a\nb", "*", "x?", ""] {
            let e = ItemRef::from_args(&args(kind, bad));
            assert!(e.is_err(), "{bad:?} must be refused");
        }
        assert!(ItemRef::from_args(&args("nonsense", "x")).is_err());
        assert!(ItemRef::from_args(&BTreeMap::new()).is_err());
    }

    #[test]
    fn disable_records_how_to_undo_then_enable_restores() {
        let (kind, id) = own_kind();
        let fake = std::sync::Arc::new(Fake::with(id, asus()));
        let journal = temp_journal("roundtrip");
        let plan = plan_disable(&fake, &args(kind, id)).unwrap();
        let out = apply_disable(&fake, &journal, &plan, "PC\\admin", &|| false).unwrap();
        assert_eq!(out.status, khandaq_core::OutcomeStatus::Succeeded);
        assert_eq!(out.approved_by, "PC\\admin");
        assert!(!fake.items.lock().unwrap()[id].enabled);
        let rec = journal.load().into_values().next().expect("recorded");
        assert_eq!((rec.id.as_str(), rec.approved_by.as_str()), (id, "PC\\admin"));

        // Twice is refused (the first record keeps the original state).
        let again = apply_disable(&fake, &journal, &plan, "PC\\admin", &|| false).unwrap();
        assert_eq!(again.status, khandaq_core::OutcomeStatus::Failed);
        assert!(again.items[0].detail.as_deref().unwrap().contains("already turned off"));

        // Now planning says it is already off, and enabling restores it.
        assert!(plan_disable(&fake, &args(kind, id)).unwrap().items.is_empty());
        let eplan = plan_enable(&journal, &args(kind, id)).unwrap();
        assert!(eplan.summary.contains("back on"));
        let back = apply_enable(&fake, &journal, &eplan, "PC\\admin", &|| false).unwrap();
        assert_eq!(back.status, khandaq_core::OutcomeStatus::Succeeded);
        assert!(fake.items.lock().unwrap()[id].enabled);
        assert!(journal.load().is_empty(), "the record is gone once restored");
        assert!(plan_enable(&journal, &args(kind, id)).is_err(), "nothing left to put back");
        let _ = std::fs::remove_dir_all(journal.path.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn a_plan_that_was_edited_cannot_turn_off_an_os_item() {
        let (kind, id) = own_kind();
        let mut os = asus();
        os.os_owned = true;
        let fake = std::sync::Arc::new(Fake::with(id, os));
        let journal = temp_journal("edited");
        // A forged plan that names the item, with an item list.
        let plan = ActionPlan {
            action_id: DISABLE_ID.into(),
            args: args(kind, id),
            summary: "x".into(),
            items: vec![PlanItem { name: "x".into(), from: None, to: None }],
            reboot_may_be_required: false,
            warnings: Vec::new(),
            planned_at: UtcTimestamp::now(),
        };
        assert!(apply_disable(&fake, &journal, &plan, "a", &|| false).is_err());
        assert!(fake.log.lock().unwrap().is_empty());
        assert!(journal.load().is_empty());
    }

    #[test]
    fn the_actions_need_an_administrator_and_are_reversible() {
        let d = Disable::with(Box::new(std::sync::Arc::new(Fake::default())), temp_journal("admin"));
        let e = Enable::with(Box::new(std::sync::Arc::new(Fake::default())), temp_journal("admin2"));
        for a in [&d as &dyn Action, &e] {
            assert!(a.meta().requires_admin && a.meta().reversible);
        }
        let plan = ActionPlan {
            action_id: DISABLE_ID.into(),
            args: args("scheduled_task", "x"),
            summary: String::new(),
            items: vec![PlanItem { name: "x".into(), from: None, to: None }],
            reboot_may_be_required: false,
            warnings: Vec::new(),
            planned_at: UtcTimestamp::now(),
        };
        assert!(d.apply(&ctx(false), &plan, "u", &|_| {}, &|| false).unwrap_err().to_string().contains("administrator"));
        assert_eq!(actions().iter().map(|a| a.meta().id).collect::<Vec<_>>(), [DISABLE_ID, ENABLE_ID]);
    }

    #[test]
    fn kinds_exist_only_where_they_make_sense() {
        assert!(Kind::ScheduledTask.on(true, false) && !Kind::ScheduledTask.on(false, false));
        assert!(Kind::SystemdUnit.on(false, false) && !Kind::SystemdUnit.on(false, true));
        assert!(Kind::LaunchAgent.on(false, true) && !Kind::LaunchAgent.on(true, false));
        assert!(Kind::Service.on(true, false) && !Kind::Service.on(false, false) && !Kind::Service.on(false, true));
        for k in
            [Kind::ScheduledTask, Kind::RunKey, Kind::StartupFile, Kind::SystemdUnit, Kind::Autostart, Kind::LaunchAgent, Kind::Service]
        {
            assert_eq!(Kind::parse(k.as_str()), Some(k));
        }
        let _ = (OsFamily::CURRENT, Edition::Workstation);
    }

    #[test]
    fn names_come_from_the_last_part_of_the_id() {
        let n = |kind, id: &str| display_name(&ItemRef { kind, id: id.into() });
        assert_eq!(n(Kind::ScheduledTask, r"\ASUS\Hotplug Controller"), "Hotplug Controller");
        assert_eq!(n(Kind::RunKey, r"HKLM|SOFTWARE\Microsoft\Windows\CurrentVersion\Run|SecurityHealth"), "SecurityHealth");
        assert_eq!(n(Kind::Autostart, "/home/a/.config/autostart/x.desktop"), "x.desktop");
    }
}

// ---------------------------------------------------------------------------
// What an id may name. An approved plan is only a request: before touching
// anything the backends check that the id is one of the start-up places, not
// an arbitrary file or key.

/// A Run or RunOnce key (machine, 32-bit view or a user's), nothing else.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn run_key_allowed(subkey: &str) -> bool {
    let k = subkey.replace('/', "\\").to_ascii_lowercase();
    let k = k.trim_matches('\\');
    !k.contains("..")
        && (k.ends_with(r"\microsoft\windows\currentversion\run") || k.ends_with(r"\microsoft\windows\currentversion\runonce"))
        && !k.contains("\\\\")
}

/// A file directly in a per-user or all-users Startup folder.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn startup_file_allowed(path: &str) -> bool {
    let p = path.replace('/', "\\").to_ascii_lowercase();
    !p.contains("..")
        && p.contains(r"\start menu\programs\startup\")
        && !p.ends_with('\\')
        && !p.ends_with(OFF_SUFFIX)
        && p.rsplit('\\').next().is_some_and(|n| !n.is_empty() && n != "desktop.ini")
}

/// A scheduled task path: `\Name` or `\Folder\Name`.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn task_path_ok(path: &str) -> bool {
    path.starts_with('\\')
        && path.len() > 1
        && !path.contains("..")
        && !path.contains("\\\\")
        && !path.ends_with('\\')
        && !path.contains(['/', '*', '?'])
}

/// A Windows service name as `sc.exe` takes it: no path, no options, no spaces.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn service_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && !name.starts_with('-')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '$' | '@'))
}

/// A unit name as `systemctl` takes it: no path, no options.
#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn unit_name_ok(name: &str) -> bool {
    let ok_chars = name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | ':' | '\\'));
    ok_chars
        && !name.starts_with('-')
        && !name.contains("..")
        && (name.ends_with(".service") || name.ends_with(".timer"))
        && name.len() < 200
}

/// An XDG autostart entry of one user's own: `/home/<user>/.config/autostart/<file>.desktop`
/// (system-wide ones under `/etc/xdg` belong to packages).
#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn autostart_allowed(path: &str) -> bool {
    let p = path.replace('\\', "/");
    let Some(rest) = p.strip_prefix("/home/").or_else(|| p.strip_prefix("/root/")) else { return false };
    !p.contains("..") && rest.contains(".config/autostart/") && p.ends_with(".desktop") && !p.contains("//")
}

/// A launchd property list in a LaunchAgents or LaunchDaemons folder, not Apple's own (`/System`).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn plist_allowed(path: &str) -> bool {
    let ok_dir = ["/Library/LaunchAgents/", "/Library/LaunchDaemons/"].iter().any(|d| path.starts_with(d))
        || (path.starts_with("/Users/") && path.contains("/Library/LaunchAgents/"));
    ok_dir && path.ends_with(".plist") && !path.contains("..") && !path.contains("//") && !path.starts_with("/System/")
}

#[cfg(test)]
mod id_tests {
    use super::*;

    #[test]
    fn only_start_up_places_are_accepted() {
        assert!(run_key_allowed(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"));
        assert!(run_key_allowed(r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"));
        assert!(run_key_allowed(r"Software\Microsoft\Windows\CurrentVersion\Run"));
        for bad in [
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run\..\Policies",
            r"SYSTEM\CurrentControlSet\Services",
        ] {
            assert!(!run_key_allowed(bad), "{bad}");
        }

        assert!(startup_file_allowed(r"C:\Users\a\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\x.lnk"));
        assert!(!startup_file_allowed(r"C:\Users\a\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\desktop.ini"));
        assert!(!startup_file_allowed(r"C:\Windows\System32\cmd.exe"));
        assert!(!startup_file_allowed(r"C:\x\Start Menu\Programs\Startup\..\..\..\evil.exe"));
        assert!(!startup_file_allowed(r"C:\x\Start Menu\Programs\Startup\x.lnk.khandaq-off"));

        assert!(task_path_ok(r"\ASUS Hotplug Controller") && task_path_ok(r"\Vendor\Task"));
        for bad in ["Task", r"\", r"\a\..\b", r"\Folder\", r"\a*", "\\\\x"] {
            assert!(!task_path_ok(bad), "{bad}");
        }

        assert!(service_name_ok("VendorUpdater") && service_name_ok("MSSQL$EXPRESS") && service_name_ok("vendor_svc.1"));
        for bad in ["", "-x", "a b", r"..\x", "a/b", "x=y", "a\"b"] {
            assert!(!service_name_ok(bad), "{bad}");
        }

        assert!(unit_name_ok("cups-browsed.service") && unit_name_ok("backup@daily.timer"));
        for bad in ["--now", "/etc/systemd/system/x.service", "x.service --user", "x", "../x.service"] {
            assert!(!unit_name_ok(bad), "{bad}");
        }

        assert!(autostart_allowed("/home/example3/.config/autostart/dropbox.desktop"));
        assert!(!autostart_allowed("/etc/xdg/autostart/x.desktop") && !autostart_allowed("/home/a/.config/autostart/../../.bashrc"));

        assert!(
            plist_allowed("/Library/LaunchAgents/com.vendor.x.plist")
                && plist_allowed("/Users/example3/Library/LaunchAgents/com.vendor.x.plist")
        );
        assert!(
            !plist_allowed("/System/Library/LaunchDaemons/com.apple.x.plist") && !plist_allowed("/Library/LaunchDaemons/../../etc/passwd")
        );
    }
}
