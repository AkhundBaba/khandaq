//! `os.update.install` on Windows: the Windows Update Agent.
//!
//! The COM calls live behind [`UpdateAgent`] so the mapping from WUA data to
//! plan items and outcomes is tested with a fake; the real agent is in
//! `wua_com.rs` (Windows only).
//!
//! - Searches ask for software updates only ([`CRITERIA`]): no drivers, no
//!   optional or preview ("browse only") updates. Feature upgrades (a new
//!   Windows version) are left out of the list.
//! - Installing is one batch: one search, then one download and one install
//!   of every planned update, with per-update progress. Stop asks Windows
//!   Update to abort the batch.
//! - A machine that waits for a restart from earlier updates installs only
//!   updates that never need one (Defender intelligence) until it restarts.
//! - On machines whose updates are managed (WSUS, Windows Update for
//!   Business, Intune), Al-Khandaq lists but never installs, and says why.

use khandaq_core::updates::ItemState;
use khandaq_time::UtcTimestamp;

use crate::update::{Installed, Scope, Source, Tracker, Update};

/// Software updates only: no drivers, nothing optional.
pub const CRITERIA: &str = "IsInstalled=0 and IsHidden=0 and Type='Software' and BrowseOnly=0";

/// Category ids from the WUA documentation.
pub const CATEGORY_SECURITY: &str = "0fa1201d-4330-4fa8-8ae9-b877473b6441";
/// Defender security intelligence lands here.
pub const CATEGORY_DEFINITIONS: &str = "e0789628-ce08-4437-be74-2495b842f43b";
pub const CATEGORY_CRITICAL: &str = "e6cf1350-c01b-414d-a61f-263d14d133b4";
/// Feature upgrades (a new version of Windows): never installed from here.
pub const CATEGORY_UPGRADES: &str = "3689bdc8-b205-4af4-8d4a-a63924c5e9d5";

/// The fields of an `IUpdate` that planning needs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WuUpdate {
    pub update_id: String,
    pub title: String,
    /// Without the "KB" prefix, as WUA reports them.
    pub kb_ids: Vec<String>,
    pub max_download_size: u64,
    /// `InstallationRebootBehavior`: 0 never, 1 always, 2 can request.
    pub reboot_behavior: i32,
    pub category_ids: Vec<String>,
    /// "Critical", "Important", … or empty.
    pub msrc_severity: String,
    /// The update has licence terms nobody accepted yet.
    pub needs_eula: bool,
}

/// `OperationResultCode`.
pub const ORC_SUCCEEDED: i32 = 2;
pub const ORC_SUCCEEDED_WITH_ERRORS: i32 = 3;
pub const ORC_FAILED: i32 = 4;
pub const ORC_ABORTED: i32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// No longer offered at install time: installed or replaced since planning.
    NotNeeded,
    Download,
    Install,
}

/// What downloading and installing one update produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WuInstallResult {
    /// The stage the result is from: a failed download stops before install.
    pub stage: Stage,
    pub result_code: i32,
    pub hresult: i32,
    pub reboot_required: bool,
}

/// Progress of a batch: update `index` (in the order asked) is at `stage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchEvent {
    pub index: usize,
    pub stage: Stage,
    pub percent: u8,
}

/// When Windows Update last succeeded, from `IAutomaticUpdates2.Results`;
/// `None` means never.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WuHistory {
    /// The last successful online search: the age of the list `search` reads.
    pub last_search: Option<UtcTimestamp>,
    pub last_install: Option<UtcTimestamp>,
}

pub trait UpdateAgent {
    /// [`CRITERIA`], offline: from the update metadata already on the
    /// machine, without contacting Windows Update or WSUS.
    fn search(&self) -> Result<Vec<WuUpdate>, String>;
    /// The same search online, which refreshes the cached metadata `search`
    /// reads. Slow (a round trip to Windows Update or WSUS); only the agent's
    /// background refresh and the install itself call it. Returns how many
    /// updates it found.
    fn refresh_online(&self) -> Result<usize, String> {
        Err("online refresh is not supported here".into())
    }
    /// Downloads then installs the updates with these `UpdateID`s as one
    /// batch, reporting progress through `on`, and asking Windows Update to
    /// abort once `abort` returns true. One result per id, in order.
    fn install_batch(&self, ids: &[String], on: &dyn Fn(BatchEvent), abort: &dyn Fn() -> bool) -> Result<Vec<WuInstallResult>, String>;
    /// When Windows' own Automatic Updates last searched and installed.
    fn history(&self) -> Result<WuHistory, String> {
        Err("Windows Update history is not available here".into())
    }
    /// Whether the current internet connection is metered (costs money or
    /// has a data cap), so an optional online search should wait.
    fn metered(&self) -> Result<bool, String> {
        Ok(false)
    }
    /// Windows must restart before it installs more updates.
    fn reboot_pending(&self) -> Result<bool, String> {
        Ok(false)
    }
}

/// An OLE Automation date (days since 1899-12-30, UTC as WUA reports it).
/// WUA uses 0 (or an empty VARIANT) for "never".
pub fn from_ole_date(days: f64) -> Option<UtcTimestamp> {
    if !days.is_finite() || days <= 0.0 {
        return None;
    }
    let epoch = UtcTimestamp::midnight(khandaq_time::date(1899, 12, 30)?)?;
    epoch.checked_add_signed(khandaq_time::TimeDelta::milliseconds((days * 86_400_000.0).round() as i64))
}

fn in_category(u: &WuUpdate, id: &str) -> bool {
    u.category_ids.iter().any(|c| c.eq_ignore_ascii_case(id))
}

pub fn is_security(u: &WuUpdate) -> bool {
    !u.msrc_severity.is_empty() || in_category(u, CATEGORY_SECURITY) || in_category(u, CATEGORY_DEFINITIONS)
}

/// A definition update (Defender's KB2267602 and the like).
pub fn is_definitions(u: &WuUpdate) -> bool {
    in_category(u, CATEGORY_DEFINITIONS)
}

pub fn is_feature_upgrade(u: &WuUpdate) -> bool {
    in_category(u, CATEGORY_UPGRADES)
}

pub fn to_update(u: &WuUpdate) -> Update {
    let kb = u.kb_ids.first().cloned();
    Update {
        source: Source::Wua,
        name: u.title.clone(),
        key: u.update_id.clone(),
        from: None,
        to: Some(kb.as_ref().map(|k| format!("KB{k}")).unwrap_or_else(|| "installed".into())),
        kb,
        security: is_security(u),
        reboot: u.reboot_behavior != 0,
        definitions: is_definitions(u),
        size_bytes: (u.max_download_size > 0).then_some(u.max_download_size),
        scope: Scope::Machine,
    }
}

/// Whether `u` matches a requested "KB5066835" / "5066835".
pub fn matches_kb(u: &Update, wanted: &str) -> bool {
    let wanted = wanted.trim().trim_start_matches(['K', 'k']).trim_start_matches(['B', 'b']);
    u.kb.as_deref() == Some(wanted)
}

pub fn map_result(r: &WuInstallResult) -> Installed {
    let stage = match r.stage {
        Stage::NotNeeded => {
            return Installed {
                succeeded: true,
                detail: "already installed, or replaced by a newer update".into(),
                reboot_required: false,
            };
        }
        Stage::Download => "download",
        Stage::Install => "install",
    };
    let (succeeded, what) = match r.result_code {
        ORC_SUCCEEDED => (true, "succeeded"),
        ORC_SUCCEEDED_WITH_ERRORS => (true, "succeeded with errors"),
        ORC_FAILED => (false, "failed"),
        ORC_ABORTED => (false, "was stopped"),
        _ => (false, "did not finish"),
    };
    // A successful download is only half the job.
    let succeeded = succeeded && r.stage == Stage::Install;
    let mut detail = format!("{stage} {what}");
    if r.hresult != 0 {
        detail += &format!(" ({})", describe_hresult(r.hresult));
    }
    if r.reboot_required {
        detail += "; restart required";
    }
    Installed { succeeded, detail, reboot_required: r.reboot_required }
}

/// Windows Update error codes people meet most, in plain words.
pub fn describe_hresult(hr: i32) -> String {
    let hex = format!("0x{:08X}", hr as u32);
    let words = match hr as u32 {
        0x8024_0022 => "some updates failed",
        0x8024_402C | 0x8024_4022 | 0x8024_401B | 0x8024_402F => "could not reach Windows Update",
        0x8024_A000 | 0x8024_0030 => "Windows must restart first",
        0x8024_200B | 0x8024_200D => "the download is damaged; try again",
        0x8007_0070 | 0x8024_0034 => "not enough disk space or the download failed",
        0x8007_0005 => "access denied",
        0x8024_0438 | 0x8024_0439 => "blocked by the network or a proxy",
        0x8024_0016 => "another installation is in progress",
        0x8024_001E => "Windows Update is shutting down",
        0x8024_0017 => "not applicable to this computer",
        _ => return hex,
    };
    format!("{hex}: {words}")
}

/// Pending updates: [`CRITERIA`], feature upgrades left out.
pub fn pending(agent: &dyn UpdateAgent) -> Result<Vec<Update>, String> {
    Ok(pending_of(&agent.search()?))
}

/// [`pending`] for a search result already in hand.
pub(crate) fn pending_of(found: &[WuUpdate]) -> Vec<Update> {
    found.iter().filter(|u| !is_feature_upgrade(u)).map(to_update).collect()
}

/// Detail for updates held back because Windows waits for a restart.
pub const RESTART_FIRST: &str = "Windows is waiting for a restart from earlier updates; restart, then install this";

/// Installs `updates` as one batch, reporting into `tracker`. Results are
/// `None` for updates that never ran (stopped first).
pub fn apply(
    agent: &dyn UpdateAgent,
    updates: &[Update],
    tracker: &Tracker<'_>,
    cancelled: &dyn Fn() -> bool,
) -> (Vec<Option<Installed>>, bool) {
    let mut results: Vec<Option<Installed>> = vec![None; updates.len()];
    // Restart pending: only updates that never need one go ahead.
    let reboot_pending = agent.reboot_pending().unwrap_or(false);
    let mut batch = Vec::new();
    for (i, u) in updates.iter().enumerate() {
        if reboot_pending && u.reboot {
            tracker.set(i, ItemState::Skipped, None, Some(RESTART_FIRST.into()));
            results[i] = Some(Installed::failed(RESTART_FIRST));
        } else {
            batch.push(i);
        }
    }
    if batch.is_empty() {
        return (results, false);
    }
    let ids: Vec<String> = batch.iter().map(|&i| updates[i].key.clone()).collect();
    let on = |e: BatchEvent| {
        if let Some(&i) = batch.get(e.index) {
            let state = match e.stage {
                Stage::Download => ItemState::Downloading,
                Stage::Install | Stage::NotNeeded => ItemState::Installing,
            };
            tracker.set(i, state, Some(e.percent), None);
        }
    };
    match agent.install_batch(&ids, &on, cancelled) {
        Ok(found) => {
            for (k, &i) in batch.iter().enumerate() {
                let r = match found.get(k) {
                    Some(r) if r.result_code == ORC_ABORTED && cancelled() => {
                        tracker.set(i, ItemState::Skipped, None, Some(crate::update::NOT_STARTED.into()));
                        continue;
                    }
                    Some(r) => map_result(r),
                    None => Installed::failed("Windows Update returned no result"),
                };
                let state = if r.succeeded { ItemState::Succeeded } else { ItemState::Failed };
                tracker.set(i, state, None, Some(r.detail.clone()));
                results[i] = Some(r);
            }
        }
        Err(e) => {
            for &i in &batch {
                tracker.set(i, ItemState::Failed, None, Some(e.clone()));
                results[i] = Some(Installed::failed(e.clone()));
            }
        }
    }
    let was_cancelled = cancelled() && results.iter().any(Option::is_none);
    (results, was_cancelled)
}

/// Registry values that say who manages Windows Update, as (key, value, data).
pub type PolicyValues = Vec<(String, String, String)>;

const WU_POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
const WU_POLICY_AU: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
const MDM_UPDATE: &str = r"SOFTWARE\Microsoft\PolicyManager\current\device\Update";

/// Windows Update for Business settings (Group Policy names).
const WUFB_VALUES: &[&str] = &[
    "DeferQualityUpdates",
    "DeferQualityUpdatesPeriodInDays",
    "DeferFeatureUpdates",
    "DeferFeatureUpdatesPeriodInDays",
    "TargetReleaseVersion",
    "ProductVersion",
    "SetComplianceDeadline",
    "ComplianceDeadlineForQU",
];

/// Who manages updates here, if anyone: WSUS, Windows Update for Business
/// (Group Policy) or an MDM such as Intune. `values` are HKLM values.
pub fn managed_by(values: &PolicyValues) -> Option<String> {
    let get = |key: &str, name: &str| {
        values.iter().find(|(k, n, _)| k.eq_ignore_ascii_case(key) && n.eq_ignore_ascii_case(name)).map(|(_, _, d)| d.as_str())
    };
    let on = |d: Option<&str>| d.is_some_and(|d| d.trim() != "0" && !d.trim().is_empty());
    if on(get(WU_POLICY_AU, "UseWUServer")) {
        let server = get(WU_POLICY, "WUServer").unwrap_or("a WSUS server");
        return Some(format!("WSUS ({server})"));
    }
    if values.iter().any(|(k, n, d)| k.eq_ignore_ascii_case(MDM_UPDATE) && !n.ends_with("_ProviderSet") && !d.is_empty()) {
        return Some("an MDM update policy (Intune or similar)".into());
    }
    if WUFB_VALUES.iter().any(|v| on(get(WU_POLICY, v))) {
        return Some("Windows Update for Business (Group Policy)".into());
    }
    None
}

/// Reads the policy values [`managed_by`] looks at.
#[cfg(windows)]
pub fn policy_values() -> PolicyValues {
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, RegType};

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut out = Vec::new();
    for key in [WU_POLICY, WU_POLICY_AU, MDM_UPDATE] {
        let Ok(k) = hklm.open_subkey(key) else { continue };
        for (name, value) in k.enum_values().flatten() {
            let data = match value.vtype {
                RegType::REG_DWORD => {
                    u32::from_le_bytes(value.bytes.get(..4).and_then(|b| b.try_into().ok()).unwrap_or([0; 4])).to_string()
                }
                RegType::REG_SZ | RegType::REG_EXPAND_SZ => {
                    let wide: Vec<u16> = value.bytes.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
                    String::from_utf16_lossy(&wide).trim_end_matches('\0').to_string()
                }
                _ => continue,
            };
            out.push((key.to_string(), name, data));
        }
    }
    out
}

#[cfg(not(windows))]
pub fn policy_values() -> PolicyValues {
    Vec::new()
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    use super::*;
    use crate::update::{make_plan, outcome, planned_updates};

    pub struct FakeAgent {
        pub updates: Vec<WuUpdate>,
        pub results: BTreeMap<String, Result<WuInstallResult, String>>,
        pub installed: RefCell<Vec<String>>,
        pub reboot_pending: bool,
    }

    impl FakeAgent {
        pub fn new(updates: Vec<WuUpdate>) -> Self {
            Self { updates, results: BTreeMap::new(), installed: RefCell::new(vec![]), reboot_pending: false }
        }
    }

    impl UpdateAgent for FakeAgent {
        fn search(&self) -> Result<Vec<WuUpdate>, String> {
            Ok(self.updates.clone())
        }
        fn install_batch(&self, ids: &[String], on: &dyn Fn(BatchEvent), abort: &dyn Fn() -> bool) -> Result<Vec<WuInstallResult>, String> {
            let mut out = Vec::new();
            for (index, id) in ids.iter().enumerate() {
                if abort() {
                    out.push(WuInstallResult { stage: Stage::Download, result_code: ORC_ABORTED, hresult: 0, reboot_required: false });
                    continue;
                }
                on(BatchEvent { index, stage: Stage::Download, percent: 50 });
                self.installed.borrow_mut().push(id.clone());
                match self.results.get(id).cloned().unwrap_or(Err("unknown update".into())) {
                    Ok(r) => out.push(r),
                    Err(e) if e == "batch" => return Err(e),
                    Err(_) => out.push(WuInstallResult {
                        stage: Stage::Install,
                        result_code: ORC_FAILED,
                        hresult: 0x80070005_u32 as i32,
                        reboot_required: false,
                    }),
                }
            }
            Ok(out)
        }
        fn reboot_pending(&self) -> Result<bool, String> {
            Ok(self.reboot_pending)
        }
    }

    pub fn cumulative() -> WuUpdate {
        WuUpdate {
            update_id: "a1".into(),
            title: "2026-10 Cumulative Update for Windows 11 (KB5066835)".into(),
            kb_ids: vec!["5066835".into()],
            max_download_size: 812_000_000,
            reboot_behavior: 2,
            category_ids: vec![CATEGORY_SECURITY.to_uppercase()],
            msrc_severity: String::new(),
            needs_eula: false,
        }
    }

    pub fn defender() -> WuUpdate {
        WuUpdate {
            update_id: "b2".into(),
            title: "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602".into(),
            kb_ids: vec!["2267602".into()],
            max_download_size: 14_000_000,
            reboot_behavior: 0,
            category_ids: vec![CATEGORY_DEFINITIONS.into()],
            msrc_severity: String::new(),
            needs_eula: false,
        }
    }

    pub fn dotnet() -> WuUpdate {
        WuUpdate {
            update_id: "c3".into(),
            title: "Cumulative Update for .NET Framework 3.5 and 4.8.1 (KB5066131)".into(),
            kb_ids: vec!["5066131".into()],
            max_download_size: 0,
            reboot_behavior: 0,
            category_ids: vec!["cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83".into()],
            msrc_severity: String::new(),
            needs_eula: true,
        }
    }

    fn feature_upgrade() -> WuUpdate {
        WuUpdate {
            update_id: "d4".into(),
            title: "Windows 11, version 26H1".into(),
            category_ids: vec![CATEGORY_UPGRADES.to_uppercase()],
            reboot_behavior: 1,
            ..Default::default()
        }
    }

    fn ok(reboot: bool) -> Result<WuInstallResult, String> {
        Ok(WuInstallResult { stage: Stage::Install, result_code: ORC_SUCCEEDED, hresult: 0, reboot_required: reboot })
    }

    #[test]
    fn criteria_is_software_only() {
        assert_eq!(CRITERIA, "IsInstalled=0 and IsHidden=0 and Type='Software' and BrowseOnly=0");
    }

    #[test]
    fn feature_upgrades_are_not_listed() {
        let agent = FakeAgent::new(vec![cumulative(), feature_upgrade()]);
        let names: Vec<String> = pending(&agent).unwrap().into_iter().map(|u| u.name).collect();
        assert_eq!(names, ["2026-10 Cumulative Update for Windows 11 (KB5066835)"]);
    }

    #[test]
    fn maps_updates_to_plan_items() {
        let u = to_update(&cumulative());
        assert!(u.security && u.reboot);
        assert_eq!(u.kb.as_deref(), Some("5066835"));
        assert_eq!(u.to.as_deref(), Some("KB5066835"));
        assert_eq!(u.size_bytes, Some(812_000_000));
        assert!(to_update(&defender()).security, "definition updates count as security");
        let net = to_update(&dotnet());
        assert!(!net.security && !net.reboot);
        assert_eq!(net.size_bytes, None);
        let mut msrc = dotnet();
        msrc.msrc_severity = "Important".into();
        assert!(is_security(&msrc));
    }

    #[test]
    fn ole_dates() {
        assert_eq!(from_ole_date(0.0), None, "never");
        assert_eq!(from_ole_date(f64::NAN), None);
        let d = from_ole_date(46326.5).unwrap();
        assert_eq!(d.to_rfc3339(), "2026-10-31T12:00:00+00:00");
    }

    #[test]
    fn kb_matching() {
        let u = to_update(&cumulative());
        assert!(matches_kb(&u, "KB5066835"));
        assert!(matches_kb(&u, "5066835"));
        assert!(matches_kb(&u, "kb5066835"));
        assert!(!matches_kb(&u, "KB506683"));
    }

    #[test]
    fn maps_results() {
        let r = map_result(&ok(true).unwrap());
        assert!(r.succeeded && r.reboot_required);
        assert_eq!(r.detail, "install succeeded; restart required");
        let failed_download = map_result(&WuInstallResult {
            stage: Stage::Download,
            result_code: ORC_FAILED,
            hresult: 0x8024402C_u32 as i32,
            reboot_required: false,
        });
        assert!(!failed_download.succeeded);
        assert_eq!(failed_download.detail, "download failed (0x8024402C: could not reach Windows Update)");
        let partial = map_result(&WuInstallResult {
            stage: Stage::Install,
            result_code: ORC_SUCCEEDED_WITH_ERRORS,
            hresult: 0,
            reboot_required: false,
        });
        assert!(partial.succeeded);
        let downloaded_only = WuInstallResult { stage: Stage::Download, ..ok(false).unwrap() };
        assert!(!map_result(&downloaded_only).succeeded);
        let gone = WuInstallResult { stage: Stage::NotNeeded, result_code: 0, hresult: 0, reboot_required: false };
        assert!(map_result(&gone).succeeded);
        assert_eq!(describe_hresult(0x1234), "0x00001234");
    }

    fn run(agent: &FakeAgent, ups: &[Update], cancel_after: Option<usize>) -> khandaq_core::ActionOutcome {
        let plan = make_plan("os.update.install", BTreeMap::new(), ups, "x".into(), vec![]);
        let ups = planned_updates(&plan).unwrap();
        let tracker = Tracker::new(&ups, &|_, _| {});
        let cancelled = || cancel_after.is_some_and(|n| agent.installed.borrow().len() >= n);
        let (results, was_cancelled) = apply(agent, &ups, &tracker, &cancelled);
        outcome(&plan, "policy:updates", khandaq_time::UtcTimestamp::now(), &ups, &results, was_cancelled)
    }

    #[test]
    fn installs_the_planned_updates_as_one_batch() {
        let mut agent = FakeAgent::new(vec![cumulative(), defender(), dotnet()]);
        agent.results = [("a1".to_string(), ok(true)), ("b2".to_string(), Err("denied".into()))].into_iter().collect();
        let ups: Vec<Update> = pending(&agent).unwrap().into_iter().filter(|u| u.security).collect();
        let out = run(&agent, &ups, None);
        assert_eq!(*agent.installed.borrow(), ["a1", "b2"]);
        assert_eq!(out.status, khandaq_core::OutcomeStatus::Partial);
        assert!(out.reboot_required);
        assert_eq!(out.items[1].detail.as_deref(), Some("install failed (0x80070005: access denied)"));
    }

    #[test]
    fn a_pending_restart_holds_back_updates_that_need_one() {
        let mut agent = FakeAgent::new(vec![]);
        agent.reboot_pending = true;
        agent.results = [("b2".to_string(), ok(false))].into_iter().collect();
        let ups = vec![to_update(&cumulative()), to_update(&defender())];
        let out = run(&agent, &ups, None);
        assert_eq!(*agent.installed.borrow(), ["b2"], "only the update that never needs a restart");
        assert_eq!(out.items[0].detail.as_deref(), Some(RESTART_FIRST));
        assert!(out.items[1].succeeded);
    }

    #[test]
    fn stop_aborts_the_batch() {
        let mut agent = FakeAgent::new(vec![]);
        agent.results = [("a1".to_string(), ok(false)), ("b2".to_string(), ok(false))].into_iter().collect();
        let ups = vec![to_update(&cumulative()), to_update(&defender())];
        let out = run(&agent, &ups, Some(1));
        assert_eq!(out.status, khandaq_core::OutcomeStatus::Cancelled);
        assert!(out.items[0].succeeded);
        assert_eq!(out.items[1].detail.as_deref(), Some(crate::update::NOT_STARTED));
    }

    #[test]
    fn a_failed_batch_fails_every_item() {
        let mut agent = FakeAgent::new(vec![]);
        agent.results = [("a1".to_string(), Err("batch".into()))].into_iter().collect();
        let out = run(&agent, &[to_update(&cumulative()), to_update(&defender())], None);
        assert_eq!(out.status, khandaq_core::OutcomeStatus::Failed);
        assert!(out.items.iter().all(|i| i.detail.as_deref() == Some("batch")));
    }

    fn values(v: &[(&str, &str, &str)]) -> PolicyValues {
        v.iter().map(|(k, n, d)| (k.to_string(), n.to_string(), d.to_string())).collect()
    }

    #[test]
    fn who_manages_windows_update() {
        assert_eq!(managed_by(&values(&[])), None);
        let wsus = values(&[(WU_POLICY_AU, "UseWUServer", "1"), (WU_POLICY, "WUServer", "https://wsus.corp:8531")]);
        assert_eq!(managed_by(&wsus).as_deref(), Some("WSUS (https://wsus.corp:8531)"));
        assert_eq!(managed_by(&values(&[(WU_POLICY_AU, "UseWUServer", "0"), (WU_POLICY, "WUServer", "x")])), None);
        let wufb = values(&[(WU_POLICY, "DeferQualityUpdates", "1"), (WU_POLICY, "DeferQualityUpdatesPeriodInDays", "7")]);
        assert_eq!(managed_by(&wufb).as_deref(), Some("Windows Update for Business (Group Policy)"));
        let mdm = values(&[
            (MDM_UPDATE, "DeferQualityUpdatesPeriodInDays", "3"),
            (MDM_UPDATE, "DeferQualityUpdatesPeriodInDays_ProviderSet", "1"),
        ]);
        assert_eq!(managed_by(&mdm).as_deref(), Some("an MDM update policy (Intune or similar)"));
        // A local "notify before download" choice is not management.
        assert_eq!(managed_by(&values(&[(WU_POLICY_AU, "AUOptions", "2")])), None);
    }
}
