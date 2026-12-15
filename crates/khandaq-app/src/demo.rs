//! `--demo`: answers the same requests as the agent from `fixtures/status.json`
//! (a real `khandaq scan --json` from a Windows 11 laptop, user and machine
//! names replaced) so every screen can be exercised without a running agent.
//! Nothing here touches the machine: "applying" a plan only advances a timer
//! and flips the fixture's finding to passed.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use khandaq_core::ScanProgress;
use khandaq_core::action::{ActionOutcome, ActionPlan, ItemOutcome, OutcomeStatus, PlanItem, Progress};
use khandaq_core::expert::{self, profiles, role};
use khandaq_core::finding::{Domain, Status};
use khandaq_core::ipc::{Acceptance, ActionInfo, LicenceState, LicenceStatus, PlannedAction, Request, RunState, RunStatus, StatusData};
use khandaq_core::{remedies, score};
use khandaq_time::UtcTimestamp;
use serde_json::{Value, json};

use crate::client::ClientError;

const FIXTURE: &str = include_str!("../fixtures/status.json");
/// Time a demo run spends on each plan item.
const STEP: Duration = Duration::from_millis(450);
const SCAN_TIME: Duration = Duration::from_secs(6);

struct Run {
    run_id: String,
    plan: ActionPlan,
    approved_by: String,
    started: Instant,
    started_at: khandaq_time::UtcTimestamp,
    outcome: Option<ActionOutcome>,
}

pub struct Demo {
    status: StatusData,
    acceptances: Vec<Acceptance>,
    audit: Vec<ActionOutcome>,
    plans: HashMap<String, ActionPlan>,
    runs: Vec<Run>,
    scan_started: Option<Instant>,
    next_id: u32,
    profile_runs: Vec<profiles::ProfileRun>,
    update_settings: khandaq_core::updates::UpdateSettings,
    plan_jobs: HashMap<String, khandaq_core::ipc::PlanJob>,
    /// `--demo` with KHANDAQ_DEMO_OFFLINE=1: the service is stopped until
    /// "Start protection" (main.rs `start_service`) starts it.
    pub offline: bool,
}

impl Default for Demo {
    fn default() -> Self {
        Self::new()
    }
}

impl Demo {
    pub fn new() -> Self {
        let mut status: StatusData = serde_json::from_str(FIXTURE).expect("fixtures/status.json is StatusData");
        status.licence = Some(demo_licence("Demo organisation", UtcTimestamp::now() + khandaq_time::Duration::days(23)));
        // `--demo` with KHANDAQ_DEMO_MANAGED=1: as if Group Policy managed a few settings.
        if std::env::var_os("KHANDAQ_DEMO_MANAGED").is_some() {
            status.managed = Some(khandaq_core::managed::ManagedSummary {
                sources: vec![r"HKLM\SOFTWARE\Policies\Akhund Baba\Al-Khandaq".into()],
                locked: ["av.quarantine_suspicious", "notifications.level", "updates.restart_deadline_days", "updates.security"]
                    .map(String::from)
                    .to_vec(),
                problems: Vec::new(),
            });
        }
        // What the agent adds before publishing a report, for the fixture's
        // platform (not the one running the demo: a Mac would pick its own table).
        if let Some(report) = status.report.as_mut() {
            let family = report.platform.family;
            for f in report.runs.iter_mut().flat_map(|r| r.findings.iter_mut()) {
                khandaq_core::remedies::attach_on(f, family);
            }
            report.score = score::compute_accepting(report.findings(), &[]);
        }
        Self {
            status,
            acceptances: Vec::new(),
            audit: Vec::new(),
            plans: HashMap::new(),
            runs: Vec::new(),
            scan_started: None,
            next_id: 1,
            profile_runs: Vec::new(),
            update_settings: Default::default(),
            plan_jobs: HashMap::new(),
            offline: std::env::var_os("KHANDAQ_DEMO_OFFLINE").is_some(),
        }
    }

    fn id(&mut self, prefix: &str) -> String {
        self.next_id += 1;
        format!("demo-{prefix}-{}", self.next_id)
    }

    pub fn call(&mut self, request: Request) -> Result<Value, ClientError> {
        if self.offline {
            return Err(ClientError::Offline(std::io::Error::new(std::io::ErrorKind::NotFound, "demo: the service is stopped")));
        }
        self.tick();
        let to = |v: Result<Value, serde_json::Error>| v.map_err(|e| ClientError::Protocol(e.to_string()));
        match request {
            Request::Status | Request::StatusIfChanged { .. } => to(serde_json::to_value(&self.status)),
            Request::ScanNow { .. } => {
                self.scan_started = Some(Instant::now());
                self.status.scanning = true;
                self.tick();
                Ok(json!({ "queued": true }))
            }
            Request::ListActions => to(serde_json::to_value(actions())),
            Request::PlanAction { action_id, args } => {
                let plan = self.plan(&action_id, args)?;
                let plan_id = self.id("plan");
                self.plans.insert(plan_id.clone(), plan.clone());
                to(serde_json::to_value(PlannedAction {
                    plan_id,
                    plan,
                    expires_at: UtcTimestamp::now() + khandaq_time::Duration::minutes(10),
                    planned_by: Some(khandaq_core::ipc::Planner { account: r"DEMO\you".into(), id: None, admin: true }),
                }))
            }
            Request::GetPlan { plan_id } => {
                let plan =
                    self.plans.get(&plan_id).cloned().ok_or_else(|| ClientError::Agent("unknown or expired plan; plan again".into()))?;
                to(serde_json::to_value(PlannedAction {
                    plan_id,
                    plan,
                    expires_at: UtcTimestamp::now() + khandaq_time::Duration::minutes(10),
                    planned_by: None,
                }))
            }
            Request::ApplyAction { plan_id, approved_by } => {
                let plan = self.plans.remove(&plan_id).ok_or_else(|| ClientError::Agent("unknown or expired plan; plan again".into()))?;
                let run_id = self.id("run");
                self.runs.push(Run {
                    run_id: run_id.clone(),
                    plan,
                    approved_by,
                    started: Instant::now(),
                    started_at: UtcTimestamp::now(),
                    outcome: None,
                });
                self.tick();
                to(serde_json::to_value(self.run_status(&run_id)?))
            }
            Request::ActionStatus { run_id } | Request::CancelAction { run_id } => to(serde_json::to_value(self.run_status(&run_id)?)),
            Request::RecentEvents { .. } => Ok(json!([])),
            Request::AuditVerify => to(serde_json::to_value(khandaq_core::ipc::AuditVerification {
                ok: true,
                entries: self.audit.len() as u64,
                signatures_checked: true,
                ..Default::default()
            })),
            Request::AuditLog { limit } => {
                let n = limit.unwrap_or(50) as usize;
                to(serde_json::to_value(self.audit.iter().rev().take(n).collect::<Vec<_>>()))
            }
            Request::Accept(acceptance) => {
                self.acceptances.retain(|a| !(a.check_id == acceptance.check_id && a.subject == acceptance.subject));
                self.acceptances.push(acceptance.clone());
                self.rescore();
                to(serde_json::to_value(acceptance))
            }
            Request::Unaccept { check_id, subject } => {
                let before = self.acceptances.len();
                self.acceptances.retain(|a| !(a.check_id == check_id && a.subject == subject));
                self.rescore();
                Ok(json!({ "removed": self.acceptances.len() != before }))
            }
            Request::ListAcceptances => to(serde_json::to_value(&self.acceptances)),
            Request::Insights => to(serde_json::to_value(self.insights())),
            // The demo shows what a key says without checking its signature.
            Request::InstallLicence { key } => {
                let l = khandaq_licence::peek(&key).map_err(|e| ClientError::Agent(e.to_string()))?;
                self.status.licence = Some(demo_licence(&l.licensee, l.expires));
                to(serde_json::to_value(&self.status.licence))
            }
            // Demo plans are instant, so a background plan is ready at once.
            Request::StartPlan { action_id, args } => {
                let planned = self.call(Request::PlanAction { action_id: action_id.clone(), args })?;
                let job = khandaq_core::ipc::PlanJob {
                    job_id: self.id("job"),
                    action_id,
                    state: khandaq_core::ipc::PlanJobState::Ready,
                    planned: serde_json::from_value(planned).ok(),
                    error: None,
                };
                self.plan_jobs.insert(job.job_id.clone(), job.clone());
                to(serde_json::to_value(job))
            }
            Request::PlanStatus { job_id } => self
                .plan_jobs
                .get(&job_id)
                .map(|j| serde_json::to_value(j).unwrap_or_default())
                .ok_or_else(|| ClientError::Agent("unknown job_id; plan again".into())),
            Request::PendingUpdates => to(serde_json::to_value(demo_pending())),
            Request::Privacy => to(serde_json::to_value(khandaq_core::privacy::PrivacySettings::default())),
            Request::SetPrivacy { settings } => to(serde_json::to_value(settings)),
            Request::Connections => to(serde_json::to_value(khandaq_core::privacy::connections::connections())),
            Request::UpdateSettings => to(serde_json::to_value(&self.update_settings)),
            Request::SetUpdateSettings { settings } => {
                settings.validate().map_err(ClientError::Agent)?;
                self.update_settings = settings;
                to(serde_json::to_value(&self.update_settings))
            }
            Request::ScheduleRestart { in_minutes } => {
                Ok(json!({ "restart_at": UtcTimestamp::now() + khandaq_time::Duration::minutes(in_minutes as i64) }))
            }
            Request::CancelRestart => Ok(json!({ "cancelled": true })),
            Request::ReportUserUpdates { items, .. } => Ok(json!({ "stored": items.len() })),
            Request::RecordUserRun { .. } => Ok(json!({ "recorded": true })),
            Request::ReportFullscreen | Request::TrayAlive { .. } => Ok(json!({ "noted": true })),
            Request::CollectDiagnostics => Err(ClientError::Agent("The demo has no diagnostics to collect".into())),
            Request::SelfUpdateStatus => to(serde_json::to_value(demo_self_update())),
            Request::CheckForUpdates => Ok(json!({ "queued": true })),
            Request::InstallSelfUpdate { .. }
            | Request::CancelSelfUpdate
            | Request::ImportContent { .. }
            | Request::ImportRelease { .. }
            | Request::RollbackContent => Err(ClientError::Agent("The demo cannot change Al-Khandaq itself".into())),
            // Made by khandaq-av (state::demo) so the shape always matches.
            Request::AvState => {
                serde_json::from_str(include_str!("../fixtures/av_state.json")).map_err(|e| ClientError::Agent(e.to_string()))
            }
            Request::ComplianceReport { format, sign } => self.compliance_report(format, sign),
            Request::ScoreHistory { days } => to(serde_json::to_value(self.score_history(days.unwrap_or(90).clamp(1, 400)))),
            Request::ScanDiff { from, to: to_id } => {
                let history = self.score_history(90);
                to(serde_json::to_value(self.scan_diff(&history, from, to_id)))
            }
        }
    }

    /// The evidence report of the fixture, signed with a key made for this
    /// demo run only (so the export and `khandaq verify-report` can be tried).
    fn compliance_report(&self, format: khandaq_core::ipc::EvidenceFormat, sign: bool) -> Result<Value, ClientError> {
        use base64::Engine as _;
        let report = self.status.report.as_ref().ok_or_else(|| ClientError::Agent("no report".into()))?;
        let lic = self.status.licence.clone();
        let host = self.status.hostname.clone().unwrap_or_else(|| "[MACHINE-NAME]".into());
        let evidence = khandaq_report::build(khandaq_report::Inputs {
            report,
            host: &host,
            install_id: self.status.install_id.as_deref(),
            agent_version: &self.status.agent_version,
            acceptances: &self.acceptances,
            fixes: &self.audit,
            licensee: lic.as_ref().and_then(|l| l.licensee.clone()),
            licence_expires: lic.as_ref().and_then(|l| l.expires),
            limited: false,
            generated_at: UtcTimestamp::now(),
        });
        let bytes = khandaq_report::render(&evidence, format);
        let file_name = khandaq_report::file_name(&evidence, format);
        let signature = if sign {
            static KEY: std::sync::OnceLock<Option<(Vec<u8>, khandaq_report::SigningKey)>> = std::sync::OnceLock::new();
            let key = KEY.get_or_init(|| khandaq_report::new_key().ok());
            let (_, key) = key.as_ref().ok_or_else(|| ClientError::Agent("no signing key".into()))?;
            Some(khandaq_report::sign(
                key,
                &bytes,
                &file_name,
                format,
                &host,
                self.status.install_id.clone(),
                &self.status.agent_version,
                UtcTimestamp::now(),
            ))
        } else {
            None
        };
        serde_json::to_value(khandaq_core::ipc::ComplianceReport {
            file_name,
            format,
            content_base64: base64::engine::general_purpose::STANDARD.encode(&bytes),
            signature,
        })
        .map_err(|e| ClientError::Protocol(e.to_string()))
    }

    /// A made-up but plausible history ending at the fixture's real score:
    /// two scans a day, lower at the start, a dip around day 55 (a new
    /// problem). Seeded, so it is the same every run (and the same shape as
    /// the browser preview's in `ui/js/api.js`).
    fn score_history(&self, days: u32) -> khandaq_core::ipc::ScoreHistory {
        use khandaq_core::ipc::ScorePoint;
        let Some(report) = self.status.report.as_ref() else { return khandaq_core::ipc::ScoreHistory { days, points: Vec::new() } };
        let end = &report.score;
        let mut domain_now: BTreeMap<String, u8> = BTreeMap::new();
        for d in [Domain::Hardware, Domain::Os, Domain::Software, Domain::Network] {
            let fs: Vec<_> = report.findings().filter(|f| f.domain == d).collect();
            if !fs.is_empty() {
                let name = serde_json::to_value(d).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default();
                domain_now.insert(name, score::compute(fs).value);
            }
        }
        let mut seed: u64 = 7;
        let mut rnd = move || {
            seed = (seed * 16807) % 2_147_483_647;
            seed as f64 / 2_147_483_647.0
        };
        let n = (days * 2).max(2) as usize;
        let now = report.started_at;
        let points = (0..n)
            .map(|i| {
                let k = i as f64 / (n - 1) as f64;
                let dip = (-((k - 0.62) / 0.05).powi(2)).exp() * 18.0;
                let wobble = ((rnd() - 0.5) * 4.0).round();
                let value = if i == n - 1 {
                    f64::from(end.value)
                } else {
                    (f64::from(end.value) - (1.0 - k) * 22.0 - dip + wobble).clamp(0.0, 100.0)
                };
                let domains = domain_now
                    .iter()
                    .map(|(d, v)| {
                        let drift = (1.0 - k) * if d == "software" { 30.0 } else { 12.0 } + if d == "network" { dip * 1.6 } else { 0.0 };
                        (d.clone(), (f64::from(*v) - drift + (rnd() - 0.5) * 3.0).round().clamp(0.0, 100.0) as u8)
                    })
                    .collect();
                let verdict = if i == n - 1 {
                    end.verdict
                } else if value >= 80.0 {
                    score::Verdict::Safe
                } else if dip > 8.0 && value < 50.0 {
                    score::Verdict::Critical
                } else {
                    score::Verdict::AtRisk
                };
                ScorePoint {
                    run_id: 1000 + i as i64,
                    at: now - khandaq_time::Duration::hours(12 * (n - 1 - i) as i64),
                    kind: if i % 2 == 1 { "scheduled".into() } else { "startup".into() },
                    score: value.round() as u8,
                    verdict,
                    failed: ((100.0 - value) / 12.0).round() as usize,
                    warnings: ((100.0 - value) / 6.0).round() as usize,
                    passed: end.passed,
                    unknown: end.unknown,
                    domains,
                }
            })
            .collect();
        khandaq_core::ipc::ScoreHistory { days, points }
    }

    /// Drift for the demo: a few of the fixture's problems as appeared,
    /// resolved and changed.
    fn scan_diff(&self, history: &khandaq_core::ipc::ScoreHistory, from: i64, to: i64) -> Option<khandaq_core::ipc::ScanDiff> {
        use khandaq_core::ipc::DiffItem;
        let pt = |id: i64| history.points.iter().find(|p| p.run_id == id).cloned();
        let (from, to) = (pt(from)?, pt(to)?);
        let problems: Vec<_> = self.status.report.as_ref()?.findings().filter(|f| f.is_problem()).cloned().collect();
        let item = |f: &khandaq_core::Finding, before, after| DiffItem {
            check_id: f.check_id.clone(),
            domain: f.domain,
            severity: f.severity,
            before,
            after,
            summary: f.summary.clone(),
            summary_key: f.summary_key.clone(),
        };
        Some(khandaq_core::ipc::ScanDiff {
            appeared: problems.iter().take(2).map(|f| item(f, None, Some(f.status))).collect(),
            resolved: problems.iter().skip(2).take(2).map(|f| item(f, Some(f.status), Some(Status::Pass))).collect(),
            changed: problems.iter().skip(4).take(1).map(|f| item(f, Some(Status::Warn), Some(Status::Fail))).collect(),
            from,
            to,
        })
    }

    /// The agent's expert view, computed by the same core function from the
    /// fixture; the role comes from the fixture's platform (a laptop).
    fn insights(&self) -> expert::Insights {
        let report = self.status.report.as_ref();
        let platform = report.map(|r| r.platform.clone());
        let edition = platform.as_ref().map_or(khandaq_core::Edition::Workstation, |p| p.edition);
        let hosted: Vec<String> = actions().into_iter().map(|a| a.id).collect();
        expert::insights(expert::Inputs {
            report,
            acceptances: &self.acceptances,
            role: role::classify(edition, role::Signals { battery: Some(true), chassis_type: Some(10) }),
            family: platform.map_or(khandaq_core::OsFamily::Windows, |p| p.family),
            has_action: &|id| hosted.iter().any(|h| h == id),
            events: &[],
            profile_runs: self.profile_runs.clone(),
            now: UtcTimestamp::now(),
        })
    }

    fn plan(&self, action_id: &str, args: BTreeMap<String, String>) -> Result<ActionPlan, ClientError> {
        let finding = |check: &str| self.status.report.as_ref().and_then(|r| r.findings().find(|f| f.check_id == check && f.is_problem()));
        let mut reboot = false;
        let (summary, items, warnings) = match action_id {
            remedies::FIX_SETTING => {
                let id = args.get("setting").cloned().unwrap_or_default();
                let s = profiles::setting(&id).ok_or_else(|| ClientError::Agent(format!("unknown setting {id:?}")))?;
                let item = args.get("item").map(String::as_str);
                reboot = s.reboot;
                let from = profiles::Prior { setting_id: s.id.into(), item: item.map(str::to_owned), ..profiles::Prior::default() };
                let preview = json!([{ "change": s.change(item), "reboot": s.reboot, "compat": s.compat }]).to_string();
                let mut args = args.clone();
                args.insert("preview".into(), preview);
                args.insert("run".into(), format!("{:032x}", self.next_id));
                return Ok(self.demo_plan(
                    action_id,
                    args,
                    s.title.into(),
                    vec![demo_item(s, &from, item)],
                    reboot,
                    s.compat.map(|c| vec![format!("{}: {c}", s.title)]).unwrap_or_default(),
                ));
            }
            remedies::FIX_BATCH => {
                let problems: Vec<&str> =
                    self.status.report.iter().flat_map(|r| r.findings()).filter(|f| f.is_problem()).map(|f| f.check_id.as_str()).collect();
                let (mut picked, mut warnings): (Vec<&profiles::Setting>, Vec<String>) = (Vec::new(), Vec::new());
                for s in profiles::SETTINGS
                    .iter()
                    .filter(|s| s.family == khandaq_core::OsFamily::Windows && s.check_id.is_some_and(|c| problems.contains(&c)))
                {
                    if s.target.per_item() || picked.iter().any(|p| p.id == s.id) {
                        continue;
                    }
                    if s.compat.is_some() || !s.batch {
                        warnings.push(format!("{}: could break something, so fix it on its own.", s.title));
                    } else {
                        picked.push(s);
                    }
                }
                reboot = picked.iter().any(|s| s.reboot);
                let items = picked
                    .iter()
                    .map(|s| demo_item(s, &profiles::Prior { setting_id: s.id.into(), ..profiles::Prior::default() }, None))
                    .collect();
                let preview: Vec<Value> = picked.iter().map(|s| json!({ "change": s.change(None), "reboot": s.reboot })).collect();
                let ids: Vec<&str> = picked.iter().map(|s| s.id).collect();
                let args = BTreeMap::from([
                    ("settings".to_owned(), ids.join(",")),
                    ("run".to_owned(), format!("{:032x}", self.next_id)),
                    ("preview".to_owned(), Value::Array(preview).to_string()),
                ]);
                warnings.push("Every value is recorded first; one Undo puts them all back.".into());
                return Ok(self.demo_plan(action_id, args, format!("Fix {} safe problem settings", picked.len()), items, reboot, warnings));
            }
            remedies::DEFENDER_UPDATE
            | remedies::DEFENDER_REMOVE_THREATS
            | remedies::BITLOCKER_RESUME
            | remedies::BITLOCKER_SUSPEND_ONCE
            | remedies::DEFENDER_SCAN
            | remedies::OS_UPDATE_INSTALL => {
                let title = actions().into_iter().find(|a| a.id == action_id).map(|a| a.title).unwrap_or_else(|| action_id.into());
                (title.clone(), vec![PlanItem { name: title, from: None, to: Some("done".into()) }], Vec::new())
            }
            "sw.package.upgrade" => {
                let f = finding("sw.winget.upgrades").ok_or_else(|| ClientError::Agent("no updates are waiting".into()))?;
                let items: Vec<PlanItem> = f
                    .evidence
                    .iter()
                    .filter(|(k, _)| k.as_str() != "count")
                    .filter(|(k, _)| args.get("package").is_none_or(|p| p == *k))
                    .map(|(_, v)| winget_item(v))
                    .collect();
                (
                    format!("Update {} programs with winget", items.len()),
                    items,
                    vec!["Programs being updated may close while their installer runs.".to_owned()],
                )
            }
            "net.wifi.forget" => {
                let profile = args.get("profile").cloned().unwrap_or_default();
                (
                    format!("Forget the saved Wi-Fi network {profile}"),
                    vec![PlanItem { name: format!("Wi-Fi network {profile}"), from: Some("saved".into()), to: Some("removed".into()) }],
                    vec!["You will need the network's password, if it gets one, to join it again.".to_owned()],
                )
            }
            "expert.profile.apply" => {
                let name = args.get("profile").cloned().unwrap_or_default();
                let profile = profiles::Profile::parse(&name).ok_or_else(|| ClientError::Agent(format!("unknown profile {name:?}")))?;
                let settings: Vec<_> = profiles::settings(profile, khandaq_core::OsFamily::Windows).collect();
                let mut warnings: Vec<String> = settings.iter().filter_map(|s| s.compat.map(|c| format!("{}: {c}", s.title))).collect();
                warnings.push("Every value is recorded first; the whole run can be undone from Hardening.".into());
                let args = BTreeMap::from([("profile".to_owned(), name), ("run".to_owned(), format!("{:032x}", self.next_id))]);
                let items = settings
                    .iter()
                    .map(|s| PlanItem {
                        name: format!("{} ({})", s.title, s.location()),
                        from: Some("not set".into()),
                        to: Some(s.value.to_string()),
                    })
                    .collect();
                return Ok(ActionPlan {
                    action_id: action_id.into(),
                    args,
                    summary: format!("Apply the {} hardening profile: change {} settings", profile.as_str(), settings.len()),
                    items,
                    reboot_may_be_required: settings.iter().any(|s| s.reboot),
                    warnings,
                    planned_at: UtcTimestamp::now(),
                });
            }
            "expert.profile.rollback" => {
                let id = args.get("run").cloned().unwrap_or_default();
                let run = self
                    .profile_runs
                    .iter()
                    .find(|r| r.id == id && r.rolled_back_at.is_none())
                    .ok_or_else(|| ClientError::Agent("unknown profile run, or already undone".into()))?;
                let items = run
                    .priors
                    .iter()
                    .filter_map(|p| profiles::setting(&p.setting_id))
                    .map(|s| PlanItem {
                        name: format!("{} ({})", s.title, s.location()),
                        from: Some(s.value.to_string()),
                        to: Some("not set".into()),
                    })
                    .collect::<Vec<_>>();
                (format!("Undo {}: put back {} settings", run.describe(), items.len()), items, Vec::new())
            }
            other => return Err(ClientError::Agent(format!("unknown action {other}"))),
        };
        Ok(self.demo_plan(action_id, args, summary, items, reboot, warnings))
    }

    fn demo_plan(
        &self,
        action_id: &str,
        args: BTreeMap<String, String>,
        summary: String,
        items: Vec<PlanItem>,
        reboot: bool,
        warnings: Vec<String>,
    ) -> ActionPlan {
        ActionPlan {
            action_id: action_id.into(),
            args,
            summary,
            items,
            reboot_may_be_required: reboot,
            warnings,
            planned_at: UtcTimestamp::now(),
        }
    }

    fn run_status(&self, run_id: &str) -> Result<RunStatus, ClientError> {
        let run = self.runs.iter().find(|r| r.run_id == run_id).ok_or_else(|| ClientError::Agent("unknown run".into()))?;
        let total = run.plan.items.len();
        let done = steps_done(run.started.elapsed(), total);
        Ok(RunStatus {
            run_id: run.run_id.clone(),
            action_id: run.plan.action_id.clone(),
            state: if run.outcome.is_some() { RunState::Finished } else { RunState::Running },
            progress: run.outcome.is_none().then(|| Progress {
                current: run.plan.items.get(done).map(|i| i.name.clone()).unwrap_or_default(),
                done,
                total,
            }),
            outcome: run.outcome.clone(),
            items: Vec::new(),
            stopping: false,
        })
    }

    /// Advances timers: finishes scans and runs whose time is up.
    fn tick(&mut self) {
        if let Some(started) = self.scan_started
            && started.elapsed() < SCAN_TIME
        {
            // Steps through the fixture's own checks in step with the clock.
            let runs = self.status.report.as_ref().map(|r| r.runs.as_slice()).unwrap_or_default();
            let total = runs.len();
            let done = (total as f64 * started.elapsed().as_secs_f64() / SCAN_TIME.as_secs_f64()) as usize;
            let current = runs.get(done.min(total.saturating_sub(1)));
            self.status.scan_progress = Some(ScanProgress {
                done,
                total,
                current_check: current.map(|r| r.check_id.clone()),
                current_title: current.map(|r| r.title.clone()),
            });
        }
        if self.scan_started.is_some_and(|s| s.elapsed() >= SCAN_TIME) {
            self.scan_started = None;
            self.status.scanning = false;
            self.status.scan_progress = None;
            if let Some(report) = self.status.report.as_mut() {
                report.started_at = UtcTimestamp::now();
            }
            self.status.new_problems.clear();
        }
        let mut finished = Vec::new();
        for run in self.runs.iter_mut().filter(|r| r.outcome.is_none()) {
            let total = run.plan.items.len();
            if steps_done(run.started.elapsed(), total) < total {
                continue;
            }
            let items: Vec<ItemOutcome> =
                run.plan.items.iter().map(|i| ItemOutcome { name: i.name.clone(), succeeded: true, detail: None }).collect();
            let outcome = ActionOutcome {
                action_id: run.plan.action_id.clone(),
                status: OutcomeStatus::Succeeded,
                started_at: run.started_at,
                finished_at: UtcTimestamp::now(),
                items,
                reboot_required: run.plan.reboot_may_be_required,
                approved_by: run.approved_by.clone(),
            };
            run.outcome = Some(outcome.clone());
            finished.push((outcome, run.plan.args.clone()));
        }
        for (outcome, args) in finished {
            self.record_profile(&outcome, &args);
            if outcome.status == OutcomeStatus::Succeeded {
                self.resolve(&outcome.action_id, &args);
            }
            self.audit.push(outcome);
        }
    }

    /// Keeps the demo's profile journal as the agent's would be.
    fn record_profile(&mut self, outcome: &ActionOutcome, args: &BTreeMap<String, String>) {
        match outcome.action_id.as_str() {
            "expert.profile.apply" => {
                let Some(profile) = args.get("profile").and_then(|p| profiles::Profile::parse(p)) else { return };
                self.profile_runs.insert(
                    0,
                    profiles::ProfileRun {
                        id: args.get("run").cloned().unwrap_or_default(),
                        profile: Some(profile),
                        title: None,
                        applied_at: UtcTimestamp::now(),
                        applied_by: outcome.approved_by.clone(),
                        priors: profiles::settings(profile, khandaq_core::OsFamily::Windows)
                            .map(|s| profiles::Prior { setting_id: s.id.into(), ..profiles::Prior::default() })
                            .collect(),
                        rolled_back_at: None,
                        interrupted_at: None,
                    },
                );
            }
            remedies::FIX_SETTING | remedies::FIX_BATCH => {
                let ids: Vec<&str> = args.get("settings").or(args.get("setting")).map(|s| s.split(',').collect()).unwrap_or_default();
                self.profile_runs.insert(
                    0,
                    profiles::ProfileRun {
                        id: args.get("run").cloned().unwrap_or_default(),
                        profile: None,
                        title: Some(if outcome.action_id == remedies::FIX_BATCH {
                            format!("Fix all safe ({} settings)", ids.len())
                        } else {
                            ids.first().and_then(|i| profiles::setting(i)).map_or("A fix".into(), |s| s.title.into())
                        }),
                        applied_at: UtcTimestamp::now(),
                        applied_by: outcome.approved_by.clone(),
                        priors: ids
                            .iter()
                            .map(|i| profiles::Prior {
                                setting_id: (*i).into(),
                                item: args.get("item").cloned(),
                                ..profiles::Prior::default()
                            })
                            .collect(),
                        rolled_back_at: None,
                        interrupted_at: None,
                    },
                );
            }
            "expert.profile.rollback" => {
                if let Some(r) = self.profile_runs.iter_mut().find(|r| Some(&r.id) == args.get("run")) {
                    r.rolled_back_at = Some(UtcTimestamp::now());
                }
            }
            _ => {}
        }
    }

    /// Marks the findings a finished demo action fixed as passed.
    fn resolve(&mut self, action_id: &str, args: &BTreeMap<String, String>) {
        let settings: Vec<&str> = args.get("settings").or(args.get("setting")).map(|s| s.split(',').collect()).unwrap_or_default();
        let fixed_by = |x: &khandaq_core::FixRef| match action_id {
            remedies::FIX_SETTING => {
                x.action_id == action_id && x.args.get("setting") == args.get("setting") && x.args.get("item") == args.get("item")
            }
            remedies::FIX_BATCH => {
                x.action_id == remedies::FIX_SETTING && x.args.get("setting").is_some_and(|s| settings.contains(&s.as_str()))
            }
            _ => x.action_id == action_id,
        };
        if let Some(report) = self.status.report.as_mut() {
            for f in report.runs.iter_mut().flat_map(|r| r.findings.iter_mut()) {
                if f.fix.as_ref().is_some_and(fixed_by) && f.is_problem() {
                    f.status = Status::Pass;
                    f.fix = None;
                    f.remedy = None;
                    f.summary = match f.domain {
                        _ if action_id != "sw.package.upgrade" && action_id != "net.wifi.forget" => format!("Fixed: {}", f.summary),
                        Domain::Software => "No program updates are waiting".into(),
                        _ => "No open Wi-Fi networks are saved".into(),
                    };
                }
            }
        }
        self.rescore();
    }

    fn rescore(&mut self) {
        if let Some(report) = self.status.report.as_mut() {
            report.score = score::compute_accepting(report.findings(), &self.acceptances);
        }
    }
}

fn demo_item(s: &profiles::Setting, from: &profiles::Prior, item: Option<&str>) -> PlanItem {
    let name = match item {
        Some(i) => format!("{} ({}: {i})", s.title, s.location()),
        None => format!("{} ({})", s.title, s.location()),
    };
    PlanItem { name, from: Some(s.show(from)), to: Some(s.show(&s.desired(item))) }
}

fn steps_done(elapsed: Duration, total: usize) -> usize {
    ((elapsed.as_millis() / STEP.as_millis()) as usize).min(total)
}

/// "Microsoft Edge 156.0.4314.50 -> 156.0.4314.58" -> Microsoft Edge, from, to.
fn winget_item(line: &str) -> PlanItem {
    let (left, to) = line.split_once(" -> ").unwrap_or((line, ""));
    let (name, from) = left.rsplit_once(' ').unwrap_or((left, ""));
    let opt = |s: &str| (!s.is_empty()).then(|| s.to_owned());
    PlanItem { name: name.to_owned(), from: opt(from), to: opt(to) }
}

/// A valid organisation key for `licensee` until `expires`, as the agent reports one.
fn demo_licence(licensee: &str, expires: khandaq_time::UtcTimestamp) -> LicenceStatus {
    LicenceStatus {
        state: LicenceState::Valid,
        fixes_allowed: true,
        org_features: khandaq_licence::feature::ORG.iter().map(|f| (*f).to_owned()).collect(),
        licensee: Some(licensee.to_owned()),
        licence_id: Some("demo".into()),
        issued: Some(expires - khandaq_time::Duration::days(30)),
        expires: Some(expires),
        grace_until: Some(expires + khandaq_time::Duration::days(7)),
        activated_at: None,
        features: khandaq_licence::feature::ORG.iter().map(|f| (*f).to_owned()).collect(),
        machine_bound: false,
        machine_code: "1A2B3-C4D5E-6F708-192A3".into(),
        development_key: false,
        source: Some("installed".into()),
        problem: None,
    }
}

fn actions() -> Vec<ActionInfo> {
    let fix = |id: &str, title: &str, reversible: bool| ActionInfo {
        id: id.into(),
        title: title.into(),
        domain: Domain::Os,
        description: String::new(),
        requires_admin: true,
        reversible,
    };
    vec![
        fix(remedies::FIX_SETTING, "Fix this setting", true),
        fix(remedies::FIX_BATCH, "Fix all safe problems", true),
        fix(remedies::DEFENDER_UPDATE, "Update Microsoft Defender signatures", false),
        fix(remedies::DEFENDER_REMOVE_THREATS, "Remove active threats", false),
        fix(remedies::BITLOCKER_RESUME, "Resume BitLocker protection", false),
        fix(remedies::BITLOCKER_SUSPEND_ONCE, "Pause BitLocker for one restart", false),
        fix(remedies::DEFENDER_SCAN, "Run a Microsoft Defender quick scan", true),
        fix(remedies::OS_UPDATE_INSTALL, "Install Windows updates", false),
        ActionInfo {
            id: "expert.profile.apply".into(),
            title: "Apply a hardening profile".into(),
            domain: Domain::Os,
            description: "Sets every setting of a hardening profile that differs, as one plan.".into(),
            requires_admin: true,
            reversible: true,
        },
        ActionInfo {
            id: "expert.profile.rollback".into(),
            title: "Undo a hardening profile".into(),
            domain: Domain::Os,
            description: "Puts back every value a profile run changed.".into(),
            requires_admin: true,
            reversible: false,
        },
        ActionInfo {
            id: "sw.package.upgrade".into(),
            title: "Update programs".into(),
            domain: Domain::Software,
            description: "Installs available program updates with winget.".into(),
            requires_admin: false,
            reversible: false,
        },
        ActionInfo {
            id: "net.wifi.forget".into(),
            title: "Forget network".into(),
            domain: Domain::Network,
            description: "Removes a saved Wi-Fi profile so the computer stops joining it.".into(),
            requires_admin: false,
            reversible: false,
        },
    ]
}

/// A pending list shaped like the agent's, for the demo's Updates screen.
fn demo_pending() -> khandaq_core::updates::PendingList {
    use khandaq_core::updates::{PendingList, PendingUpdate, Scope, Source, SourceState};
    let item = |source, id: &str, name: &str, from: Option<&str>, to: &str, security, scope| PendingUpdate {
        source,
        id: id.into(),
        name: name.into(),
        from: from.map(str::to_string),
        to: Some(to.into()),
        scope,
        security,
        reboot: source == Source::Wua && security,
        kb: None,
        size_bytes: None,
        major: false,
        ignored: false,
        pinned: false,
        first_seen: None,
        user: (scope == Scope::User).then(|| "demo".into()),
    };
    let state = |source, scope| SourceState {
        source,
        scope,
        listed_at: Some(UtcTimestamp::now() - khandaq_time::Duration::minutes(12)),
        refreshed_at: Some(UtcTimestamp::now() - khandaq_time::Duration::hours(5)),
        stale: false,
        error: None,
        managed_by: None,
        unreadable: Vec::new(),
        user: (scope == Scope::User).then(|| "demo".into()),
    };
    PendingList {
        items: vec![
            item(
                Source::Wua,
                "a1b2c3d4-0000-4000-8000-000000000001",
                "2026-10 Cumulative Update for Windows 11 (KB5066835)",
                None,
                "KB5066835",
                true,
                Scope::Machine,
            ),
            item(Source::Winget, "Git.Git", "Git", Some("2.47.1"), "2.56.0.4", false, Scope::Machine),
            item(Source::Winget, "Kitware.CMake", "CMake", Some("3.31.1"), "4.4.4", false, Scope::Machine),
            item(Source::Winget, "EPSON.EpsonScan2", "Epson Scan 2", None, "6.7.81.0", false, Scope::Machine),
            item(Source::Winget, "Discord.Discord", "Discord", Some("1.0.9201"), "1.0.9215", false, Scope::User),
        ],
        sources: vec![state(Source::Wua, Scope::Machine), state(Source::Winget, Scope::Machine), state(Source::Winget, Scope::User)],
        reboot_pending: false,
        restart_at: None,
    }
}

/// A newer version waiting and a fresh content bundle, for the update card
/// and the Protection screen in the demo.
fn demo_self_update() -> khandaq_core::selfupdate::SelfUpdateStatus {
    use khandaq_core::selfupdate::{AvailableRelease, ContentFile, ContentStatus, SelfUpdateStatus, UpdatePhase};
    let now = UtcTimestamp::now();
    let file = |path: &str, role: &str, license: &str| ContentFile {
        path: path.into(),
        role: Some(role.into()),
        license: Some(license.into()),
        source: None,
    };
    SelfUpdateStatus {
        running_version: env!("CARGO_PKG_VERSION").into(),
        channel: "stable".into(),
        mode: "notify".into(),
        disabled: None,
        phase: UpdatePhase::Available,
        available: Some(AvailableRelease {
            version: "1.1.0".into(),
            notes: Some("Faster scans, Windows 11 25H2 checks, and fixes.".into()),
            notes_url: None,
            size_bytes: 19_400_000,
            published_at: now - khandaq_time::Duration::days(1),
            rollback_available: true,
        }),
        hold: None,
        scheduled_for: None,
        last_check: Some(now - khandaq_time::Duration::minutes(20)),
        last_error: None,
        last_result: None,
        stale_since: None,
        content: ContentStatus {
            enabled: true,
            version: Some(now.strftime("%Y.%m.%d.1").to_string()),
            sequence: Some(412),
            issued_at: Some(now - khandaq_time::Duration::hours(9)),
            applied_at: Some(now - khandaq_time::Duration::hours(8)),
            age_days: Some(0),
            origin: Some("online https://downloads.al-khandaq.com/al-khandaq/content/stable".into()),
            rules: 3512,
            files: vec![
                file("rules/forge.yar", "rules", "per rule"),
                file("iocs/sslbl.csv", "ioc", "CC0-1.0"),
                file("iocs/feodo.csv", "ioc", "CC0-1.0"),
                file("feeds/cisa_kev.json", "kev", "CC0-1.0"),
                file("feeds/epss.csv", "epss", "FIRST EPSS terms"),
            ],
            previous: Some((now - khandaq_time::Duration::days(1)).strftime("%Y.%m.%d.1").to_string()),
            last_check: Some(now - khandaq_time::Duration::minutes(20)),
            last_error: None,
            hold: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixture_is_a_real_report() {
        let demo = Demo::new();
        let report = demo.status.report.as_ref().unwrap();
        assert!(report.runs.len() > 50);
        assert_eq!(report.platform.name, "Windows 11 Enterprise");
    }

    #[test]
    fn winget_lines_split_into_from_and_to() {
        let item = winget_item("Microsoft Edge 156.0.4314.50 -> 156.0.4314.58");
        assert_eq!(item.name, "Microsoft Edge");
        assert_eq!(item.from.as_deref(), Some("156.0.4314.50"));
        assert_eq!(item.to.as_deref(), Some("156.0.4314.58"));
    }

    #[test]
    fn plan_apply_and_accept_round_trip() {
        let mut demo = Demo::new();
        let planned: PlannedAction = serde_json::from_value(
            demo.call(Request::PlanAction {
                action_id: "net.wifi.forget".into(),
                args: [("profile".to_owned(), "STARLINK".to_owned())].into(),
            })
            .unwrap(),
        )
        .unwrap();
        assert_eq!(planned.plan.items.len(), 1);
        let run: RunStatus = serde_json::from_value(
            demo.call(Request::ApplyAction { plan_id: planned.plan_id.clone(), approved_by: "Amr".into() }).unwrap(),
        )
        .unwrap();
        // A plan runs once.
        assert!(demo.call(Request::ApplyAction { plan_id: planned.plan_id, approved_by: "Amr".into() }).is_err());
        demo.runs[0].started -= STEP * 2;
        let done: RunStatus = serde_json::from_value(demo.call(Request::ActionStatus { run_id: run.run_id }).unwrap()).unwrap();
        assert_eq!(done.state, RunState::Finished);
        assert_eq!(demo.audit.len(), 1);

        let before = demo.status.report.as_ref().unwrap().score.accepted;
        let acceptance =
            Acceptance { check_id: "sw.eol".into(), subject: None, by: "Amr".into(), at: UtcTimestamp::now(), note: None, review_on: None };
        demo.call(Request::Accept(acceptance)).unwrap();
        assert!(demo.status.report.as_ref().unwrap().score.accepted > before);
    }

    #[test]
    fn insights_rank_the_fixture_and_profiles_round_trip() {
        let mut demo = Demo::new();
        let v = demo.call(Request::Insights).unwrap();
        assert_eq!(v["role"]["role"], "laptop");
        assert!(!v["priorities"].as_array().unwrap().is_empty());
        assert_eq!(v["essential_eight"].as_array().unwrap().len(), 8);
        assert_eq!(v["profiles"].as_array().unwrap().len(), 3);

        let apply = |demo: &mut Demo, action: &str, args: BTreeMap<String, String>| {
            let planned: PlannedAction =
                serde_json::from_value(demo.call(Request::PlanAction { action_id: action.into(), args }).unwrap()).unwrap();
            demo.call(Request::ApplyAction { plan_id: planned.plan_id, approved_by: "Amr".into() }).unwrap();
            demo.runs.last_mut().unwrap().started -= STEP * 40;
            demo.tick();
        };
        apply(&mut demo, "expert.profile.apply", [("profile".to_owned(), "basic".to_owned())].into());
        let run_id = demo.profile_runs[0].id.clone();
        apply(&mut demo, "expert.profile.rollback", [("run".to_owned(), run_id)].into());
        assert!(demo.profile_runs[0].rolled_back_at.is_some());
    }

    /// The browser preview reads `fixtures/status.json` as it is, so its
    /// stored score must be what the agent would compute.
    #[test]
    fn status_fixture_score_is_current() {
        let saved: StatusData = serde_json::from_str(FIXTURE).unwrap();
        let report = saved.report.unwrap();
        let now = score::compute(report.findings());
        assert!(report.score == now, "fixtures/status.json has a stale score; it should be {}", serde_json::to_string(&now).unwrap());
    }

    /// One count everywhere: the score, the list of counted findings, and
    /// Fix first, in the fixture and through its JSON.
    #[test]
    fn every_problem_count_agrees() {
        let mut demo = Demo::new();
        let report = demo.status.report.clone().unwrap();
        let s = &report.score;
        assert_eq!(s.problems, s.failed + s.warnings);
        assert_eq!(s.counted.len(), s.problems);
        let rows: Vec<_> = report.findings().collect();
        assert!(s.counted.iter().all(|&i| rows[i].counts_as_problem()));

        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["score"]["counted"].as_array().unwrap().len() as u64, json["score"]["problems"].as_u64().unwrap());

        let insights = demo.call(Request::Insights).unwrap();
        let ranked = insights["priorities"].as_array().unwrap();
        assert_eq!(ranked.iter().map(|p| p["problems"].as_u64().unwrap()).sum::<u64>(), s.problems as u64);
        let order = |sev: &str| ["info", "low", "medium", "high", "critical"].iter().position(|x| *x == sev).unwrap();
        let sevs: Vec<usize> = ranked.iter().map(|p| order(p["severity"].as_str().unwrap())).collect();
        assert!(sevs.windows(2).all(|w| w[0] >= w[1]), "worst severity first: {sevs:?}");
    }

    /// `fixtures/insights.json` is what the browser preview (`ui/js/api.js`)
    /// serves for `insights`. Regenerate with `KQ_UPDATE_FIXTURES=1`.
    #[test]
    fn insights_fixture_is_current() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/insights.json");
        let now = serde_json::to_string_pretty(&Demo::new().call(Request::Insights).unwrap()).unwrap() + "\n";
        if std::env::var_os("KQ_UPDATE_FIXTURES").is_some() {
            std::fs::write(&path, &now).unwrap();
        }
        // Compared as JSON: a workspace build may unify serde_json's
        // `preserve_order`, which changes key order but not content.
        let saved: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap_or_default()).unwrap_or(Value::Null);
        let now: Value = serde_json::from_str(&now).unwrap();
        assert!(saved == now, "fixtures/insights.json is stale; run with KQ_UPDATE_FIXTURES=1");
    }
}
