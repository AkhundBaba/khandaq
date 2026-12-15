//! The agent's local API, shared by the agent (server) and every client: the
//! tray, the desktop app and `khandaq-agent status`.
//!
//! Transport is the agent's named pipe / Unix socket. Each connection carries
//! one request line and one response line, both JSON. A request is a
//! [`Request`] (`{"cmd":"plan_action","action_id":"sw.package.upgrade",...}`);
//! the answer is a [`Response`] whose `data` depends on the request. The legacy
//! bare lines `status` and `scan-now` stay accepted for older trays.
//!
//! Approving an action is a two-call flow: `plan_action` returns a `plan_id`
//! the agent keeps for a few minutes; `apply_action` with that id and the
//! approver's name starts it and returns a `run_id` to poll with
//! `action_status`. The agent refuses ids it did not issue, so a client can
//! only run what the user was shown.

use std::collections::BTreeMap;

use khandaq_time::{Date, UtcTimestamp};
use serde::{Deserialize, Serialize};

use crate::action::{ActionOutcome, ActionPlan, Progress};
use crate::finding::{Domain, Finding};
use crate::runner::{Report, ScanProgress};

/// Protocol version; bump on breaking changes. Clients send it to detect old agents.
/// The API is documented in `docs/agent-api.md`; adding a request or an
/// optional field is not a breaking change.
pub const PROTOCOL_VERSION: u32 = 2;

/// The agent's `error` when a change needs an administrator client. Clients
/// match on it to offer elevation, so it is part of the protocol.
pub const NEEDS_ADMIN: &str = "Approving changes needs an administrator";

/// The agent's `error` when an organisation feature (fleet, signed reports,
/// central policy, the mirror tool) is asked for without an organisation key
/// that grants it. Clients match on it to point at the licence settings, so
/// it is part of the protocol. Scans and fixes never return it: they are free.
pub const NEEDS_LICENCE: &str = "This is an organisation feature and needs an Al-Khandaq organisation key";

/// Where donations go. Al-Khandaq is free for personal use and paid for by
/// donations; the app and the CLI link here. The one place the address lives.
pub const DONATE_URL: &str = "https://www.al-khandaq.com/donate/";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    /// Latest merged report and agent state. Data: [`StatusData`].
    Status,
    /// [`Request::Status`] without the report when the caller already holds
    /// it: `report_rev` is the [`StatusData::report_rev`] of an earlier
    /// answer. If the report is unchanged, the data has `report: None` and
    /// `report_unchanged: true`. The app polls every few seconds and the
    /// report is a few hundred KB of JSON, so this keeps an idle agent idle.
    StatusIfChanged { report_rev: String },
    /// Queue a scan; `only` limits it to check ids with that prefix. Data: `{"queued": true}`.
    ScanNow {
        #[serde(default)]
        only: Option<String>,
    },
    /// Actions this agent can run on this platform. Data: `Vec<ActionInfo>`.
    ListActions,
    /// Read-only plan for an action. Data: [`PlannedAction`].
    PlanAction {
        action_id: String,
        #[serde(default)]
        args: BTreeMap<String, String>,
    },
    /// A stored plan again, without using it up: the elevated approval helper
    /// shows the administrator what they approve. Data: [`PlannedAction`].
    GetPlan { plan_id: String },
    /// Start a plan the user approved. Data: [`RunStatus`].
    ApplyAction { plan_id: String, approved_by: String },
    /// Progress or result of a run. Data: [`RunStatus`].
    ActionStatus { run_id: String },
    /// Ask a running action to stop between items. Data: [`RunStatus`].
    CancelAction { run_id: String },
    /// Monitor events, newest first. Data: `Vec<Finding>`.
    RecentEvents {
        #[serde(default)]
        limit: Option<u32>,
    },
    /// Finished action runs, newest first. Data: `Vec<ActionOutcome>`.
    AuditLog {
        #[serde(default)]
        limit: Option<u32>,
    },
    /// Check the tamper-evident audit trail: the hash chain, the signed
    /// checkpoints and that the audit log matches it. Data: [`AuditVerification`].
    AuditVerify,
    /// Record that a person accepts a finding (a risk, or an expected app). Data: [`Acceptance`].
    Accept(Acceptance),
    /// Withdraw an acceptance. Data: `{"removed": bool}`.
    Unaccept {
        check_id: String,
        #[serde(default)]
        subject: Option<String>,
    },
    /// All acceptances. Data: `Vec<Acceptance>`.
    ListAcceptances,
    /// Fix-first order, framework references, Essential Eight coverage, the
    /// machine's role, hardening profiles and their runs, drift and incident
    /// triage. Read-only. Data: `khandaq_core::expert::Insights`.
    Insights,
    /// Check and install a licence key (the text of a `.lic` file or the key
    /// itself). Refused unless the licence is valid on this machine now.
    /// Data: [`LicenceStatus`].
    InstallLicence { key: String },
    /// Start planning in the background; poll `plan_status`. Planning an
    /// update can take longer than one call may wait. Data: [`PlanJob`].
    StartPlan {
        action_id: String,
        #[serde(default)]
        args: BTreeMap<String, String>,
    },
    /// A background plan's state; once ready it carries the stored plan. Data: [`PlanJob`].
    PlanStatus { job_id: String },
    /// Updates waiting, per source, with how each list was read. Read-only.
    /// Data: [`crate::updates::PendingList`].
    PendingUpdates,
    /// When updates install, and ignored or pinned apps. Data: [`crate::updates::UpdateSettings`].
    UpdateSettings,
    /// Replace the update settings. Data: [`crate::updates::UpdateSettings`].
    SetUpdateSettings { settings: crate::updates::UpdateSettings },
    /// What may leave this computer. Data: [`crate::privacy::PrivacySettings`].
    Privacy,
    /// Change it; values `agent.toml` sets stay. Data: [`crate::privacy::PrivacySettings`].
    SetPrivacy { settings: crate::privacy::PrivacySettings },
    /// Every place Al-Khandaq connects to, with what it receives and whether
    /// it is on here. Read-only. Data: `Vec<`[`crate::privacy::Connection`]`>`.
    Connections,
    /// Restart the machine in `in_minutes` (at least 5), with a warning to
    /// signed-in people. Data: `{"restart_at": "…"}`.
    ScheduleRestart { in_minutes: u32 },
    /// Withdraw a restart the agent scheduled. Data: `{"cancelled": bool}`.
    CancelRestart,
    /// A signed-in person's helper reports the per-user app updates of its
    /// own profile. Data: `{"stored": n}`.
    ReportUserUpdates {
        #[serde(default)]
        items: Vec<crate::updates::PendingUpdate>,
        #[serde(default)]
        error: Option<String>,
    },
    /// A signed-in person's helper records a per-user update run it made in
    /// its own session, for History. Data: `{"recorded": true}`.
    RecordUserRun { outcome: ActionOutcome },
    /// A signed-in person's tray reports a full-screen app or game, so a
    /// scheduled scan waits. Only sent while it is true. Data: `{"noted": true}`.
    ReportFullscreen,
    /// A signed-in person's tray says it is running, and whether the
    /// person's notification settings keep high problems from showing
    /// (`notify_prefs::NotifyPrefs::mutes_important`). Sent about once a
    /// minute; the agent records muting and a tray that stops reporting.
    /// Data: `{"noted": true}`.
    TrayAlive {
        #[serde(default)]
        muted: bool,
    },
    /// The antivirus at a glance: settings, engine and lists, schedule,
    /// scan history, quarantine, recent detections, last self-test.
    /// Read-only. Data: `khandaq_av::state::AvState`. Settings change only
    /// through the audited `av.settings.set` action.
    AvState,
    /// The diagnostics bundle (administrators only: it holds the logs).
    /// Data: [`DiagnosticsBundle`].
    CollectDiagnostics,
    /// Al-Khandaq's own updates: version, available release, content
    /// bundle freshness. Read-only. Data: [`crate::selfupdate::SelfUpdateStatus`].
    SelfUpdateStatus,
    /// Check both update channels now instead of at the next scheduled
    /// check. Answers at once; poll `self_update_status`. Data: `{"queued": true}`.
    CheckForUpdates,
    /// Install the available Al-Khandaq version now or in the maintenance
    /// window (administrators). Data: [`crate::selfupdate::SelfUpdateStatus`].
    InstallSelfUpdate { when: crate::selfupdate::InstallWhen },
    /// Withdraw a scheduled install (administrators). Data: `{"cancelled": bool}`.
    CancelSelfUpdate,
    /// Import an offline content bundle (`.kqbundle`) the agent reads from
    /// `path` (administrators). Verified exactly like a download.
    /// Data: [`crate::selfupdate::ContentStatus`].
    ImportContent { path: String },
    /// Import an offline release bundle (`.kqrelease`) the agent reads from
    /// `path`, and install it now or (`tonight`) in the maintenance window
    /// (administrators). Verified like a download; the rollout cohort is
    /// ignored, a halt is not. Data: [`crate::selfupdate::SelfUpdateStatus`].
    ImportRelease {
        path: String,
        #[serde(default)]
        tonight: bool,
    },
    /// Go back to the previous content bundle (administrators).
    /// Data: [`crate::selfupdate::ContentStatus`].
    RollbackContent,
    /// The compliance evidence report, rendered and (with `sign`) signed by
    /// the agent with its evidence key. Data: [`ComplianceReport`].
    ComplianceReport {
        format: EvidenceFormat,
        #[serde(default)]
        sign: bool,
    },
    /// Score per scan over the last `days` (default 90, at most 400), from
    /// the history database, with per-domain scores. Data: [`ScoreHistory`].
    ScoreHistory {
        #[serde(default)]
        days: Option<u32>,
    },
    /// What changed between two scans of the history (run ids from
    /// `score_history`): problems that appeared, went away or changed.
    /// Data: [`ScanDiff`].
    ScanDiff { from: i64, to: i64 },
}

/// Output format of the compliance evidence report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EvidenceFormat {
    Pdf,
    Html,
    Csv,
    /// The evidence document itself (`khandaq.evidence/1`).
    Json,
}

impl EvidenceFormat {
    pub fn extension(self) -> &'static str {
        match self {
            EvidenceFormat::Pdf => "pdf",
            EvidenceFormat::Html => "html",
            EvidenceFormat::Csv => "csv",
            EvidenceFormat::Json => "json",
        }
    }
}

/// A rendered evidence report, base64 in one response line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceReport {
    /// Suggested name: `AlKhandaq-evidence-<host>-<UTC time>.<ext>`.
    pub file_name: String,
    pub format: EvidenceFormat,
    pub content_base64: String,
    /// Present when signing was asked for; save it as `<file_name>.sig.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<EvidenceSignature>,
}

/// The detached signature of an evidence file (`<file>.sig.json`).
///
/// The agent signs [`EvidenceSignature::message`] with its own Ed25519 key
/// (`state/evidence-key.p8`, readable by SYSTEM / root only) over bytes it
/// rendered itself; it never signs a digest a client sends. A verifier
/// checks the SHA-256 of the file, the signature with `public_key`, and that
/// `key_id` is the one recorded for that machine (`khandaq status` shows it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceSignature {
    /// `khandaq.evidence-signature/1`.
    pub schema: String,
    pub file: String,
    pub format: EvidenceFormat,
    /// Lowercase hex SHA-256 of the file.
    pub sha256: String,
    pub size: u64,
    pub signed_at: UtcTimestamp,
    pub host: String,
    #[serde(default)]
    pub install_id: Option<String>,
    pub agent_version: String,
    /// `Ed25519`.
    pub algorithm: String,
    /// First 16 hex digits of the SHA-256 of the public key.
    pub key_id: String,
    /// Standard base64 of the 32-byte Ed25519 public key.
    pub public_key: String,
    /// Standard base64 of the 64-byte signature of [`Self::message`].
    pub signature: String,
}

pub const EVIDENCE_SIGNATURE_SCHEMA: &str = "khandaq.evidence-signature/1";

impl EvidenceSignature {
    /// The exact bytes signed: one field per line, in this order.
    pub fn message(&self) -> String {
        format!(
            "{}\nfile={}\nformat={}\nsha256={}\nsize={}\nsigned_at={}\nhost={}\ninstall_id={}\nagent_version={}\nkey_id={}\n",
            EVIDENCE_SIGNATURE_SCHEMA,
            self.file,
            self.format.extension(),
            self.sha256,
            self.size,
            self.signed_at.to_rfc3339_opts(khandaq_time::SecondsFormat::Secs, true),
            self.host,
            self.install_id.as_deref().unwrap_or(""),
            self.agent_version,
            self.key_id
        )
    }
}

/// One scan in the history.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScorePoint {
    pub run_id: i64,
    pub at: UtcTimestamp,
    /// `startup`, `scheduled`, `manual` or `action`.
    pub kind: String,
    pub score: u8,
    pub verdict: crate::score::Verdict,
    pub failed: usize,
    pub warnings: usize,
    pub passed: usize,
    pub unknown: usize,
    /// Score of each domain at that scan (all checks' latest findings
    /// then), e.g. `{"os": 72, "network": 100}`.
    #[serde(default)]
    pub domains: BTreeMap<String, u8>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScoreHistory {
    pub days: u32,
    /// Oldest first.
    pub points: Vec<ScorePoint>,
}

/// A problem that differs between two scans.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffItem {
    pub check_id: String,
    pub domain: Domain,
    pub severity: crate::finding::Severity,
    /// `None`: not reported (or fine) at that scan.
    #[serde(default)]
    pub before: Option<crate::finding::Status>,
    #[serde(default)]
    pub after: Option<crate::finding::Status>,
    pub summary: String,
    /// The translatable form of `summary`, when the check gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_key: Option<crate::finding::Message>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanDiff {
    pub from: ScorePoint,
    pub to: ScorePoint,
    /// Problems at `to` that were not problems at `from`.
    pub appeared: Vec<DiffItem>,
    /// Problems at `from` that are gone at `to`.
    pub resolved: Vec<DiffItem>,
    /// Problems at both whose status changed (warn to fail, fail to warn).
    pub changed: Vec<DiffItem>,
}

/// A diagnostics zip (see `khandaq-agent diag`), base64 in one response line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsBundle {
    /// Suggested file name: `AlKhandaq-diag-<host>-<UTC time>.zip`.
    pub file_name: String,
    /// Standard base64 (with padding) of the zip.
    pub zip_base64: String,
}

/// Every response line. `data` is `null` when `ok` is false.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response<T> {
    pub ok: bool,
    pub protocol: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub data: Option<T>,
}

impl<T> Response<T> {
    pub fn ok(data: T) -> Self {
        Self { ok: true, protocol: PROTOCOL_VERSION, error: None, data: Some(data) }
    }

    pub fn err(message: impl Into<String>) -> Self {
        Self { ok: false, protocol: PROTOCOL_VERSION, error: Some(message.into()), data: None }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusData {
    pub agent_version: String,
    pub scanning: bool,
    /// How far the running scan has got; `None` when idle or from older agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_progress: Option<ScanProgress>,
    pub report: Option<Report>,
    /// Problems that appeared since the previous scan.
    #[serde(default)]
    pub new_problems: Vec<Finding>,
    /// Monitors currently running, by id.
    #[serde(default)]
    pub monitors: Vec<String>,
    /// Actions currently running.
    #[serde(default)]
    pub running_actions: Vec<RunStatus>,
    /// `None` from agents older than licensing.
    #[serde(default)]
    pub licence: Option<LicenceStatus>,
    /// This installation's public id (see [`crate::document::ReportDocument`]);
    /// `None` from older agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// `khandaq.db` schema version; `None` from older agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db_schema: Option<i32>,
    /// What the organisation manages (Group Policy, Intune, policy.d);
    /// `None` when nothing is managed or from older agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed: Option<crate::managed::ManagedSummary>,
    /// Id of the key that signs compliance reports (see [`EvidenceSignature`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_key_id: Option<String>,
    /// How the last scans went; `report.duration_ms` is only the last tick,
    /// which may have run one check. `None` from older agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan: Option<ScanSummary>,
    /// The agent itself runs with administrator rights (as the service
    /// does). `report.elevated` says the same for the scan; this is the
    /// agent's own state now.
    #[serde(default)]
    pub service_elevated: bool,
    /// The program asking (the app, the CLI) is an elevated administrator.
    /// Show THIS as "Rights" for the app, never `service_elevated`: an
    /// unelevated app talks to an elevated service.
    #[serde(default)]
    pub viewer_admin: bool,
    /// Names `report` as this caller sees it; send it back in
    /// [`Request::StatusIfChanged`]. `None` from older agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_rev: Option<String>,
    /// `report` is left out because the caller's copy is current.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub report_unchanged: bool,
}

/// What the scheduler has done, as `status` reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanSummary {
    /// When the latest tick (full scan, or only the checks that were due) started.
    pub last_started_at: khandaq_time::UtcTimestamp,
    /// How long that tick took, in milliseconds.
    pub last_duration_ms: u64,
    /// How many checks it ran.
    pub last_checks_run: usize,
    /// How many checks this machine has in all.
    pub checks_total: usize,
    /// The latest tick that ran every check, and how long it took: "Last full
    /// scan took 14 s". `None` until one has finished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_full_at: Option<khandaq_time::UtcTimestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_full_duration_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenceState {
    Valid,
    /// Expired, but organisation features keep working until `grace_until`.
    Grace,
    Expired,
    /// No organisation key installed: free personal use, nothing is missing.
    Missing,
    /// A licence is installed but it is damaged, or not signed by Akhund Baba.
    Invalid,
    /// The licence is limited to another machine.
    OtherMachine,
    /// The licence's issue date is in the future.
    NotYetValid,
    /// The clock is earlier than a time the agent has already seen while a
    /// trial key is installed. Organisation features wait; fixes do not.
    ClockBack,
}

/// The agent's organisation key, as `status` reports it. Everything a single
/// computer does (scans, fixes, profiles, rollback) is free and never depends
/// on it; a key only adds the organisation features in `org_features`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenceStatus {
    pub state: LicenceState,
    /// Always `true`: fixes need no licence. Kept so clients from before the
    /// free licence model do not show "fixes are off".
    pub fixes_allowed: bool,
    /// Organisation features usable now (`org.fleet`, `org.reports`,
    /// `org.policy`, `org.mirror`); empty without a usable key and from
    /// agents older than feature flags.
    #[serde(default)]
    pub org_features: Vec<String>,
    #[serde(default)]
    pub licensee: Option<String>,
    #[serde(default)]
    pub licence_id: Option<String>,
    #[serde(default)]
    pub issued: Option<UtcTimestamp>,
    #[serde(default)]
    pub expires: Option<UtcTimestamp>,
    #[serde(default)]
    pub grace_until: Option<UtcTimestamp>,
    /// First install on this machine, for licences that start at install.
    #[serde(default)]
    pub activated_at: Option<UtcTimestamp>,
    /// The feature names as the key lists them (a key from before feature
    /// flags says `fix`); `org_features` is what they grant now.
    #[serde(default)]
    pub features: Vec<String>,
    /// The licence names one machine (this one, unless `state` says otherwise).
    #[serde(default)]
    pub machine_bound: bool,
    /// This machine's code, for machine-bound licences; empty if unknown.
    #[serde(default)]
    pub machine_code: String,
    /// Signed with the development key: a debug build, never a shipped one.
    #[serde(default)]
    pub development_key: bool,
    /// Where the licence came from: `installed` or `config` (agent.toml).
    #[serde(default)]
    pub source: Option<String>,
    /// What is wrong with the installed key, in English; `None` when it is
    /// valid and when no key is installed.
    #[serde(default)]
    pub problem: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionInfo {
    pub id: String,
    pub title: String,
    pub domain: Domain,
    pub description: String,
    pub requires_admin: bool,
    pub reversible: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlannedAction {
    pub plan_id: String,
    pub plan: ActionPlan,
    /// After this the agent forgets the plan; the client must plan again.
    pub expires_at: UtcTimestamp,
    /// Who asked for the plan, as the agent verified them. Shown at
    /// approval, so nobody approves a plan believing they made it.
    /// `None` from older agents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planned_by: Option<Planner>,
}

/// The verified identity of whoever made a plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Planner {
    /// `DOMAIN\user` (Windows), the user name (Linux), or `policy:<id>`
    /// for plans the agent made itself.
    pub account: String,
    /// SID string (Windows) or `uid:N` (Linux); `None` for the agent itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Was an administrator when planning.
    #[serde(default)]
    pub admin: bool,
}

impl Planner {
    /// A plan the agent made on its own (automatic policies).
    pub fn agent(policy: &str) -> Self {
        Self { account: format!("policy:{policy}"), id: None, admin: true }
    }
}

/// Data of `audit_verify`: what checking the audit trail found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerification {
    /// No problems.
    pub ok: bool,
    /// Rows checked.
    pub entries: u64,
    #[serde(default)]
    pub first_seq: Option<i64>,
    #[serde(default)]
    pub last_seq: Option<i64>,
    /// Rows up to this one were removed by retention; checking starts from
    /// its signed checkpoint. 0: nothing pruned.
    #[serde(default)]
    pub anchor_seq: i64,
    pub checkpoints: u64,
    /// The newest row a valid signature covers.
    pub signed_up_to: i64,
    /// Rows after the newest checkpoint: chained, not yet signed.
    pub unsigned_tail: u64,
    /// Fingerprint of the install key the signatures were checked with.
    #[serde(default)]
    pub key_id: Option<String>,
    /// False when the key could not be read, so only the chain was checked.
    pub signatures_checked: bool,
    /// Action runs in the audit log compared with the chain.
    pub action_rows_checked: u64,
    /// What is wrong, one sentence each.
    #[serde(default)]
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    /// Waiting for another update run to finish (one at a time).
    Queued,
    Running,
    Finished,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunStatus {
    pub run_id: String,
    pub action_id: String,
    pub state: RunState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<Progress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<ActionOutcome>,
    /// Per item, in plan order, for actions that report it (updates).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<crate::updates::ItemProgress>,
    /// Stop was asked: the run ends after the current item.
    #[serde(default)]
    pub stopping: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanJobState {
    Planning,
    Ready,
    Failed,
}

/// A plan being made in the background.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlanJob {
    pub job_id: String,
    pub action_id: String,
    pub state: PlanJobState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planned: Option<PlannedAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A person's decision that a finding is acceptable: an accepted risk, or an
/// app that is expected here (e.g. remote support the organisation installed).
/// Shown in the UI with ◆. Accepted findings do not lower the score.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Acceptance {
    pub check_id: String,
    /// Narrows it to one item, e.g. the app or port, matched against the
    /// finding's `subject` evidence. `None` accepts every finding of the check.
    #[serde(default)]
    pub subject: Option<String>,
    pub by: String,
    pub at: UtcTimestamp,
    #[serde(default)]
    pub note: Option<String>,
    /// From this day the acceptance lapses: the finding counts again until
    /// someone decides again.
    #[serde(default)]
    pub review_on: Option<Date>,
}

impl Acceptance {
    /// Evidence key a finding uses to name the item an acceptance can target.
    pub const SUBJECT_KEY: &'static str = "subject";

    pub fn covers(&self, finding: &Finding) -> bool {
        self.covers_on(finding, UtcTimestamp::now().date())
    }

    pub fn covers_on(&self, finding: &Finding, today: Date) -> bool {
        self.review_on.is_none_or(|d| today < d)
            && finding.check_id == self.check_id
            && match &self.subject {
                None => true,
                Some(s) => finding.evidence.get(Self::SUBJECT_KEY) == Some(s),
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Severity, Status};

    #[test]
    fn requests_use_cmd_tag() {
        let r: Request =
            serde_json::from_str(r#"{"cmd":"plan_action","action_id":"sw.package.upgrade","args":{"package":"Microsoft.Edge"}}"#).unwrap();
        assert!(matches!(r, Request::PlanAction { ref action_id, .. } if action_id == "sw.package.upgrade"));
        let r: Request = serde_json::from_str(r#"{"cmd":"status"}"#).unwrap();
        assert_eq!(r, Request::Status);
    }

    #[test]
    fn acceptance_lapses_on_its_review_date() {
        let f = Finding::new("os.uac", Domain::Os, Severity::High, Status::Fail, "UAC off");
        let day = |s: &str| s.parse::<Date>().unwrap();
        let a = Acceptance {
            check_id: "os.uac".into(),
            subject: None,
            by: "admin".into(),
            at: UtcTimestamp::now(),
            note: None,
            review_on: Some(day("2026-12-01")),
        };
        assert!(a.covers_on(&f, day("2026-11-30")));
        assert!(!a.covers_on(&f, day("2026-12-01")));
        assert!(Acceptance { review_on: None, ..a }.covers_on(&f, day("2099-01-01")));
    }

    #[test]
    fn acceptance_matches_subject() {
        let f = Finding::new("sw.remote.installed", Domain::Software, Severity::Medium, Status::Warn, "TeamViewer")
            .evidence(Acceptance::SUBJECT_KEY, "TeamViewer");
        let mut a = Acceptance {
            check_id: "sw.remote.installed".into(),
            subject: Some("TeamViewer".into()),
            by: "Amr".into(),
            at: UtcTimestamp::now(),
            note: None,
            review_on: None,
        };
        assert!(a.covers(&f));
        a.subject = Some("AnyDesk".into());
        assert!(!a.covers(&f));
        a.subject = None;
        assert!(a.covers(&f));
    }
}
