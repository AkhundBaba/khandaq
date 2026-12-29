//! The agent's local API (v2, `khandaq_core::ipc`), served to the tray, the
//! desktop app, `khandaq actions` and `khandaq-agent status`.
//!
//! Transport, one per platform behind the `Listener` trait:
//! - Windows: the named pipe `\\.\pipe\khandaq` (`pipe.rs`).
//! - Linux: the Unix domain socket `/run/khandaq/khandaq.sock` (`unix.rs`).
//!
//! Each connection carries one request line (at most [`MAX_REQUEST`] bytes)
//! and gets one response line, then the agent closes it.
//!
//! - A JSON [`Request`] (`{"cmd":"status"}`, `{"cmd":"plan_action",...}`)
//!   is answered with a [`Response`]: `{"ok":true,"protocol":2,"data":...}`
//!   or `{"ok":false,"protocol":2,"error":"...","data":null}`.
//! - The legacy bare lines `status` and `scan-now` keep their v1 answers
//!   (`{"ok":true,"agent_version":..,"scanning":..,"report":..,"new_problems":[..]}`
//!   and `{"ok":true,"queued":true}`), so older trays keep working.
//!
//! Every connection carries the client's verified identity ([`Peer`]);
//! `acl` decides what it may do, and `scope` what it may see: a caller who
//! is not an administrator gets system-wide items and their own per-user
//! ones (privacy events, per-user apps and settings, per-user updates),
//! never another person's.
//!
//! Limits, so no local user can lock others out (review 1.7): a client has
//! [`READ_DEADLINE`] to send its request line and [`WRITE_DEADLINE`] to take
//! the reply, in total rather than per read; at most [`MAX_CLIENTS`]
//! connections are served at once, one account holds at most
//! [`MAX_PER_ACCOUNT`] of them, and the last [`ADMIN_RESERVE`] slots are kept
//! for administrators.
//!
//! Requests any interactive user may send (scans, plans, update checks,
//! per-user reports, full-screen reports) are rate-limited per account
//! (`limits.rs`); refusals, for that or for needing an administrator, are
//! logged, sent to the SIEM and written to the signed audit log (the audit
//! entry at most once per account and window).
//!
//! If the endpoint cannot be created (on Windows: someone else created the
//! pipe name first), [`run`] logs it, records a High finding and retries with
//! backoff instead of giving up, so the agent takes the name back as soon as
//! the squatter lets go.

use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use khandaq_core::expert;
use khandaq_core::{Domain, Finding, Severity, Status};

use khandaq_core::ipc::{Acceptance, Request, Response, StatusData};
use serde::Serialize;
use serde_json::{Value, json};

use crate::acl::{self, Peer};
use crate::actions;
#[cfg(test)]
use crate::agent::Command;
use crate::agent::{EVENT_PROBLEM_TTL, Shared};
use crate::history::NewProblem;
use crate::updates;
use khandaq_core::Report;

pub mod limits;
#[cfg(windows)]
mod pipe;
pub mod scope;
pub(crate) mod session;

#[cfg(windows)]
use pipe as transport;
pub use session::has_active_desktop;
#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as transport;

use transport::Server;
pub use transport::{endpoint, request};
#[cfg(unix)]
pub use unix::{GROUP, group_id, remove_socket};

/// Longest request line accepted, newline included.
pub const MAX_REQUEST: u64 = 64 * 1024;
/// Clients served at once; more are disconnected straight away.
const MAX_CLIENTS: usize = 64;
/// Connections one account may hold at once (administrators are exempt).
const MAX_PER_ACCOUNT: usize = 8;
/// Slots of [`MAX_CLIENTS`] only administrators may take.
const ADMIN_RESERVE: usize = 8;
/// Time a client has, in total, to send its request line.
const READ_DEADLINE: Duration = Duration::from_secs(10);
/// Time a client has, in total, to read the reply.
const WRITE_DEADLINE: Duration = Duration::from_secs(10);
/// Longest wait between attempts to (re)create the endpoint.
const MAX_BIND_BACKOFF: Duration = Duration::from_secs(60);
/// The finding recorded while the endpoint cannot be created.
pub const ENDPOINT_FINDING: &str = "agent.ipc.endpoint";
/// Default and largest `limit` for list requests.
const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 1000;

/// A connection whose reads and writes can be given a deadline.
pub trait Deadline {
    /// Makes every later read and write fail with `TimedOut` once `at` has
    /// passed, however the client paces its bytes.
    fn set_deadline(&mut self, at: Instant) -> io::Result<()>;
}

impl<T: Deadline> Deadline for &mut T {
    fn set_deadline(&mut self, at: Instant) -> io::Result<()> {
        (**self).set_deadline(at)
    }
}

/// A bound IPC endpoint. Each platform implements this once; accepting
/// clients and answering them (`serve`, `handle`) is shared.
pub trait Listener {
    type Conn: Read + Write + Deadline + Send + 'static;

    /// Waits for the next client. `Ok(None)` means this attempt failed but the
    /// listener is still usable; `Err` means it is not and IPC stops.
    fn accept(&mut self) -> io::Result<Option<Self::Conn>>;

    /// The verified identity of the client on `conn`.
    fn peer(conn: &Self::Conn) -> Peer;
}

/// Client side: writes `req` and reads the one-line reply over a verified stream.
fn request_over(stream: impl Read + Write, req: &str) -> io::Result<String> {
    let mut reader = BufReader::new(stream);
    reader.get_mut().write_all(format!("{req}\n").as_bytes())?;
    let mut reply = String::new();
    reader.read_line(&mut reply)?;
    Ok(reply)
}

/// Serves IPC for the life of the process: binds the endpoint, serves until
/// the listener fails, and retries with backoff whenever binding fails.
pub fn run(shared: Arc<Shared>) {
    let mut failures = 0u32;
    loop {
        match Server::bind() {
            Ok(server) => {
                if failures > 0 {
                    tracing::warn!(endpoint = %endpoint(), "IPC endpoint created after {failures} failed attempts");
                }
                failures = 0;
                tracing::info!(endpoint = %endpoint(), "IPC listening");
                serve(server, shared.clone());
            }
            Err(e) => {
                failures += 1;
                if failures == 1 {
                    tracing::error!(error = %e, "cannot create the IPC endpoint; clients cannot reach the agent until it is free; retrying");
                    let finding = endpoint_finding(&e);
                    if let Err(e) = shared.with_store(|s| s.insert_event(&finding)) {
                        tracing::warn!(error = %e, "could not record the IPC endpoint event");
                    }
                    shared.add_event_problem(finding);
                } else {
                    tracing::debug!(error = %e, attempt = failures, "IPC endpoint still unavailable");
                }
            }
        }
        std::thread::sleep(bind_backoff(failures));
    }
}

/// 1 s, 2 s, 4 s ... up to [`MAX_BIND_BACKOFF`]; 1 s after a listener failure.
pub fn bind_backoff(failures: u32) -> Duration {
    Duration::from_secs(1).saturating_mul(1 << failures.saturating_sub(1).min(16)).min(MAX_BIND_BACKOFF)
}

fn endpoint_finding(e: &io::Error) -> Finding {
    Finding::new(
        ENDPOINT_FINDING,
        Domain::Software,
        Severity::High,
        Status::Fail,
        format!("Another program holds the agent's connection point {}, so the tray and app cannot reach the agent", endpoint()),
    )
    .key("sum.agent.ipc.endpoint.held", &[("endpoint", &endpoint())])
    .evidence("error", e)
    .remediation(
        "If no second copy of the agent is running, another program may be impersonating it. Find the process that \
         owns the endpoint and stop it; the agent takes the endpoint back automatically.",
    )
}

/// Connection slots by account; see the module docs for the limits.
#[derive(Default)]
struct Slots {
    inner: Mutex<(usize, HashMap<String, usize>)>,
}

impl Slots {
    /// A slot for a connection nobody has identified yet. Windows can only say
    /// who a pipe client is after its first request has been read, so the
    /// per-account limit is applied then, by [`Slot::identify`].
    fn take_pending(self: &Arc<Self>) -> Option<Slot> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if inner.0 >= MAX_CLIENTS {
            return None;
        }
        inner.0 += 1;
        Some(Slot { slots: self.clone(), account: None })
    }

    #[cfg(test)]
    fn take(self: &Arc<Self>, peer: &Peer) -> Option<Slot> {
        let mut slot = self.take_pending()?;
        slot.identify(peer).then_some(slot)
    }
}

/// One taken slot; dropping it frees the slot.
struct Slot {
    slots: Arc<Slots>,
    /// `None` until the client is identified.
    account: Option<String>,
}

impl Slot {
    /// Counts this connection against `peer`'s account. False: over the limit.
    fn identify(&mut self, peer: &Peer) -> bool {
        let account = peer.account.clone().unwrap_or_default();
        let mut inner = self.slots.inner.lock().unwrap_or_else(|p| p.into_inner());
        let (total, per) = &mut *inner;
        let mine = per.get(&account).copied().unwrap_or(0);
        if !admit(*total - 1, mine, peer.admin) {
            return false;
        }
        per.insert(account.clone(), mine + 1);
        drop(inner);
        self.account = Some(account);
        true
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut inner = self.slots.inner.lock().unwrap_or_else(|p| p.into_inner());
        let (total, per) = &mut *inner;
        *total -= 1;
        if let Some(account) = &self.account
            && let Some(n) = per.get_mut(account)
        {
            *n -= 1;
            if *n == 0 {
                per.remove(account);
            }
        }
    }
}

/// May one more connection be served, with `total` open overall and
/// `for_account` open for this client's account?
pub fn admit(total: usize, for_account: usize, admin: bool) -> bool {
    if admin { total < MAX_CLIENTS } else { total < MAX_CLIENTS - ADMIN_RESERVE && for_account < MAX_PER_ACCOUNT }
}

/// Accepts clients until the listener fails, one thread per connection.
pub fn serve<L: Listener + 'static>(mut listener: L, shared: Arc<Shared>) {
    let slots = Arc::new(Slots::default());
    loop {
        let conn = match listener.accept() {
            Ok(Some(c)) => c,
            Ok(None) => continue,
            Err(e) => {
                tracing::error!(error = %e, "IPC listener failed; recreating it");
                return;
            }
        };
        let Some(mut slot) = slots.take_pending() else {
            tracing::warn!("too many IPC connections; dropping one");
            continue;
        };
        let shared = shared.clone();
        std::thread::spawn(move || {
            let identify = |c: &L::Conn| {
                let peer = L::peer(c);
                slot.identify(&peer).then_some(peer)
            };
            if let Err(e) = serve_one(conn, &shared, identify) {
                tracing::debug!(error = %e, "IPC client error");
            }
            drop(slot);
        });
    }
}

/// A request line, parsed.
#[derive(Debug, PartialEq)]
pub enum Parsed {
    LegacyStatus,
    LegacyScanNow,
    V2(Request),
}

/// Parses one request line (without or with its line ending).
pub fn parse(line: &str) -> Result<Parsed, String> {
    match line.trim() {
        "status" => Ok(Parsed::LegacyStatus),
        "scan-now" => Ok(Parsed::LegacyScanNow),
        json if json.starts_with('{') => serde_json::from_str(json).map(Parsed::V2).map_err(|e| format!("invalid request: {e}")),
        "" => Err("empty request".into()),
        _ => Err("unknown request".into()),
    }
}

#[derive(Serialize)]
struct LegacyStatus<'a> {
    ok: bool,
    agent_version: &'static str,
    scanning: bool,
    report: Option<&'a Report>,
    new_problems: &'a [NewProblem],
}

/// Reads one request from `stream` and writes the response, each within its deadline.
#[cfg(test)]
pub fn handle(stream: impl Read + Write + Deadline, shared: &Arc<Shared>, peer: &Peer) -> io::Result<()> {
    serve_one(stream, shared, |_| Some(peer.clone()))
}

/// Serves one connection. The caller is identified only after its request has
/// been read: before that, Windows refuses to say who is on a named pipe
/// (ERROR_CANNOT_IMPERSONATE) and everyone would count as nobody.
/// `identify` gives `None` when the account is over its connection limit.
fn serve_one<S: Read + Write + Deadline>(mut stream: S, shared: &Arc<Shared>, identify: impl FnOnce(&S) -> Option<Peer>) -> io::Result<()> {
    stream.set_deadline(Instant::now() + READ_DEADLINE)?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    (&mut reader).take(MAX_REQUEST).read_line(&mut line)?;
    let Some(peer) = identify(reader.get_ref()) else {
        tracing::warn!("too many IPC connections for one account; dropping one");
        return Ok(());
    };
    let peer = &peer;
    let mut out = if line.len() as u64 >= MAX_REQUEST && !line.ends_with('\n') {
        serde_json::to_vec(&Response::<()>::err(format!("request longer than {MAX_REQUEST} bytes")))?
    } else {
        match parse(&line) {
            Ok(Parsed::LegacyStatus) => shared.with_snapshot(|snap| {
                let viewer = scope::Viewer::of(peer);
                let mut report = snap.report.clone();
                if let Some(r) = report.as_mut() {
                    viewer.report(r);
                }
                // A new problem is shown when a finding the caller may see says the same.
                let new_problems: Vec<NewProblem> = snap
                    .new_problems
                    .iter()
                    .filter(|p| {
                        viewer.all
                            || snap.report.as_ref().is_some_and(|r| {
                                r.findings().any(|f| f.check_id == p.check_id && f.summary == p.summary && viewer.may_see_finding(f))
                            })
                    })
                    .cloned()
                    .collect();
                serde_json::to_vec(&LegacyStatus {
                    ok: true,
                    agent_version: env!("CARGO_PKG_VERSION"),
                    scanning: shared.scanning(),
                    report: report.as_ref(),
                    new_problems: &new_problems,
                })
            })?,
            Ok(Parsed::LegacyScanNow) => {
                let (name, limit) = limits::legacy_scan_now();
                match rate_limited(shared, peer, name, limit) {
                    Some(refused) => serde_json::to_vec(&json!({"ok": false, "queued": false, "error": refused}))?,
                    None => match shared.request_scan(None) {
                        Ok(()) => serde_json::to_vec(&json!({"ok": true, "queued": true}))?,
                        Err(error) => serde_json::to_vec(&json!({"ok": false, "queued": false, "error": error}))?,
                    },
                }
            }
            Ok(Parsed::V2(req)) => serde_json::to_vec(&dispatch(req, shared, peer))?,
            Err(e) => {
                tracing::debug!(error = %e, "bad IPC request");
                serde_json::to_vec(&Response::<()>::err(e))?
            }
        }
    };
    out.push(b'\n');
    let stream = reader.get_mut();
    stream.set_deadline(Instant::now() + WRITE_DEADLINE)?;
    stream.write_all(&out)?;
    stream.flush()
}

/// Answers one v2 request.
pub fn dispatch(req: Request, shared: &Arc<Shared>, peer: &Peer) -> Response<Value> {
    if let Err(msg) = acl::authorize(&req, peer, shared.ctx.is_elevated) {
        tracing::warn!(client = %peer.approver(), request = ?std::mem::discriminant(&req), "refused: needs an administrator");
        let cmd = command_name(&req);
        crate::siem::emit(
            crate::siem::Event::new(
                crate::siem::EventId::AccessRefused,
                crate::siem::Level::Warning,
                format!("Refused {cmd} from {}: needs an administrator", peer.approver()),
            )
            .with("client", peer.approver())
            .with("request", cmd.clone()),
        );
        // Audited once per account and minute, however often it is asked.
        let once = limits::Limit { max: 0, window: Duration::from_secs(60) };
        if let limits::Taken::Refused { audit: true, .. } =
            lock_limits(shared).take(&limits::who(peer), "needs_admin", once, Instant::now())
        {
            audit_refusal(shared, peer, &cmd, NEEDS_ADMIN_REASON);
        }
        return Response::err(msg);
    }
    if matches!(req, Request::ReportFullscreen) {
        return report_fullscreen(shared, peer);
    }
    if let Some((name, limit)) = limits::limit_for(&req)
        && let Some(refused) = rate_limited(shared, peer, name, limit)
    {
        return Response::err(refused);
    }
    match answer(req, shared, peer) {
        Ok(data) => Response::ok(data),
        Err(e) => Response::err(e),
    }
}

fn answer(req: Request, shared: &Arc<Shared>, peer: &Peer) -> Result<Value, String> {
    let viewer = scope::Viewer::of(peer);
    match req {
        Request::Status => Ok(to_value(&status(shared, &viewer, None))),
        Request::StatusIfChanged { report_rev } => Ok(to_value(&status(shared, &viewer, Some(&report_rev)))),
        Request::ScanNow { only } => {
            shared.request_scan(only)?;
            Ok(json!({"queued": true}))
        }
        Request::ListActions => Ok(to_value(&shared.actions.list())),
        Request::PlanAction { action_id, args } => actions::plan(shared, &action_id, &args, &planner(peer)).map(|p| to_value(&p)),
        Request::GetPlan { plan_id } => actions::get_plan(shared, &plan_id).map(|p| to_value(&actions::shown_to(p, &peer.approver()))),
        Request::ApplyAction { plan_id, approved_by } => {
            let approver = peer.approver();
            if approved_by != approver {
                tracing::info!(claimed = %approved_by, verified = %approver, "approved_by replaced with the verified account");
            }
            actions::apply(shared, &plan_id, &approver).map(|r| to_value(&r))
        }
        Request::ActionStatus { run_id } => shared.actions.status(&run_id).map(|r| to_value(&r)),
        Request::CancelAction { run_id } => {
            tracing::info!(run_id = %run_id, by = %peer.approver(), "cancel requested");
            shared.actions.cancel(&run_id).map(|r| to_value(&r))
        }
        Request::RecentEvents { limit } => {
            let limit = clamp(limit);
            // Read more than asked when filtering, so a user still gets up to `limit` of their own.
            let read = if viewer.all { limit } else { limit.saturating_mul(4).min(MAX_LIMIT * 4) };
            let mut events = shared.with_store(|s| s.recent_events(read)).map_err(db_error)?;
            viewer.findings(&mut events);
            events.truncate(limit as usize);
            Ok(to_value(&events))
        }
        Request::AuditLog { limit } => shared.with_store(|s| s.audit_log(clamp(limit))).map(|a| to_value(&a)).map_err(db_error),
        Request::AuditVerify => Ok(to_value(&crate::lifecycle::verify_audit(shared))),
        Request::Accept(a) => {
            if a.check_id.trim().is_empty() {
                return Err("check_id is required".into());
            }
            // Who and when come from the agent, not the client.
            let a = Acceptance { by: peer.approver(), at: khandaq_time::UtcTimestamp::now(), ..a };
            shared.with_store(|s| s.accept(&a)).map_err(db_error)?;
            tracing::info!(check = %a.check_id, subject = ?a.subject, by = %a.by, "finding accepted");
            shared.rescore();
            Ok(to_value(&a))
        }
        Request::Unaccept { check_id, subject } => {
            let removed = shared.with_store(|s| s.unaccept(&check_id, subject.as_deref())).map_err(db_error)?;
            if removed {
                tracing::info!(check = %check_id, subject = ?subject, by = %peer.approver(), "acceptance withdrawn");
                shared.rescore();
            }
            Ok(json!({"removed": removed}))
        }
        Request::ListAcceptances => shared.with_store(|s| s.acceptances()).map(|a| to_value(&a)).map_err(db_error),
        Request::Insights => Ok(to_value(&insights(shared, &viewer))),
        Request::InstallLicence { key } => {
            let status = shared.licence.install(&key, &peer.approver())?;
            let body = json!({
                "licence_id": status.licence_id,
                "licensee": status.licensee,
                "expires": status.expires,
                "state": status.state,
                "by_id": peer.id,
            });
            let subject = status.licence_id.clone().unwrap_or_default();
            if let Err(e) = shared.with_store(|s| s.record(crate::audit::kind::LICENCE_INSTALLED, &peer.approver(), &subject, &body)) {
                tracing::error!(error = %e, "could not record the licence install in the audit trail");
            }
            Ok(to_value(&status))
        }
        Request::StartPlan { action_id, args } => {
            shared.updates.start_plan(shared, &action_id, &args, &planner(peer)).map(|j| to_value(&j))
        }
        Request::PlanStatus { job_id } => shared.updates.plan_status(&job_id).map(|j| to_value(&j)),
        Request::PendingUpdates => {
            let mut list = shared.updates.pending();
            viewer.pending(&mut list);
            Ok(to_value(&list))
        }
        Request::Privacy => Ok(to_value(&shared.privacy.settings())),
        // Session 2B: the connection registry (khandaq_core::privacy::connections).
        Request::Connections => Ok(to_value(&crate::privacy_settings::connections())),
        Request::SetPrivacy { settings } => {
            let saved = shared.privacy.set(settings)?;
            tracing::info!(by = %peer.approver(), nvd = ?saved.nvd_lookups, redact = saved.redact_identifiers, "privacy settings changed");
            crate::siem::emit(
                crate::siem::Event::new(
                    crate::siem::EventId::SettingsChanged,
                    crate::siem::Level::Info,
                    format!("Privacy settings changed by {}", peer.approver()),
                )
                .with("by", peer.approver())
                .with("settings", "privacy"),
            );
            Ok(to_value(&saved))
        }
        Request::UpdateSettings => Ok(to_value(&shared.updates.settings())),
        Request::SetUpdateSettings { settings } => {
            let saved = shared.updates.set_settings(settings)?;
            tracing::info!(by = %peer.approver(), "update settings changed");
            crate::siem::emit(
                crate::siem::Event::new(
                    crate::siem::EventId::SettingsChanged,
                    crate::siem::Level::Info,
                    format!("Update settings changed by {}", peer.approver()),
                )
                .with("by", peer.approver())
                .with("settings", "updates"),
            );
            Ok(to_value(&saved))
        }
        Request::ScheduleRestart { in_minutes } => {
            let at = updates::schedule_restart(shared, in_minutes, &format!("asked by {}", peer.approver()))?;
            Ok(json!({"restart_at": at}))
        }
        Request::CancelRestart => {
            tracing::info!(by = %peer.approver(), "scheduled restart cancelled");
            updates::cancel_restart(shared).map(|c| json!({"cancelled": c}))
        }
        Request::ReportUserUpdates { items, error } => {
            shared.updates.report_user(&peer.approver(), items, error).map(|n| json!({"stored": n}))
        }
        Request::AvState => Ok(to_value(&khandaq_av::state::snapshot())),
        Request::RecordUserRun { outcome } => {
            updates::record_user_run(shared, outcome, &peer.approver()).map(|_| json!({"recorded": true}))
        }
        // Answered in `dispatch` (`report_fullscreen`).
        Request::ReportFullscreen => Ok(json!({"noted": false})),
        Request::TrayAlive { muted } => {
            // Recorded under the verified account only; an unknown caller is not remembered.
            if let Some(account) = &peer.account {
                crate::selfprotect::tray_alive(shared, account, muted);
            }
            Ok(json!({"noted": peer.account.is_some()}))
        }
        Request::SelfUpdateStatus => Ok(to_value(&shared.selfupdate.status())),
        Request::CheckForUpdates => {
            shared.selfupdate.request_check();
            Ok(json!({"queued": true}))
        }
        Request::InstallSelfUpdate { when } => shared.selfupdate.install(shared, when, &peer.approver()).map(|s| to_value(&s)),
        Request::CancelSelfUpdate => {
            tracing::info!(by = %peer.approver(), "scheduled self-update cancelled");
            Ok(json!({"cancelled": shared.selfupdate.cancel()}))
        }
        Request::ImportContent { path } => {
            crate::selfupdate::feeds::import(&shared.selfupdate, shared, std::path::Path::new(&path), &peer.approver())
                .map(|c| to_value(&c))
        }
        Request::ImportRelease { path, tonight } => {
            let when = if tonight { khandaq_core::selfupdate::InstallWhen::Tonight } else { khandaq_core::selfupdate::InstallWhen::Now };
            shared.selfupdate.import_release(shared, std::path::Path::new(&path), when, &peer.approver()).map(|s| to_value(&s))
        }
        Request::RollbackContent => crate::selfupdate::feeds::rollback(&shared.selfupdate, shared, &peer.approver()).map(|c| to_value(&c)),
        Request::ComplianceReport { format, sign } => crate::evidence::report(shared, format, sign, &viewer).map(|r| to_value(&r)),
        Request::ScoreHistory { days } => {
            let days = days.unwrap_or(90).clamp(1, 400);
            let acceptances = shared.acceptances();
            with_history(shared, |h| h.score_history(days, khandaq_time::UtcTimestamp::now(), &acceptances, MAX_HISTORY_POINTS))
                .map(|points| to_value(&khandaq_core::ipc::ScoreHistory { days, points }))
        }
        Request::ScanDiff { from, to } => {
            with_history(shared, |h| h.scan_diff(from, to))?.map(|d| to_value(&d)).ok_or_else(|| "no such scan in the history".to_string())
        }
        Request::CollectDiagnostics => {
            let info = shared.info.get().ok_or("the agent is still starting")?;
            let bytes = crate::diag::collect(&info.paths, &info.config_path, Some(to_value(&status(shared, &viewer, None))))
                .map_err(|e| format!("could not build the diagnostics bundle: {e}"))?;
            tracing::info!(by = %peer.approver(), bytes = bytes.len(), "diagnostics bundle collected");
            use base64::Engine as _;
            Ok(to_value(&khandaq_core::ipc::DiagnosticsBundle {
                file_name: crate::diag::file_name(),
                zip_base64: base64::engine::general_purpose::STANDARD.encode(bytes),
            }))
        }
    }
}

fn command_name(req: &Request) -> String {
    serde_json::to_value(req).ok().and_then(|v| v.get("cmd").and_then(|c| c.as_str().map(str::to_owned))).unwrap_or_default()
}

const NEEDS_ADMIN_REASON: &str = "needs an administrator";

fn lock_limits(shared: &Shared) -> std::sync::MutexGuard<'_, limits::Limiter> {
    shared.ipc_limits.lock().unwrap_or_else(|e| e.into_inner())
}

/// `Some(error)` when `peer` is over the limit for `name`; the first
/// refusal of a window is audited.
fn rate_limited(shared: &Shared, peer: &Peer, name: &'static str, limit: limits::Limit) -> Option<String> {
    if !limits::applies(name, peer, shared.ctx.is_elevated) {
        return None;
    }
    let taken = lock_limits(shared).take(&limits::who(peer), name, limit, Instant::now());
    let limits::Taken::Refused { retry_after, audit } = taken else { return None };
    tracing::warn!(client = %peer.approver(), request = name, retry_after_s = retry_after.as_secs(), "refused: rate limit");
    if audit {
        audit_refusal(shared, peer, name, "rate limit");
    }
    Some(limits::refusal(retry_after))
}

/// A refusal in the SIEM feed and the signed audit log.
fn audit_refusal(shared: &Shared, peer: &Peer, request: &str, reason: &str) {
    if reason != NEEDS_ADMIN_REASON {
        // That one already has its SIEM event, one per refusal.
        crate::siem::emit(
            crate::siem::Event::new(
                crate::siem::EventId::AccessRefused,
                crate::siem::Level::Warning,
                format!("Refused {request} from {}: {reason}", peer.approver()),
            )
            .with("client", peer.approver())
            .with("request", request.to_owned()),
        );
    }
    let body = json!({"request": request, "reason": reason, "by_id": peer.id, "admin": peer.admin});
    if let Err(e) = shared.with_store(|s| s.record(limits::AUDIT_KIND, &peer.approver(), request, &body)) {
        tracing::error!(error = %e, "could not record a refused request in the audit trail");
    }
}

/// `report_fullscreen`: believed only from an account with an active,
/// unlocked desktop (Windows; the tray sends it nowhere else), and counted
/// once per [`limits::FULLSCREEN_EVERY`] per account. The tray repeats it
/// every 30 s, so the extra reports are answered `noted: false`, not refused.
fn report_fullscreen(shared: &Shared, peer: &Peer) -> Response<Value> {
    let (name, limit) = limits::limit_for(&Request::ReportFullscreen).expect("limited");
    let account = peer.account.clone().unwrap_or_default();
    if account.is_empty() || !desktop_present(&account) {
        tracing::warn!(client = %peer.approver(), "refused a full-screen report: no active desktop for this account");
        let once = limits::Limit { max: 0, window: limit.window };
        if let limits::Taken::Refused { audit: true, .. } =
            lock_limits(shared).take(&limits::who(peer), "fullscreen_no_desktop", once, Instant::now())
        {
            audit_refusal(shared, peer, name, "no active desktop session for this account");
        }
        return Response::err("full-screen reports are taken only from an account signed in at an active, unlocked desktop");
    }
    match lock_limits(shared).take(&limits::who(peer), name, limit, Instant::now()) {
        limits::Taken::Allowed => {
            khandaq_av::schedule::note_fullscreen();
            let schedule = khandaq_av::config::AvConfig::load().schedule;
            if khandaq_av::schedule::due_now(&schedule) == khandaq_av::schedule::Decision::WaitingForFullscreen {
                crate::selfprotect::scan_postponed(shared, &account, khandaq_av::schedule::load_state().last_started);
            }
            Response::ok(json!({"noted": true}))
        }
        limits::Taken::Refused { .. } => Response::ok(json!({"noted": false})),
    }
}

#[cfg(not(test))]
fn desktop_present(account: &str) -> bool {
    session::has_active_desktop(account)
}

#[cfg(test)]
thread_local! {
    /// Tests decide whether the caller has a desktop.
    static TEST_DESKTOP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn desktop_present(_account: &str) -> bool {
    TEST_DESKTOP.with(|d| d.get())
}

/// Events read for drift and triage; triage keeps the last week of them.
const INSIGHT_EVENTS: u32 = 500;
const INSIGHT_PROFILE_RUNS: u32 = 50;

/// The verified planner recorded with a plan.
fn planner(peer: &Peer) -> khandaq_core::ipc::Planner {
    khandaq_core::ipc::Planner { account: peer.approver(), id: peer.id.clone(), admin: peer.admin }
}

fn insights(shared: &Shared, viewer: &scope::Viewer) -> expert::Insights {
    let mut report = shared.with_snapshot(|snap| snap.report.clone());
    if let Some(r) = report.as_mut() {
        viewer.report(r);
    }
    let acceptances = shared.acceptances();
    let mut events = shared.with_store(|s| s.recent_events(INSIGHT_EVENTS)).unwrap_or_else(|e| {
        db_error(e);
        Vec::new()
    });
    viewer.findings(&mut events);
    let profile_runs = shared.journal.runs(INSIGHT_PROFILE_RUNS).unwrap_or_else(|e| {
        db_error(e);
        Vec::new()
    });
    let hosted: HashSet<String> = shared.actions.list().into_iter().map(|a| a.id).collect();
    let now = khandaq_time::UtcTimestamp::now();
    let mut out = expert::insights(expert::Inputs {
        report: report.as_ref(),
        acceptances: &acceptances,
        role: shared.role.clone(),
        family: shared.ctx.platform.family,
        has_action: &|id| hosted.contains(id),
        events: &events,
        profile_runs,
        now,
    });
    // "My AI agent did something": transcript folders and credential files that changed, for this viewer only.
    if !out.triage.agent.is_empty() {
        let mut files = agent_files();
        files.retain(|f| viewer.may_see(None, Some(&f.user)));
        out.triage.agent = expert::triage::agent(&events, &files, now);
    }
    out
}

/// Recently changed agent transcript folders and credential files, listed at
/// most every five minutes (folder walks, names and times only).
fn agent_files() -> Vec<expert::triage::FileMark> {
    use std::time::SystemTime;
    static CACHE: Mutex<Option<(Instant, Vec<expert::triage::FileMark>)>> = Mutex::new(None);
    let mut c = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, files)) = c.as_ref().filter(|(at, _)| at.elapsed() < Duration::from_secs(300)) {
        return files.clone();
    }
    let since = SystemTime::now() - Duration::from_secs(expert::triage::EVENT_WINDOW_DAYS as u64 * 86_400);
    let files = khandaq_ai::triage::files(khandaq_ai::scan::catalogue(), &khandaq_ai::scan::users(), since);
    *c = Some((Instant::now(), files.clone()));
    files
}

/// `known` is the `report_rev` the caller already holds the report for
/// ([`Request::StatusIfChanged`]): then an unchanged report is left out,
/// and is neither copied nor filtered nor serialized.
fn status(shared: &Shared, viewer: &scope::Viewer, known: Option<&str>) -> StatusData {
    let cutoff = khandaq_time::UtcTimestamp::now() - EVENT_PROBLEM_TTL;
    let (mut report, mut new_problems, scan, report_rev) = shared.with_snapshot(|snap| {
        let mut problems = snap.new_findings.clone();
        problems.extend(snap.event_problems.iter().filter(|e| e.observed_at > cutoff).cloned());
        let rev = snap.report_rev(viewer.all);
        let report = if known == Some(rev.as_str()) { None } else { snap.report.clone() };
        (report, problems, snap.scan.clone(), rev)
    });
    let report_unchanged = report.is_none() && known == Some(report_rev.as_str());
    if let Some(r) = report.as_mut() {
        viewer.report(r);
        // Someone who sees fewer findings (other users' items are hidden)
        // gets counts of what they see: the list and the numbers agree.
        if !viewer.all {
            r.score = khandaq_core::score::compute_accepting(r.findings(), &shared.acceptances());
        }
    }
    viewer.findings(&mut new_problems);
    // What happened again within the hour is still one.
    let mut seen = HashSet::new();
    new_problems.retain(|f| seen.insert(f.problem_key()));
    StatusData {
        agent_version: env!("CARGO_PKG_VERSION").into(),
        scanning: shared.scanning(),
        scan_progress: shared.scan_progress(),
        report,
        new_problems,
        monitors: shared.monitors_running(),
        running_actions: shared.actions.running(),
        licence: Some(shared.licence.status()),
        install_id: shared.info.get().and_then(|i| i.install_id.clone()),
        hostname: Some(shared.identity().1),
        db_schema: shared.info.get().and_then(|i| i.db_schema),
        managed: khandaq_core::managed::current().summary(),
        evidence_key_id: crate::evidence::key_id(shared),
        scan,
        service_elevated: shared.ctx.is_elevated,
        viewer_admin: viewer.all,
        report_rev: Some(report_rev),
        report_unchanged,
    }
}

/// Points in a `score_history` answer; older scans are thinned past this.
const MAX_HISTORY_POINTS: usize = 600;

/// Runs `f` on a read-only connection to the history database.
fn with_history<T>(shared: &Shared, f: impl FnOnce(&crate::history::History) -> rusqlite::Result<T>) -> Result<T, String> {
    let db = shared.info.get().map(|i| i.paths.db()).ok_or("the agent is still starting")?;
    let h = crate::history::History::open_read(&db).map_err(db_error)?;
    f(&h).map_err(db_error)
}

fn clamp(limit: Option<u32>) -> u32 {
    limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT)
}

fn db_error(e: rusqlite::Error) -> String {
    tracing::error!(error = %e, "agent database error");
    "the agent could not read or write its database".into()
}

fn to_value<T: Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::mpsc;

    use khandaq_core::CheckContext;

    use crate::store::Store;

    /// In-memory duplex stream: reads from `input`, collects writes.
    pub struct Duplex {
        input: io::Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Read for Duplex {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for Duplex {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Deadline for Duplex {
        fn set_deadline(&mut self, _at: Instant) -> io::Result<()> {
            Ok(())
        }
    }

    pub fn ask(shared: &Arc<Shared>, peer: &Peer, req: &str) -> Value {
        let mut d = Duplex { input: io::Cursor::new(req.as_bytes().to_vec()), output: Vec::new() };
        handle(&mut d, shared, peer).unwrap();
        assert_eq!(d.output.last(), Some(&b'\n'));
        serde_json::from_slice(&d.output).unwrap()
    }

    fn shared() -> (Arc<Shared>, mpsc::Receiver<Command>) {
        let (tx, rx) = mpsc::channel();
        let ctx = CheckContext { is_elevated: false, platform: khandaq_core::PlatformInfo::detect() };
        (Arc::new(Shared::new(tx, ctx, Store::in_memory().unwrap(), Vec::new())), rx)
    }

    /// Session 3B: a caller that holds the current report gets the status
    /// without it; a new scan, a re-score, another view or another day
    /// sends it again.
    #[test]
    fn status_if_changed_leaves_out_a_report_the_caller_holds() {
        let (shared, _rx) = shared();
        let report = |summary: &str| {
            let runs = vec![khandaq_core::CheckRun {
                check_id: "os.demo".into(),
                title: "Demo".into(),
                duration_ms: 1,
                findings: vec![Finding::new("os.demo", Domain::Os, Severity::Medium, Status::Warn, summary)],
            }];
            let score = khandaq_core::score::compute(runs[0].findings.iter());
            Report {
                started_at: khandaq_time::UtcTimestamp::now(),
                duration_ms: 1,
                elevated: true,
                platform: khandaq_core::PlatformInfo::detect(),
                runs,
                score,
            }
        };
        shared.set_report(report("first"));
        let user = Peer { account: Some(r"PC\guest".into()), ..Peer::default() };
        let admin = Peer { account: Some(r"PC\amr".into()), admin: true, ..Peer::default() };
        let since =
            |peer: &Peer, rev: &str| ask(&shared, peer, &format!(r#"{{"cmd":"status_if_changed","report_rev":"{rev}"}}"#))["data"].clone();

        let first = ask(&shared, &user, r#"{"cmd":"status"}"#)["data"].clone();
        assert!(first["report"].is_object());
        assert!(first.get("report_unchanged").is_none(), "only said when true");
        let rev = first["report_rev"].as_str().unwrap().to_string();

        let again = since(&user, &rev);
        assert!(again["report"].is_null());
        assert_eq!(again["report_unchanged"], true);
        assert_eq!(again["report_rev"], rev.as_str());
        assert_eq!(again["agent_version"], first["agent_version"], "the rest of the status is all there");

        // Another view of the same report is another revision.
        let theirs = since(&admin, &rev);
        assert!(theirs["report"].is_object() && theirs.get("report_unchanged").is_none());
        // A stale or made-up revision gets the report.
        assert!(since(&user, "0.2000-01-01.0")["report"].is_object());

        // A re-score (an acceptance) and a new scan both change it.
        shared.rescore();
        let rescored = since(&user, &rev);
        assert!(rescored["report"].is_object());
        let rev2 = rescored["report_rev"].as_str().unwrap().to_string();
        assert_ne!(rev2, rev);
        shared.set_report(report("second"));
        let scanned = since(&user, &rev2);
        assert_eq!(scanned["report"]["runs"][0]["findings"][0]["summary"], "second");
    }

    #[test]
    fn admins_keep_reserved_slots_and_accounts_are_capped() {
        // An ordinary user fills up to their own cap only.
        assert!(admit(0, MAX_PER_ACCOUNT - 1, false));
        assert!(!admit(0, MAX_PER_ACCOUNT, false));
        // Many users together leave the reserve to administrators.
        let open_to_users = MAX_CLIENTS - ADMIN_RESERVE;
        assert!(admit(open_to_users - 1, 0, false));
        assert!(!admit(open_to_users, 0, false));
        assert!(admit(open_to_users, 0, true));
        assert!(admit(MAX_CLIENTS - 1, MAX_PER_ACCOUNT * 3, true));
        assert!(!admit(MAX_CLIENTS, 0, true));
    }

    #[test]
    fn slots_are_counted_per_account_and_freed() {
        let slots = Arc::new(Slots::default());
        let user = Peer { account: Some("PC\\guest".into()), admin: false, same_account: false, id: None };
        let other = Peer { account: Some("PC\\bob".into()), ..user.clone() };
        let held: Vec<_> = (0..MAX_PER_ACCOUNT).map(|_| slots.take(&user).expect("under the cap")).collect();
        assert!(slots.take(&user).is_none(), "one account cannot take more");
        let bob = slots.take(&other).expect("other accounts are unaffected");
        drop(held);
        assert!(slots.take(&user).is_some(), "slots come back when connections end");
        drop(bob);
        assert_eq!(slots.inner.lock().unwrap().0, 0);
    }

    #[test]
    fn bind_retries_back_off_to_a_minute() {
        assert_eq!(bind_backoff(0), Duration::from_secs(1));
        assert_eq!(bind_backoff(1), Duration::from_secs(1));
        assert_eq!(bind_backoff(3), Duration::from_secs(4));
        assert_eq!(bind_backoff(40), MAX_BIND_BACKOFF);
    }

    /// A client that never finishes its request line gets `TimedOut` from
    /// `handle` (which then drops the connection) instead of holding a slot.
    #[test]
    fn a_silent_client_is_bounded_by_the_read_deadline() {
        struct Silent(Option<Instant>);
        impl Read for Silent {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                let at = self.0.expect("a read without a deadline could block forever");
                assert!(at <= Instant::now() + READ_DEADLINE);
                Err(io::ErrorKind::TimedOut.into())
            }
        }
        impl Write for Silent {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl Deadline for Silent {
            fn set_deadline(&mut self, at: Instant) -> io::Result<()> {
                self.0 = Some(at);
                Ok(())
            }
        }
        let (shared, _rx) = shared();
        let err = handle(Silent(None), &shared, &Peer::default()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn a_squatted_endpoint_is_reported_as_a_finding() {
        let f = endpoint_finding(&io::Error::from(io::ErrorKind::PermissionDenied));
        assert_eq!((f.check_id.as_str(), f.status, f.severity), (ENDPOINT_FINDING, Status::Fail, Severity::High));
        assert!(f.is_problem());
    }

    #[test]
    fn parses_v2_and_legacy_lines() {
        assert_eq!(parse("status\n"), Ok(Parsed::LegacyStatus));
        assert_eq!(parse("scan-now\r\n"), Ok(Parsed::LegacyScanNow));
        assert_eq!(parse(r#"{"cmd":"status"}"#), Ok(Parsed::V2(Request::Status)));
        assert_eq!(parse(r#" {"cmd":"scan_now","only":"os."}"#), Ok(Parsed::V2(Request::ScanNow { only: Some("os.".into()) })));
        assert_eq!(
            parse(r#"{"cmd":"apply_action","plan_id":"ab","approved_by":"x"}"#),
            Ok(Parsed::V2(Request::ApplyAction { plan_id: "ab".into(), approved_by: "x".into() }))
        );
        assert!(parse(r#"{"cmd":"rm_rf"}"#).unwrap_err().starts_with("invalid request"));
        assert!(parse(r#"{"cmd":"apply_action"}"#).is_err());
        assert_eq!(parse("rm -rf\n"), Err("unknown request".into()));
        assert_eq!(parse("\n"), Err("empty request".into()));
    }

    #[test]
    fn legacy_and_v2_requests_are_answered() {
        let (shared, rx) = shared();
        let anyone = Peer::default();

        let status = ask(&shared, &anyone, "status\n");
        assert_eq!(status["ok"], true);
        assert!(status["report"].is_null());
        assert!(status.get("protocol").is_none(), "legacy shape stays v1");

        assert_eq!(ask(&shared, &anyone, "scan-now\r\n")["queued"], true);
        assert_eq!(rx.try_recv(), Ok(Command::ScanNow { only: None }));

        let v2 = ask(&shared, &anyone, "{\"cmd\":\"status\"}\n");
        assert_eq!((v2["ok"].clone(), v2["protocol"].clone()), (json!(true), json!(2)));
        assert_eq!(v2["data"]["agent_version"], env!("CARGO_PKG_VERSION"));

        let (fresh, scan_rx) = self::shared();
        let scan = ask(&fresh, &anyone, r#"{"cmd":"scan_now","only":"net."}"#);
        assert_eq!(scan["data"]["queued"], true);
        assert_eq!(scan_rx.try_recv(), Ok(Command::ScanNow { only: Some("net.".into()) }));

        let bad = ask(&shared, &anyone, "rm -rf\n");
        assert_eq!((bad["ok"].clone(), bad["data"].clone()), (json!(false), Value::Null));
        assert_eq!(ask(&shared, &anyone, r#"{"cmd":"list_actions"}"#)["data"], json!([]));
    }

    fn last_refusal(shared: &Shared) -> Option<crate::audit::Entry> {
        shared.with_store(|s| s.audit_last(&[limits::AUDIT_KIND])).unwrap()
    }

    #[test]
    fn legacy_and_v2_share_an_explicit_scan_cooldown() {
        let (shared, rx) = shared();
        let admin = Peer { admin: true, ..Peer::default() };
        assert_eq!(ask(&shared, &admin, "scan-now\n")["queued"], true);
        assert_eq!(rx.try_recv(), Ok(Command::ScanNow { only: None }));
        let v2 = ask(&shared, &admin, r#"{"cmd":"scan_now","only":"os."}"#);
        assert_eq!(v2["ok"], false);
        assert!(v2["error"].as_str().unwrap().contains("already queued"), "{v2}");
        let legacy = ask(&shared, &admin, "scan-now\n");
        assert_eq!((legacy["ok"].clone(), legacy["queued"].clone()), (json!(false), json!(false)));
        assert!(legacy["error"].as_str().unwrap().contains("already queued"), "{legacy}");
        assert!(rx.try_recv().is_err(), "refused requests never enter the scheduler queue");
    }

    #[test]
    fn a_standard_users_scans_are_rate_limited_and_the_refusal_audited_once() {
        let (shared, rx) = shared();
        let user = Peer { account: Some(r"PC\guest".into()), id: Some("S-1-5-21-1-2-3-1001".into()), ..Peer::default() };
        let (_, limit) = limits::limit_for(&Request::ScanNow { only: None }).unwrap();
        // The legacy line and the v2 request share one budget.
        assert_eq!(ask(&shared, &user, "scan-now\n")["queued"], true);
        for _ in 1..limit.max {
            let reply = ask(&shared, &user, r#"{"cmd":"scan_now"}"#);
            assert!(reply["error"].as_str().unwrap().contains("another scan"), "{reply}");
        }
        assert_eq!(rx.try_iter().count(), 1);
        assert!(last_refusal(&shared).is_none());

        let refused = ask(&shared, &user, r#"{"cmd":"scan_now"}"#);
        assert_eq!(refused["ok"], false);
        assert!(refused["error"].as_str().unwrap().starts_with("too many requests"), "{refused}");
        let legacy = ask(&shared, &user, "scan-now\n");
        assert_eq!((legacy["ok"].clone(), legacy["queued"].clone()), (json!(false), json!(false)));
        assert!(rx.try_recv().is_err(), "nothing queued once over the limit");

        // One signed audit entry for the window, however often it is asked.
        let entry = last_refusal(&shared).expect("refusal audited");
        assert_eq!((entry.actor.as_str(), entry.subject.as_str()), (r"PC\guest", "scan_now"));
        assert!(entry.body.contains("rate limit"), "{}", entry.body);
        ask(&shared, &user, r#"{"cmd":"scan_now"}"#);
        assert_eq!(last_refusal(&shared).unwrap().seq, entry.seq);

        // Other accounts and administrators keep their per-account budget,
        // while the agent-wide cooldown still applies.
        let bob = Peer { account: Some(r"PC\bob".into()), ..Peer::default() };
        let reply = ask(&shared, &bob, r#"{"cmd":"scan_now"}"#);
        assert!(reply["error"].as_str().unwrap().contains("another scan"), "{reply}");
        let admin = Peer { account: Some(r"PC\amr".into()), admin: true, ..Peer::default() };
        for _ in 0..limit.max + 2 {
            let reply = ask(&shared, &admin, r#"{"cmd":"scan_now"}"#);
            assert!(reply["error"].as_str().unwrap().contains("another scan"), "{reply}");
        }
    }

    #[test]
    fn plans_update_checks_and_user_reports_are_rate_limited() {
        let (shared, _rx) = shared();
        let user = Peer { account: Some(r"PC\guest".into()), ..Peer::default() };
        for (req, cmd) in [
            (Request::PlanAction { action_id: "x".into(), args: Default::default() }, r#"{"cmd":"plan_action","action_id":"x"}"#),
            (Request::StartPlan { action_id: "x".into(), args: Default::default() }, r#"{"cmd":"start_plan","action_id":"x"}"#),
            (Request::CheckForUpdates, r#"{"cmd":"check_for_updates"}"#),
            (Request::ReportUserUpdates { items: vec![], error: None }, r#"{"cmd":"report_user_updates","items":[]}"#),
        ] {
            let (name, limit) = limits::limit_for(&req).unwrap();
            for _ in 0..limit.max {
                let r = ask(&shared, &user, cmd);
                assert!(!r["error"].as_str().unwrap_or_default().starts_with("too many requests"), "{name}: {r}");
            }
            let r = ask(&shared, &user, cmd);
            assert!(r["error"].as_str().unwrap_or_default().starts_with("too many requests"), "{name}: {r}");
            assert_eq!(last_refusal(&shared).unwrap().subject, name);
        }
    }

    #[test]
    fn refusals_for_needing_an_administrator_are_audited_too() {
        let (shared, _rx) = shared();
        let user = Peer { account: Some(r"PC\guest".into()), ..Peer::default() };
        assert_eq!(ask(&shared, &user, r#"{"cmd":"cancel_restart"}"#)["error"], acl::NEEDS_ADMIN);
        let entry = last_refusal(&shared).expect("audited");
        assert_eq!(entry.subject, "cancel_restart");
        assert!(entry.body.contains(NEEDS_ADMIN_REASON));
        ask(&shared, &user, r#"{"cmd":"cancel_restart"}"#);
        assert_eq!(last_refusal(&shared).unwrap().seq, entry.seq, "once per minute");
    }

    /// "Let it continue" and "Stop it" for a frozen program are actions like
    /// any other: whatever runs as the person, an AI agent included, may plan
    /// one but not approve it, also not under the agent's own account.
    #[test]
    fn a_program_of_the_same_user_cannot_answer_for_the_person() {
        let (tx, _rx) = mpsc::channel();
        let ctx = CheckContext { is_elevated: true, platform: khandaq_core::PlatformInfo::detect() };
        let shared = Arc::new(Shared::new(tx, ctx, Store::in_memory().unwrap(), Vec::new()));
        for same_account in [false, true] {
            let program = Peer { account: Some(r"PC\amr".into()), admin: false, same_account, id: None };
            let r = ask(&shared, &program, r#"{"cmd":"apply_action","plan_id":"00","approved_by":"PC\\admin"}"#);
            assert_eq!((&r["ok"], &r["error"]), (&json!(false), &json!(acl::NEEDS_ADMIN)));
        }
        assert_eq!(last_refusal(&shared).expect("audited").subject, "apply_action");
    }

    #[test]
    fn fullscreen_reports_need_an_active_desktop_and_count_once_per_five_minutes() {
        let (shared, _rx) = shared();
        let user = Peer { account: Some(r"PC\guest".into()), ..Peer::default() };
        let report = r#"{"cmd":"report_fullscreen"}"#;

        // No desktop for this account (a service, a script in another session): refused and audited.
        TEST_DESKTOP.with(|d| d.set(false));
        let r = ask(&shared, &user, report);
        assert_eq!(r["ok"], false, "{r}");
        let entry = last_refusal(&shared).expect("audited");
        assert_eq!(entry.subject, "report_fullscreen");
        assert!(entry.body.contains("no active desktop"));
        assert_eq!(ask(&shared, &Peer::default(), report)["ok"], false, "an unknown caller has no desktop");

        // From the person at the desktop: the first report counts, the tray's
        // repeats in the next five minutes are answered but not counted or audited.
        TEST_DESKTOP.with(|d| d.set(true));
        let seq = last_refusal(&shared).unwrap().seq;
        assert_eq!(ask(&shared, &user, report)["data"]["noted"], true);
        assert!(khandaq_av::schedule::fullscreen_active());
        for _ in 0..10 {
            let r = ask(&shared, &user, report);
            assert_eq!((r["ok"].clone(), r["data"]["noted"].clone()), (json!(true), json!(false)));
        }
        assert_eq!(last_refusal(&shared).unwrap().seq, seq);
        // Administrators count once per five minutes too: it is about the session.
        let admin = Peer { account: Some(r"PC\amr".into()), admin: true, ..Peer::default() };
        assert_eq!(ask(&shared, &admin, report)["data"]["noted"], true);
        assert_eq!(ask(&shared, &admin, report)["data"]["noted"], false);
        TEST_DESKTOP.with(|d| d.set(false));
    }

    #[test]
    fn tray_reports_record_muting_under_the_verified_account() {
        let (shared, _rx) = shared();
        let user = Peer { account: Some(r"PC\tray-test".into()), ..Peer::default() };
        assert_eq!(ask(&shared, &user, r#"{"cmd":"tray_alive","muted":false}"#)["data"]["noted"], true);
        assert_eq!(ask(&shared, &user, r#"{"cmd":"tray_alive","muted":true}"#)["data"]["noted"], true);
        let entry = shared.with_store(|s| s.audit_last(&[crate::selfprotect::kind::ALERTS_MUTED])).unwrap().expect("recorded");
        assert_eq!(entry.actor, r"PC\tray-test");
        assert_eq!(
            ask(&shared, &Peer::default(), r#"{"cmd":"tray_alive","muted":true}"#)["data"]["noted"],
            false,
            "unknown callers are not remembered"
        );
        assert!(!acl::requires_admin(&Request::TrayAlive { muted: true }));
        ask(&shared, &user, r#"{"cmd":"tray_alive","muted":false}"#);
    }

    #[test]
    fn oversized_requests_are_refused() {
        let (shared, _rx) = shared();
        let big = format!("{{\"cmd\":\"status\",\"pad\":\"{}\"}}\n", "x".repeat(MAX_REQUEST as usize));
        let r = ask(&shared, &Peer::default(), &big);
        assert!(r["error"].as_str().unwrap().contains("longer than"));
        // Just under the limit still parses (unknown fields are ignored).
        let fits = format!("{{\"cmd\":\"status\",\"pad\":\"{}\"}}\n", "x".repeat(60 * 1024));
        assert_eq!(ask(&shared, &Peer::default(), &fits)["ok"], true);
    }

    /// A standard user's evidence report: their own view, no approver names,
    /// no licensee, never signed; the administrator's is the full one.
    #[test]
    fn a_standard_user_gets_a_limited_unsigned_evidence_report() {
        use base64::Engine as _;
        let (shared, _rx) = shared();
        let theirs = Finding::new("dev.privacy.camera", Domain::Software, Severity::Medium, Status::Warn, "an app used the camera")
            .evidence("user", "guest");
        let bobs = Finding::new("dev.privacy.camera", Domain::Software, Severity::Medium, Status::Warn, "another app used the camera")
            .evidence("user", "bob");
        let runs = vec![khandaq_core::CheckRun {
            check_id: "dev.privacy.camera".into(),
            title: "Camera".into(),
            duration_ms: 1,
            findings: vec![theirs, bobs],
        }];
        let score = khandaq_core::score::compute(runs[0].findings.iter());
        shared.set_report(Report {
            started_at: khandaq_time::UtcTimestamp::now(),
            duration_ms: 1,
            elevated: true,
            platform: khandaq_core::PlatformInfo::detect(),
            runs,
            score,
        });
        let user = Peer { account: Some(r"PC\guest".into()), admin: false, same_account: false, id: None };
        let admin = Peer { account: Some(r"PCmr".into()), admin: true, same_account: false, id: None };

        let text = |peer: &Peer, req: &str| -> Value {
            let r = ask(&shared, peer, req);
            if r["ok"] != true {
                return r;
            }
            let bytes = base64::engine::general_purpose::STANDARD.decode(r["data"]["content_base64"].as_str().unwrap()).unwrap();
            serde_json::from_slice(&bytes).unwrap()
        };
        let doc = text(&user, r#"{"cmd":"compliance_report","format":"json"}"#);
        assert_eq!(doc["limited_view"], true);
        let texts: Vec<&str> = doc["findings"].as_array().unwrap().iter().map(|f| f["summary"].as_str().unwrap()).collect();
        assert_eq!(texts, ["an app used the camera"], "Bob's item is not theirs");
        assert_eq!(doc["score"]["problems"], 1);
        let full = text(&admin, r#"{"cmd":"compliance_report","format":"json"}"#);
        assert_eq!((full["limited_view"].as_bool(), full["findings"].as_array().unwrap().len()), (Some(false), 2));
        // Signing stays an administrator's.
        assert_eq!(ask(&shared, &user, r#"{"cmd":"compliance_report","format":"json","sign":true}"#)["error"], acl::NEEDS_ADMIN);
    }

    #[test]
    fn update_requests_over_ipc() {
        let (shared, _rx) = shared();
        let user = Peer { account: Some("PC\\guest".into()), admin: false, same_account: false, id: None };
        // The structured list, readable by anyone.
        let list = ask(&shared, &user, r#"{"cmd":"pending_updates"}"#);
        assert_eq!(list["ok"], true);
        assert!(list["data"]["items"].is_array() && list["data"]["sources"].is_array());
        assert_eq!(ask(&shared, &user, r#"{"cmd":"update_settings"}"#)["data"]["security"], "ask");
        // Changing settings or restarting needs an administrator.
        let set = r#"{"cmd":"set_update_settings","settings":{"security":"automatic"}}"#;
        assert_eq!(ask(&shared, &user, set)["error"], acl::NEEDS_ADMIN);
        assert_eq!(ask(&shared, &user, r#"{"cmd":"schedule_restart","in_minutes":10}"#)["error"], acl::NEEDS_ADMIN);
        // A person's helper reports its own apps, recorded under the verified name.
        let report = r#"{"cmd":"report_user_updates","items":[{"source":"winget","id":"Discord.Discord","name":"Discord","from":"1","to":"2","user":"PC\\amr"}]}"#;
        assert_eq!(ask(&shared, &user, report)["data"]["stored"], 1);
        let list = ask(&shared, &user, r#"{"cmd":"pending_updates"}"#);
        let item = &list["data"]["items"][0];
        assert_eq!((item["scope"].as_str(), item["user"].as_str()), (Some("user"), Some("PC\\guest")));
        // Unknown plan jobs and run ids say so.
        let job = ask(&shared, &user, r#"{"cmd":"plan_status","job_id":"0123456789abcdef0123456789abcdef"}"#);
        assert!(job["error"].as_str().unwrap().contains("plan again"));
        let run = ask(&shared, &user, r#"{"cmd":"action_status","run_id":"0123456789abcdef0123456789abcdef"}"#);
        assert_eq!(run["error"], crate::actions::UNKNOWN_RUN);
    }

    #[test]
    fn changes_need_an_administrator_and_record_the_verified_name() {
        let (shared, _rx) = shared();
        let user = Peer { account: Some("PC\\guest".into()), admin: false, same_account: false, id: None };
        let admin = Peer { account: Some("PC\\amr".into()), admin: true, same_account: false, id: None };
        let accept =
            r#"{"cmd":"accept","check_id":"sw.remote.installed","subject":"TeamViewer","by":"Mallory","at":"2020-01-01T00:00:00Z"}"#;

        let refused = ask(&shared, &user, accept);
        assert_eq!(refused["error"], acl::NEEDS_ADMIN);
        let refused = ask(&shared, &user, r#"{"cmd":"apply_action","plan_id":"00","approved_by":"PC\\amr"}"#);
        assert_eq!(refused["error"], acl::NEEDS_ADMIN);

        let ok = ask(&shared, &admin, accept);
        assert_eq!(ok["data"]["by"], "PC\\amr");
        assert_ne!(ok["data"]["at"], "2020-01-01T00:00:00Z");
        let list = ask(&shared, &user, r#"{"cmd":"list_acceptances"}"#);
        assert_eq!(list["data"][0]["by"], "PC\\amr");

        let un = r#"{"cmd":"unaccept","check_id":"sw.remote.installed","subject":"TeamViewer"}"#;
        assert_eq!(ask(&shared, &user, un)["ok"], false);
        assert_eq!(ask(&shared, &admin, un)["data"]["removed"], true);
        assert_eq!(ask(&shared, &admin, un)["data"]["removed"], false);
    }

    #[test]
    fn insights_are_read_only_and_answer_without_a_report() {
        let (shared, _rx) = shared();
        let r = ask(&shared, &Peer::default(), r#"{"cmd":"insights"}"#);
        assert_eq!(r["ok"], true);
        assert_eq!(r["data"]["priorities"], json!([]));
        assert_eq!(r["data"]["profiles"].as_array().unwrap().len(), 3);
        assert!(!acl::requires_admin(&Request::Insights));
    }

    /// A profile run and its rollback through the same IPC calls as any other
    /// action: admin-only apply, single-use plan ids, audit rows.
    /// "Fix all safe" over IPC: the agent picks the checks from its own
    /// findings (the client's list is ignored), one run, a rescan of the
    /// fixed checks, and one Undo.
    #[test]
    fn fix_all_safe_over_ipc() {
        use crate::profiles::{self, Journal, tests::Memory};
        use khandaq_core::{CheckRun, Domain, Finding, Report, Severity, Status};

        let (tx, rx) = mpsc::channel();
        let mut platform = khandaq_core::PlatformInfo::detect();
        platform.family = khandaq_core::OsFamily::Windows;
        let ctx = CheckContext { is_elevated: true, platform: platform.clone() };
        let journal = Arc::new(Journal::in_memory());
        let store = Arc::new(Memory::default());
        let mut actions = crate::fixes::actions(journal.clone(), store.clone());
        actions.extend(profiles::actions(journal.clone(), store.clone()));
        let licence = crate::licence::Licensing::licensed_for_tests();
        let shared = Arc::new(Shared::with_journal(tx, ctx, Store::in_memory().unwrap(), actions, journal, licence));
        let admin = Peer { account: Some(r"PC\amr".into()), admin: true, same_account: false, id: None };

        let problem = |id: &str| {
            let mut f = Finding::new(id, Domain::Os, Severity::Medium, Status::Fail, "x");
            khandaq_core::remedies::attach(&mut f);
            CheckRun { check_id: id.into(), title: id.into(), duration_ms: 1, findings: vec![f] }
        };
        let runs = vec![problem("os.accounts.guest"), problem("hw.driver.blocklist")];
        let findings: Vec<Finding> = runs.iter().flat_map(|r| r.findings.clone()).collect();
        let score = khandaq_core::score::compute_accepting(findings.iter(), &[]);
        shared.set_report(Report { started_at: khandaq_time::UtcTimestamp::now(), duration_ms: 1, elevated: true, platform, runs, score });

        let wait = |run: &Value| {
            let id = run["data"]["run_id"].as_str().unwrap().to_owned();
            for _ in 0..200 {
                let s = ask(&shared, &admin, &format!(r#"{{"cmd":"action_status","run_id":"{id}"}}"#));
                if s["data"]["state"] == "finished" {
                    return s["data"]["outcome"].clone();
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            panic!("run did not finish");
        };

        let plan = ask(&shared, &admin, r#"{"cmd":"plan_action","action_id":"fix.batch","args":{"checks":"os.hardening.uac"}}"#);
        assert_eq!(plan["data"]["plan"]["args"]["settings"], "win.driver_blocklist,win.guest", "{plan}");
        assert_eq!(plan["data"]["plan"]["reboot_may_be_required"], true);
        let plan_id = plan["data"]["plan_id"].as_str().unwrap();
        let outcome = wait(&ask(&shared, &admin, &format!(r#"{{"cmd":"apply_action","plan_id":"{plan_id}","approved_by":"x"}}"#)));
        assert_eq!((outcome["status"].as_str(), outcome["reboot_required"].as_bool()), (Some("succeeded"), Some(true)));
        match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
            crate::agent::Command::Rescan(ids) => assert_eq!(ids, ["hw.driver.blocklist", "os.accounts.guest"]),
            _ => panic!("expected a rescan"),
        }
        // Waits for the restart before checking again.
        assert_eq!(
            shared.journal.take_reverify(khandaq_time::UtcTimestamp::now() + khandaq_time::Duration::seconds(1)).unwrap(),
            ["hw.driver.blocklist", "os.accounts.guest"]
        );

        let run_id = shared.journal.runs(1).unwrap()[0].id.clone();
        let undo =
            ask(&shared, &admin, &format!(r#"{{"cmd":"plan_action","action_id":"expert.profile.rollback","args":{{"run":"{run_id}"}}}}"#));
        let undo_id = undo["data"]["plan_id"].as_str().unwrap();
        assert_eq!(
            wait(&ask(&shared, &admin, &format!(r#"{{"cmd":"apply_action","plan_id":"{undo_id}","approved_by":"x"}}"#)))["status"],
            "succeeded"
        );
        assert!(store.values.lock().unwrap().values().all(|p| p.stored.is_none()), "one Undo puts both back");
    }

    #[test]
    fn profiles_apply_and_roll_back_over_ipc() {
        use crate::profiles::{self, Journal, tests::Memory};

        let (tx, _rx) = mpsc::channel();
        let ctx = CheckContext { is_elevated: true, platform: khandaq_core::PlatformInfo::detect() };
        let journal = Arc::new(Journal::in_memory());
        let store = Arc::new(Memory::default());
        let actions = profiles::actions(journal.clone(), store.clone());
        let licence = crate::licence::Licensing::licensed_for_tests();
        let shared = Arc::new(Shared::with_journal(tx, ctx, Store::in_memory().unwrap(), actions, journal, licence));
        let admin = Peer { account: Some(r"PC\amr".into()), admin: true, same_account: false, id: None };
        let user = Peer { account: Some(r"PC\\guest".into()), admin: false, same_account: false, id: None };

        let wait = |run: &Value| {
            let id = run["data"]["run_id"].as_str().unwrap().to_owned();
            for _ in 0..200 {
                let s = ask(&shared, &admin, &format!(r#"{{"cmd":"action_status","run_id":"{id}"}}"#));
                if s["data"]["state"] == "finished" {
                    return s["data"]["outcome"]["status"].clone();
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            panic!("run did not finish");
        };

        let plan = ask(&shared, &admin, r#"{"cmd":"plan_action","action_id":"expert.profile.apply","args":{"profile":"basic"}}"#);
        let plan_id = plan["data"]["plan_id"].as_str().unwrap().to_owned();
        assert!(!plan["data"]["plan"]["items"].as_array().unwrap().is_empty());
        let apply = format!(r#"{{"cmd":"apply_action","plan_id":"{plan_id}","approved_by":"x"}}"#);
        assert_eq!(ask(&shared, &user, &apply)["error"], acl::NEEDS_ADMIN);
        assert_eq!(wait(&ask(&shared, &admin, &apply)), "succeeded");
        assert_eq!(ask(&shared, &admin, &apply)["ok"], false, "a plan id works once");

        let insights = ask(&shared, &user, r#"{"cmd":"insights"}"#);
        let runs = insights["data"]["profile_runs"].as_array().unwrap().clone();
        assert_eq!((runs.len(), runs[0]["applied_by"].as_str()), (1, Some(r"PC\amr")));
        let run_id = runs[0]["id"].as_str().unwrap();

        let undo =
            ask(&shared, &admin, &format!(r#"{{"cmd":"plan_action","action_id":"expert.profile.rollback","args":{{"run":"{run_id}"}}}}"#));
        let undo_id = undo["data"]["plan_id"].as_str().unwrap();
        assert_eq!(
            wait(&ask(&shared, &admin, &format!(r#"{{"cmd":"apply_action","plan_id":"{undo_id}","approved_by":"x"}}"#))),
            "succeeded"
        );
        assert!(store.values.lock().unwrap().values().all(|p| p.stored.is_none()), "every value is back to absent");
        let audit = ask(&shared, &user, r#"{"cmd":"audit_log"}"#);
        assert_eq!(audit["data"].as_array().unwrap().len(), 2);
    }

    /// Without a licence nothing is held back from one computer: an
    /// administrator plans and approves a fix. What a fix still needs is that
    /// administrator. A key only adds organisation features, and only an
    /// administrator can install one.
    #[test]
    fn fixes_need_no_licence_but_still_need_an_administrator() {
        use crate::licence::{Licensing, NEEDS_LICENCE, tests::licence_key};
        use crate::profiles::{self, Journal, tests::Memory};

        let (tx, _rx) = mpsc::channel();
        let ctx = CheckContext { is_elevated: true, platform: khandaq_core::PlatformInfo::detect() };
        let journal = Arc::new(Journal::in_memory());
        let actions = profiles::actions(journal.clone(), Arc::new(Memory::default()));
        let unlicensed = Licensing::in_memory(vec![khandaq_licence::keys::development()], None, None);
        let shared = Arc::new(Shared::with_journal(tx, ctx, Store::in_memory().unwrap(), actions, journal, unlicensed));
        let admin = Peer { account: Some(r"PC\amr".into()), admin: true, same_account: false, id: None };
        let user = Peer { account: Some(r"PC\\guest".into()), admin: false, same_account: false, id: None };

        let status = ask(&shared, &user, r#"{"cmd":"status"}"#);
        assert_eq!(status["data"]["licence"]["state"], "missing");
        assert_eq!(status["data"]["licence"]["fixes_allowed"], true);
        assert_eq!(status["data"]["licence"]["org_features"], json!([]));
        assert_eq!(status["data"]["licence"]["problem"], Value::Null, "no key is not a problem");

        // No key: the administrator's plan and approval go through.
        let plan = r#"{"cmd":"plan_action","action_id":"expert.profile.apply","args":{"profile":"basic"}}"#;
        let planned = ask(&shared, &admin, plan);
        let plan_id = planned["data"]["plan_id"].as_str().expect("planned without a licence").to_owned();
        let approve = json!({"cmd": "apply_action", "plan_id": plan_id, "approved_by": "amr"}).to_string();
        // ...but never a standard user's: approval is still an administrator's.
        assert_eq!(ask(&shared, &user, &approve)["error"], acl::NEEDS_ADMIN);
        let run = ask(&shared, &admin, &approve);
        assert_eq!(run["ok"], true, "{run}");
        assert!(run["data"]["run_id"].is_string());

        // The organisation feature that exists today, a signed report, is closed without a key.
        shared.set_report(Report {
            started_at: khandaq_time::UtcTimestamp::now(),
            duration_ms: 1,
            elevated: true,
            platform: khandaq_core::PlatformInfo::detect(),
            runs: Vec::new(),
            score: khandaq_core::score::compute(std::iter::empty()),
        });
        let unsigned = r#"{"cmd":"compliance_report","format":"json"}"#;
        let signed = r#"{"cmd":"compliance_report","format":"json","sign":true}"#;
        assert_eq!(ask(&shared, &admin, unsigned)["ok"], true, "the report itself is free");
        assert_eq!(ask(&shared, &admin, signed)["error"], NEEDS_LICENCE);

        let install =
            serde_json::to_string(&Request::InstallLicence { key: licence_key(khandaq_time::TimeDelta::days(30), None) }).unwrap();
        assert_eq!(ask(&shared, &user, &install)["error"], acl::NEEDS_ADMIN);
        let bad = ask(&shared, &admin, r#"{"cmd":"install_licence","key":"KQL1.x.y"}"#);
        assert_eq!(bad["ok"], false);
        let ok = ask(&shared, &admin, &install);
        assert_eq!((ok["data"]["state"].clone(), ok["data"]["fixes_allowed"].clone()), (json!("valid"), json!(true)));
        assert_eq!(ok["data"]["org_features"], json!(["org.fleet", "org.reports", "org.policy", "org.mirror"]));
        // With the key the licence no longer stands in the way of signing
        // (this in-memory agent has no data folder for an evidence key).
        let report = ask(&shared, &admin, signed);
        assert_ne!(report["error"], NEEDS_LICENCE, "{report}");
        assert!(report["ok"] == false || report["data"]["signature"].is_object(), "{report}");
        assert_eq!(planned["data"]["planned_by"]["account"], r"PC\amr", "the verified planner is shown at approval");
        let recorded =
            shared.with_store(|s| s.audit_last(&[crate::audit::kind::LICENCE_INSTALLED])).unwrap().expect("licence install chained");
        assert_eq!(recorded.actor, r"PC\amr");
    }

    /// Per-user evidence: a non-admin sees system-wide items and their own;
    /// an administrator sees everyone's (status, legacy status, events).
    #[test]
    fn per_user_evidence_is_filtered_for_non_admins() {
        use khandaq_core::runner::CheckRun;
        let (shared, _rx) = shared();
        const AMR: &str = "S-1-5-21-9-9-9-1001";
        const BOB: &str = "S-1-5-21-9-9-9-1002";
        let cam = |user: &str, sid: &str| {
            Finding::new("dev.privacy.camera", Domain::Software, Severity::Medium, Status::Warn, format!("Zoom used {user}'s camera"))
                .evidence("user", user)
                .evidence("user_sid", sid)
        };
        let system = Finding::new("os.firewall", Domain::Os, Severity::High, Status::Fail, "The firewall is off");
        let findings = vec![cam("amr", AMR), cam("bob", BOB), system.clone()];
        shared.set_report(khandaq_core::Report {
            started_at: khandaq_time::UtcTimestamp::now(),
            duration_ms: 1,
            elevated: true,
            platform: khandaq_core::PlatformInfo::detect(),
            runs: vec![CheckRun { check_id: "dev.privacy.camera".into(), title: "t".into(), duration_ms: 1, findings: findings.clone() }],
            score: khandaq_core::score::compute(findings.iter()),
        });
        for f in &findings {
            shared.with_store(|s| s.insert_event(f)).unwrap();
        }
        let amr = Peer { account: Some(r"PC\amr".into()), admin: false, same_account: false, id: Some(AMR.into()) };
        let admin = Peer { account: Some(r"PC\admin".into()), admin: true, same_account: false, id: Some("S-1-5-21-9-9-9-500".into()) };
        let summaries = |v: &Value| -> Vec<String> {
            let mut out: Vec<String> = v.as_array().unwrap().iter().map(|f| f["summary"].as_str().unwrap().to_string()).collect();
            out.sort();
            out
        };
        let report_summaries = |v: &Value| summaries(&v["runs"][0]["findings"]);

        let mine = ask(&shared, &amr, r#"{"cmd":"status"}"#);
        assert_eq!(report_summaries(&mine["data"]["report"]), ["The firewall is off", "Zoom used amr's camera"]);
        let all = ask(&shared, &admin, r#"{"cmd":"status"}"#);
        assert_eq!(report_summaries(&all["data"]["report"]).len(), 3);

        let legacy = ask(
            &shared, &amr, "status
",
        );
        assert_eq!(report_summaries(&legacy["report"]), ["The firewall is off", "Zoom used amr's camera"]);

        let events = ask(&shared, &amr, r#"{"cmd":"recent_events","limit":10}"#);
        assert_eq!(summaries(&events["data"]), ["The firewall is off", "Zoom used amr's camera"]);
        assert_eq!(summaries(&ask(&shared, &admin, r#"{"cmd":"recent_events","limit":10}"#)["data"]).len(), 3);

        // Someone whose identity could not be read sees system-wide items only.
        let unknown = ask(&shared, &Peer::default(), r#"{"cmd":"recent_events"}"#);
        assert_eq!(summaries(&unknown["data"]), ["The firewall is off"]);
        let _ = system;
    }

    #[test]
    fn unknown_plan_ids_are_refused() {
        let (shared, _rx) = shared();
        let admin = Peer { account: Some("root".into()), admin: true, same_account: true, id: None };
        let r = ask(&shared, &admin, r#"{"cmd":"apply_action","plan_id":"../../x","approved_by":"root"}"#);
        assert_eq!(r["error"], actions::PlanError::Malformed.message());
        let r = ask(&shared, &admin, &format!(r#"{{"cmd":"apply_action","plan_id":"{}","approved_by":"root"}}"#, actions::new_id()));
        assert_eq!(r["error"], actions::PlanError::Unknown.message());
        assert_eq!(ask(&shared, &admin, r#"{"cmd":"plan_action","action_id":"nope"}"#)["ok"], false);
    }
}
