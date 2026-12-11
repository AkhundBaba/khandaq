//! `sw.remote.installed` and `sw.remote.sessions`.

use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, FixRef, Severity, Status, Targets};
use khandaq_time::UtcTimestamp;

use crate::catalogue::{Category, SessionLog, catalogue};
use crate::detect::{Detection, detect};
use crate::procs::ProcessTable;
use crate::sessions::{self, Session};
use crate::snapshot::{InstallSource, ServiceKind, StartType};

pub const SUBJECT: &str = khandaq_core::ipc::Acceptance::SUBJECT_KEY;

pub struct Installed {
    meta: CheckMeta,
}

impl Installed {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "sw.remote.installed",
                title: "Remote access and monitoring apps",
                domain: Domain::Software,
                targets: Targets::ALL,
                severity: Severity::Medium,
                description: "Finds apps that let someone elsewhere see or control this computer: remote-control and \
                              RMM tools, tunnels, employee-monitoring agents and stalkerware.",
                requires_admin: false,
                interval: Duration::from_secs(30 * 60),
            },
        }
    }
}

impl Default for Installed {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for Installed {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let cat = catalogue();
        let snap = crate::collect::snapshot(cat, &mut ProcessTable::new());
        let mut dets = detect(cat, &snap);
        crate::collect::add_signers(&mut dets);
        let sessions = sessions::collect();
        let mut findings: Vec<Finding> = dets
            .iter()
            .map(|d| {
                let last = d.app.session_log.and_then(|log| sessions::last_incoming(&sessions, log));
                finding(&self.meta, d, last, ctx.platform.is_windows())
            })
            .collect();
        findings.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.summary.cmp(&b.summary)));
        if findings.is_empty() {
            findings.push(
                self.meta
                    .pass("No remote-access or monitoring apps found")
                    .key("sum.sw.remote.installed.none", &[])
                    .evidence("catalogue_apps", cat.apps.len()),
            );
        }
        if !ctx.is_elevated {
            for f in &mut findings {
                f.evidence.insert(
                    "limits".into(),
                    "Apps installed only for users who are not signed in, and other users' process paths, need administrator rights".into(),
                );
            }
        }
        Ok(findings)
    }
}

/// What to do about the app, as an instruction (launch audit S8: the fix
/// field said "Lets someone elsewhere see and control this computer."). The
/// description itself is the `what_it_does` evidence.
fn instruction(det: &Detection<'_>) -> &'static str {
    let active = det.running() || det.starts_at_boot() || det.listening();
    match det.app.category {
        // Already advice: who to ask, and how to act safely.
        Category::EmployeeMonitoring | Category::Stalkerware => description(det),
        _ if active => {
            "If you don't use it, turn it off or uninstall it. If you didn't install it, uninstall it and change your passwords."
        }
        _ => "Uninstall it if you don't use it.",
    }
}

/// Plain-language description of what the app can do, per the board.
fn description(det: &Detection<'_>) -> &'static str {
    let active = det.running() || det.starts_at_boot() || det.listening();
    match det.app.category {
        Category::EmployeeMonitoring => {
            "Employee monitoring software can see your screen. If your organisation installed it, this may be expected — ask your IT team."
        }
        Category::Stalkerware => {
            "This kind of app is sold to secretly watch someone's screen, messages and typing. If you did not install it, \
             someone may be using it to watch you. Removing it may alert them — if you feel unsafe, talk to a support \
             service (for example stopstalkerware.org) before you act."
        }
        Category::Tunnel if active => "Opens a way into this computer from the internet.",
        _ if active => "Lets someone elsewhere see and control this computer.",
        _ => "Installed but not running. Anyone who starts it can share this screen.",
    }
}

/// "Running now · starts with Windows · listening on tcp/5938", as on the board.
fn state_line(det: &Detection<'_>, windows: bool) -> String {
    let mut parts = Vec::new();
    parts.push(if det.running() { "Running now" } else { "Not running" }.to_string());
    if det.app.category.watches_user() && det.running() {
        parts.push("can see the screen".into());
    }
    let os = if windows { "Windows" } else { "the computer" };
    parts.push(if det.starts_at_boot() { format!("starts with {os}") } else { format!("does not start with {os}") });
    if !det.listening.is_empty() {
        let ports: Vec<String> = det.listening.iter().map(|p| format!("tcp/{p}")).collect();
        parts.push(format!("listening on {}", ports.join(", ")));
    }
    parts.join(" · ")
}

fn short_version(version: &str) -> String {
    version.split('.').take(2).collect::<Vec<_>>().join(".")
}

fn when(session: &Session) -> String {
    match session.started_utc() {
        Some(t) => t.strftime_local("%d %b %Y %H:%M").to_string(),
        None => session.started.strftime("%d %b %Y %H:%M").to_string(),
    }
}

/// One finding per detected app.
pub fn finding(meta: &CheckMeta, det: &Detection<'_>, last_session: Option<&Session>, windows: bool) -> Finding {
    let app = det.app;
    let (severity, status) = det.assess();
    let title = match det.version() {
        Some(v) => format!("{} {}", app.name, short_version(v)),
        None => app.name.clone(),
    };
    let (key, summary) = match (app.category.watches_user(), det.running()) {
        (true, true) => ("sum.sw.remote.installed.watching", format!("{title} is running and can see your screen")),
        (true, false) => ("sum.sw.remote.installed.installed", format!("{title} is installed")),
        (false, true) => ("sum.sw.remote.installed.running", format!("{title} is running and can give someone remote access")),
        (false, false) if det.starts_at_boot() || det.listening() => {
            ("sum.sw.remote.installed.set_up", format!("{title} is set up for remote access"))
        }
        (false, false) => ("sum.sw.remote.installed.idle", format!("{title} is installed but not running")),
    };
    let mut f = Finding::new(meta.id, meta.domain, severity, status, summary)
        .key(key, &[("title", &title)])
        .evidence(SUBJECT, &app.name)
        .evidence("category", app.category.as_str())
        .evidence("state", state_line(det, windows))
        .evidence("what_it_does", description(det))
        .remediation(instruction(det));
    if !app.vendor.is_empty() {
        f = f.evidence("vendor", &app.vendor);
    }
    if let Some(v) = det.version() {
        f = f.evidence("version", v);
    }
    if !det.installed.is_empty() {
        let from: Vec<String> = det.installed.iter().map(|i| i.key.clone()).collect();
        f = f.evidence("installed", from.join("; "));
        if let Some(loc) = det.installed.iter().find_map(|i| i.location.as_deref()) {
            f = f.evidence("install_location", loc);
        }
    }
    if !det.services.is_empty() {
        let list: Vec<String> = det
            .services
            .iter()
            .map(|s| format!("{} ({}, {})", s.name, s.start.label(), if s.running { "running" } else { "stopped" }))
            .collect();
        f = f.evidence(if det.services[0].kind == ServiceKind::Windows { "services" } else { "units" }, list.join("; "));
    }
    if !det.processes.is_empty() {
        let list: Vec<String> = det
            .processes
            .iter()
            .map(|p| format!("{} (pid {}){}", p.name, p.pid, p.exe.as_deref().map(|e| format!(" {e}")).unwrap_or_default()))
            .collect();
        f = f.evidence("processes", list.join("; "));
        let signers: Vec<&str> = det.processes.iter().filter_map(|p| p.signer.as_deref()).collect();
        if !signers.is_empty() {
            let mut signers = signers;
            signers.dedup();
            f = f.evidence("signer", signers.join("; "));
        }
    }
    if !det.autostart.is_empty() {
        let list: Vec<String> = det.autostart.iter().map(|a| format!("{} ({})", a.name, a.location)).collect();
        f = f.evidence("autostart", list.join("; "));
    }
    if !det.listening.is_empty() {
        let ports: Vec<String> = det.listening.iter().map(|p| format!("tcp/{p}")).collect();
        f = f.evidence("listening", ports.join(", "));
    }
    if !det.connections.is_empty() {
        let list: Vec<String> = det
            .connections
            .iter()
            .take(5)
            .map(|c| match &c.domain {
                Some(d) => format!("{d} ({}:{})", c.addr, c.port),
                None => format!("{}:{}", c.addr, c.port),
            })
            .collect();
        f = f.evidence("connections", list.join("; "));
    }
    if let Some(s) = last_session {
        f = f.evidence("last_incoming_session", format!("{} from {} · from its log", when(s), s.remote));
    } else if app.session_log.is_some() {
        f = f.evidence("last_incoming_session", "none in its log");
    }
    if !app.source.is_empty() {
        f = f.reference(app.source.clone());
    }

    let can_disable = det.controllable_services().next().is_some();
    let can_uninstall =
        det.installed.iter().any(|i| i.source != InstallSource::Registry || i.uninstall.is_some() || i.quiet_uninstall.is_some());
    if can_disable {
        f = f.fix(FixRef::new("sw.remote.disable").arg("app", &app.name));
    } else if can_uninstall {
        f = f.fix(FixRef::new("sw.remote.uninstall").arg("app", &app.name));
    }
    let actions: Vec<&str> = [(can_disable, "sw.remote.disable"), (can_uninstall, "sw.remote.uninstall")]
        .into_iter()
        .filter_map(|(ok, id)| ok.then_some(id))
        .collect();
    if !actions.is_empty() {
        f = f.evidence("actions", actions.join(", "));
    }
    if det.services.iter().any(|s| s.start == StartType::Disabled && !s.running) && !can_disable {
        f = f.evidence("disabled_by_us", crate::state::load().contains_key(&app.name));
    }
    f
}

pub struct Sessions {
    meta: CheckMeta,
}

impl Sessions {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "sw.remote.sessions",
                title: "Recent incoming remote sessions",
                domain: Domain::Software,
                targets: Targets::ALL,
                severity: Severity::Medium,
                description: "Reads the connection logs TeamViewer, AnyDesk and RustDesk keep and lists incoming \
                              sessions from the last 30 days.",
                requires_admin: false,
                interval: Duration::from_secs(60 * 60),
            },
        }
    }
}

impl Default for Sessions {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for Sessions {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let all = sessions::collect();
        // Only look for the apps themselves when there is a log to judge.
        let present = if all.is_empty() { Vec::new() } else { installed_session_apps() };
        Ok(session_findings(&self.meta, &all, UtcTimestamp::now(), &present))
    }
}

/// Session-log formats of the apps still on this computer (installed
/// program, service, process or start-up entry), so a log an uninstaller
/// left behind is not reported as if the app could still be used.
fn installed_session_apps() -> Vec<SessionLog> {
    let cat = catalogue();
    let snap = crate::collect::snapshot(cat, &mut ProcessTable::new());
    let mut logs: Vec<SessionLog> = detect(cat, &snap).iter().filter_map(|d| d.app.session_log).collect();
    logs.dedup();
    logs
}

/// One finding per app with incoming sessions in the last 30 days.
///
/// `present` lists the apps (by log format) still installed. A log whose app
/// is gone is a leftover: the sessions it records did happen, so we do not
/// hide them (removing the tool afterwards is also what an intruder does to
/// cover their tracks), but nobody can connect with that app any more, so it
/// becomes an Info note that says so and how to clear it, not a warning to
/// disable an app that is not there. Refused attempts in a leftover log are
/// not reported at all.
pub fn session_findings(meta: &CheckMeta, all: &[Session], now: khandaq_time::UtcTimestamp, present: &[SessionLog]) -> Vec<Finding> {
    let mut out = Vec::new();
    for log in [SessionLog::Teamviewer, SessionLog::Anydesk, SessionLog::Rustdesk] {
        let installed = present.contains(&log);
        let recent: Vec<&Session> =
            all.iter().filter(|s| s.log == log && s.started_utc().is_some_and(|t| now - t <= khandaq_time::Duration::days(30))).collect();
        let accepted: Vec<&&Session> = recent.iter().filter(|s| !s.was_rejected()).collect();
        let rejected = recent.len() - accepted.len();
        let Some(last) = accepted.last() else {
            if rejected > 0 && installed {
                out.push(
                    Finding::new(
                        meta.id,
                        meta.domain,
                        Severity::Low,
                        Status::Warn,
                        format!("{}: {rejected} refused incoming connection attempts in the last 30 days", sessions::app_name(log)),
                    )
                    .key("sum.sw.remote.sessions.refused", &[("app", sessions::app_name(log)), ("n", &rejected.to_string())])
                    .evidence(SUBJECT, sessions::app_name(log))
                    .evidence("rejected", rejected),
                );
            }
            continue;
        };
        let name = sessions::app_name(log);
        let count = accepted.len();
        let plural = if count == 1 { "session" } else { "sessions" };
        if !installed {
            out.push(leftover_finding(meta, name, count, last, &recent));
            continue;
        }
        let days = last.started_utc().map(|t| (now - t).num_days()).unwrap_or(30);
        let severity = if days <= 7 { Severity::Medium } else { Severity::Low };
        let mut f = Finding::new(
            meta.id,
            meta.domain,
            severity,
            Status::Warn,
            format!("{name}: {count} incoming {plural} in the last 30 days, the last on {} from {}", when(last), last.remote),
        )
        .key(
            "sum.sw.remote.sessions.incoming",
            &[("app", name), ("n", &count.to_string()), ("when", &when(last)), ("from", &last.remote.to_string())],
        )
        .evidence(SUBJECT, name)
        .evidence("sessions", count)
        .evidence("last", when(last))
        .evidence("from", &last.remote)
        .evidence("log", last.source.display())
        .remediation("Someone connected to this computer with this app. If you don't recognise these sessions, stop and disable the app and change your passwords.");
        if let Some(d) = &last.detail {
            f = f.evidence("detail", d);
        }
        // The person at this computer sees who connected; SIEM, webhook, fleet
        // and reports get the same finding without the remote party's name or
        // ID and the local account (unless `[privacy] share_remote_party`).
        f = khandaq_core::privacy::mark(
            f,
            format!("{name}: {count} incoming {plural} in the last 30 days, the last on {}", when(last)),
            &["from", "detail"],
        );
        if rejected > 0 {
            f = f.evidence("rejected", rejected);
        }
        out.push(f);
    }
    if out.is_empty() {
        out.push(
            meta.pass("No incoming remote sessions in the last 30 days in TeamViewer, AnyDesk or RustDesk logs")
                .key("sum.sw.remote.sessions.none", &[]),
        );
    }
    out
}

/// Info note for sessions in the log of an app that has been uninstalled.
fn leftover_finding(meta: &CheckMeta, name: &str, count: usize, last: &Session, recent: &[&Session]) -> Finding {
    let mut logs: Vec<String> = recent.iter().map(|s| s.source.display().to_string()).collect();
    logs.sort();
    logs.dedup();
    let logs = logs.join("; ");
    let plural = if count == 1 { "session" } else { "sessions" };
    let summary = format!(
        "{name} is no longer installed; its old log lists {count} incoming {plural} in the last 30 days, the last on {}",
        when(last)
    );
    let mut f = Finding::new(meta.id, meta.domain, Severity::Info, Status::Warn, summary.clone())
        .key("sum.sw.remote.sessions.leftover", &[("app", name), ("n", &count.to_string()), ("when", &when(last))])
        .evidence(SUBJECT, name)
        .evidence("app_installed", false)
        .evidence("sessions", count)
        .evidence("last", when(last))
        .evidence("from", &last.remote)
        .evidence("log", &logs)
        .remediation(format!(
            "{name} has been removed, so nobody can connect with it any more. Its connection log was left behind and still \
             lists these sessions. If you don't recognise them, change your passwords. To clear this note, delete the \
             leftover log: {logs}"
        ));
    if let Some(d) = &last.detail {
        f = f.evidence("detail", d);
    }
    khandaq_core::privacy::mark(f, summary, &["from", "detail"])
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::catalogue::SessionLog;
    use crate::snapshot::Snapshot;

    #[test]
    fn findings_from_windows_fixture() {
        let snap: Snapshot = serde_json::from_str(include_str!("../tests/fixtures/windows.json")).unwrap();
        let dets = detect(catalogue(), &snap);
        let meta = Installed::new().meta;
        let get = |name: &str| finding(&meta, dets.iter().find(|d| d.app.name == name).unwrap(), None, true);

        let nm = get("Net Monitor for Employees");
        assert_eq!((nm.severity, nm.status), (Severity::High, Status::Fail));
        assert_eq!(nm.evidence[SUBJECT], "Net Monitor for Employees");
        assert_eq!(nm.summary, "Net Monitor for Employees 6.1 is running and can see your screen");
        assert!(nm.remediation.as_deref().unwrap().starts_with("Employee monitoring software can see your screen."));
        assert_eq!(nm.evidence["state"], "Running now · can see the screen · starts with Windows");
        assert_eq!(nm.fix.as_ref().unwrap().action_id, "sw.remote.disable");

        let tv = get("TeamViewer");
        assert_eq!((tv.severity, tv.status), (Severity::Medium, Status::Warn));
        assert_eq!(tv.evidence["state"], "Running now · starts with Windows · listening on tcp/5938");
        assert_eq!(tv.evidence["listening"], "tcp/5938");
        assert_eq!(tv.evidence["last_incoming_session"], "none in its log");
        assert!(tv.references[0].contains("LOLRMM"));

        let ad = get("AnyDesk");
        assert_eq!((ad.severity, ad.status), (Severity::Low, Status::Warn));
        assert_eq!(ad.summary, "AnyDesk 9.0 is installed but not running");
        assert_eq!(ad.remediation.as_deref(), Some("Uninstall it if you don't use it."));
        assert_eq!(ad.evidence["what_it_does"], "Installed but not running. Anyone who starts it can share this screen.");
        // Launch audit S8: the fix is an instruction, not a description.
        assert!(tv.remediation.as_deref().unwrap().starts_with("If you don't use it, turn it off or uninstall it."));
        assert_eq!(tv.evidence["what_it_does"], "Lets someone elsewhere see and control this computer.");
        assert_eq!(ad.fix.as_ref().unwrap().action_id, "sw.remote.uninstall");

        // An acceptance with the app name as subject covers exactly that finding.
        let acc = khandaq_core::ipc::Acceptance {
            check_id: "sw.remote.installed".into(),
            subject: Some("TeamViewer".into()),
            by: "amr".into(),
            at: UtcTimestamp::now(),
            note: None,
            review_on: None,
        };
        assert!(acc.covers(&tv));
        assert!(!acc.covers(&ad));
    }

    fn session(log: SessionLog, started: &str, remote: &str, detail: Option<&str>) -> Session {
        Session {
            log,
            started: khandaq_time::CivilDateTime::strptime("%Y-%m-%d %H:%M", started).unwrap(),
            ended: None,
            remote: remote.into(),
            detail: detail.map(String::from),
            source: PathBuf::from("log"),
        }
    }

    #[test]
    fn session_findings_window() {
        let meta = Sessions::new().meta;
        let now = khandaq_time::date(2026, 10, 31).unwrap().at(12, 0, 0, 0).to_zoned_datetime(khandaq_time::TimeZone::system()).unwrap();
        let all = vec![
            session(SessionLog::Teamviewer, "2026-08-01 10:00", "old", None),
            session(SessionLog::Teamviewer, "2026-10-20 10:00", "Alex (1)", Some("amr")),
            session(SessionLog::Teamviewer, "2026-10-29 16:40", "Alex (1)", Some("amr")),
            session(SessionLog::Anydesk, "2026-10-10 09:00", "222", Some("REJECTED")),
        ];
        let all_present = [SessionLog::Teamviewer, SessionLog::Anydesk, SessionLog::Rustdesk];
        let f = session_findings(&meta, &all, khandaq_time::UtcTimestamp::from(now.timestamp()), &all_present);
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].severity, Severity::Medium);
        assert_eq!(f[0].evidence["sessions"], "2");
        assert!(f[0].summary.starts_with("TeamViewer: 2 incoming sessions in the last 30 days, the last on 29 Oct 2026 16:40"));
        assert_eq!(f[1].evidence[SUBJECT], "AnyDesk");
        assert_eq!(f[1].evidence["rejected"], "1");

        let none = session_findings(&meta, &[], khandaq_time::UtcTimestamp::from(now.timestamp()), &all_present);
        assert_eq!(none[0].status, Status::Pass);
    }

    /// TeamViewer uninstalled, its `Connections_incoming.txt` left behind:
    /// no warning to disable an app that is gone, an Info note instead.
    #[test]
    fn session_log_of_uninstalled_app_is_a_leftover_note() {
        let meta = Sessions::new().meta;
        let now = khandaq_time::date(2026, 11, 18).unwrap().at(12, 0, 0, 0).to_zoned_datetime(khandaq_time::TimeZone::system()).unwrap();
        let now = khandaq_time::UtcTimestamp::from(now.timestamp());
        let all = vec![
            session(SessionLog::Teamviewer, "2026-11-10 10:00", "Alex (1)", Some("amr")),
            session(SessionLog::Teamviewer, "2026-11-11 15:36", "Alex (1)", Some("amr")),
            session(SessionLog::Anydesk, "2026-11-12 09:00", "222", Some("REJECTED")),
        ];
        let f = session_findings(&meta, &all, now, &[]);
        assert_eq!(f.len(), 1, "refused attempts in a leftover log are not reported");
        assert_eq!((f[0].severity, f[0].status), (Severity::Info, Status::Warn));
        assert_eq!(f[0].evidence[SUBJECT], "TeamViewer");
        assert_eq!(f[0].evidence["app_installed"], "false");
        assert!(f[0].summary.starts_with("TeamViewer is no longer installed; its old log lists 2 incoming sessions"), "{}", f[0].summary);
        assert!(!f[0].summary.contains("Alex"), "the remote party stays out of the summary");
        assert!(f[0].remediation.as_deref().unwrap().ends_with("delete the leftover log: log"));
        assert!(f[0].fix.is_none());

        // Still installed: the usual warning.
        let f = session_findings(&meta, &all, now, &[SessionLog::Teamviewer]);
        assert_eq!((f[0].severity, f[0].status), (Severity::Medium, Status::Warn));
        assert!(f[0].summary.starts_with("TeamViewer: 2 incoming sessions"));
    }
}
