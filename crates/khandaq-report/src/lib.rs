//! The compliance evidence report: one document (`khandaq.evidence/1`) with
//! the host, time, score and verdict, every finding with its framework
//! references, accepted risks with approver and expiry, fixes applied and
//! the agent version, rendered as PDF, HTML or CSV.
//!
//! The agent builds and renders it (`Request::ComplianceReport`) and signs
//! the rendered bytes with its evidence key; [`verify`] checks such a
//! signature. Renderers are deterministic: the same evidence gives the same
//! bytes, so the time in the document is the only thing that varies.

use khandaq_core::controls::{self, ControlState, FrameworkCoverage};
use khandaq_core::ipc::{Acceptance, EvidenceFormat, EvidenceSignature};
use khandaq_core::{ActionOutcome, OutcomeStatus, Report, Score, Severity, Status};
use khandaq_time::{Date, SecondsFormat, UtcTimestamp};
use serde::Serialize;

mod pdf;

pub const SCHEMA: &str = "khandaq.evidence/1";

#[derive(Debug, Clone, Serialize)]
pub struct Evidence {
    pub schema: &'static str,
    pub generated_at: UtcTimestamp,
    pub host: String,
    pub install_id: Option<String>,
    pub agent_version: String,
    pub platform: String,
    pub elevated: bool,
    pub scan_started_at: UtcTimestamp,
    pub score: Score,
    pub licensee: Option<String>,
    pub licence_expires: Option<UtcTimestamp>,
    /// A standard user's report: only their own and system-wide items, approver
    /// names left out, never signed. `false` for the administrator's full one.
    #[serde(default)]
    pub limited_view: bool,
    pub findings: Vec<EvidenceFinding>,
    pub accepted_risks: Vec<AcceptedRisk>,
    pub fixes: Vec<FixRecord>,
    pub frameworks: Vec<FrameworkCoverage>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EvidenceFinding {
    pub check_id: String,
    pub check_title: String,
    pub domain: String,
    pub severity: Severity,
    pub status: Status,
    pub summary: String,
    pub remediation: Option<String>,
    /// Accepted by a person (◆): does not lower the score.
    pub accepted: bool,
    /// `CIS 4.1`, `NIST PR.PS-01`, `ISO A.8.9`, `CE CE.SC`.
    pub controls: Vec<String>,
    /// `Patch operating systems ML1`.
    pub essential_eight: Vec<String>,
    pub attack: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AcceptedRisk {
    pub check_id: String,
    pub subject: Option<String>,
    pub approved_by: String,
    pub accepted_at: UtcTimestamp,
    pub note: Option<String>,
    /// The acceptance lapses on this day; `None`: no expiry.
    pub expires_on: Option<Date>,
    pub expired: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FixRecord {
    pub action_id: String,
    pub status: OutcomeStatus,
    pub approved_by: String,
    pub started_at: UtcTimestamp,
    pub finished_at: UtcTimestamp,
    pub items: usize,
    pub items_failed: usize,
    pub reboot_required: bool,
}

/// What the evidence is built from.
pub struct Inputs<'a> {
    pub report: &'a Report,
    pub host: &'a str,
    pub install_id: Option<&'a str>,
    pub agent_version: &'a str,
    pub acceptances: &'a [Acceptance],
    /// Finished action runs (the audit log), any order.
    pub fixes: &'a [ActionOutcome],
    pub licensee: Option<String>,
    pub licence_expires: Option<UtcTimestamp>,
    /// See [`Evidence::limited_view`].
    pub limited: bool,
    pub generated_at: UtcTimestamp,
}

fn short(fw: controls::Framework) -> &'static str {
    match fw {
        controls::Framework::CisV8Ig1 => "CIS",
        controls::Framework::NistCsf2 => "NIST",
        controls::Framework::Iso27001 => "ISO",
        controls::Framework::CyberEssentials => "CE",
    }
}

/// Said in a limited report.
const LIMITED_NOTE: &str = "Limited: items that belong to other accounts and approver names are left out; not signed. An administrator can produce the full, signed report.";

/// "av.detection (critical, -30), ..." when points were lost.
fn score_why(s: &Score) -> Option<String> {
    (s.lost > 0).then(|| khandaq_core::score::explain(s))
}

fn domain_name(d: khandaq_core::Domain) -> String {
    serde_json::to_value(d).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default()
}

pub fn build(i: Inputs<'_>) -> Evidence {
    let today = i.generated_at.date();
    let mut findings = Vec::new();
    for run in &i.report.runs {
        let ctl: Vec<String> = controls::controls_for(&run.check_id).iter().map(|c| format!("{} {}", short(c.framework), c.id)).collect();
        let mapping = khandaq_core::frameworks::mapping(&run.check_id);
        let e8: Vec<String> = mapping
            .map(|m| m.essential_eight.iter().map(|r| format!("{} ML{}", r.strategy.title(), r.level)).collect())
            .unwrap_or_default();
        let attack: Vec<String> = mapping.map(|m| m.attack.iter().map(|s| s.to_string()).collect()).unwrap_or_default();
        for f in &run.findings {
            findings.push(EvidenceFinding {
                check_id: f.check_id.clone(),
                check_title: run.title.clone(),
                domain: domain_name(f.domain),
                severity: f.severity,
                status: f.status,
                // A report is handed to others: no remote party's name or ID in it.
                summary: khandaq_core::privacy::export_summary(f),
                remediation: f.remediation.clone(),
                accepted: f.is_problem() && i.acceptances.iter().any(|a| a.covers_on(f, today)),
                controls: ctl.clone(),
                essential_eight: e8.clone(),
                attack: attack.clone(),
            });
        }
    }
    // Problems first (worst first), then the rest, each by check id.
    let rank = |f: &EvidenceFinding| match f.status {
        Status::Fail => 0,
        Status::Warn => 1,
        Status::Error => 2,
        Status::Pass => 3,
        Status::NotApplicable => 4,
    };
    findings.sort_by(|a, b| rank(a).cmp(&rank(b)).then(b.severity.cmp(&a.severity)).then(a.check_id.cmp(&b.check_id)));

    let mut accepted_risks: Vec<AcceptedRisk> = i
        .acceptances
        .iter()
        .map(|a| AcceptedRisk {
            check_id: a.check_id.clone(),
            subject: a.subject.clone(),
            approved_by: a.by.clone(),
            accepted_at: a.at,
            note: a.note.clone(),
            expires_on: a.review_on,
            expired: a.review_on.is_some_and(|d| today >= d),
        })
        .collect();
    accepted_risks.sort_by(|a, b| a.check_id.cmp(&b.check_id).then(a.accepted_at.cmp(&b.accepted_at)));

    let mut fixes: Vec<FixRecord> = i
        .fixes
        .iter()
        .map(|o| FixRecord {
            action_id: o.action_id.clone(),
            status: o.status,
            approved_by: o.approved_by.clone(),
            started_at: o.started_at,
            finished_at: o.finished_at,
            items: o.items.len(),
            items_failed: o.items.iter().filter(|x| !x.succeeded).count(),
            reboot_required: o.reboot_required,
        })
        .collect();
    fixes.sort_by_key(|f| std::cmp::Reverse(f.finished_at));

    Evidence {
        schema: SCHEMA,
        generated_at: i.generated_at,
        host: i.host.to_owned(),
        install_id: i.install_id.map(str::to_owned),
        agent_version: i.agent_version.to_owned(),
        platform: format!("{} ({:?})", i.report.platform.name, i.report.platform.edition),
        elevated: i.report.elevated,
        scan_started_at: i.report.started_at,
        score: i.report.score.clone(),
        licensee: i.licensee,
        licence_expires: i.licence_expires,
        limited_view: i.limited,
        findings,
        accepted_risks,
        fixes,
        frameworks: controls::coverage(i.report, i.acceptances),
    }
}

/// `AlKhandaq-evidence-<host>-<YYYYMMDDTHHMMZ>.<ext>`, safe as a file name.
pub fn file_name(e: &Evidence, format: EvidenceFormat) -> String {
    let host: String = e.host.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' }).take(63).collect();
    format!(
        "AlKhandaq-evidence-{}-{}.{}",
        if host.is_empty() { "host" } else { &host },
        e.generated_at.strftime("%Y%m%dT%H%MZ"),
        format.extension()
    )
}

pub fn render(e: &Evidence, format: EvidenceFormat) -> Vec<u8> {
    match format {
        EvidenceFormat::Pdf => pdf::render(e),
        EvidenceFormat::Html => html(e).into_bytes(),
        EvidenceFormat::Csv => csv(e).into_bytes(),
        EvidenceFormat::Json => serde_json::to_vec_pretty(e).unwrap_or_default(),
    }
}

pub(crate) fn ts(t: UtcTimestamp) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

pub(crate) fn verdict_text(v: khandaq_core::Verdict) -> &'static str {
    match v {
        khandaq_core::Verdict::Safe => "Safe",
        khandaq_core::Verdict::AtRisk => "At risk",
        khandaq_core::Verdict::Critical => "Critical",
        khandaq_core::Verdict::Incomplete => "Incomplete",
    }
}

pub(crate) fn status_text(s: Status) -> &'static str {
    match s {
        Status::Pass => "Pass",
        Status::Warn => "Warn",
        Status::Fail => "Fail",
        Status::Error => "Could not check",
        Status::NotApplicable => "Not applicable",
    }
}

pub(crate) fn severity_text(s: Severity) -> &'static str {
    match s {
        Severity::Info => "Info",
        Severity::Low => "Low",
        Severity::Medium => "Medium",
        Severity::High => "High",
        Severity::Critical => "Critical",
    }
}

pub(crate) fn state_text(s: ControlState) -> &'static str {
    match s {
        ControlState::Failing => "Failing",
        ControlState::Attention => "Needs attention",
        ControlState::Aligned => "Aligned",
        ControlState::Unknown => "Could not check",
        ControlState::NotAssessed => "Not assessed",
    }
}

pub(crate) fn outcome_text(s: OutcomeStatus) -> &'static str {
    match s {
        OutcomeStatus::Succeeded => "Succeeded",
        OutcomeStatus::Partial => "Partly failed",
        OutcomeStatus::Failed => "Failed",
        OutcomeStatus::Cancelled => "Cancelled",
    }
}

pub(crate) const DISCLAIMER: &str = "Framework references are control ids with our own wording. A check produces evidence aligned with a control; it does not by itself show the control is met. Accepted risks (marked with a diamond) do not lower the score.";

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

/// Self-contained HTML: inline styles, no scripts, no external resources.
pub fn html(e: &Evidence) -> String {
    let mut h = String::new();
    let s = &e.score;
    h.push_str("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n");
    h.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n");
    h.push_str(&format!("<title>Al-Khandaq compliance evidence: {}</title>\n", esc(&e.host)));
    h.push_str("<style>body{font:14px/1.45 system-ui,Segoe UI,sans-serif;margin:24px auto;max-width:1100px;padding:0 16px;color:#1b1f24;background:#fff}h1{font-size:22px}h2{font-size:17px;margin-top:28px;border-bottom:1px solid #d0d7de;padding-bottom:4px}table{border-collapse:collapse;width:100%;margin:8px 0}th,td{border:1px solid #d0d7de;padding:4px 6px;text-align:left;vertical-align:top}th{background:#f3f4f6}.fail{color:#b42318;font-weight:600}.warn{color:#b54708;font-weight:600}.pass{color:#067647}.muted{color:#57606a}.k{width:220px;color:#57606a}code{font:12px ui-monospace,Consolas,monospace}</style></head><body>\n");
    h.push_str("<h1>Al-Khandaq compliance evidence</h1>\n<table>\n");
    let rows: Vec<(&str, String)> = vec![
        ("Host", e.host.clone()),
        ("Install id", e.install_id.clone().unwrap_or_else(|| "-".into())),
        ("Platform", e.platform.clone()),
        ("Report generated", ts(e.generated_at)),
        ("Scan started", ts(e.scan_started_at)),
        ("Score", format!("{}/100", s.value)),
        ("Verdict", verdict_text(s.verdict).into()),
        (
            "Findings",
            format!(
                "{} problems ({} failed, {} warnings), {} passed, {} checks could not run, {} accepted",
                s.problems, s.failed, s.warnings, s.passed, s.unknown, s.accepted
            ),
        ),
        ("Agent version", e.agent_version.clone()),
        ("Scan elevated", if e.elevated { "yes".into() } else { "no (some checks need administrator rights)".into() }),
        ("Licensed to", e.licensee.clone().unwrap_or_else(|| "-".into())),
    ];
    let mut rows = rows;
    if e.limited_view {
        rows.push(("View", LIMITED_NOTE.into()));
    }
    if let Some(why) = score_why(&e.score) {
        rows.push(("Score because", why));
    }
    for (k, v) in rows {
        h.push_str(&format!("<tr><td class=\"k\">{}</td><td>{}</td></tr>\n", esc(k), esc(&v)));
    }
    h.push_str("</table>\n");
    h.push_str(&format!("<p class=\"muted\">{}</p>\n", esc(DISCLAIMER)));

    h.push_str("<h2>Framework coverage</h2>\n<table><tr><th>Framework</th><th>Assessed</th><th>Aligned</th><th>Failing or needs attention</th></tr>\n");
    for fw in &e.frameworks {
        let open: Vec<String> = fw
            .controls
            .iter()
            .filter(|c| matches!(c.state, ControlState::Failing | ControlState::Attention))
            .map(|c| format!("{} {}", c.id, c.topic))
            .collect();
        h.push_str(&format!(
            "<tr><td>{}</td><td>{} of {}</td><td>{}</td><td>{}</td></tr>\n",
            esc(fw.title),
            fw.assessed,
            fw.controls.len(),
            fw.aligned,
            esc(&if open.is_empty() { "-".into() } else { open.join("; ") })
        ));
    }
    h.push_str("</table>\n");
    for fw in &e.frameworks {
        h.push_str(&format!(
            "<h3>{}</h3>\n<table><tr><th>Control</th><th>Topic (our wording)</th><th>State</th><th>Checks</th></tr>\n",
            esc(fw.title)
        ));
        for c in &fw.controls {
            let class = match c.state {
                ControlState::Failing => "fail",
                ControlState::Attention => "warn",
                ControlState::Aligned => "pass",
                _ => "muted",
            };
            h.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td class=\"{class}\">{}</td><td><code>{}</code></td></tr>\n",
                esc(c.id),
                esc(c.topic),
                state_text(c.state),
                esc(&c.checks.join(", "))
            ));
        }
        h.push_str("</table>\n");
    }

    h.push_str("<h2>Findings</h2>\n<table><tr><th>Status</th><th>Severity</th><th>Check</th><th>Finding</th><th>Frameworks</th></tr>\n");
    for f in &e.findings {
        let class = match f.status {
            Status::Fail => "fail",
            Status::Warn => "warn",
            Status::Pass => "pass",
            _ => "muted",
        };
        let mut refs = f.controls.clone();
        refs.extend(f.essential_eight.iter().map(|x| format!("E8 {x}")));
        refs.extend(f.attack.iter().map(|x| format!("ATT&CK {x}")));
        h.push_str(&format!(
            "<tr><td class=\"{class}\">{}{}</td><td>{}</td><td><code>{}</code><br><span class=\"muted\">{}</span></td><td>{}{}</td><td>{}</td></tr>\n",
            status_text(f.status),
            if f.accepted { " &#9670;" } else { "" },
            severity_text(f.severity),
            esc(&f.check_id),
            esc(&f.check_title),
            esc(&f.summary),
            f.remediation.as_deref().map(|r| format!("<br><span class=\"muted\">Fix: {}</span>", esc(r))).unwrap_or_default(),
            esc(&refs.join(", "))
        ));
    }
    h.push_str("</table>\n");

    h.push_str("<h2>Accepted risks</h2>\n");
    if e.accepted_risks.is_empty() {
        h.push_str("<p class=\"muted\">None.</p>\n");
    } else {
        h.push_str("<table><tr><th>Check</th><th>Item</th><th>Approved by</th><th>Accepted</th><th>Expires</th><th>Note</th></tr>\n");
        for a in &e.accepted_risks {
            h.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                esc(&a.check_id),
                esc(a.subject.as_deref().unwrap_or("all")),
                esc(&a.approved_by),
                ts(a.accepted_at),
                esc(&match (a.expires_on, a.expired) {
                    (None, _) => "never".into(),
                    (Some(d), true) => format!("{d} (lapsed)"),
                    (Some(d), false) => d.to_string(),
                }),
                esc(a.note.as_deref().unwrap_or(""))
            ));
        }
        h.push_str("</table>\n");
    }

    h.push_str("<h2>Fixes applied</h2>\n");
    if e.fixes.is_empty() {
        h.push_str("<p class=\"muted\">None in the audit log.</p>\n");
    } else {
        h.push_str("<table><tr><th>Finished</th><th>Action</th><th>Result</th><th>Approved by</th><th>Items</th></tr>\n");
        for x in &e.fixes {
            h.push_str(&format!(
                "<tr><td>{}</td><td><code>{}</code></td><td>{}{}</td><td>{}</td><td>{} ({} failed)</td></tr>\n",
                ts(x.finished_at),
                esc(&x.action_id),
                outcome_text(x.status),
                if x.reboot_required { ", restart needed" } else { "" },
                esc(&x.approved_by),
                x.items,
                x.items_failed
            ));
        }
        h.push_str("</table>\n");
    }
    h.push_str(&format!(
        "<p class=\"muted\">Generated by khandaq-agent {} ({}). Schema {}.</p>\n</body></html>\n",
        esc(&e.agent_version),
        ts(e.generated_at),
        SCHEMA
    ));
    h
}

fn csv_field(s: &str) -> String {
    // Leading = + - @ would be formulas in spreadsheet programs.
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) { format!("'{s}") } else { s.to_owned() };
    if s.contains([',', '"', '\n', '\r']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s }
}

/// One table: a `record` column says what each row is (summary, finding,
/// control, accepted_risk, fix).
pub fn csv(e: &Evidence) -> String {
    let header = [
        "record",
        "host",
        "time",
        "check_id",
        "status",
        "severity",
        "summary",
        "frameworks",
        "accepted",
        "approved_by",
        "expires",
        "detail",
    ];
    let mut out = header.join(",") + "\r\n";
    let mut row = |cols: [String; 12]| {
        out.push_str(&cols.iter().map(|c| csv_field(c)).collect::<Vec<_>>().join(","));
        out.push_str("\r\n");
    };
    let s = &e.score;
    row([
        "summary".into(),
        e.host.clone(),
        ts(e.scan_started_at),
        String::new(),
        verdict_text(s.verdict).into(),
        String::new(),
        format!("Score {}/100: {} failed, {} warnings, {} passed, {} could not run", s.value, s.failed, s.warnings, s.passed, s.unknown),
        String::new(),
        s.accepted.to_string(),
        String::new(),
        String::new(),
        format!("agent {}; generated {}; install {}", e.agent_version, ts(e.generated_at), e.install_id.as_deref().unwrap_or("-")),
    ]);
    for f in &e.findings {
        let mut refs = f.controls.clone();
        refs.extend(f.essential_eight.iter().map(|x| format!("E8 {x}")));
        refs.extend(f.attack.iter().map(|x| format!("ATT&CK {x}")));
        row([
            "finding".into(),
            e.host.clone(),
            ts(e.scan_started_at),
            f.check_id.clone(),
            status_text(f.status).into(),
            severity_text(f.severity).into(),
            f.summary.clone(),
            refs.join("; "),
            if f.accepted { "yes".into() } else { String::new() },
            String::new(),
            String::new(),
            f.remediation.clone().unwrap_or_default(),
        ]);
    }
    for fw in &e.frameworks {
        for c in &fw.controls {
            row([
                "control".into(),
                e.host.clone(),
                ts(e.scan_started_at),
                c.checks.join("; "),
                state_text(c.state).into(),
                String::new(),
                c.topic.into(),
                format!("{} {}", fw.title, c.id),
                c.accepted.to_string(),
                String::new(),
                String::new(),
                format!("{} failed, {} warnings, {} passed", c.failed, c.warnings, c.passed),
            ]);
        }
    }
    for a in &e.accepted_risks {
        row([
            "accepted_risk".into(),
            e.host.clone(),
            ts(a.accepted_at),
            a.check_id.clone(),
            if a.expired { "lapsed".into() } else { "accepted".into() },
            String::new(),
            a.subject.clone().unwrap_or_else(|| "all".into()),
            String::new(),
            "yes".into(),
            a.approved_by.clone(),
            a.expires_on.map(|d| d.to_string()).unwrap_or_else(|| "never".into()),
            a.note.clone().unwrap_or_default(),
        ]);
    }
    for x in &e.fixes {
        row([
            "fix".into(),
            e.host.clone(),
            ts(x.finished_at),
            x.action_id.clone(),
            outcome_text(x.status).into(),
            String::new(),
            format!("{} items, {} failed{}", x.items, x.items_failed, if x.reboot_required { ", restart needed" } else { "" }),
            String::new(),
            String::new(),
            x.approved_by.clone(),
            String::new(),
            format!("started {}", ts(x.started_at)),
        ]);
    }
    out
}

/// Lowercase hex SHA-256.
pub fn sha256_hex(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes).as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// `key_id` of a public key: the first 16 hex digits of its SHA-256.
pub fn key_id(public_key: &[u8]) -> String {
    sha256_hex(public_key)[..16].to_owned()
}

/// A new Ed25519 signing key: (PKCS#8 bytes to store, the key).
/// The Ed25519 key type [`sign`] takes.
pub use ring::signature::Ed25519KeyPair as SigningKey;

pub fn new_key() -> Result<(Vec<u8>, SigningKey), String> {
    let rng = ring::rand::SystemRandom::new();
    let pk8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "no random source".to_string())?;
    let key = ring::signature::Ed25519KeyPair::from_pkcs8(pk8.as_ref()).map_err(|e| e.to_string())?;
    Ok((pk8.as_ref().to_vec(), key))
}

/// Signs rendered evidence `bytes` (see [`EvidenceSignature::message`]).
#[allow(clippy::too_many_arguments)]
pub fn sign(
    key: &ring::signature::Ed25519KeyPair,
    bytes: &[u8],
    file: &str,
    format: EvidenceFormat,
    host: &str,
    install_id: Option<String>,
    agent_version: &str,
    signed_at: UtcTimestamp,
) -> EvidenceSignature {
    use base64::Engine as _;
    use ring::signature::KeyPair as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let public = key.public_key().as_ref();
    let mut sig = EvidenceSignature {
        schema: khandaq_core::ipc::EVIDENCE_SIGNATURE_SCHEMA.into(),
        file: file.into(),
        format,
        sha256: sha256_hex(bytes),
        size: bytes.len() as u64,
        // Whole seconds: the signed message carries the time to the second.
        signed_at: UtcTimestamp::from_timestamp(signed_at.timestamp(), 0).unwrap_or(signed_at),
        host: host.into(),
        install_id,
        agent_version: agent_version.into(),
        algorithm: "Ed25519".into(),
        key_id: key_id(public),
        public_key: b64.encode(public),
        signature: String::new(),
    };
    sig.signature = b64.encode(key.sign(sig.message().as_bytes()).as_ref());
    sig
}

/// What [`verify`] found.
#[derive(Debug, PartialEq, Eq)]
pub struct Verified {
    pub key_id: String,
    pub host: String,
    pub signed_at: UtcTimestamp,
}

/// Checks that `file` is what `sig` signed: size and SHA-256, that the key
/// id belongs to the public key, and the Ed25519 signature. Whether the key
/// is that machine's is for the caller to compare (`key_id`).
pub fn verify(file: &[u8], sig: &EvidenceSignature) -> Result<Verified, String> {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    if sig.schema != khandaq_core::ipc::EVIDENCE_SIGNATURE_SCHEMA || sig.algorithm != "Ed25519" {
        return Err(format!("unknown signature format {} / {}", sig.schema, sig.algorithm));
    }
    if file.len() as u64 != sig.size {
        return Err(format!("size differs: the file has {} bytes, the signature says {}", file.len(), sig.size));
    }
    let digest = sha256_hex(file);
    if digest != sig.sha256 {
        return Err(format!("SHA-256 differs: the file is {digest}, the signature says {}", sig.sha256));
    }
    let public = b64.decode(&sig.public_key).map_err(|e| format!("public key: {e}"))?;
    if key_id(&public) != sig.key_id {
        return Err("the key id does not belong to the public key".into());
    }
    let signature = b64.decode(&sig.signature).map_err(|e| format!("signature: {e}"))?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &public)
        .verify(sig.message().as_bytes(), &signature)
        .map_err(|_| "the signature does not match: the file or its details were changed".to_string())?;
    Ok(Verified { key_id: sig.key_id.clone(), host: sig.host.clone(), signed_at: sig.signed_at })
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::{CheckRun, Domain, Finding, ItemOutcome, PlatformInfo, score};

    pub(crate) fn sample() -> Evidence {
        let findings = vec![
            Finding::new("os.update.pending", Domain::Os, Severity::High, Status::Fail, "3 security updates waiting")
                .remediation("Install updates"),
            Finding::new("net.firewall.profiles", Domain::Network, Severity::High, Status::Pass, "Firewall on for all profiles"),
            Finding::new("sw.remote.installed", Domain::Software, Severity::Medium, Status::Warn, "=HYPERLINK(\"x\") AnyDesk, \"remote\"")
                .evidence("subject", "AnyDesk"),
        ];
        let runs: Vec<CheckRun> = findings
            .into_iter()
            .map(|f| CheckRun {
                check_id: f.check_id.clone(),
                title: format!("Title of {}", f.check_id),
                duration_ms: 1,
                findings: vec![f],
            })
            .collect();
        let accept = Acceptance {
            check_id: "sw.remote.installed".into(),
            subject: Some("AnyDesk".into()),
            by: "CORP\\it-admin".into(),
            at: "2026-10-01T09:00:00Z".parse().unwrap(),
            note: Some("Vendor support tool".into()),
            review_on: Some("2027-01-01".parse().unwrap()),
        };
        let report = Report {
            started_at: "2026-11-04T08:00:00Z".parse().unwrap(),
            duration_ms: 1,
            elevated: true,
            platform: PlatformInfo::detect(),
            score: score::compute_accepting(runs.iter().flat_map(|r| r.findings.iter()), std::slice::from_ref(&accept)),
            runs,
        };
        let fix = ActionOutcome {
            action_id: "os.hardening.smb1.disable".into(),
            status: OutcomeStatus::Succeeded,
            started_at: "2026-11-03T10:00:00Z".parse().unwrap(),
            finished_at: "2026-11-03T10:01:00Z".parse().unwrap(),
            items: vec![ItemOutcome { name: "SMB1".into(), succeeded: true, detail: None }],
            reboot_required: true,
            approved_by: "CORP\\it-admin".into(),
        };
        build(Inputs {
            report: &report,
            host: "WS-042",
            install_id: Some("3f0c"),
            agent_version: "1.0.0",
            acceptances: &[accept],
            fixes: &[fix],
            licensee: Some("Example Ltd".into()),
            licence_expires: None,
            limited: false,
            generated_at: "2026-11-04T09:30:00Z".parse().unwrap(),
        })
    }

    #[test]
    fn evidence_has_every_part() {
        let e = sample();
        assert_eq!(e.findings[0].status, Status::Fail, "problems first");
        assert!(e.findings[0].controls.iter().any(|c| c == "CIS 7.3"), "{:?}", e.findings[0].controls);
        assert!(e.findings[0].essential_eight.iter().any(|c| c.starts_with("Patch operating systems")));
        let warn = e.findings.iter().find(|f| f.check_id == "sw.remote.installed").unwrap();
        assert!(warn.accepted);
        assert_eq!(e.accepted_risks[0].approved_by, "CORP\\it-admin");
        assert_eq!(e.accepted_risks[0].expires_on.unwrap().to_string(), "2027-01-01");
        assert!(!e.accepted_risks[0].expired);
        assert_eq!(e.fixes[0].items, 1);
        assert_eq!(e.frameworks.len(), 4);
        assert_eq!(file_name(&e, EvidenceFormat::Pdf), "AlKhandaq-evidence-WS-042-20261104T0930Z.pdf");
    }

    #[test]
    fn html_is_escaped_and_self_contained() {
        let h = html(&sample());
        assert!(h.contains("WS-042") && h.contains("CORP\\it-admin") && h.contains("2027-01-01"));
        assert!(h.contains("&quot;remote&quot;") && !h.contains("\"remote\""), "summary escaped");
        assert!(!h.contains("<script") && !h.contains("http://") && !h.contains("https://"));
        assert!(h.contains("CIS Controls v8, IG1") && h.contains("UK Cyber Essentials"));
    }

    #[test]
    fn csv_quotes_and_defuses_formulas() {
        let c = csv(&sample());
        let lines: Vec<&str> = c.lines().collect();
        assert!(lines[0].starts_with("record,host,time,check_id"));
        assert!(lines[1].starts_with("summary,WS-042,"));
        assert!(c.contains("\"'=HYPERLINK(\"\"x\"\") AnyDesk, \"\"remote\"\"\""), "{c}");
        assert!(c.contains("accepted_risk,WS-042,") && c.contains("fix,WS-042,") && c.contains("control,WS-042,"));
    }

    #[test]
    fn renderers_are_deterministic() {
        let e = sample();
        for f in [EvidenceFormat::Pdf, EvidenceFormat::Html, EvidenceFormat::Csv, EvidenceFormat::Json] {
            assert_eq!(render(&e, f), render(&e, f), "{f:?}");
        }
        let pdf = render(&e, EvidenceFormat::Pdf);
        assert!(pdf.starts_with(b"%PDF-") && pdf.ends_with(b"%%EOF\n") || pdf.ends_with(b"%%EOF"));
    }

    #[test]
    fn signatures_verify_and_tampering_is_caught() {
        use base64::Engine as _;
        use ring::signature::KeyPair as _;
        let rng = ring::rand::SystemRandom::new();
        let pk8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let key = ring::signature::Ed25519KeyPair::from_pkcs8(pk8.as_ref()).unwrap();
        let file = render(&sample(), EvidenceFormat::Html);
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut sig = EvidenceSignature {
            schema: khandaq_core::ipc::EVIDENCE_SIGNATURE_SCHEMA.into(),
            file: "x.html".into(),
            format: EvidenceFormat::Html,
            sha256: sha256_hex(&file),
            size: file.len() as u64,
            signed_at: "2026-11-04T09:30:00Z".parse().unwrap(),
            host: "WS-042".into(),
            install_id: Some("3f0c".into()),
            agent_version: "1.0.0".into(),
            algorithm: "Ed25519".into(),
            key_id: key_id(key.public_key().as_ref()),
            public_key: b64.encode(key.public_key().as_ref()),
            signature: String::new(),
        };
        sig.signature = b64.encode(key.sign(sig.message().as_bytes()).as_ref());
        assert_eq!(verify(&file, &sig).unwrap().host, "WS-042");

        let mut changed = file.clone();
        changed[100] ^= 1;
        assert!(verify(&changed, &sig).unwrap_err().contains("SHA-256"));
        let mut other_host = sig.clone();
        other_host.host = "WS-043".into();
        assert!(verify(&file, &other_host).unwrap_err().contains("signature does not match"));
        let mut other_key = sig.clone();
        other_key.key_id = "0000000000000000".into();
        assert!(verify(&file, &other_key).is_err());
    }
}
