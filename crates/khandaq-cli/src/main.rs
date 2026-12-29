mod agent_client;
mod export;

use std::collections::BTreeMap;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use khandaq_core::document::ReportDocument;
use khandaq_core::ipc::{
    Acceptance, ActionInfo, ComplianceReport, DiagnosticsBundle, EvidenceFormat, LicenceState, LicenceStatus, PlannedAction, Request,
    RunState, RunStatus, StatusData,
};
use khandaq_core::{ActionOutcome, Check, CheckContext, Domain, Finding, OutcomeStatus, Report, Status, Verdict};

#[derive(Parser)]
#[command(name = "khandaq", version, about = "Endpoint security posture checks")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// How `scan` and `report` print the report.
#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Text,
    /// The `khandaq.report/1` document (docs/schemas/khandaq.report-1.schema.json).
    Json,
    /// SARIF 2.1.0, for code-scanning dashboards.
    Sarif,
    /// One row per finding (`report --sign`: the evidence CSV).
    Csv,
    /// Compliance evidence report (`report` only), written to a file.
    Pdf,
    /// Compliance evidence report as one self-contained HTML file (`report` only).
    Html,
}

#[derive(clap::Args)]
struct Output {
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Same as --format json.
    #[arg(long)]
    json: bool,
    /// Only what changed since this earlier report (a saved --json output or
    /// latest.json): new and resolved problems. Text or JSON (`khandaq.diff/1`).
    #[arg(long, value_name = "FILE")]
    since: Option<std::path::PathBuf>,
    /// Also list passing and not-applicable findings (text).
    #[arg(long, short)]
    verbose: bool,
    /// Remove usernames, profile paths and the host name (JSON, SARIF, CSV).
    /// Always on when the agent's privacy setting asks for it.
    #[arg(long)]
    redact: bool,
}

impl Output {
    fn format(&self) -> Format {
        if self.json { Format::Json } else { self.format }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Run checks once in this process and print the results.
    Scan {
        /// Only run checks from these domains.
        #[arg(long, value_enum)]
        domain: Vec<DomainArg>,
        /// Only run checks whose id starts with this prefix, e.g. `os.defender`.
        #[arg(long)]
        only: Option<String>,
        #[command(flatten)]
        output: Output,
        /// Also print how long each check took, slowest first (to stderr unless text).
        #[arg(long)]
        timings: bool,
    },
    /// List every available check.
    List {
        /// Also show the Essential Eight, baseline and ATT&CK references.
        #[arg(long)]
        frameworks: bool,
        /// Print the checks as JSON (id, title, domain, severity, admin, interval, frameworks).
        #[arg(long)]
        json: bool,
    },
    /// The running agent's state: version, scan in progress, score, licence, monitors.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// The agent's latest merged report (exit status as for `scan`). With
    /// --format pdf or html, or --sign, the compliance evidence report:
    /// findings with framework references, accepted risks, fixes applied.
    Report {
        #[command(flatten)]
        output: Output,
        /// Have the agent sign the evidence file: also writes <file>.sig.json.
        #[arg(long)]
        sign: bool,
        /// Where to write the evidence file (default: the agent's file name
        /// in the current folder).
        #[arg(long, value_name = "FILE")]
        out: Option<std::path::PathBuf>,
    },
    /// Check a signed evidence report against its <file>.sig.json.
    VerifyReport {
        file: std::path::PathBuf,
        /// The signature file (default: <file>.sig.json).
        #[arg(long, value_name = "FILE")]
        sig: Option<std::path::PathBuf>,
        /// Also require this key id (from `khandaq status` on that machine).
        #[arg(long, value_name = "KEY_ID")]
        key_id: Option<String>,
    },
    /// Ask the agent to scan now; with --wait, wait for it and print the report.
    ScanNow {
        /// Only checks whose id starts with this prefix.
        #[arg(long)]
        only: Option<String>,
        /// Wait until the scan has finished (at most --timeout seconds).
        #[arg(long)]
        wait: bool,
        #[arg(long, default_value_t = 900)]
        timeout: u64,
        #[command(flatten)]
        output: Output,
    },
    /// Monitor events, newest first.
    Events {
        #[arg(long, default_value_t = 100)]
        limit: u32,
        #[arg(long)]
        json: bool,
    },
    /// Finished action runs (who approved what, and the result), newest
    /// first. `khandaq audit verify` checks the tamper-evident audit trail.
    Audit {
        #[arg(long, default_value_t = 100)]
        limit: u32,
        #[arg(long)]
        json: bool,
        #[command(subcommand)]
        what: Option<AuditCommand>,
    },
    /// Accept a finding: it stops lowering the score (administrators only).
    Accept {
        check_id: String,
        /// Only the finding about this item (its `subject` evidence).
        #[arg(long)]
        subject: Option<String>,
        #[arg(long)]
        note: Option<String>,
        /// The acceptance lapses on this day (YYYY-MM-DD).
        #[arg(long, value_name = "DATE")]
        review_on: Option<khandaq_time::Date>,
        #[arg(long)]
        json: bool,
    },
    /// Withdraw an acceptance (administrators only).
    Unaccept {
        check_id: String,
        #[arg(long)]
        subject: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Every acceptance.
    Acceptances {
        #[arg(long)]
        json: bool,
    },
    /// Fix-first order, frameworks, Essential Eight coverage, role, drift, triage.
    Insights {
        #[arg(long)]
        json: bool,
    },
    /// "My AI agent did something": what AI agents were seen doing this week,
    /// and which transcript folders and credential files changed (names and times only).
    AgentTriage {
        #[arg(long)]
        json: bool,
    },
    /// Updates waiting, per source.
    Updates {
        #[arg(long)]
        json: bool,
    },
    /// Save the agent's diagnostics bundle (administrators only).
    Diag {
        /// The zip to write; must not exist. Default: the agent's file name, here.
        #[arg(long, value_name = "FILE")]
        out: Option<std::path::PathBuf>,
    },
    /// Plan and apply fixes through the running agent (needs khandaq-agent).
    Actions {
        #[command(subcommand)]
        command: ActionsCommand,
        /// Print the agent's JSON answer instead of text.
        #[arg(long, global = true)]
        json: bool,
    },
    /// Antivirus content: the signed daily bundle of rules, IOC lists and
    /// KEV/EPSS/OSV snapshots (needs khandaq-agent).
    Feeds {
        #[command(subcommand)]
        command: Option<FeedsCommand>,
        #[arg(long, global = true)]
        json: bool,
    },
    /// Al-Khandaq's own updates (needs khandaq-agent).
    SelfUpdate {
        #[command(subcommand)]
        command: Option<SelfUpdateCommand>,
        #[arg(long, global = true)]
        json: bool,
    },
    /// Show the organisation key, or install one (needs khandaq-agent).
    /// Personal use is free and needs no key.
    Licence {
        #[command(subcommand)]
        command: Option<LicenceCommand>,
        /// Print the agent's JSON answer instead of text.
        #[arg(long, global = true)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum FeedsCommand {
    /// The live content bundle: version, age, files and their licences (the default).
    Status,
    /// Import an offline content bundle (.kqbundle) for air-gapped machines
    /// (administrators only). Verified exactly like a download.
    Import { bundle: std::path::PathBuf },
    /// Go back to the previous content bundle (administrators only).
    Rollback,
}

#[derive(Subcommand)]
enum SelfUpdateCommand {
    /// Version, available release and what holds it (the default).
    Status,
    /// Check both update channels now.
    Check,
    /// Install the available version (administrators only).
    Install {
        /// Wait for the maintenance window instead of installing now.
        #[arg(long)]
        tonight: bool,
    },
    /// Withdraw a scheduled install (administrators only).
    Cancel,
    /// Install from an offline release bundle (.kqrelease) on an air-gapped
    /// machine (administrators only). Verified like a download, with the
    /// same rollback; installs now unless --tonight.
    Import {
        bundle: std::path::PathBuf,
        /// Wait for the maintenance window instead of installing now.
        #[arg(long)]
        tonight: bool,
    },
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Check the audit trail: every record's hash link, the signed
    /// checkpoints, and that the action log matches it. Exit code 1 when
    /// anything was altered.
    Verify {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum LicenceCommand {
    /// The organisation key, its features, its expiry and this machine's code (the default).
    Status,
    /// Install an organisation key (administrators only): a .lic file, or the key itself.
    Install { licence: String },
}

#[derive(Subcommand)]
enum ActionsCommand {
    /// Actions the agent can run on this machine.
    List,
    /// Show what an action would change (read-only). Arguments are key=value.
    Plan {
        action_id: String,
        #[arg(value_name = "KEY=VALUE", value_parser = parse_arg)]
        args: Vec<(String, String)>,
    },
    /// Run a plan shown by `plan` (administrators only) and wait for it.
    Apply {
        plan_id: String,
        /// Start the run and print its id without waiting.
        #[arg(long)]
        no_wait: bool,
    },
    /// Progress or result of a run.
    Status {
        run_id: String,
        /// Wait until the run has finished.
        #[arg(long)]
        wait: bool,
    },
    /// Ask a run to stop between items (administrators only).
    Cancel { run_id: String },
}

fn parse_arg(s: &str) -> Result<(String, String), String> {
    match s.split_once('=') {
        Some((k, v)) if !k.is_empty() => Ok((k.to_owned(), v.to_owned())),
        _ => Err(format!("expected KEY=VALUE, got {s:?}")),
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum DomainArg {
    Hardware,
    Os,
    Software,
    Network,
}

impl From<DomainArg> for Domain {
    fn from(d: DomainArg) -> Self {
        match d {
            DomainArg::Hardware => Domain::Hardware,
            DomainArg::Os => Domain::Os,
            DomainArg::Software => Domain::Software,
            DomainArg::Network => Domain::Network,
        }
    }
}

fn all_checks() -> Vec<Box<dyn Check>> {
    let mut checks = Vec::new();
    checks.extend(khandaq_hardware::checks());
    checks.extend(khandaq_os::checks());
    checks.extend(khandaq_software::checks());
    checks.extend(khandaq_network::checks());
    checks.extend(khandaq_patch::checks());
    checks.extend(khandaq_devices::checks());
    checks.extend(khandaq_remote::checks());
    checks.extend(khandaq_av::checks());
    checks.extend(khandaq_ai::checks());
    checks
}

fn print_frameworks(check_id: &str) {
    let Some(m) = khandaq_core::frameworks::mapping(check_id) else {
        println!("    (no framework mapping)");
        return;
    };
    for r in m.essential_eight {
        println!("    Essential Eight: {}, maturity level {}", r.strategy.title(), r.level);
    }
    for b in m.baselines {
        println!("    {b}");
    }
    if !m.attack.is_empty() {
        println!("    MITRE ATT&CK: {}", m.attack.join(", "));
    }
    if let Some(a) = khandaq_core::frameworks::ai_mapping(check_id) {
        for (name, ids) in
            [("MITRE ATLAS", a.atlas), ("OWASP LLM Top 10 2026", a.owasp_llm), ("OWASP Agentic Top 10 2026", a.owasp_agentic)]
        {
            if !ids.is_empty() {
                println!("    {name}: {}", ids.join(", "));
            }
        }
    }
}

fn main() -> ExitCode {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).with_writer(std::io::stderr).init();

    // clap exits 2 on a usage error, which `scan` uses for Critical; a
    // script must be able to tell the two apart.
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            let _ = e.print();
            return if e.use_stderr() { ExitCode::from(USAGE_ERROR) } else { ExitCode::SUCCESS };
        }
    };
    match cli.command {
        Command::List { json: true, .. } => {
            let platform = khandaq_core::PlatformInfo::detect();
            let list: Vec<serde_json::Value> = all_checks()
                .into_iter()
                .filter(|c| c.meta().targets.includes(&platform))
                .map(|c| {
                    let m = c.meta();
                    serde_json::json!({
                        "id": m.id,
                        "title": m.title,
                        "domain": m.domain,
                        "severity": m.severity,
                        "description": m.description,
                        "requires_admin": m.requires_admin,
                        "interval_secs": m.interval.as_secs(),
                        "frameworks": khandaq_core::frameworks::mapping(m.id),
                        "ai_frameworks": khandaq_core::frameworks::ai_mapping(m.id),
                    })
                })
                .collect();
            print_json(&list);
            ExitCode::SUCCESS
        }
        Command::List { frameworks, .. } => {
            let platform = khandaq_core::PlatformInfo::detect();
            println!(
                "Platform: {} ({:?})
",
                platform.name, platform.edition
            );
            for check in all_checks().into_iter().filter(|c| c.meta().targets.includes(&platform)) {
                let m = check.meta();
                let admin = if m.requires_admin { " [admin]" } else { "" };
                println!("{:<40} {:<9} {:?}{admin}  {}", m.id, format!("{:?}", m.severity), m.domain, m.title);
                if frameworks {
                    print_frameworks(m.id);
                }
            }
            if frameworks {
                let gaps = khandaq_core::frameworks::uncovered_e8();
                if !gaps.is_empty() {
                    let names: Vec<_> = gaps.iter().map(|g| g.title()).collect();
                    println!(
                        "
Essential Eight strategies no check covers: {}",
                        names.join("; ")
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Command::Scan { domain, only, output, timings } => {
            let domains: Vec<Domain> = domain.into_iter().map(Into::into).collect();
            let checks: Vec<Arc<dyn Check>> = all_checks()
                .into_iter()
                .filter(|c| domains.is_empty() || domains.contains(&c.meta().domain))
                .filter(|c| only.as_deref().is_none_or(|p| c.meta().id.starts_with(p)))
                .map(Arc::from)
                .collect();

            // Progress on stderr when a person is watching, so a first run that
            // takes a while is not a silent minute; pipes and `--json` stay clean.
            let show = std::io::IsTerminal::is_terminal(&std::io::stderr());
            let mut last = (usize::MAX, None);
            let report = khandaq_core::runner::run_checks_reporting(
                &checks,
                &CheckContext::detect(),
                khandaq_core::runner::WORKERS,
                khandaq_core::runner::CHECK_TIMEOUT,
                &mut |p| {
                    if show && last != (p.done, p.current_check.clone()) {
                        last = (p.done, p.current_check.clone());
                        let name = p.current_title.as_deref().unwrap_or("finishing");
                        eprint!("\r\x1b[2K[{}/{}] {name}", p.done, p.total);
                    }
                },
            );
            if show {
                eprint!("\r\x1b[2K");
            }
            let doc = ReportDocument::new(report, None, khandaq_core::document::hostname());
            let code = match emit(&doc, &output) {
                Ok(code) => code,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if timings {
                let table = timings_table(&doc.report, SLOWEST);
                if output.format() == Format::Text { print!("{table}") } else { eprint!("{table}") }
            }
            code
        }
        other => {
            let name = command_name(&other);
            match agent_command(other) {
                Ok(code) => code,
                Err(e) => {
                    eprintln!("error: {}", explain_agent_error(name, &e));
                    ExitCode::FAILURE
                }
            }
        }
    }
}

/// Prints `doc` as `output` asks; the exit status follows the verdict
/// (or, with --since, 0 when nothing new went wrong and 1 when it did).
/// The agent's privacy setting; false when no agent answers.
fn agent_redacts() -> bool {
    agent_client::call::<khandaq_core::privacy::PrivacySettings>(&Request::Privacy).is_ok_and(|s| s.redact_identifiers)
}

fn emit(doc: &ReportDocument, output: &Output) -> Result<ExitCode, String> {
    let redacting = output.redact || agent_redacts();
    if redacting {
        khandaq_core::privacy::set_redact_identifiers(true);
    }
    let redacted = (redacting && output.format() != Format::Text).then(|| doc.for_export());
    let doc = redacted.as_ref().unwrap_or(doc);
    if let Some(path) = &output.since {
        let before = export::read_report(path)?;
        let d = export::diff(&before, &doc.report);
        match output.format() {
            Format::Json => print_json(&d),
            Format::Text => print_diff(&d),
            Format::Sarif | Format::Csv | Format::Pdf | Format::Html => return Err("--since prints text or JSON only".into()),
        }
        return Ok(if d.new.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(1) });
    }
    match output.format() {
        Format::Text => print_report(&doc.report, output.verbose),
        Format::Json => print_json(doc),
        Format::Sarif => print_json(&export::sarif(doc)),
        Format::Csv => print!("{}", export::csv(doc)),
        Format::Pdf | Format::Html => return Err("PDF and HTML are compliance reports from the agent: khandaq report --format pdf".into()),
    }
    Ok(ExitCode::from(exit_code(doc.report.score.verdict)))
}

fn print_diff(d: &export::Diff) {
    println!("Since {} (score {} -> {}):", d.since.strftime("%Y-%m-%d %H:%M UTC"), d.score_before, d.score_now);
    if d.skipped_checks > 0 {
        println!(
            "  compared {} check(s) that ran in both reports; {} other(s) left out, of the score too",
            d.compared_checks, d.skipped_checks
        );
    }
    let line = |f: &Finding| format!("{:<8} {:<36} {}", format!("{:?}", f.severity), f.check_id, f.summary);
    if d.new.is_empty() {
        println!("  no new problems");
    }
    for f in &d.new {
        println!("  NEW      {}", line(f));
    }
    for f in &d.resolved {
        println!("  RESOLVED {}", line(f));
    }
    println!("  {} problems unchanged", d.unchanged);
}

/// What a person types for `command` (for messages that say what to run again).
fn command_name(command: &Command) -> &'static str {
    match command {
        Command::Report { sign: true, .. } => "report --sign",
        Command::Report { .. } => "report",
        Command::Accept { .. } => "accept",
        Command::Unaccept { .. } => "unaccept",
        Command::Diag { .. } => "diag",
        Command::Licence { .. } => "licence",
        Command::Feeds { .. } => "feeds",
        Command::SelfUpdate { .. } => "self-update",
        Command::Actions { .. } => "actions",
        _ => "this command",
    }
}

/// How to run `command` as administrator, per OS.
fn admin_how(command: &str) -> String {
    if cfg!(windows) {
        format!("Open Windows Terminal or PowerShell with \"Run as administrator\" and run `khandaq {command}` there.")
    } else {
        format!(
            "Run `sudo khandaq {command}`, or ask an administrator to add your account to the `khandaq-admin` group (then sign out and in again)."
        )
    }
}

/// The agent's own words for a refusal are short and shared with the app
/// (which matches on them); the CLI says which command, why, and what to do.
fn explain_agent_error(command: &str, err: &str) -> String {
    use khandaq_core::ipc::{NEEDS_ADMIN, NEEDS_LICENCE};
    if err == NEEDS_ADMIN {
        let (why, extra) = match command {
            "report --sign" => (
                "Signing a report uses this computer's evidence key, which only an administrator may use".to_string(),
                "\nWithout --sign you get the same report for your own account: unsigned, without other accounts' items and without approver names.",
            ),
            "diag" => ("The diagnostics bundle holds logs and settings of every account on this computer, so it is for administrators".to_string(), ""),
            "accept" | "unaccept" => (
                "Accepting a risk, or withdrawing an acceptance, changes what counts against this computer's score, so it is for administrators".to_string(),
                "",
            ),
            "licence" => ("Installing an organisation key changes this computer's licence, so it is for administrators".to_string(), ""),
            "this command" => ("This changes the computer, so it is for administrators".to_string(), ""),
            c => (format!("`khandaq {c}` changes the computer, so it is for administrators"), ""),
        };
        return format!("{why}. {}{extra}", admin_how(command));
    }
    if err == NEEDS_LICENCE {
        return format!(
            "{err}. `khandaq licence` shows this computer's key and code; `khandaq licence install <file or key>` (as administrator) installs one. Scans, fixes and unsigned reports are free and need no key."
        );
    }
    if err.starts_with("cannot reach the agent") {
        let start = if cfg!(windows) {
            "Start the service: `sc start Khandaq` in an administrator terminal, or Services > Khandaq"
        } else if cfg!(target_os = "macos") {
            "Start the service: `sudo launchctl kickstart -k system/org.alkhandaq.agent`"
        } else {
            "Start the service: `sudo systemctl start khandaq-agent`"
        };
        return format!("{err}\n{start}. `khandaq scan` runs the checks by itself and needs no service.");
    }
    if err == "the agent has not finished its first scan yet" {
        return format!("{err}. Wait a minute and run it again, or use `khandaq scan` for a result now.");
    }
    err.to_string()
}

/// The commands that talk to the running agent.
fn agent_command(command: Command) -> Result<ExitCode, String> {
    match command {
        Command::Actions { command, json } => actions(command, json),
        Command::Licence { command, json } => licence(command.unwrap_or(LicenceCommand::Status), json),
        Command::Feeds { command, json } => feeds(command.unwrap_or(FeedsCommand::Status), json),
        Command::SelfUpdate { command, json } => self_update(command.unwrap_or(SelfUpdateCommand::Status), json),
        Command::Status { json } => {
            let status: serde_json::Value = agent_client::call(&Request::Status)?;
            if json {
                print_json(&status);
            } else {
                print_status(&serde_json::from_value(status).map_err(|e| format!("bad status from the agent: {e}"))?);
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Report { output, sign, out } => {
            let evidence = match output.format() {
                Format::Pdf => Some(EvidenceFormat::Pdf),
                Format::Html => Some(EvidenceFormat::Html),
                Format::Csv if sign => Some(EvidenceFormat::Csv),
                Format::Json if sign => Some(EvidenceFormat::Json),
                _ if sign => return Err("--sign works with --format pdf, html, csv or json".into()),
                _ => None,
            };
            match evidence {
                Some(format) => evidence_report(format, sign, out),
                None => emit(&agent_report()?, &output),
            }
        }
        Command::VerifyReport { file, sig, key_id } => verify_report(&file, sig, key_id),
        Command::ScanNow { only, wait, timeout, output } => {
            let before = agent_client::call::<StatusData>(&Request::Status)?.report.map(|r| r.started_at);
            let _: serde_json::Value = agent_client::call(&Request::ScanNow { only })?;
            if !wait {
                println!("Scan queued.");
                return Ok(ExitCode::SUCCESS);
            }
            let deadline = std::time::Instant::now() + Duration::from_secs(timeout);
            loop {
                std::thread::sleep(Duration::from_secs(2));
                let s: StatusData = agent_client::call(&Request::Status)?;
                let after = s.report.as_ref().map(|r| r.started_at);
                if !s.scanning && after.is_some() && after != before {
                    return emit(&document(s)?, &output);
                }
                if std::time::Instant::now() > deadline {
                    return Err(format!("the scan did not finish within {timeout} s"));
                }
            }
        }
        Command::Events { limit, json } => {
            let events: Vec<Finding> = agent_client::call(&Request::RecentEvents { limit: Some(limit) })?;
            if json {
                print_json(&events);
            } else if events.is_empty() {
                println!("No monitor events.");
            } else {
                for e in &events {
                    println!(
                        "{}  {:<8} {:<32} {}",
                        e.observed_at.strftime("%Y-%m-%d %H:%M"),
                        format!("{:?}", e.severity),
                        e.check_id,
                        e.summary
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Audit { what: Some(AuditCommand::Verify { json }), .. } => {
            let v: khandaq_core::ipc::AuditVerification = agent_client::call(&Request::AuditVerify)?;
            if json {
                print_json(&v);
            } else {
                let signed = if v.signatures_checked {
                    format!("signed up to record {} with install key {}", v.signed_up_to, v.key_id.as_deref().unwrap_or("?"))
                } else {
                    "signatures not checked (no key)".into()
                };
                println!("Audit trail: {} records ({signed}); {} unsigned at the end.", v.entries, v.unsigned_tail);
                if v.anchor_seq > 0 {
                    println!("Records up to {} were removed by retention; checking starts from their signed checkpoint.", v.anchor_seq);
                }
                println!("Action runs compared with the trail: {}.", v.action_rows_checked);
                if v.ok {
                    println!("OK: nothing was altered.");
                } else {
                    println!("ALTERED ({} problems):", v.problems.len());
                    for p in &v.problems {
                        println!("  - {p}");
                    }
                }
            }
            Ok(if v.ok { ExitCode::SUCCESS } else { ExitCode::from(1) })
        }
        Command::Audit { limit, json, what: None } => {
            let runs: Vec<ActionOutcome> = agent_client::call(&Request::AuditLog { limit: Some(limit) })?;
            if json {
                print_json(&runs);
            } else if runs.is_empty() {
                println!("No action runs recorded.");
            } else {
                for r in &runs {
                    println!(
                        "{}  {:<10} {:<28} by {}",
                        r.finished_at.strftime("%Y-%m-%d %H:%M"),
                        format!("{:?}", r.status),
                        r.action_id,
                        r.approved_by
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Accept { check_id, subject, note, review_on, json } => {
            // The agent fills in who and when from the verified client.
            let a = Acceptance { check_id, subject, by: String::new(), at: khandaq_time::UtcTimestamp::now(), note, review_on };
            let saved: Acceptance = agent_client::call(&Request::Accept(a))?;
            if json {
                print_json(&saved);
            } else {
                println!(
                    "Accepted {}{} (by {}).",
                    saved.check_id,
                    saved.subject.as_deref().map(|s| format!(" / {s}")).unwrap_or_default(),
                    saved.by
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Unaccept { check_id, subject, json } => {
            let v: serde_json::Value = agent_client::call(&Request::Unaccept { check_id, subject })?;
            let removed = v.get("removed").and_then(serde_json::Value::as_bool).unwrap_or(false);
            if json {
                print_json(&v);
            } else {
                println!("{}", if removed { "Acceptance withdrawn." } else { "There was no such acceptance." });
            }
            Ok(if removed { ExitCode::SUCCESS } else { ExitCode::FAILURE })
        }
        Command::Acceptances { json } => {
            let list: Vec<Acceptance> = agent_client::call(&Request::ListAcceptances)?;
            if json {
                print_json(&list);
            } else if list.is_empty() {
                println!("No accepted findings.");
            } else {
                for a in &list {
                    let review = a.review_on.map(|d| format!(", review on {d}")).unwrap_or_default();
                    println!("◆ {:<36} {:<20} by {}{review}", a.check_id, a.subject.as_deref().unwrap_or("(all)"), a.by);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Insights { json } => {
            let v: serde_json::Value = agent_client::call(&Request::Insights)?;
            if json {
                print_json(&v);
            } else {
                println!("Fix first:");
                for (i, p) in v["priorities"].as_array().into_iter().flatten().take(10).enumerate() {
                    println!("{:>3}. {:<36} {}", i + 1, p["check_id"].as_str().unwrap_or(""), p["summary"].as_str().unwrap_or(""));
                }
                println!("(khandaq insights --json for frameworks, Essential Eight coverage, drift and triage)");
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::AgentTriage { json } => {
            let v: serde_json::Value = agent_client::call(&Request::Insights)?;
            let agent = &v["triage"]["agent"];
            if json {
                print_json(agent);
            } else {
                print!("{}", agent_timeline(agent));
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Updates { json } => {
            let list: khandaq_core::updates::PendingList = agent_client::call(&Request::PendingUpdates)?;
            if json {
                print_json(&list);
            } else {
                if list.items.is_empty() {
                    println!("No updates waiting.");
                }
                for u in &list.items {
                    let sec = if u.security { " [security]" } else { "" };
                    println!(
                        "{:<10} {:<40} {} -> {}{sec}",
                        format!("{:?}", u.source),
                        u.name,
                        u.from.as_deref().unwrap_or("?"),
                        u.to.as_deref().unwrap_or("?")
                    );
                }
                if list.reboot_pending {
                    println!("A restart is waiting to finish earlier updates.");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Diag { out } => {
            use base64::Engine as _;
            let bundle: DiagnosticsBundle = agent_client::call(&Request::CollectDiagnostics)?;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(&bundle.zip_base64)
                .map_err(|e| format!("bad bundle from the agent: {e}"))?;
            // Only a plain file name from the agent: never a path.
            let name = std::path::Path::new(&bundle.file_name)
                .file_name()
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| "AlKhandaq-diag.zip".into());
            let out = out.unwrap_or(name);
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&out)
                .and_then(|mut f| std::io::Write::write_all(&mut f, &bytes))
                .map_err(|e| format!("cannot write {}: {e}", out.display()))?;
            println!("{} ({} KiB)", out.display(), bytes.len().div_ceil(1024));
            Ok(ExitCode::SUCCESS)
        }
        Command::Scan { .. } | Command::List { .. } => unreachable!("handled in main"),
    }
}

/// `report --format pdf|html|csv --sign`: the agent renders (and signs); we save.
fn evidence_report(format: EvidenceFormat, sign: bool, out: Option<std::path::PathBuf>) -> Result<ExitCode, String> {
    use base64::Engine as _;
    let r: ComplianceReport = agent_client::call(&Request::ComplianceReport { format, sign })?;
    let bytes =
        base64::engine::general_purpose::STANDARD.decode(&r.content_base64).map_err(|e| format!("bad report from the agent: {e}"))?;
    let path = out.unwrap_or_else(|| std::path::PathBuf::from(&r.file_name));
    std::fs::write(&path, &bytes).map_err(|e| format!("could not write {}: {e}", path.display()))?;
    println!("Wrote {} ({} bytes)", path.display(), bytes.len());
    if let Some(sig) = r.signature {
        // The signature names the file it signed; keep that name even if saved elsewhere.
        let sig_path = sig_path_for(&path);
        let json = serde_json::to_string_pretty(&sig).map_err(|e| e.to_string())?;
        std::fs::write(&sig_path, json + "\n").map_err(|e| format!("could not write {}: {e}", sig_path.display()))?;
        println!("Signed by key {} (SHA-256 {}): {}", sig.key_id, sig.sha256, sig_path.display());
    }
    Ok(ExitCode::SUCCESS)
}

fn sig_path_for(file: &std::path::Path) -> std::path::PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(".sig.json");
    std::path::PathBuf::from(name)
}

fn verify_report(file: &std::path::Path, sig: Option<std::path::PathBuf>, want_key: Option<String>) -> Result<ExitCode, String> {
    let sig_path = sig.unwrap_or_else(|| sig_path_for(file));
    let bytes = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let text = std::fs::read_to_string(&sig_path).map_err(|e| format!("{}: {e}", sig_path.display()))?;
    let sig: khandaq_core::ipc::EvidenceSignature = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", sig_path.display()))?;
    match khandaq_report::verify(&bytes, &sig) {
        Ok(v) => {
            if let Some(k) = want_key
                && !k.eq_ignore_ascii_case(&v.key_id)
            {
                println!("NOT VERIFIED: signed by key {}, expected {k}", v.key_id);
                return Ok(ExitCode::from(1));
            }
            println!(
                "Verified: {} was signed by the Al-Khandaq agent on {} at {} (key {}).",
                file.display(),
                v.host,
                v.signed_at,
                v.key_id
            );
            println!("Compare the key id with `khandaq status` on that machine.");
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => {
            println!("NOT VERIFIED: {e}");
            Ok(ExitCode::from(1))
        }
    }
}

/// The agent's latest report as a document.
fn agent_report() -> Result<ReportDocument, String> {
    document(agent_client::call(&Request::Status)?)
}

fn document(s: StatusData) -> Result<ReportDocument, String> {
    let report: Report = s.report.ok_or("the agent has not finished its first scan yet")?;
    let hostname = s.hostname.unwrap_or_else(khandaq_core::document::hostname);
    let mut doc = ReportDocument::new(report, s.install_id, hostname);
    doc.product_version = s.agent_version;
    Ok(doc)
}

/// The `Last ... scan` line. The score line shows the latest report, which
/// a partial scan also updates, so the full scan is named as such: two
/// different "scan" times read as a contradiction (launch audit S10).
fn scan_line(scan: &khandaq_core::ipc::ScanSummary) -> String {
    let secs = |ms: u64| format!("{:.1} s", ms as f64 / 1000.0);
    match (scan.last_full_at, scan.last_full_duration_ms) {
        (Some(at), Some(ms)) => {
            format!("Full scan: all {} checks took {} ({})", scan.checks_total, secs(ms), at.strftime("%Y-%m-%d %H:%M UTC"))
        }
        _ => format!("Last scan: {} of {} checks took {}", scan.last_checks_run, scan.checks_total, secs(scan.last_duration_ms)),
    }
}

fn print_status(s: &StatusData) {
    println!("Agent:     {}{}", s.agent_version, if s.scanning { " (scanning)" } else { "" });
    if let Some(p) = &s.scan_progress {
        println!("Progress:  {}/{}", p.done, p.total);
    }
    match &s.report {
        Some(r) => {
            println!(
                "Score:     {}/100  {}  (report {})",
                r.score.value,
                verdict_line(&r.score),
                r.started_at.strftime("%Y-%m-%d %H:%M UTC")
            )
        }
        None => println!("Score:     no scan finished yet"),
    }
    if let Some(r) = &s.report {
        let c = &r.score;
        println!(
            "Problems:  {} ({} failed, {} warnings); {} passed; {} checks couldn't run",
            c.problems, c.failed, c.warnings, c.passed, c.unknown
        );
        let why = khandaq_core::score::explain(c);
        if !why.is_empty() {
            println!("Why:       {why}");
        }
    }
    if let Some(scan) = &s.scan {
        println!("{}", scan_line(scan));
    }
    println!(
        "Rights:    the service {}; this terminal {}",
        if s.service_elevated { "runs as administrator" } else { "does not run as administrator" },
        if s.viewer_admin { "is an administrator" } else { "is a standard user (changes need an administrator)" }
    );
    let new = s.new_problems.iter().filter(|f| f.counts_as_problem() && f.check_id != "agent.update").count();
    if new > 0 {
        println!(
            "New:       {} from the last scan and the past hour",
            khandaq_core::count(new, "problem or change", "problems or changes")
        );
    }
    if let Some(l) = &s.licence {
        println!("Licence:   {}", licence_line(l));
    }
    println!("Monitors:  {}", if s.monitors.is_empty() { "none".into() } else { s.monitors.join(", ") });
    for r in &s.running_actions {
        println!("Running:   {} ({})", r.action_id, r.run_id);
    }
    if let Some(v) = s.db_schema {
        println!("Database:  schema {v}");
    }
}

fn print_json(value: &impl serde::Serialize) {
    println!("{}", serde_json::to_string_pretty(value).expect("agent data serializes"));
}

fn actions(command: ActionsCommand, json: bool) -> Result<ExitCode, String> {
    match command {
        ActionsCommand::List => {
            let list: Vec<ActionInfo> = agent_client::call(&Request::ListActions)?;
            if json {
                print_json(&list);
            } else if list.is_empty() {
                println!("The agent has no actions for this machine.");
            } else {
                for a in &list {
                    let admin = if a.requires_admin { " [admin]" } else { "" };
                    let undo = if a.reversible { "" } else { " [not reversible]" };
                    println!("{:<32} {:?}{admin}{undo}  {}", a.id, a.domain, a.title);
                    println!("{:<32} {}", "", a.description);
                    if let Some(args) = action_args(&a.id) {
                        println!("{:<32} args: {args}", "");
                    }
                }
            }
        }
        ActionsCommand::Plan { action_id, args } => {
            let args: BTreeMap<String, String> = args.into_iter().collect();
            let planned: PlannedAction = agent_client::call(&Request::PlanAction { action_id, args })?;
            if json {
                print_json(&planned);
                return Ok(ExitCode::SUCCESS);
            }
            let p = &planned.plan;
            println!("{}", p.summary);
            for item in &p.items {
                match (&item.from, &item.to) {
                    (Some(from), Some(to)) => println!("  - {}: {from} -> {to}", item.name),
                    (None, Some(to)) => println!("  - {} -> {to}", item.name),
                    _ => println!("  - {}", item.name),
                }
            }
            if p.reboot_may_be_required {
                println!("A restart may be needed afterwards.");
            }
            for w in &p.warnings {
                println!("Note: {w}");
            }
            if p.is_empty() {
                println!("Nothing to do.");
            } else {
                println!(
                    "
Plan {} is valid until {}.",
                    planned.plan_id,
                    planned.expires_at.strftime("%H:%M:%S UTC")
                );
                println!("To run it (administrator): khandaq actions apply {}", planned.plan_id);
            }
        }
        ActionsCommand::Apply { plan_id, no_wait } => {
            // Nobody approves someone else's plan unawares: the agent puts
            // who planned it first in the warnings it shows to anyone else.
            if let Ok(planned) = agent_client::call::<PlannedAction>(&Request::GetPlan { plan_id: plan_id.clone() })
                && let Some(note) = planned.plan.warnings.first().filter(|w| w.starts_with("Planned by "))
            {
                eprintln!("warning: {note}");
            }
            // The agent records the account it verified, not this name.
            let approved_by = std::env::var("USERNAME").or_else(|_| std::env::var("USER")).unwrap_or_default();
            let run: RunStatus = agent_client::call(&Request::ApplyAction { plan_id, approved_by })?;
            if no_wait {
                if json {
                    print_json(&run)
                } else {
                    println!("Started run {} ({})", run.run_id, run.action_id)
                }
                return Ok(ExitCode::SUCCESS);
            }
            if !json {
                println!("Started run {} ({})", run.run_id, run.action_id);
            }
            return wait_for(run, json);
        }
        ActionsCommand::Status { run_id, wait } => {
            let run: RunStatus = agent_client::call(&Request::ActionStatus { run_id })?;
            return if wait { wait_for(run, json) } else { Ok(print_run(&run, json)) };
        }
        ActionsCommand::Cancel { run_id } => {
            let run: RunStatus = agent_client::call(&Request::CancelAction { run_id })?;
            if json {
                print_json(&run);
            } else {
                println!("Cancel requested; the action stops after its current item.");
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Polls a run until it has finished, printing progress (text), then prints it.
fn wait_for(mut run: RunStatus, json: bool) -> Result<ExitCode, String> {
    let mut last_progress = None;
    while run.state != RunState::Finished {
        std::thread::sleep(Duration::from_millis(500));
        run = agent_client::call(&Request::ActionStatus { run_id: run.run_id.clone() })?;
        if !json && run.progress != last_progress {
            if let Some(p) = &run.progress {
                println!("  [{}/{}] {}", p.done + 1, p.total, p.current);
            }
            last_progress = run.progress.clone();
        }
    }
    Ok(print_run(&run, json))
}

fn feeds(command: FeedsCommand, json: bool) -> Result<ExitCode, String> {
    use khandaq_core::selfupdate::{ContentStatus, SelfUpdateStatus};
    let content: ContentStatus = match command {
        FeedsCommand::Status => agent_client::call::<SelfUpdateStatus>(&Request::SelfUpdateStatus)?.content,
        FeedsCommand::Import { bundle } => {
            // The agent (SYSTEM/root) reads the file: give it an absolute path.
            let path = std::fs::canonicalize(&bundle).map_err(|e| format!("cannot read {}: {e}", bundle.display()))?;
            let text = path.to_string_lossy();
            let path = text.strip_prefix(r"\\?\").unwrap_or(&text).to_string();
            let c: ContentStatus = agent_client::call(&Request::ImportContent { path })?;
            if !json {
                println!("Content bundle imported.");
            }
            c
        }
        FeedsCommand::Rollback => agent_client::call(&Request::RollbackContent)?,
    };
    if json {
        print_json(&content);
        return Ok(ExitCode::SUCCESS);
    }
    match &content.version {
        Some(v) => println!(
            "Content {v} (sequence {}), published {} ({} days ago), from {}; {} rules active",
            content.sequence.unwrap_or_default(),
            content.issued_at.map(|t| t.to_rfc3339()).unwrap_or_default(),
            content.age_days.unwrap_or_default(),
            content.origin.as_deref().unwrap_or("?"),
            content.rules
        ),
        None => println!("No content bundle installed (built-in rules and lists only)."),
    }
    for f in &content.files {
        println!("  {:<28} {:<12} {}", f.path, f.role.as_deref().unwrap_or(""), f.license.as_deref().unwrap_or(""));
    }
    if let Some(p) = &content.previous {
        println!("Previous bundle kept for rollback: {p}");
    }
    if let Some(h) = &content.hold {
        println!("Newer bundle held: {h}");
    }
    if let Some(e) = &content.last_error {
        println!("Last check: {e}");
    }
    Ok(ExitCode::SUCCESS)
}

fn self_update(command: SelfUpdateCommand, json: bool) -> Result<ExitCode, String> {
    use khandaq_core::selfupdate::{InstallWhen, SelfUpdateStatus};
    let status: SelfUpdateStatus = match command {
        SelfUpdateCommand::Status => agent_client::call(&Request::SelfUpdateStatus)?,
        SelfUpdateCommand::Check => {
            // Self-update off (no release key in this build, or turned off):
            // say so instead of promising a check that never runs.
            let status: SelfUpdateStatus = agent_client::call(&Request::SelfUpdateStatus)?;
            if let Some(why) = &status.disabled {
                if json {
                    print_json(&status);
                } else {
                    println!("Self-update is off: {why}. Nothing was checked.");
                }
                return Ok(ExitCode::FAILURE);
            }
            let _: serde_json::Value = agent_client::call(&Request::CheckForUpdates)?;
            println!("Checking; run `khandaq self-update` again in a minute.");
            return Ok(ExitCode::SUCCESS);
        }
        SelfUpdateCommand::Install { tonight } => {
            agent_client::call(&Request::InstallSelfUpdate { when: if tonight { InstallWhen::Tonight } else { InstallWhen::Now } })?
        }
        SelfUpdateCommand::Import { bundle, tonight } => {
            // The agent (SYSTEM/root) reads the file: give it an absolute path.
            let path = std::fs::canonicalize(&bundle).map_err(|e| format!("cannot read {}: {e}", bundle.display()))?;
            let text = path.to_string_lossy();
            let path = text.strip_prefix(r"\\?\").unwrap_or(&text).to_string();
            let status: SelfUpdateStatus = agent_client::call(&Request::ImportRelease { path, tonight })?;
            if !json {
                println!(
                    "Release bundle verified; {}.",
                    if tonight { "it installs tonight" } else { "installing now (the service restarts)" }
                );
            }
            status
        }
        SelfUpdateCommand::Cancel => {
            let v: serde_json::Value = agent_client::call(&Request::CancelSelfUpdate)?;
            println!("{}", if v["cancelled"].as_bool() == Some(true) { "Scheduled install cancelled." } else { "Nothing was scheduled." });
            return Ok(ExitCode::SUCCESS);
        }
    };
    if json {
        print_json(&status);
        return Ok(ExitCode::SUCCESS);
    }
    println!("Al-Khandaq {} ({} channel, mode {}): {:?}", status.running_version, status.channel, status.mode, status.phase);
    if let Some(d) = &status.disabled {
        println!("Self-update is off: {d}");
    }
    if let Some(a) = &status.available {
        println!(
            "Available: {} ({} KiB){}",
            a.version,
            a.size_bytes.div_ceil(1024),
            a.notes.as_deref().map(|n| format!(" - {n}")).unwrap_or_default()
        );
    }
    if let Some(h) = &status.hold {
        println!("Held: {h}");
    }
    if let Some(t) = status.scheduled_for {
        println!("Scheduled for {}", t.strftime_local("%Y-%m-%d %H:%M"));
    }
    if let Some(r) = &status.last_result {
        println!("Last upgrade {} -> {}: {}", r.from, r.to, r.detail);
    }
    if let Some(e) = &status.last_error {
        println!("Last error: {e}");
    }
    if let Some(t) = status.stale_since {
        println!(
            "Warning: no valid release information since {} although the update server answers (a mirror may be out of date).",
            t.strftime_local("%Y-%m-%d")
        );
    }
    Ok(ExitCode::SUCCESS)
}

/// Longest licence file read; real ones are well under 1 KB.
const MAX_LICENCE_FILE: u64 = 16 * 1024;

fn licence(command: LicenceCommand, json: bool) -> Result<ExitCode, String> {
    let status = match command {
        LicenceCommand::Status => {
            let status: StatusData = agent_client::call(&Request::Status)?;
            status.licence.ok_or("the agent is too old to report a licence; update khandaq-agent")?
        }
        LicenceCommand::Install { licence } => {
            let path = std::path::Path::new(&licence);
            let key = if path.is_file() {
                let size = std::fs::metadata(path).map_err(|e| format!("cannot read {licence}: {e}"))?.len();
                if size > MAX_LICENCE_FILE {
                    return Err(format!("{licence} is too large to be a licence file"));
                }
                std::fs::read_to_string(path).map_err(|e| format!("cannot read {licence}: {e}"))?
            } else {
                licence
            };
            let status: LicenceStatus = agent_client::call(&Request::InstallLicence { key })?;
            if !json {
                println!("Licence installed.");
            }
            status
        }
    };
    if json {
        print_json(&status);
    } else {
        print_licence(&status);
    }
    // No key is not a failure: the endpoint is free and open source. Only an installed key
    // that cannot be used (expired, damaged, wrong machine, clock) is.
    Ok(if matches!(status.state, LicenceState::Missing | LicenceState::Valid | LicenceState::Grace) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// One line for `khandaq status`.
fn licence_line(l: &LicenceStatus) -> String {
    match l.state {
        LicenceState::Missing => "free and open source (GPL-3.0-only; no organisation key)".to_owned(),
        _ if l.org_features.is_empty() => format!("free and open source (GPL-3.0-only); organisation key: {}", licence_state(l.state)),
        _ => format!("organisation key {} ({})", licence_state(l.state), l.org_features.join(", ")),
    }
}

fn licence_state(state: LicenceState) -> &'static str {
    match state {
        LicenceState::Valid => "valid",
        LicenceState::Grace => "expired, in the grace period",
        LicenceState::Expired => "expired",
        LicenceState::Missing => "none installed",
        LicenceState::Invalid => "not valid",
        LicenceState::OtherMachine => "for another machine",
        LicenceState::NotYetValid => "not valid yet",
        LicenceState::ClockBack => "waiting: the clock has been turned back",
    }
}

fn print_licence(s: &LicenceStatus) {
    println!("Personal use: free. Scans, fixes, profiles and undo need no key.");
    println!("Donate:       {}", khandaq_core::ipc::DONATE_URL);
    println!("Organisation key: {}{}", licence_state(s.state), if s.development_key { " (development key)" } else { "" });
    if s.state == LicenceState::Missing {
        println!("  Optional. It adds organisation features: fleet, signed compliance reports, central policy, offline mirror.");
        println!("  Install one with `khandaq licence install <file or key>` (as administrator).");
    } else {
        println!("Features:     {}", if s.org_features.is_empty() { "none usable now".to_owned() } else { s.org_features.join(", ") });
    }
    if let Some(l) = &s.licensee {
        println!("Licensed to:  {l}");
    }
    if let Some(a) = s.activated_at {
        println!("First install: {} (reinstalling does not restart the period)", a.strftime("%Y-%m-%d %H:%M UTC"));
    }
    if let Some(e) = s.expires {
        println!("Expires:      {}", e.strftime("%Y-%m-%d %H:%M UTC"));
    }
    if s.state == LicenceState::Grace
        && let Some(g) = s.grace_until
    {
        println!("Organisation features stop: {}", g.strftime("%Y-%m-%d %H:%M UTC"));
    }
    if let Some(id) = &s.licence_id {
        println!("Licence id:   {id}");
    }
    println!("Machine code: {}", if s.machine_code.is_empty() { "unknown" } else { &s.machine_code });
    if let Some(p) = &s.problem {
        println!("Note:         {p}");
    }
}

/// Prints a run; the exit code says whether it succeeded.
fn print_run(run: &RunStatus, json: bool) -> ExitCode {
    if json {
        print_json(run);
    }
    let Some(o) = &run.outcome else {
        if !json {
            let at = run.progress.as_ref().map(|p| format!(" ({}/{}: {})", p.done + 1, p.total, p.current)).unwrap_or_default();
            println!("Run {} is still running{at}", run.run_id);
        }
        return ExitCode::SUCCESS;
    };
    if !json {
        println!("Result: {:?}, approved by {}", o.status, o.approved_by);
        for item in &o.items {
            let mark = if item.succeeded { "ok  " } else { "FAIL" };
            println!("  [{mark}] {}{}", item.name, item.detail.as_deref().map(|d| format!(": {d}")).unwrap_or_default());
        }
        if o.reboot_required {
            println!("Restart the computer to finish.");
        }
    }
    match o.status {
        OutcomeStatus::Succeeded => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}

/// Bad arguments (EX_USAGE from sysexits.h), distinct from every verdict.
const USAGE_ERROR: u8 = 64;

/// `scan` exit status: 0 safe, 1 at risk, 2 critical, 3 incomplete.
fn exit_code(v: Verdict) -> u8 {
    match v {
        Verdict::Safe => 0,
        Verdict::AtRisk => 1,
        Verdict::Critical => 2,
        Verdict::Incomplete => 3,
    }
}

/// "○ Incomplete · 4 checks couldn't run · 2 accepted ◆": glyph, word and the
/// counts that qualify the verdict.
fn verdict_line(s: &khandaq_core::Score) -> String {
    let (glyph, word) = match s.verdict {
        Verdict::Safe => ("●", "Safe"),
        Verdict::Incomplete => ("○", "Incomplete"),
        Verdict::AtRisk => ("▲", "At risk"),
        Verdict::Critical => ("⬤", "Critical"),
    };
    let mut line = format!("{glyph} {word}");
    match s.unknown {
        0 => {}
        1 => line.push_str(" · 1 check couldn't run"),
        n => line.push_str(&format!(" · {n} checks couldn't run")),
    }
    if s.accepted > 0 {
        line.push_str(&format!(" · {} accepted ◆", s.accepted));
    }
    line
}

/// Checks listed by `scan --timings`.
const SLOWEST: usize = 10;

/// The `n` slowest checks with their time, then the scan's wall time and the
/// sum of all check times.
fn timings_table(report: &khandaq_core::Report, n: usize) -> String {
    let mut runs: Vec<_> = report.runs.iter().collect();
    runs.sort_by(|a, b| b.duration_ms.cmp(&a.duration_ms).then(a.check_id.cmp(&b.check_id)));
    let mut out = format!("\nSlowest {} of {} checks:\n", n.min(runs.len()), runs.len());
    for (i, r) in runs.iter().take(n).enumerate() {
        let timed_out = r.findings.iter().any(|f| f.evidence.get("reason").is_some_and(|v| v == "timeout"));
        let note = if timed_out { "  (timed out)" } else { "" };
        out.push_str(&format!("{:>3}. {:<36} {:>8} ms{note}\n", i + 1, r.check_id, r.duration_ms));
    }
    let total: u64 = report.runs.iter().map(|r| r.duration_ms).sum();
    out.push_str(&format!("Wall time {} ms; sum of check times {} ms\n", report.duration_ms, total));
    out
}

/// The agent timeline as text, newest first, then the next steps.
fn agent_timeline(agent: &serde_json::Value) -> String {
    let entries = agent["timeline"].as_array().map(Vec::as_slice).unwrap_or_default();
    if entries.is_empty() {
        return "Nothing this week points at an AI agent: no detections under an agent, no decoy file reads and no AI setting changes.\n"
            .into();
    }
    let s = |v: &serde_json::Value| v.as_str().unwrap_or("").to_string();
    let mut out = String::new();
    for e in entries {
        let what = match (&e["file"], &e["event"]) {
            (f, _) if f.is_object() && f["kind"] == "transcripts" => format!(
                "{} transcripts ({}): {} files changed {} .. {} in {}",
                s(&f["tool"]),
                s(&f["user"]),
                f["files"],
                s(&f["first"]),
                s(&f["last"]),
                s(&f["path"])
            ),
            (f, _) if f.is_object() => format!("{} ({}) changed", s(&f["path"]), s(&f["user"])),
            (_, ev) => {
                let by = e["agent"].as_str().map(|a| format!(" [by {a}]")).unwrap_or_default();
                let fix = ev["fix"]["action_id"].as_str().map(|a| format!(" (fix: {a})")).unwrap_or_default();
                format!("{}{by}{fix}", s(&ev["summary"]))
            }
        };
        out.push_str(&format!("{}  {:<12} {what}\n", s(&e["at"]), s(&e["kind"])));
    }
    out.push_str("\nNext: stop the agent's task in the agent itself; contain a program it started with av.behaviour.contain; \
                  fix risky AI settings with sw.ai.fix (khandaq findings); rotate keys in any credential file listed, on the provider's site.\n");
    out
}

/// The arguments `khandaq actions plan` takes for `action_id`, as `key=value`.
/// The agent's action list has no field for them.
fn action_args(action_id: &str) -> Option<&'static str> {
    Some(match action_id {
        "fix.setting" => "setting=<catalogue id> (required); item=<name> for a per-item setting",
        "fix.batch" => "checks=<id,id,...> to limit it to those checks (optional)",
        "sw.driver.remove_package" => "inf=<oemNN.inf> (required)",
        "sw.remote.disable" | "sw.remote.enable" | "sw.remote.uninstall" => "app=<catalogue name> (required)",
        "sw.package.upgrade" => "package=<id,id,...>, only=<id,id,...>, version=<one package only>, allow_major=true (all optional)",
        "os.update.install" => "only=<id,id,...>, security_only=true (optional)",
        "av.settings.set" => "settings=<JSON> (required)",
        "av.scan.path" | "av.defender.scan.path" => "path=<absolute file or folder> (required)",
        "av.quarantine" => "path=<absolute file> (required); sha256=<hash> to refuse a changed file (optional)",
        "av.restore" | "av.delete" => "id=<quarantine item id> (required)",
        "av.behaviour.contain" => "id=<detection id> (required)",
        "av.behaviour.release" => "id=<detection id> (required); allow=true also allows the program (optional)",
        "av.net.block" | "av.net.block.undo" => "ip=<address> (required)",
        "hw.privacy.block_app" | "hw.privacy.allow_app" => "capability=<name> app=<name> (required); user_sid=<SID> (optional)",
        "hw.bluetooth.remove_device" => "address=<Bluetooth address> (required)",
        "os.persistence.disable" | "os.persistence.enable" => "kind=<item kind> id=<item id> (required)",
        "expert.profile.apply" => "profile=basic|recommended|strict (required)",
        "expert.profile.rollback" => "run=<run id> (required)",
        "sw.ai.fix" => {
            "file=<settings file> (required), and one of setting=<catalogue key>, server=<MCP server> [scope=<project>], bind=<gateway key>"
        }
        "sw.ai.fix.undo" => "run=<run id of the fix> (required), force=true (put it back even though the file no longer parses)",
        _ => return None,
    })
}

/// English strings for the remediation sentences the agent and the app share.
fn english(key: &str) -> Option<&'static str> {
    static TABLE: std::sync::OnceLock<std::collections::HashMap<String, String>> = std::sync::OnceLock::new();
    TABLE
        .get_or_init(|| serde_json::from_str(include_str!("../../khandaq-app/ui/i18n/en.json")).unwrap_or_default())
        .get(key)
        .map(String::as_str)
}

fn render_text(key: &str, args: &BTreeMap<String, String>) -> Option<String> {
    let mut text = english(key)?.to_owned();
    for (k, v) in args {
        text = text.replace(&format!("{{{k}}}"), v);
    }
    Some(text)
}

/// `key=value`, quoted when the value has spaces.
fn shell_arg(key: &str, value: &str) -> String {
    if value.chars().any(char::is_whitespace) { format!("{key}=\"{value}\"") } else { format!("{key}={value}") }
}

fn plan_command(fix: &khandaq_core::action::FixRef) -> String {
    // `batch` only marks the fix for the app's "Fix all safe" count.
    let args: String = fix.args.iter().filter(|(k, _)| k.as_str() != "batch").map(|(k, v)| format!(" {}", shell_arg(k, v))).collect();
    format!("khandaq actions plan {}{args}", fix.action_id)
}

/// What to show under a finding: how to fix it, then the action or command
/// that does. `khandaq scan` has no agent to attach the structured remedies,
/// so they are looked up here.
fn fix_lines(f: &Finding) -> Vec<String> {
    use khandaq_core::Step;
    let looked_up = if f.remedy.is_none() && f.is_problem() { khandaq_core::remedies::for_finding(f) } else { None };
    let steps = f.remedy.as_ref().or(looked_up.as_ref()).map_or(&[][..], |r| r.steps.as_slice());
    let mut out = Vec::new();
    match &f.remediation {
        Some(fix) => out.push(format!("fix: {fix}")),
        None => {
            let sentences: Vec<String> =
                steps.iter().filter_map(|s| if let Step::Text { key, args } = s { render_text(key, args) } else { None }).collect();
            if !sentences.is_empty() {
                out.push(format!("fix: {}", sentences.join(" ")));
            }
        }
    }
    let mut planned = false;
    for step in steps {
        match step {
            Step::Fix(fix) => {
                planned = true;
                out.push(format!("action: {}", plan_command(fix)));
            }
            Step::Command { shell, text, needs_admin } => {
                let admin = if *needs_admin { ", administrator" } else { "" };
                out.push(format!("command ({shell}{admin}): {text}"));
            }
            Step::Text { .. } | Step::Open { .. } => {}
        }
    }
    if let (false, Some(fix)) = (planned, &f.fix) {
        out.push(format!("action: {}", plan_command(fix)));
    }
    out
}

/// The evidence a person reads, without the bookkeeping exports rely on.
fn shown_evidence(f: &khandaq_core::Finding) -> impl Iterator<Item = (&String, &String)> {
    use khandaq_core::privacy::{PRIVATE_KEYS, PUBLIC_SUMMARY};
    f.evidence.iter().filter(|(k, _)| k.as_str() != PUBLIC_SUMMARY && k.as_str() != PRIVATE_KEYS)
}

fn print_report(report: &khandaq_core::Report, verbose: bool) {
    println!(
        "{} ({:?}{})
",
        report.platform.name,
        report.platform.edition,
        if report.platform.wsl { ", WSL" } else { "" }
    );
    if !report.elevated {
        eprintln!("note: not running as administrator; some checks are skipped\n");
    }
    let mut findings: Vec<_> = report.findings().filter(|f| verbose || !matches!(f.status, Status::Pass | Status::NotApplicable)).collect();
    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.check_id.cmp(&b.check_id)));

    for f in findings {
        let tag = match f.status {
            Status::Pass => "PASS",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
            Status::Error => "????",
            Status::NotApplicable => "n/a ",
        };
        println!("[{tag}] {:<8} {:<36} {}", format!("{:?}", f.severity), f.check_id, f.summary);
        for (k, v) in shown_evidence(f) {
            println!("         {k}: {v}");
        }
        for line in fix_lines(f) {
            println!("         {line}");
        }
    }

    let s = &report.score;
    println!(
        "\nScore {}/100  {}  ({} problems: {} failed, {} warnings; {} passed)  in {} ms",
        s.value,
        verdict_line(s),
        s.problems,
        s.failed,
        s.warnings,
        s.passed,
        report.duration_ms
    );
    // Why the score is what it is: the checks the points went to.
    let why = khandaq_core::score::explain(s);
    if !why.is_empty() {
        println!("Why: {why}");
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn agent_timeline_lists_events_and_files_by_name_only() {
        let v = serde_json::json!({"timeline": [
            {"at": "2026-12-15T10:00:00Z", "kind": "behaviour", "agent": "Claude Code",
             "event": {"summary": "bash.exe (process 7) ran a downloaded script", "fix": {"action_id": "av.behaviour.contain"}}},
            {"at": "2026-12-15T09:00:00Z", "kind": "credentials", "file": {"kind": "credentials", "user": "alex", "path": "/home/alex/.aws/credentials"}}
        ]});
        let out = agent_timeline(&v);
        assert!(out.contains("[by Claude Code] (fix: av.behaviour.contain)"), "{out}");
        assert!(out.contains("/home/alex/.aws/credentials (alex) changed"), "{out}");
        assert!(agent_timeline(&serde_json::json!({})).starts_with("Nothing this week"));
    }

    use super::*;
    use khandaq_core::{CheckRun, Finding, Report, Score, Severity, score};

    /// Launch audit S10: "scan 09:48" next to "Last scan: ... (09:12)".
    #[test]
    fn the_full_scan_line_says_it_is_the_full_scan() {
        let at = khandaq_time::UtcTimestamp::now();
        let mut scan = khandaq_core::ipc::ScanSummary {
            last_started_at: at,
            last_duration_ms: 1200,
            last_checks_run: 4,
            checks_total: 120,
            last_full_at: None,
            last_full_duration_ms: None,
        };
        assert_eq!(scan_line(&scan), "Last scan: 4 of 120 checks took 1.2 s");
        (scan.last_full_at, scan.last_full_duration_ms) = (Some(at), Some(56_000));
        assert!(scan_line(&scan).starts_with("Full scan: all 120 checks took 56.0 s ("), "{}", scan_line(&scan));
    }

    fn score_of(findings: &[Finding]) -> Score {
        score::compute(findings)
    }

    /// Full scan of 2026-11-09: the text output listed internal fields.
    #[test]
    fn text_output_hides_internal_evidence_only() {
        let f = khandaq_core::privacy::mark(
            Finding::new("a", Domain::Os, Severity::High, Status::Fail, "from Ahmad")
                .evidence("remote_party", "Ahmad")
                .evidence("sessions", "2"),
            "from someone",
            &["remote_party"],
        );
        let keys: Vec<&str> = shown_evidence(&f).map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["remote_party", "sessions"], "the person at this computer still sees the details");
        assert!(f.evidence.contains_key(khandaq_core::privacy::PRIVATE_KEYS), "the finding itself is untouched");
    }

    #[test]
    fn incomplete_exits_3_and_every_verdict_has_its_own_code() {
        let codes = [Verdict::Safe, Verdict::AtRisk, Verdict::Critical, Verdict::Incomplete].map(exit_code);
        assert_eq!(codes, [0, 1, 2, 3]);
    }

    #[test]
    fn verdict_line_says_what_could_not_run_and_what_was_accepted() {
        let errored = Finding::new("a", Domain::Os, Severity::High, Status::Error, "");
        let mut s = score_of(&[errored]);
        assert_eq!(verdict_line(&s), "○ Incomplete · 1 check couldn't run");
        s.accepted = 2;
        s.unknown = 4;
        assert_eq!(verdict_line(&s), "○ Incomplete · 4 checks couldn't run · 2 accepted ◆");
        assert_eq!(verdict_line(&score_of(&[])), "● Safe");
    }

    /// QA: `khandaq report --format html` as a standard user said "Approving
    /// changes needs an administrator", which is wrong for a report.
    #[test]
    fn refusals_say_what_is_needed_and_how() {
        let admin = khandaq_core::ipc::NEEDS_ADMIN;
        let diag = explain_agent_error("diag", admin);
        assert!(diag.contains("diagnostics bundle") && diag.contains("khandaq diag") && !diag.contains("Approving"), "{diag}");
        let sign = explain_agent_error("report --sign", admin);
        assert!(sign.contains("evidence key") && sign.contains("Without --sign"), "{sign}");
        assert!(explain_agent_error("accept", admin).contains("score"));
        assert!(explain_agent_error("licence", admin).contains("licence"));
        let down = explain_agent_error("status", "cannot reach the agent on x: refused");
        assert!(down.contains("`khandaq scan` runs the checks by itself"), "{down}");
        assert_eq!(explain_agent_error("status", "something else"), "something else");
        if cfg!(windows) {
            assert!(diag.contains("Run as administrator"));
        } else {
            assert!(diag.contains("sudo khandaq diag") && diag.contains("khandaq-admin"));
        }
    }

    #[test]
    fn every_failing_finding_with_a_remedy_shows_it_and_its_action() {
        use khandaq_core::action::FixRef;
        use khandaq_core::{Remediation, Step, Tier};
        let mut r = Remediation::new(Tier::Auto);
        r.steps = vec![
            Step::Text { key: "rem.none.such".into(), args: Default::default() },
            Step::Fix(FixRef::new("fix.setting").arg("setting", "win.x").arg("item", "My Wi-Fi").arg("batch", "1")),
            Step::Command { shell: "powershell".into(), text: "Get-Thing".into(), needs_admin: true },
        ];
        let f = Finding::new("a", Domain::Os, Severity::High, Status::Fail, "s").remediation("Turn it on.").remedy(r);
        assert_eq!(
            fix_lines(&f),
            [
                "fix: Turn it on.",
                "action: khandaq actions plan fix.setting item=\"My Wi-Fi\" setting=win.x",
                "command (powershell, administrator): Get-Thing"
            ]
        );
    }

    #[test]
    fn a_remedy_without_english_text_uses_the_string_table() {
        use khandaq_core::{Remediation, Step, Tier};
        let key = serde_json::from_str::<BTreeMap<String, String>>(include_str!("../../khandaq-app/ui/i18n/en.json"))
            .unwrap()
            .into_iter()
            .find(|(k, v)| k.starts_with("rem.") && !v.contains('{'))
            .unwrap();
        let mut r = Remediation::new(Tier::Manual);
        r.steps = vec![Step::Text { key: key.0, args: Default::default() }];
        let f = Finding::new("a", Domain::Os, Severity::High, Status::Warn, "s").remedy(r);
        assert_eq!(fix_lines(&f), [format!("fix: {}", key.1)]);
    }

    #[test]
    fn a_finding_from_the_table_gets_its_fix_without_the_agent() {
        // `khandaq scan` runs the checks itself: nothing attached a remedy.
        // Each platform has a table of its own; only the Windows one has LLMNR.
        let id = if cfg!(windows) { "os.hardening.llmnr" } else { "os.update.auto_updates" };
        let f = Finding::new(id, Domain::Os, Severity::Medium, Status::Warn, "LLMNR is enabled");
        assert!(khandaq_core::remedies::for_finding(&f).is_some(), "the table covers this check");
        assert!(fix_lines(&f).iter().any(|l| l.starts_with("fix: ") || l.starts_with("action: ")), "{:?}", fix_lines(&f));
    }

    #[test]
    fn passing_findings_get_no_table_fix() {
        let f = Finding::new("os.hardening.llmnr", Domain::Os, Severity::Medium, Status::Pass, "off");
        assert!(fix_lines(&f).is_empty());
    }

    #[test]
    fn actions_list_documents_required_arguments() {
        for (id, needs) in [
            ("fix.setting", "setting="),
            ("fix.setting", "item="),
            ("sw.remote.uninstall", "app="),
            ("sw.driver.remove_package", "inf="),
            ("av.settings.set", "settings="),
        ] {
            assert!(action_args(id).is_some_and(|a| a.contains(needs)), "{id}");
        }
        assert_eq!(action_args("av.scan.quick"), None);
    }

    #[test]
    fn timings_list_the_slowest_first() {
        let run = |id: &str, ms| CheckRun { check_id: id.into(), title: id.into(), duration_ms: ms, findings: vec![] };
        let report = Report {
            started_at: Default::default(),
            duration_ms: 900,
            elevated: true,
            platform: khandaq_core::PlatformInfo::detect(),
            runs: vec![run("fast", 5), run("slow", 800), run("mid", 90)],
            score: score_of(&[]),
        };
        let table = timings_table(&report, 2);
        let lines: Vec<&str> = table.lines().filter(|l| !l.is_empty()).collect();
        assert_eq!(lines[0], "Slowest 2 of 3 checks:");
        assert!(lines[1].contains("slow") && lines[1].ends_with("800 ms"), "{table}");
        assert!(lines[2].contains("mid"), "{table}");
        assert_eq!(lines[3], "Wall time 900 ms; sum of check times 895 ms");
    }
}
