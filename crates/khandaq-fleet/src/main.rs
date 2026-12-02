use std::io::{BufRead, IsTerminal};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use khandaq_fleet::{auth, db, server, util};
use khandaq_time::{Duration, UtcTimestamp};

#[cfg(windows)]
mod service;

#[derive(Parser)]
#[command(name = "khandaq-fleet", version, about = "Al-Khandaq fleet console: the server agents report to, and its web UI")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the server.
    Serve(ServeArgs),
    /// Manage administrator accounts.
    Admin {
        #[command(subcommand)]
        command: AdminCmd,
    },
    /// Manage enrollment tokens from the command line.
    Token {
        #[command(subcommand)]
        command: TokenCmd,
    },
}

#[derive(Args, Clone)]
pub struct ServeArgs {
    /// Address and port to listen on.
    #[arg(long, env = "KHANDAQ_FLEET_LISTEN", default_value = "0.0.0.0:8443")]
    listen: SocketAddr,
    #[command(flatten)]
    data: DataDir,
    /// Use a self-signed certificate for localhost, created in the data folder.
    #[arg(long, conflicts_with_all = ["cert", "key"])]
    dev: bool,
    /// PEM certificate chain.
    #[arg(long, env = "KHANDAQ_FLEET_CERT", requires = "key")]
    cert: Option<PathBuf>,
    /// PEM private key.
    #[arg(long, env = "KHANDAQ_FLEET_KEY", requires = "cert")]
    key: Option<PathBuf>,
    /// Slack- or Teams-compatible webhook for Critical and not-reporting alerts.
    #[arg(long, env = "KHANDAQ_FLEET_WEBHOOK_URL")]
    webhook_url: Option<String>,
    /// External URL of this console, used for links in alerts.
    #[arg(long, env = "KHANDAQ_FLEET_PUBLIC_URL")]
    public_url: Option<String>,
    /// How often agents should report when nothing changes, in seconds.
    #[arg(long, env = "KHANDAQ_FLEET_REPORT_INTERVAL", default_value_t = 900)]
    report_interval_secs: u64,
    /// Run under the Windows service control manager.
    #[arg(long, hide = true)]
    service: bool,
}

#[derive(Args, Clone)]
struct DataDir {
    /// Folder for the database (and the --dev certificate).
    #[arg(long, env = "KHANDAQ_FLEET_DATA", default_value_os_t = default_data_dir())]
    data_dir: PathBuf,
}

#[derive(Subcommand)]
enum AdminCmd {
    /// Create an administrator. The password is read from the terminal (or stdin with --password-stdin).
    Create {
        #[arg(long)]
        username: String,
        #[arg(long)]
        password_stdin: bool,
        #[command(flatten)]
        data: DataDir,
    },
    /// Set a new password; ends that administrator's sessions.
    SetPassword {
        #[arg(long)]
        username: String,
        #[arg(long)]
        password_stdin: bool,
        #[command(flatten)]
        data: DataDir,
    },
}

#[derive(Subcommand)]
enum TokenCmd {
    /// Create an enrollment token and print it once.
    Create {
        #[arg(long)]
        label: String,
        /// How many machines it may enroll.
        #[arg(long, default_value_t = 1)]
        uses: i64,
        /// Hours until it expires.
        #[arg(long, default_value_t = 24)]
        hours: i64,
        #[command(flatten)]
        data: DataDir,
    },
}

fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        let base = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        base.join("Al-Khandaq").join("fleet")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/var/lib/khandaq-fleet")
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Cmd::Serve(args) if args.service => run_service(args),
        Cmd::Serve(args) => {
            init_logging(None);
            serve_foreground(args)
        }
        Cmd::Admin { command } => admin(command),
        Cmd::Token { command } => token(command),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("khandaq-fleet: {e}");
            ExitCode::FAILURE
        }
    }
}

pub fn init_logging(file: Option<PathBuf>) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    match file.and_then(|p| std::fs::OpenOptions::new().create(true).append(true).open(p).ok()) {
        Some(f) => builder.with_ansi(false).with_writer(std::sync::Mutex::new(f)).init(),
        None => builder.with_writer(std::io::stderr).init(),
    }
}

pub fn options(args: &ServeArgs) -> server::ServerOptions {
    server::ServerOptions {
        listen: args.listen,
        data_dir: args.data.data_dir.clone(),
        tls: match (&args.cert, &args.key, args.dev) {
            (Some(cert), Some(key), _) => server::TlsSource::Files { cert: cert.clone(), key: key.clone() },
            _ => server::TlsSource::Dev,
        },
        webhook_url: args.webhook_url.clone(),
        public_url: args.public_url.clone(),
        report_interval_secs: args.report_interval_secs,
    }
}

fn check_tls_args(args: &ServeArgs) -> Result<(), String> {
    if !args.dev && args.cert.is_none() {
        return Err("give --cert and --key, or --dev for a self-signed localhost certificate".into());
    }
    Ok(())
}

fn serve_foreground(args: ServeArgs) -> Result<(), String> {
    check_tls_args(&args)?;
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    rt.block_on(async {
        let running = server::start(options(&args)).await?;
        announce(&running, &args);
        tokio::select! {
            r = tokio::signal::ctrl_c() => { r.map_err(|e| e.to_string())?; }
            r = shutdown_signal() => r,
        }
        tracing::info!("shutting down");
        running.shutdown();
        let _ = running.task.await;
        Ok(())
    })
}

#[cfg(unix)]
async fn shutdown_signal() {
    if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        s.recv().await;
    } else {
        std::future::pending::<()>().await;
    }
}

#[cfg(not(unix))]
async fn shutdown_signal() {
    std::future::pending::<()>().await;
}

pub fn announce(running: &khandaq_fleet::Running, args: &ServeArgs) {
    tracing::info!(addr = %running.addr, data = %args.data.data_dir.display(), "khandaq-fleet listening (https)");
    tracing::info!(sha256 = %running.fingerprint, "server certificate fingerprint (agents can pin it)");
    if let Ok(0) = running.state.db.with(|c| db::admin_count(c)) {
        tracing::warn!("no administrator yet: run `khandaq-fleet admin create --username <name>`");
    }
}

#[cfg(windows)]
fn run_service(args: ServeArgs) -> Result<(), String> {
    check_tls_args(&args)?;
    init_logging(Some(args.data.data_dir.join("khandaq-fleet.log")));
    service::run(args)
}

#[cfg(not(windows))]
fn run_service(_: ServeArgs) -> Result<(), String> {
    Err("--service is for Windows; use the systemd unit on Linux".into())
}

fn read_password(from_stdin: bool) -> Result<String, String> {
    let password = if from_stdin || !std::io::stdin().is_terminal() {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line).map_err(|e| e.to_string())?;
        line.trim_end_matches(['\r', '\n']).to_owned()
    } else {
        let a = rpassword::prompt_password("Password: ").map_err(|e| e.to_string())?;
        let b = rpassword::prompt_password("Again: ").map_err(|e| e.to_string())?;
        if a != b {
            return Err("the passwords differ".into());
        }
        a
    };
    if let Some(problem) = auth::password_problem(&password) {
        return Err(problem.into());
    }
    Ok(password)
}

fn admin(cmd: AdminCmd) -> Result<(), String> {
    match cmd {
        AdminCmd::Create { username, password_stdin, data } => {
            if !auth::valid_username(&username) {
                return Err("user names are 1-64 letters, digits, . _ - @".into());
            }
            let db = server::open_db(&data.data_dir)?;
            if db.with(|c| db::admin_by_name(c, &username)).map_err(|e| e.to_string())?.is_some() {
                return Err(format!("{username} already exists; use `admin set-password`"));
            }
            let hash = auth::hash_password(&read_password(password_stdin)?)?;
            db.with(|c| {
                let now = UtcTimestamp::now();
                db::create_admin(c, &username, &hash, now)?;
                db::log_admin(c, "cli", "create-admin", &username, now)
            })
            .map_err(|e| e.to_string())?;
            println!("Created administrator {username}.");
            Ok(())
        }
        AdminCmd::SetPassword { username, password_stdin, data } => {
            let db = server::open_db(&data.data_dir)?;
            let hash = auth::hash_password(&read_password(password_stdin)?)?;
            let changed = db
                .with(|c| {
                    let ok = db::set_admin_password(c, &username, &hash)?;
                    db::log_admin(c, "cli", "set-password", &username, UtcTimestamp::now())?;
                    Ok(ok)
                })
                .map_err(|e| e.to_string())?;
            if !changed {
                return Err(format!("no administrator named {username}"));
            }
            println!("Password changed; {username}'s sessions were ended.");
            Ok(())
        }
    }
}

fn token(cmd: TokenCmd) -> Result<(), String> {
    let TokenCmd::Create { label, uses, hours, data } = cmd;
    if !(1..=1000).contains(&uses) || !(1..=720).contains(&hours) || label.trim().is_empty() || label.len() > 80 {
        return Err("--uses 1..1000, --hours 1..720, --label up to 80 characters".into());
    }
    let db = server::open_db(&data.data_dir)?;
    let token = util::random_token(auth::ENROLL_TOKEN_PREFIX, 32);
    let hash = util::sha256_hex(&token);
    db.with(|c| {
        let now = UtcTimestamp::now();
        db::create_token(c, &hash, label.trim(), uses, now + Duration::hours(hours), "cli", now)?;
        db::log_admin(c, "cli", "create-token", label.trim(), now)
    })
    .map_err(|e| e.to_string())?;
    println!("{token}");
    Ok(())
}
