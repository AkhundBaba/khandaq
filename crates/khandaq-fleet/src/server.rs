//! Router, security headers, TLS listener and the background staleness task.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderValue, header};
use axum::response::Response;
use axum::routing::{get, post};
use khandaq_fleet_proto::{limits, paths};
use khandaq_time::{Duration, UtcTimestamp};

use crate::auth::LoginLimiter;
use crate::db::{self, Db};
use crate::notify::{self, Notifier};
use crate::tls::TlsMaterial;
use crate::{api, assets, model, web};

/// Admin forms are tiny; anything bigger is refused before parsing.
const FORM_LIMIT: usize = 16 * 1024;

pub const CSP: &str = "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; \
                       frame-ancestors 'none'; base-uri 'none'";

#[derive(Debug, Clone)]
pub struct Settings {
    /// How often agents should report; also drives the "late" marker.
    pub report_interval: Duration,
    /// External base URL, for links in webhook messages.
    pub public_url: Option<String>,
    /// SHA-256 of the server certificate, shown to admins for agent pinning.
    pub cert_fingerprint: String,
}

impl Settings {
    pub fn machine_link(&self, id: &str) -> Option<String> {
        self.public_url.as_ref().map(|u| format!("{}/machines/{id}", u.trim_end_matches('/')))
    }
}

#[derive(Clone)]
pub struct AppState {
    pub db: Db,
    pub limiter: Arc<LoginLimiter>,
    pub notifier: Notifier,
    pub settings: Arc<Settings>,
}

pub fn router(state: AppState) -> Router {
    let api = Router::new()
        .route(paths::ENROLL, post(api::enroll))
        .route(paths::REPORT, post(api::report).layer(DefaultBodyLimit::max(limits::MAX_UPLOAD_BYTES)))
        .route(paths::COMMANDS, get(api::commands))
        .route("/api/v1/commands/{id}/ack", post(api::ack));
    let ui = Router::new()
        .route("/", get(web::overview))
        .route("/login", get(web::login_form).post(web::login))
        .route("/logout", post(web::logout))
        .route("/account", get(web::account))
        .route("/account/language", post(web::set_language))
        .route("/machines", get(web::machines))
        .route("/machines/{id}", get(web::machine))
        .route("/machines/{id}/scan", post(web::scan_now))
        .route("/machines/{id}/owner", post(web::set_owner))
        .route("/machines/{id}/revoke", post(web::revoke_machine))
        .route("/problems", get(web::problems))
        .route("/ai", get(web::ai))
        .route("/tokens", get(web::tokens).post(web::create_token))
        .route("/tokens/{id}/revoke", post(web::revoke_token))
        .route("/static/{*file}", get(assets::serve))
        .route("/favicon.ico", get(assets::favicon))
        .route("/healthz", get(|| async { "ok" }));
    Router::new()
        .merge(api)
        .merge(ui)
        .fallback(web::not_found)
        .layer(DefaultBodyLimit::max(FORM_LIMIT))
        .layer(axum::middleware::map_response(security_headers))
        .with_state(state)
}

async fn security_headers(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    let set = |h: &mut axum::http::HeaderMap, k: &'static str, v: &'static str| {
        h.insert(k, HeaderValue::from_static(v));
    };
    set(h, "content-security-policy", CSP);
    set(h, "x-content-type-options", "nosniff");
    set(h, "x-frame-options", "DENY");
    set(h, "referrer-policy", "no-referrer");
    set(h, "cross-origin-opener-policy", "same-origin");
    set(h, "cross-origin-resource-policy", "same-origin");
    set(h, "permissions-policy", "camera=(), microphone=(), geolocation=()");
    set(h, "strict-transport-security", "max-age=31536000");
    if !h.contains_key(header::CACHE_CONTROL) {
        set(h, "cache-control", "no-store");
    }
    resp
}

pub enum TlsSource {
    /// Self-signed certificate kept in the data folder.
    Dev,
    Files {
        cert: PathBuf,
        key: PathBuf,
    },
}

pub struct ServerOptions {
    pub listen: SocketAddr,
    pub data_dir: PathBuf,
    pub tls: TlsSource,
    pub webhook_url: Option<String>,
    pub public_url: Option<String>,
    pub report_interval_secs: u64,
}

pub struct Running {
    pub addr: SocketAddr,
    /// SHA-256 of the server certificate, for agents that pin it.
    pub fingerprint: String,
    pub handle: axum_server::Handle<SocketAddr>,
    pub state: AppState,
    pub task: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl Running {
    pub fn shutdown(&self) {
        self.handle.graceful_shutdown(Some(StdDuration::from_secs(10)));
    }
}

pub fn open_db(data_dir: &std::path::Path) -> Result<Db, String> {
    std::fs::create_dir_all(data_dir).map_err(|e| format!("creating {}: {e}", data_dir.display()))?;
    let path = data_dir.join("fleet.sqlite3");
    Db::open(&path).map_err(|e| format!("opening {}: {e}", path.display()))
}

/// Binds the listener and starts serving in the background.
pub async fn start(opts: ServerOptions) -> Result<Running, String> {
    let db = open_db(&opts.data_dir)?;
    let material = match &opts.tls {
        TlsSource::Dev => TlsMaterial::dev(&opts.data_dir)?,
        TlsSource::Files { cert, key } => TlsMaterial::from_files(cert, key)?,
    };
    let fingerprint = material.fingerprint()?;
    let tls = axum_server::tls_rustls::RustlsConfig::from_config(material.server_config()?);
    let state = AppState {
        db,
        limiter: Arc::new(LoginLimiter::default()),
        notifier: Notifier::new(opts.webhook_url.clone())?,
        settings: Arc::new(Settings {
            report_interval: Duration::seconds(opts.report_interval_secs.clamp(60, 86_400) as i64),
            public_url: opts.public_url.clone(),
            cert_fingerprint: fingerprint.clone(),
        }),
    };
    let app = router(state.clone());
    let handle = axum_server::Handle::new();
    let server =
        axum_server::bind_rustls(opts.listen, tls).handle(handle.clone()).serve(app.into_make_service_with_connect_info::<SocketAddr>());
    let task = tokio::spawn(server);
    let addr = handle.listening().await.ok_or_else(|| format!("could not listen on {}", opts.listen))?;
    tokio::spawn(stale_watch(state.clone()));
    Ok(Running { addr, fingerprint, handle, state, task })
}

/// Once a minute: announce machines that stopped reporting.
async fn stale_watch(st: AppState) {
    let mut tick = tokio::time::interval(StdDuration::from_secs(60));
    loop {
        tick.tick().await;
        if !st.notifier.enabled() {
            continue;
        }
        let now = UtcTimestamp::now();
        let stale = match st.db.call(move |c| db::newly_stale(c, now, model::STALE_AFTER.num_seconds())).await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "staleness query failed");
                continue;
            }
        };
        for (id, host, last) in stale {
            let text = notify::stale_text(&host, &model::fmt_datetime(last), st.settings.machine_link(&id).as_deref());
            if st.notifier.send(text.clone()).await {
                let _ = st.db.call(move |c| db::set_notice(c, &id, &text, UtcTimestamp::now(), Some(true))).await;
            }
        }
    }
}
