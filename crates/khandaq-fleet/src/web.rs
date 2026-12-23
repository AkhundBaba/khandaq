//! Admin UI handlers. Every page needs a session; every POST checks the
//! session's CSRF token and refuses requests the browser marks cross-site.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Instant;

use axum::Form;
use axum::extract::{ConnectInfo, FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use khandaq_fleet_proto::Command;
use khandaq_time::{Duration, UtcTimestamp};
use maud::Html as Markup;
use serde::Deserialize;

use crate::auth::{self, LOGIN_COOKIE, SESSION_COOKIE, SESSION_HOURS};
use crate::db::{self, MachineRow};
use crate::i18n::Lang;
use crate::model::{self, FleetVerdict};
use crate::server::AppState;
use crate::ui::{self, Chrome, Nav};
use crate::util;

const SESSION_PREFIX: &str = "kqs_";
const LOGIN_PREFIX: &str = "kql_";

/// A signed-in administrator.
pub struct Admin {
    pub id: i64,
    pub username: String,
    pub csrf: String,
    /// The language they chose, if any.
    pub chosen: Option<Lang>,
    /// The language pages are shown in: their choice, else the browser's.
    pub lang: Lang,
    token_hash: String,
}

/// The browser's preferred console language, from `Accept-Language`.
pub fn browser_lang(headers: &HeaderMap) -> Lang {
    Lang::negotiate(headers.get(header::ACCEPT_LANGUAGE).and_then(|v| v.to_str().ok()))
}

impl FromRequestParts<AppState> for Admin {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, Response> {
        let to_login = || Redirect::to("/login").into_response();
        let Some(token) = auth::cookie(&parts.headers, SESSION_COOKIE).filter(|t| util::is_token(t, SESSION_PREFIX, 64)) else {
            return Err(to_login());
        };
        let hash = util::sha256_hex(token);
        let lookup = hash.clone();
        match st.db.call(move |c| db::session(c, &lookup, UtcTimestamp::now())).await {
            Ok(Some(s)) => {
                let chosen = s.lang.as_deref().and_then(Lang::from_code);
                let lang = chosen.unwrap_or_else(|| browser_lang(&parts.headers));
                Ok(Admin { id: s.admin_id, username: s.username, csrf: s.csrf, chosen, lang, token_hash: hash })
            }
            Ok(None) => Err(to_login()),
            Err(e) => Err(server_error(e)),
        }
    }
}

fn page(m: Markup) -> Response {
    Html(m.into_string()).into_response()
}

fn server_error(e: rusqlite::Error) -> Response {
    tracing::error!(error = %e, "database error");
    (StatusCode::INTERNAL_SERVER_ERROR, "Internal error").into_response()
}

fn forbidden(lang: Lang) -> Response {
    (StatusCode::FORBIDDEN, lang.t("error.form_expired")).into_response()
}

/// CSRF and cross-site checks for every state-changing request.
fn guard(admin: &Admin, headers: &HeaderMap, csrf: &str) -> Result<(), Response> {
    if auth::cross_site(headers) || !auth::check_csrf(&admin.csrf, csrf) {
        return Err(forbidden(admin.lang));
    }
    Ok(())
}

fn chrome<'a>(admin: &'a Admin, nav: Nav, machines: &[MachineRow], st: &AppState, search: &'a str) -> Chrome<'a> {
    let now = UtcTimestamp::now();
    let stale = machines
        .iter()
        .filter(|m| FleetVerdict::of(m, now, st.settings.report_interval) == FleetVerdict::Unknown && m.last_seen.is_some())
        .count();
    Chrome { admin: &admin.username, csrf: &admin.csrf, nav, stale, search, lang: admin.lang }
}

async fn all_machines(st: &AppState) -> Result<Vec<MachineRow>, Response> {
    st.db.call(|c| db::list_machines(c)).await.map_err(server_error)
}

/// Plain text without control characters, trimmed, at most `max` characters.
fn clean_text(s: &str, max: usize) -> Option<String> {
    let t = s.trim();
    (t.chars().count() <= max && !t.chars().any(char::is_control)).then(|| t.to_owned())
}

// ---------- sign-in ----------

#[derive(Deserialize, Default)]
pub struct LangQuery {
    #[serde(default)]
    lang: String,
}

/// The sign-in page's language: an explicit `?lang=` pick, else the browser's.
fn login_lang(pick: &str, headers: &HeaderMap) -> Lang {
    Lang::from_code(pick).unwrap_or_else(|| browser_lang(headers))
}

pub async fn login_form(State(st): State<AppState>, headers: HeaderMap, Query(q): Query<LangQuery>) -> Response {
    if let Some(token) = auth::cookie(&headers, SESSION_COOKIE).filter(|t| util::is_token(t, SESSION_PREFIX, 64)) {
        let hash = util::sha256_hex(token);
        if let Ok(Some(_)) = st.db.call(move |c| db::session(c, &hash, UtcTimestamp::now())).await {
            return Redirect::to("/").into_response();
        }
    }
    login_response(login_lang(&q.lang, &headers), StatusCode::OK, None)
}

fn login_response(lang: Lang, status: StatusCode, error: Option<&str>) -> Response {
    let csrf = util::random_token(LOGIN_PREFIX, 32);
    let headers = [(header::SET_COOKIE, auth::set_cookie(LOGIN_COOKIE, &csrf, 600)), (header::VARY, "Accept-Language".to_owned())];
    (status, headers, page(ui::login_page(lang, &csrf, error))).into_response()
}

#[derive(Deserialize)]
pub struct LoginForm {
    csrf: String,
    username: String,
    password: String,
    /// The language the form was shown in, so errors stay in it.
    #[serde(default)]
    lang: String,
}

pub async fn login(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(f): Form<LoginForm>,
) -> Response {
    let lang = login_lang(&f.lang, &headers);
    let cookie_ok = auth::cookie(&headers, LOGIN_COOKIE).is_some_and(|c| auth::check_csrf(c, &f.csrf));
    if auth::cross_site(&headers) || !cookie_ok {
        return login_response(lang, StatusCode::FORBIDDEN, Some(lang.t("login.expired")));
    }
    let username = f.username.trim().to_owned();
    if !st.limiter.allowed(&username, addr.ip(), Instant::now()) {
        tracing::warn!(user = %username, addr = %addr.ip(), "sign-in rate limited");
        return login_response(lang, StatusCode::TOO_MANY_REQUESTS, Some(lang.t("login.rate_limited")));
    }
    let lookup = username.clone();
    let found = match st.db.call(move |c| db::admin_by_name(c, &lookup)).await {
        Ok(f) => f,
        Err(e) => return server_error(e),
    };
    let password = f.password;
    let hash = found.as_ref().map(|(_, h)| h.clone());
    let verified = tokio::task::spawn_blocking(move || {
        // Always run argon2, so timing does not reveal whether the user exists.
        let ok = auth::verify_password(&password, hash.as_deref().unwrap_or_else(|| auth::dummy_hash()));
        ok && hash.is_some()
    })
    .await
    .unwrap_or(false);
    let Some((admin_id, _)) = found.filter(|_| verified) else {
        st.limiter.record_failure(&username, addr.ip(), Instant::now());
        tracing::warn!(user = %username, addr = %addr.ip(), "failed sign-in");
        return login_response(lang, StatusCode::UNAUTHORIZED, Some(lang.t("login.mismatch")));
    };
    st.limiter.record_success(&username);

    let token = util::random_token(SESSION_PREFIX, 32);
    let csrf = util::random_token("kqc_", 32);
    let token_hash = util::sha256_hex(&token);
    let now = UtcTimestamp::now();
    let who = username.clone();
    let saved = st
        .db
        .call(move |c| {
            db::create_session(c, admin_id, &token_hash, &csrf, now, now + Duration::hours(SESSION_HOURS))?;
            db::log_admin(c, &who, "sign-in", &addr.ip().to_string(), now)
        })
        .await;
    if let Err(e) = saved {
        return server_error(e);
    }
    let mut resp = Redirect::to("/").into_response();
    let h = resp.headers_mut();
    h.append(header::SET_COOKIE, auth::set_cookie(SESSION_COOKIE, &token, SESSION_HOURS * 3600).parse().expect("ascii"));
    h.append(header::SET_COOKIE, auth::clear_cookie(LOGIN_COOKIE).parse().expect("ascii"));
    resp
}

#[derive(Deserialize)]
pub struct CsrfForm {
    csrf: String,
}

pub async fn logout(State(st): State<AppState>, admin: Admin, headers: HeaderMap, Form(f): Form<CsrfForm>) -> Response {
    if let Err(r) = guard(&admin, &headers, &f.csrf) {
        return r;
    }
    let hash = admin.token_hash.clone();
    if let Err(e) = st.db.call(move |c| db::delete_session(c, &hash)).await {
        return server_error(e);
    }
    ([(header::SET_COOKIE, auth::clear_cookie(SESSION_COOKIE))], Redirect::to("/login")).into_response()
}

// ---------- account ----------

pub async fn account(State(st): State<AppState>, admin: Admin, Query(q): Query<DoneQuery>) -> Response {
    let machines = match all_machines(&st).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    let flash = (q.done == "language").then(|| admin.lang.t("flash.language"));
    let c = chrome(&admin, Nav::Account, &machines, &st, "");
    page(ui::account(&c, admin.chosen, flash))
}

#[derive(Deserialize)]
pub struct LanguageForm {
    csrf: String,
    lang: String,
}

pub async fn set_language(State(st): State<AppState>, admin: Admin, headers: HeaderMap, Form(f): Form<LanguageForm>) -> Response {
    if let Err(r) = guard(&admin, &headers, &f.csrf) {
        return r;
    }
    let Some(lang) = Lang::from_code(&f.lang) else {
        return (StatusCode::UNPROCESSABLE_ENTITY, admin.lang.t("error.language")).into_response();
    };
    let (id, who) = (admin.id, admin.username.clone());
    let done = st
        .db
        .call(move |c| {
            db::set_admin_lang(c, id, Some(lang.code()))?;
            db::log_admin(c, &who, "set-language", lang.code(), UtcTimestamp::now())
        })
        .await;
    match done {
        Ok(()) => Redirect::to("/account?done=language").into_response(),
        Err(e) => server_error(e),
    }
}

// ---------- pages ----------

pub async fn overview(State(st): State<AppState>, admin: Admin) -> Response {
    let mut machines = match all_machines(&st).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    let first_seen = match st.db.call(|c| db::first_seen(c, None)).await {
        Ok(f) => f,
        Err(e) => return server_error(e),
    };
    let now = UtcTimestamp::now();
    let iv = st.settings.report_interval;
    let counts = model::counts(&machines, now, iv);
    let groups = model::group_problems(&machines, &first_seen, now, iv);
    let (title, lede) = model::headline(admin.lang, &counts, &groups, &machines, now, iv);
    let unelevated = machines
        .iter()
        .filter(|m| FleetVerdict::of(m, now, iv) != FleetVerdict::Unknown && m.report.as_ref().is_some_and(|r| !r.elevated))
        .count();
    let c = chrome(&admin, Nav::Overview, &machines, &st, "");
    model::sort_worst_first(&mut machines, now, iv);
    machines.truncate(8);
    page(ui::overview(&c, &ui::Overview { now, interval: iv, counts, title, lede, groups: &groups, worst: &machines, unelevated }))
}

#[derive(Deserialize, Default)]
pub struct MachineQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    verdict: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    problem: String,
    #[serde(default)]
    elevated: String,
}

pub async fn machines(State(st): State<AppState>, admin: Admin, Query(q): Query<MachineQuery>) -> Response {
    let all = match all_machines(&st).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    let now = UtcTimestamp::now();
    let iv = st.settings.report_interval;
    let search = clean_text(&q.q, 64).unwrap_or_default();
    let verdict = FleetVerdict::from_slug(&q.verdict);
    let os = matches!(q.os.as_str(), "windows" | "linux").then(|| q.os.clone());
    let problem = if q.problem.len() == 16 && q.problem.bytes().all(|b| b.is_ascii_hexdigit()) {
        model::group_problems(&all, &[], now, iv).into_iter().find(|g| g.id == q.problem)
    } else {
        None
    };
    let unelevated = q.elevated == "no";
    let needle = search.to_lowercase();
    let mut rows: Vec<MachineRow> = all
        .iter()
        .filter(|m| {
            needle.is_empty()
                || m.hostname.to_lowercase().contains(&needle)
                || m.owner.as_deref().is_some_and(|o| o.to_lowercase().contains(&needle))
        })
        .filter(|m| verdict.is_none_or(|v| FleetVerdict::of(m, now, iv) == v))
        .filter(|m| match os.as_deref() {
            Some("windows") => m.platform.is_windows(),
            Some("linux") => m.platform.is_linux(),
            _ => true,
        })
        .filter(|m| problem.as_ref().is_none_or(|g| g.machines.iter().any(|(id, _)| id == &m.id)))
        .filter(|m| !unelevated || m.report.as_ref().is_some_and(|r| !r.elevated))
        .cloned()
        .collect();
    model::sort_worst_first(&mut rows, now, iv);
    let counts = model::counts(&all, now, iv);
    let filter = ui::MachineFilter { q: search.clone(), verdict, os, problem: problem.map(|g| (g.id, g.summary)), unelevated };
    let c = chrome(&admin, Nav::Machines, &all, &st, &search);
    page(ui::machines(&c, now, iv, &rows, &counts, &filter))
}

#[derive(Deserialize, Default)]
pub struct DoneQuery {
    #[serde(default)]
    done: String,
}

pub async fn machine(State(st): State<AppState>, admin: Admin, Path(id): Path<String>, Query(q): Query<DoneQuery>) -> Response {
    if !util::valid_id(&id) {
        return not_found_page(&st, &admin).await;
    }
    let now = UtcTimestamp::now();
    let since = UtcTimestamp::midnight((now - Duration::days(6)).date()).expect("midnight");
    let mid = id.clone();
    let loaded = st
        .db
        .call(move |c| {
            let Some(m) = db::machine(c, &mid)? else { return Ok(None) };
            let summaries = db::report_summaries(c, &mid, since)?;
            let baseline = db::summary_before(c, &mid, since)?;
            let first_seen = db::first_seen(c, Some(&mid))?;
            let audit = db::audit_log(c, &mid, 20)?;
            let commands = db::recent_commands(c, &mid, 5)?;
            let all = db::list_machines(c)?;
            Ok(Some((m, summaries, baseline, first_seen, audit, commands, all)))
        })
        .await;
    let (m, summaries, baseline, first_seen, audit, commands, all) = match loaded {
        Ok(Some(x)) => x,
        Ok(None) => return not_found_page(&st, &admin).await,
        Err(e) => return server_error(e),
    };
    let history = model::daily_history(&summaries, baseline.as_ref(), now.date(), 7);
    let mut window: Vec<db::ReportSummary> = baseline.into_iter().collect();
    window.extend(summaries);
    let fixed = model::fixed_since(&window);
    let first: HashMap<String, khandaq_time::UtcTimestamp> = first_seen.into_iter().map(|(_, k, t)| (k, t)).collect();
    let flash = match q.done.as_str() {
        "scan" => Some(admin.lang.t("flash.scan")),
        "owner" => Some(admin.lang.t("flash.owner")),
        "revoked" => Some(admin.lang.t("flash.revoked")),
        _ => None,
    };
    let c = chrome(&admin, Nav::Machines, &all, &st, "");
    page(ui::machine(
        &c,
        &ui::MachineDetail {
            now,
            interval: st.settings.report_interval,
            m: &m,
            history: &history,
            fixed: &fixed,
            first_seen: &first,
            audit: &audit,
            commands: &commands,
            webhook: st.notifier.target(),
            flash,
        },
    ))
}

pub async fn scan_now(
    State(st): State<AppState>,
    admin: Admin,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(f): Form<CsrfForm>,
) -> Response {
    if let Err(r) = guard(&admin, &headers, &f.csrf) {
        return r;
    }
    if !util::valid_id(&id) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let who = admin.username.clone();
    let mid = id.clone();
    let queued = st
        .db
        .call(move |c| {
            let now = UtcTimestamp::now();
            match db::machine(c, &mid)? {
                Some(m) if m.revoked_at.is_none() => {
                    db::queue_command(c, &mid, &Command::ScanNow, &who, now)?;
                    db::log_admin(c, &who, "scan-now", &mid, now)?;
                    Ok(true)
                }
                _ => Ok(false),
            }
        })
        .await;
    match queued {
        Ok(true) => Redirect::to(&format!("/machines/{id}?done=scan")).into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => server_error(e),
    }
}

#[derive(Deserialize)]
pub struct OwnerForm {
    csrf: String,
    owner: String,
}

pub async fn set_owner(
    State(st): State<AppState>,
    admin: Admin,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(f): Form<OwnerForm>,
) -> Response {
    if let Err(r) = guard(&admin, &headers, &f.csrf) {
        return r;
    }
    let Some(owner) = clean_text(&f.owner, 80).filter(|_| util::valid_id(&id)) else {
        return (StatusCode::UNPROCESSABLE_ENTITY, admin.lang.t("error.owner")).into_response();
    };
    let who = admin.username.clone();
    let mid = id.clone();
    let done = st
        .db
        .call(move |c| {
            let owner = Some(owner.as_str()).filter(|o| !o.is_empty());
            let ok = db::set_owner(c, &mid, owner)?;
            db::log_admin(c, &who, "set-owner", &format!("{mid} {}", owner.unwrap_or("-")), UtcTimestamp::now())?;
            Ok(ok)
        })
        .await;
    match done {
        Ok(true) => Redirect::to(&format!("/machines/{id}?done=owner")).into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => server_error(e),
    }
}

pub async fn revoke_machine(
    State(st): State<AppState>,
    admin: Admin,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(f): Form<CsrfForm>,
) -> Response {
    if let Err(r) = guard(&admin, &headers, &f.csrf) {
        return r;
    }
    if !util::valid_id(&id) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let who = admin.username.clone();
    let mid = id.clone();
    let done = st
        .db
        .call(move |c| {
            let now = UtcTimestamp::now();
            let ok = db::revoke_machine(c, &mid, now)?;
            db::log_admin(c, &who, "revoke-machine", &mid, now)?;
            Ok(ok)
        })
        .await;
    match done {
        Ok(_) => Redirect::to(&format!("/machines/{id}?done=revoked")).into_response(),
        Err(e) => server_error(e),
    }
}

pub async fn problems(State(st): State<AppState>, admin: Admin) -> Response {
    let machines = match all_machines(&st).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    let first_seen = match st.db.call(|c| db::first_seen(c, None)).await {
        Ok(f) => f,
        Err(e) => return server_error(e),
    };
    let now = UtcTimestamp::now();
    let iv = st.settings.report_interval;
    let groups = model::group_problems(&machines, &first_seen, now, iv);
    let unknown = model::counts(&machines, now, iv).unknown;
    let c = chrome(&admin, Nav::Problems, &machines, &st, "");
    page(ui::problems(&c, &groups, unknown))
}

/// "Which AI tools run where" (shadow AI).
pub async fn ai(State(st): State<AppState>, admin: Admin) -> Response {
    let machines = match all_machines(&st).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    let groups = model::group_ai(&machines);
    let reporting = machines.iter().filter(|m| m.revoked_at.is_none() && !m.ai.is_empty()).count();
    let c = chrome(&admin, Nav::Ai, &machines, &st, "");
    page(ui::ai(&c, &groups, reporting))
}

// ---------- enrollment tokens ----------

async fn tokens_page(st: &AppState, admin: &Admin, created: Option<ui::NewToken>, error: Option<&str>, status: StatusCode) -> Response {
    let machines = match all_machines(st).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    let tokens = match st.db.call(|c| db::list_tokens(c)).await {
        Ok(t) => t,
        Err(e) => return server_error(e),
    };
    let c = chrome(admin, Nav::Tokens, &machines, st, "");
    let p = ui::TokensPage {
        now: UtcTimestamp::now(),
        tokens: &tokens,
        created,
        error,
        fingerprint: &st.settings.cert_fingerprint,
        public_url: st.settings.public_url.as_deref(),
    };
    (status, page(ui::tokens(&c, &p))).into_response()
}

pub async fn tokens(State(st): State<AppState>, admin: Admin) -> Response {
    tokens_page(&st, &admin, None, None, StatusCode::OK).await
}

#[derive(Deserialize)]
pub struct TokenForm {
    csrf: String,
    label: String,
    uses: String,
    hours: String,
}

pub async fn create_token(State(st): State<AppState>, admin: Admin, headers: HeaderMap, Form(f): Form<TokenForm>) -> Response {
    if let Err(r) = guard(&admin, &headers, &f.csrf) {
        return r;
    }
    let label = clean_text(&f.label, 80).filter(|l| !l.is_empty());
    let uses = f.uses.trim().parse::<i64>().ok().filter(|n| (1..=1000).contains(n));
    let hours = f.hours.trim().parse::<i64>().ok().filter(|n| (1..=720).contains(n));
    let (Some(label), Some(uses), Some(hours)) = (label, uses, hours) else {
        let msg = admin.lang.t("tokens.error");
        return tokens_page(&st, &admin, None, Some(msg), StatusCode::UNPROCESSABLE_ENTITY).await;
    };
    let token = util::random_token(auth::ENROLL_TOKEN_PREFIX, 32);
    let hash = util::sha256_hex(&token);
    let who = admin.username.clone();
    let l = label.clone();
    let saved = st
        .db
        .call(move |c| {
            let now = UtcTimestamp::now();
            let id = db::create_token(c, &hash, &l, uses, now + Duration::hours(hours), &who, now)?;
            db::log_admin(c, &who, "create-token", &format!("{id} {l} uses={uses} hours={hours}"), now)
        })
        .await;
    if let Err(e) = saved {
        return server_error(e);
    }
    tokens_page(&st, &admin, Some(ui::NewToken { token, label }), None, StatusCode::OK).await
}

pub async fn revoke_token(
    State(st): State<AppState>,
    admin: Admin,
    Path(id): Path<i64>,
    headers: HeaderMap,
    Form(f): Form<CsrfForm>,
) -> Response {
    if let Err(r) = guard(&admin, &headers, &f.csrf) {
        return r;
    }
    let who = admin.username.clone();
    let done = st
        .db
        .call(move |c| {
            let now = UtcTimestamp::now();
            let ok = db::revoke_token(c, id, now)?;
            db::log_admin(c, &who, "revoke-token", &id.to_string(), now)?;
            Ok(ok)
        })
        .await;
    match done {
        Ok(_) => Redirect::to("/tokens").into_response(),
        Err(e) => server_error(e),
    }
}

async fn not_found_page(st: &AppState, admin: &Admin) -> Response {
    let machines = all_machines(st).await.unwrap_or_default();
    let c = chrome(admin, Nav::Machines, &machines, st, "");
    let l = admin.lang;
    (StatusCode::NOT_FOUND, page(ui::message(&c, l.t("notfound.title"), l.t("notfound.text")))).into_response()
}

pub async fn not_found(uri: Uri, headers: HeaderMap) -> Response {
    if uri.path().starts_with("/api/") {
        return crate::api::err(StatusCode::NOT_FOUND, "no such endpoint");
    }
    (StatusCode::NOT_FOUND, browser_lang(&headers).t("notfound.plain")).into_response()
}
