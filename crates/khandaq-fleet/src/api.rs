//! Agent endpoints (`/api/v1/*`). JSON only; every error is an [`ErrorBody`].

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use khandaq_core::Verdict;
use khandaq_fleet_proto::ai::{self, AiInventory, AiKind};
use khandaq_fleet_proto::{
    CommandAck, CommandsResponse, EnrollRequest, EnrollResponse, ErrorBody, FLEET_PROTOCOL_VERSION, PROTOCOL_HEADER, ReportUpload,
    UploadResponse, limits, valid_agent_version, valid_hostname,
};
use khandaq_time::UtcTimestamp;
use serde::de::DeserializeOwned;

use crate::auth::{self, ENROLL_TOKEN_PREFIX, MACHINE_KEY_PREFIX};
use crate::db::{self, Ingest};
use crate::model;
use crate::notify;
use crate::server::AppState;
use crate::util;

pub fn err(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(ErrorBody { error: message.into() })).into_response()
}

fn internal(e: rusqlite::Error) -> Response {
    tracing::error!(error = %e, "database error");
    err(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

fn parse_body<T: DeserializeOwned>(headers: &HeaderMap, body: &Bytes) -> Result<T, Response> {
    if let Some(v) = headers.get(PROTOCOL_HEADER) {
        let ok = v.to_str().ok().and_then(|s| s.parse::<u32>().ok()).is_some_and(|n| n <= FLEET_PROTOCOL_VERSION);
        if !ok {
            return Err(err(StatusCode::BAD_REQUEST, "unsupported fleet protocol version"));
        }
    }
    serde_json::from_slice(body).map_err(|e| err(StatusCode::BAD_REQUEST, format!("invalid JSON: {e}")))
}

/// The machine behind the request's API key.
async fn machine_auth(st: &AppState, headers: &HeaderMap) -> Result<(String, String), Response> {
    let unauthorized = || err(StatusCode::UNAUTHORIZED, "missing, malformed or revoked machine key");
    let key = auth::bearer_key(headers).ok_or_else(unauthorized)?;
    let hash = util::sha256_hex(key);
    st.db.call(move |c| db::machine_for_key(c, &hash)).await.map_err(internal)?.ok_or_else(unauthorized)
}

pub async fn enroll(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let req: EnrollRequest = match parse_body(&headers, &body) {
        Ok(r) => r,
        Err(r) => return r,
    };
    if !util::is_token(&req.token, ENROLL_TOKEN_PREFIX, 64) {
        return err(StatusCode::UNAUTHORIZED, "enrollment token is invalid, expired or used up");
    }
    if !valid_hostname(&req.hostname) || !valid_agent_version(&req.agent_version) {
        return err(StatusCode::BAD_REQUEST, "invalid hostname or agent version");
    }
    let machine_id = util::random_token("m_", 8);
    let api_key = util::random_token(MACHINE_KEY_PREFIX, 32);
    let token_hash = util::sha256_hex(&req.token);
    let key_hash = util::sha256_hex(&api_key);
    let now = UtcTimestamp::now();
    let id = machine_id.clone();
    let result = st
        .db
        .call(move |c| {
            let tx = c.transaction()?;
            let Some(token_id) = db::consume_token(&tx, &token_hash, now)? else { return Ok(false) };
            db::insert_machine(&tx, &id, &req.hostname, &key_hash, &req.platform, &req.agent_version, token_id, now)?;
            db::log_admin(&tx, "agent", "enroll", &format!("{id} {} via token {token_id}", req.hostname), now)?;
            tx.commit()?;
            Ok(true)
        })
        .await;
    match result {
        Ok(true) => {
            tracing::info!(machine = %machine_id, "machine enrolled");
            Json(EnrollResponse { machine_id, api_key, report_interval_secs: st.settings.report_interval.num_seconds().max(60) as u64 })
                .into_response()
        }
        Ok(false) => err(StatusCode::UNAUTHORIZED, "enrollment token is invalid, expired or used up"),
        Err(e) => internal(e),
    }
}

fn validate_upload(u: &ReportUpload) -> Result<(), &'static str> {
    if !valid_hostname(&u.hostname) || !valid_agent_version(&u.agent_version) {
        return Err("invalid hostname or agent version");
    }
    if u.report.runs.len() > limits::MAX_RUNS || u.report.findings().count() > limits::MAX_FINDINGS {
        return Err("report has too many checks or findings");
    }
    if u.acceptances.len() > limits::MAX_ACCEPTANCES || u.recent_events.len() > limits::MAX_EVENTS || u.audit.len() > limits::MAX_AUDIT {
        return Err("too many acceptances, events or audit entries");
    }
    Ok(())
}

/// Keeps what fits of a machine's AI inventory: one oversize or unknown
/// item is trimmed or dropped (and counted), never the whole upload.
fn tidy_ai(inv: &mut AiInventory) {
    let before = inv.items.len();
    inv.items.retain(|i| i.kind != AiKind::Other);
    for i in &mut inv.items {
        for t in [&mut i.name, &mut i.detail] {
            let n = ai::truncate(t, ai::MAX_TEXT).len();
            t.truncate(n);
        }
    }
    inv.items.retain(|i| !i.name.trim().is_empty());
    inv.items.truncate(ai::MAX_ITEMS);
    inv.dropped = inv.dropped.saturating_add(u32::try_from(before - inv.items.len()).unwrap_or(u32::MAX));
}

pub async fn report(State(st): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let (machine_id, _) = match machine_auth(&st, &headers).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    let mut upload: ReportUpload = match parse_body(&headers, &body) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if upload.machine_id != machine_id {
        return err(StatusCode::FORBIDDEN, "machine id does not match the key");
    }
    if let Err(msg) = validate_upload(&upload) {
        return err(StatusCode::UNPROCESSABLE_ENTITY, msg);
    }
    tidy_ai(&mut upload.ai_inventory);

    let now = UtcTimestamp::now();
    let report = model::rescore(upload.report, &upload.acceptances);
    let problems = model::problems_of(&report, &upload.acceptances);
    let (score, verdict) = (report.score.value, report.score.verdict);
    let top = problems.first().map(|p| p.summary.clone());
    let host = upload.hostname.clone();
    let mid = machine_id.clone();
    let result = st
        .db
        .call(move |c| {
            let ingested = db::ingest(
                c,
                &Ingest {
                    machine_id: &mid,
                    hostname: &upload.hostname,
                    platform: &upload.platform,
                    agent_version: &upload.agent_version,
                    report: &report,
                    problems: &problems,
                    acceptances: &upload.acceptances,
                    events: &upload.recent_events,
                    audit: &upload.audit,
                    ai: &upload.ai_inventory,
                    received_at: now,
                },
            )?;
            let commands = db::take_commands(c, &mid, now)?;
            Ok((ingested, commands))
        })
        .await;
    let (ingested, commands) = match result {
        Ok(r) => r,
        Err(e) => return internal(e),
    };

    if verdict == Verdict::Critical && ingested.previous_verdict != Some(Verdict::Critical) && st.notifier.enabled() {
        let st2 = st.clone();
        let link = st.settings.machine_link(&machine_id);
        tokio::spawn(async move {
            let text = notify::critical_text(&host, score, top.as_deref(), link.as_deref());
            if st2.notifier.send(text.clone()).await {
                let _ = st2.db.call(move |c| db::set_notice(c, &machine_id, &text, UtcTimestamp::now(), None)).await;
            }
        });
    }
    Json(UploadResponse { report_id: ingested.report_id, commands }).into_response()
}

pub async fn commands(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let (machine_id, _) = match machine_auth(&st, &headers).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    match st.db.call(move |c| db::take_commands(c, &machine_id, UtcTimestamp::now())).await {
        Ok(commands) => Json(CommandsResponse { commands }).into_response(),
        Err(e) => internal(e),
    }
}

pub async fn ack(State(st): State<AppState>, Path(id): Path<String>, headers: HeaderMap, body: Bytes) -> Response {
    let (machine_id, _) = match machine_auth(&st, &headers).await {
        Ok(m) => m,
        Err(r) => return r,
    };
    if !util::valid_id(&id) {
        return err(StatusCode::NOT_FOUND, "no such command");
    }
    let ack: CommandAck = match parse_body(&headers, &body) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let detail: Option<String> = ack.detail.map(|d| d.chars().take(500).collect());
    match st.db.call(move |c| db::ack_command(c, &machine_id, &id, ack.ok, detail.as_deref(), UtcTimestamp::now())).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => err(StatusCode::NOT_FOUND, "no such command"),
        Err(e) => internal(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_fleet_proto::ai::AiItem;

    #[test]
    fn one_bad_ai_item_is_trimmed_or_dropped_not_the_upload() {
        let item = |kind, name: &str| AiItem { kind, name: name.into(), detail: "漢".repeat(200), users: 1 };
        let mut inv = AiInventory {
            items: vec![item(AiKind::Tool, &"漢".repeat(200)), item(AiKind::Other, "from-a-newer-agent"), item(AiKind::Tool, " ")],
            dropped: 2,
        };
        inv.items.extend((0..ai::MAX_ITEMS).map(|i| item(AiKind::Extension, &format!("ext{i}"))));
        tidy_ai(&mut inv);
        assert_eq!(inv.items.len(), ai::MAX_ITEMS);
        let first = &inv.items[0];
        assert!(first.name.len() <= ai::MAX_TEXT && first.detail.len() <= ai::MAX_TEXT && first.name.starts_with('漢'));
        assert!(inv.items.iter().all(|i| i.kind != AiKind::Other));
        // 2 already dropped by the agent, the unknown and blank ones, and one over the cap.
        assert_eq!(inv.dropped, 2 + 2 + 1);
    }
}
