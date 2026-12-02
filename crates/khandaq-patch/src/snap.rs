//! `sw.package.upgrade` on Ubuntu: snaps, through snapd's REST API on
//! `/run/snapd.socket` (JSON, no command output to parse).
//!
//! - Planning lists refresh candidates (`/v2/find?select=refresh`) and leaves
//!   out held snaps: a person's `snap refresh --hold` (per snap, or for all
//!   snaps) is respected, never overridden by naming the snap.
//! - Before refreshing a snap, changes snapd is still making to it are waited
//!   for; a snap whose apps are running (refresh awareness) is reported as
//!   "close it first", not as a failure of snapd.
//! - Each refresh is a snapd change that is followed until it is ready, with
//!   its task progress as the item's percentage.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use khandaq_core::updates::ItemState;
use serde_json::Value;

use crate::update::{Installed, Scope, Source, Update};

pub const SOCKET: &str = "/run/snapd.socket";
#[cfg(unix)]
const CALL_TIMEOUT: Duration = Duration::from_secs(60);
const REFRESH_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// How long to wait for snapd to finish other changes to the same snap.
const BUSY_WAIT: Duration = Duration::from_secs(10 * 60);
const POLL: Duration = Duration::from_secs(1);

/// One snapd answer: `{"type": "sync"|"async"|"error", "result": …, "change": …}`.
fn result_of(body: &Value) -> Result<&Value, String> {
    match body.get("type").and_then(Value::as_str) {
        Some("error") => {
            let r = &body["result"];
            let message = r["message"].as_str().unwrap_or("snapd refused the request");
            Err(match r["kind"].as_str() {
                Some("snap-change-conflict") => format!("snapd is busy with another change to this snap; try again later ({message})"),
                Some("snap-not-installed") => "the snap is no longer installed".into(),
                Some("snap-no-update-available") => "already up to date".into(),
                _ => message.to_string(),
            })
        }
        _ => Ok(&body["result"]),
    }
}

/// Snaps that are held, from `/v2/snaps`, and their installed versions.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SnapState {
    pub versions: BTreeMap<String, String>,
    pub held: Vec<String>,
}

pub fn parse_installed(snaps: &Value, now: khandaq_time::UtcTimestamp) -> SnapState {
    let mut out = SnapState::default();
    for s in snaps.as_array().into_iter().flatten() {
        let Some(name) = s["name"].as_str() else { continue };
        if let Some(v) = s["version"].as_str() {
            out.versions.insert(name.to_string(), v.to_string());
        }
        // "hold": the time the hold ends (far in the future for "forever").
        let held = s["hold"].as_str().and_then(|t| t.parse::<khandaq_time::UtcTimestamp>().ok()).is_some_and(|until| until > now);
        if held {
            out.held.push(name.to_string());
        }
    }
    out
}

/// Whether all refreshes are held (`snap refresh --hold` without a name).
pub fn all_held(conf: &Value, now: khandaq_time::UtcTimestamp) -> bool {
    match conf["refresh.hold"].as_str() {
        Some("forever") => true,
        Some(t) => t.parse::<khandaq_time::UtcTimestamp>().is_ok_and(|until| until > now),
        None => false,
    }
}

/// Refresh candidates from `/v2/find?select=refresh`, minus held snaps.
pub fn parse_refreshes(found: &Value, installed: &SnapState) -> Vec<Update> {
    found
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| {
            let name = s["name"].as_str()?.to_string();
            if installed.held.contains(&name) {
                return None;
            }
            Some(Update {
                source: Source::Snap,
                from: installed.versions.get(&name).cloned(),
                to: s["version"].as_str().map(str::to_string),
                key: name.clone(),
                name,
                kb: None,
                security: false,
                reboot: false,
                definitions: false,
                size_bytes: s["download-size"].as_u64(),
                scope: Scope::Machine,
            })
        })
        .collect()
}

/// Names of snaps that in-progress changes touch, from `/v2/changes?select=in-progress`.
pub fn busy_snaps(changes: &Value) -> Vec<String> {
    changes
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| c["ready"].as_bool() != Some(true))
        .flat_map(|c| c["data"]["snap-names"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string))
        .collect()
}

/// Where one change is: done, failed (with why), or still going (with a percentage).
#[derive(Debug, PartialEq, Eq)]
pub enum ChangeState {
    Doing { percent: Option<u8>, downloading: bool },
    Done,
    Failed(String),
}

pub fn change_state(change: &Value) -> ChangeState {
    let status = change["status"].as_str().unwrap_or("");
    if change["ready"].as_bool() == Some(true) || matches!(status, "Done" | "Error" | "Undone" | "Hold") {
        return match status {
            "Done" => ChangeState::Done,
            _ => ChangeState::Failed(explain(change["err"].as_str().unwrap_or(status))),
        };
    }
    let tasks = change["tasks"].as_array().cloned().unwrap_or_default();
    let (done, total) = tasks.iter().fold((0u64, 0u64), |(d, t), task| {
        (d + task["progress"]["done"].as_u64().unwrap_or(0), t + task["progress"]["total"].as_u64().unwrap_or(0))
    });
    let downloading = tasks.iter().any(|t| t["status"].as_str() == Some("Doing") && t["kind"].as_str() == Some("download-snap"));
    ChangeState::Doing { percent: (total > 0).then(|| ((done * 100) / total).min(100) as u8), downloading }
}

/// snapd's error text, with the case people can act on said plainly.
fn explain(err: &str) -> String {
    // `cannot refresh "firefox": snap "firefox" has running apps (firefox), pids: 1234`
    if let Some(at) = err.find("has running apps (") {
        let apps = err[at + 18..].split(')').next().unwrap_or("");
        return format!("close {apps} first: it is running, and snap refreshes it only once it is closed");
    }
    err.lines().last().unwrap_or(err).trim().to_string()
}

/// One HTTP/1.0 request to snapd; the parsed JSON body.
#[cfg(unix)]
fn request(method: &str, path: &str, body: Option<&str>) -> Result<Value, String> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    let mut s = UnixStream::connect(SOCKET).map_err(|e| format!("cannot reach snapd: {e}"))?;
    s.set_read_timeout(Some(CALL_TIMEOUT)).ok();
    s.set_write_timeout(Some(CALL_TIMEOUT)).ok();
    let body = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.0\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).map_err(|e| format!("snapd: {e}"))?;
    let mut raw = Vec::new();
    s.take(16 * 1024 * 1024).read_to_end(&mut raw).map_err(|e| format!("snapd: {e}"))?;
    let raw = String::from_utf8_lossy(&raw);
    let (_, json) = raw.split_once("\r\n\r\n").ok_or("snapd sent no body")?;
    serde_json::from_str(json).map_err(|e| format!("snapd sent unreadable JSON: {e}"))
}

#[cfg(not(unix))]
fn request(_: &str, _: &str, _: Option<&str>) -> Result<Value, String> {
    Err("snapd is only on Linux".into())
}

fn get(path: &str) -> Result<Value, String> {
    let body = request("GET", path, None)?;
    result_of(&body).cloned()
}

/// Read-only. `Ok(None)` when snapd is not installed. The second list names
/// snaps left out because they are held.
pub fn pending() -> crate::update::Pending {
    if !std::path::Path::new(SOCKET).exists() {
        return Ok(None);
    }
    let now = khandaq_time::UtcTimestamp::now();
    let installed = parse_installed(&get("/v2/snaps")?, now);
    if get("/v2/snaps/system/conf?keys=refresh.hold").is_ok_and(|c| all_held(&c, now)) {
        return Ok(Some((Vec::new(), vec!["all snaps (refresh.hold)".into()])));
    }
    let found = match get("/v2/find?select=refresh") {
        Ok(v) => v,
        // "no snaps to refresh" comes back as an error of kind snap-not-found.
        Err(e) if e.contains("not found") || e.contains("no snaps") => Value::Array(Vec::new()),
        Err(e) => return Err(e),
    };
    let held = installed.held.clone();
    Ok(Some((parse_refreshes(&found, &installed), held)))
}

/// Refreshes one snap, following its change; `stage` gets its progress.
pub fn refresh(update: &Update, stage: &dyn Fn(ItemState, Option<u8>)) -> Installed {
    if !khandaq_core::safe::ids::snap_name(&update.key) {
        return Installed::failed(format!("{:?} is not a valid snap name", update.key));
    }
    let now = khandaq_time::UtcTimestamp::now();
    // A hold placed since planning wins.
    match get("/v2/snaps") {
        Ok(v) if parse_installed(&v, now).held.contains(&update.key) => {
            return Installed::failed("held in snap (snap refresh --hold); not refreshed");
        }
        Ok(_) => {}
        Err(e) => return Installed::failed(e),
    }
    // Wait for snapd's own changes to this snap (an auto-refresh) to finish.
    let busy_until = Instant::now() + BUSY_WAIT;
    while get("/v2/changes?select=in-progress").is_ok_and(|c| busy_snaps(&c).contains(&update.key)) {
        if Instant::now() > busy_until {
            return Installed::failed("snapd is still busy with another change to this snap; try again later");
        }
        stage(ItemState::Pending, None);
        std::thread::sleep(POLL * 5);
    }
    let body = match request("POST", &format!("/v2/snaps/{}", update.key), Some(r#"{"action":"refresh"}"#)) {
        Ok(b) => b,
        Err(e) => return Installed::failed(e),
    };
    if let Err(e) = result_of(&body) {
        let done = e == "already up to date";
        return Installed { succeeded: done, detail: e, reboot_required: false };
    }
    let Some(id) = body["change"].as_str().filter(|c| c.chars().all(|ch| ch.is_ascii_digit())) else {
        return Installed::failed("snapd did not start a change");
    };
    let until = Instant::now() + REFRESH_TIMEOUT;
    loop {
        match get(&format!("/v2/changes/{id}")).map(|c| change_state(&c)) {
            Ok(ChangeState::Done) => {
                return Installed { succeeded: true, detail: String::new(), reboot_required: crate::apt::reboot_required() };
            }
            Ok(ChangeState::Failed(why)) => return Installed::failed(why),
            Ok(ChangeState::Doing { percent, downloading }) => {
                stage(if downloading { ItemState::Downloading } else { ItemState::Installing }, percent)
            }
            Err(e) => return Installed::failed(e),
        }
        if Instant::now() > until {
            return Installed::failed(format!("snapd change {id} did not finish within 30 min; it keeps running"));
        }
        std::thread::sleep(POLL);
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn now() -> khandaq_time::UtcTimestamp {
        "2026-11-04T12:00:00Z".parse().unwrap()
    }

    #[test]
    fn held_snaps_are_left_out() {
        let snaps = json!([
            {"name": "firefox", "version": "132.0-1", "hold": "2315-06-19T13:00:37Z"},
            {"name": "core24", "version": "20260410"},
            {"name": "code", "version": "1.95", "hold": "2026-11-01T00:00:00Z"}
        ]);
        let installed = parse_installed(&snaps, now());
        assert_eq!(installed.held, ["firefox"], "a hold that ended no longer counts");
        let found = json!([
            {"name": "firefox", "version": "133.0-1", "download-size": 95000000},
            {"name": "core24", "version": "20260824", "download-size": 70000000},
            {"name": "code", "version": "1.96"}
        ]);
        let ups = parse_refreshes(&found, &installed);
        let names: Vec<&str> = ups.iter().map(|u| u.key.as_str()).collect();
        assert_eq!(names, ["core24", "code"]);
        assert_eq!(
            (ups[0].from.as_deref(), ups[0].to.as_deref(), ups[0].size_bytes),
            (Some("20260410"), Some("20260824"), Some(70_000_000))
        );
    }

    #[test]
    fn a_global_hold_holds_everything() {
        assert!(all_held(&json!({"refresh.hold": "forever"}), now()));
        assert!(all_held(&json!({"refresh.hold": "2026-12-01T00:00:00Z"}), now()));
        assert!(!all_held(&json!({"refresh.hold": "2026-10-01T00:00:00Z"}), now()));
        assert!(!all_held(&json!({}), now()));
    }

    #[test]
    fn changes_in_progress_and_their_state() {
        let changes = json!([
            {"id": "41", "kind": "auto-refresh", "status": "Doing", "ready": false, "data": {"snap-names": ["firefox", "core24"]}},
            {"id": "40", "status": "Done", "ready": true, "data": {"snap-names": ["code"]}}
        ]);
        assert_eq!(busy_snaps(&changes), ["firefox", "core24"]);
        let doing = json!({"status": "Doing", "ready": false, "tasks": [
            {"kind": "download-snap", "status": "Doing", "progress": {"done": 30, "total": 100}},
            {"kind": "link-snap", "status": "Do", "progress": {"done": 0, "total": 1}}
        ]});
        assert_eq!(change_state(&doing), ChangeState::Doing { percent: Some(29), downloading: true });
        assert_eq!(change_state(&json!({"status": "Done", "ready": true})), ChangeState::Done);
        let running = json!({"status": "Error", "ready": true,
            "err": "cannot perform the following tasks:\n- Run pre-refresh hook (snap \"firefox\" has running apps (firefox), pids: 4242)"});
        assert_eq!(
            change_state(&running),
            ChangeState::Failed("close firefox first: it is running, and snap refreshes it only once it is closed".into())
        );
        assert_eq!(change_state(&json!({"status": "Error", "ready": true, "err": "boom"})), ChangeState::Failed("boom".into()));
    }

    #[test]
    fn snapd_errors_read_plainly() {
        let conflict = json!({"type": "error", "result": {"message": "snap \"firefox\" has \"auto-refresh\" change in progress", "kind": "snap-change-conflict"}});
        assert!(result_of(&conflict).unwrap_err().starts_with("snapd is busy with another change to this snap"));
        assert_eq!(
            result_of(&json!({"type": "error", "result": {"kind": "snap-no-update-available", "message": "x"}})).unwrap_err(),
            "already up to date"
        );
        assert_eq!(result_of(&json!({"type": "sync", "result": [1]})).unwrap(), &json!([1]));
    }

    #[test]
    fn refresh_validates_names() {
        let mut update = crate::update::tests::upd(Source::Snap, "x", false, false);
        update.key = "--amend".into();
        let out = refresh(&update, &|_, _| {});
        assert!(!out.succeeded && out.detail.contains("not a valid snap name"), "{}", out.detail);
    }
}
