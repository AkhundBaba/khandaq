//! In-process end to end: a fake check, action and monitor driven through the
//! agent loop and the IPC dispatcher (plan, apply, audit row, rescan, events).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use khandaq_core::{
    Action, ActionMeta, ActionOutcome, ActionPlan, Check, CheckContext, CheckError, CheckMeta, Domain, EventSink, Finding, FixRef,
    ItemOutcome, Monitor, MonitorMeta, PlanItem, PlatformInfo, Progress, Severity, Status, StopToken, Targets,
};
use khandaq_time::UtcTimestamp;
use serde_json::Value;

use crate::acl::Peer;
use crate::agent::{self, Command, Hosted, Options, Shared};
use crate::ipc::tests::ask;
use crate::paths::Paths;
use crate::store::Store;

struct FakeCheck(CheckMeta, Arc<AtomicBool>, Arc<AtomicU32>);

impl Check for FakeCheck {
    fn meta(&self) -> &CheckMeta {
        &self.0
    }
    fn run(&self, _: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        self.2.fetch_add(1, Ordering::SeqCst);
        Ok(vec![if self.1.load(Ordering::SeqCst) {
            self.0.pass("fixed")
        } else {
            self.0.fail("broken").fix(FixRef::new("t.fix").arg("what", "thing"))
        }])
    }
}

struct FakeAction(ActionMeta, Arc<AtomicBool>);

impl Action for FakeAction {
    fn meta(&self) -> &ActionMeta {
        &self.0
    }
    fn plan(&self, _: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        Ok(ActionPlan {
            action_id: "t.fix".into(),
            args: args.clone(),
            summary: "Fix the thing".into(),
            items: vec![PlanItem {
                name: args.get("what").cloned().unwrap_or_default(),
                from: Some("broken".into()),
                to: Some("fixed".into()),
            }],
            reboot_may_be_required: false,
            warnings: vec![],
            planned_at: UtcTimestamp::now(),
        })
    }
    fn apply(
        &self,
        _: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        progress: &dyn Fn(Progress),
        _cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        let started_at = UtcTimestamp::now();
        progress(Progress { current: plan.items[0].name.clone(), done: 0, total: 1 });
        std::thread::sleep(Duration::from_millis(100));
        self.1.store(true, Ordering::SeqCst);
        let items = vec![ItemOutcome { name: plan.items[0].name.clone(), succeeded: true, detail: None }];
        Ok(ActionOutcome {
            action_id: plan.action_id.clone(),
            status: ActionOutcome::status_from(&items),
            started_at,
            finished_at: UtcTimestamp::now(),
            items,
            reboot_required: false,
            // A buggy action claiming someone else approved it is overruled.
            approved_by: format!("not {approved_by}"),
        })
    }
}

/// Fails on its first run, then emits a problem event and waits for stop.
struct FakeMonitor(MonitorMeta, AtomicU32);

impl Monitor for FakeMonitor {
    fn meta(&self) -> &MonitorMeta {
        &self.0
    }
    fn run(&self, _: &CheckContext, sink: &dyn EventSink, stop: &StopToken) -> Result<(), CheckError> {
        if self.1.fetch_add(1, Ordering::SeqCst) == 0 {
            return Err(CheckError::Other("first run fails".into()));
        }
        sink.emit(self.0.event(Severity::High, Status::Warn, "camera turned on"));
        stop.wait(Duration::from_secs(60));
        Ok(())
    }
}

/// How long to wait for the agent. Generous: `wait_for` returns as soon as the
/// condition holds, and loaded CI runners (macOS, 2026-11-05) and local runs
/// beside fuzzing overran 10 s.
const SLOW_MACHINE: Duration = Duration::from_secs(60);

fn wait_for(what: &str, timeout: Duration, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn plan_apply_audit_rescan_and_monitor_events() {
    let dir = std::env::temp_dir().join(format!("khandaq-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let paths = Paths::new(&dir);
    paths.create().unwrap();

    let fixed = Arc::new(AtomicBool::new(false));
    let runs = Arc::new(AtomicU32::new(0));
    let check = FakeCheck(
        CheckMeta {
            id: "t.thing",
            title: "Thing",
            domain: Domain::Software,
            targets: Targets::EVERYWHERE,
            severity: Severity::High,
            description: "",
            requires_admin: false,
            interval: Duration::from_secs(3600),
        },
        fixed.clone(),
        runs.clone(),
    );
    let action = FakeAction(
        ActionMeta {
            id: "t.fix",
            title: "Fix the thing",
            domain: Domain::Software,
            targets: Targets::EVERYWHERE,
            description: "",
            requires_admin: false,
            reversible: false,
        },
        fixed.clone(),
    );
    let monitor = FakeMonitor(
        MonitorMeta {
            id: "t.camera",
            title: "Camera",
            domain: Domain::Hardware,
            targets: Targets::EVERYWHERE,
            description: "",
            requires_admin: false,
        },
        AtomicU32::new(0),
    );

    let (tx, rx) = mpsc::channel();
    let ctx = CheckContext { is_elevated: false, platform: PlatformInfo::detect() };
    let shared = Arc::new(Shared::new(tx.clone(), ctx, Store::open(&paths.db()).unwrap(), vec![Box::new(action)]));
    let hosted = Hosted { checks: vec![Box::new(check)], monitors: vec![Box::new(monitor)], policies: vec![] };
    let loop_shared = shared.clone();
    let loop_paths = paths.clone();
    // Scan at once even on a freshly booted CI machine (the boot delay).
    let mut opts = Options::basic(false, None);
    opts.schedule.boot_delay_secs = Some(0);
    let agent = std::thread::spawn(move || {
        agent::run(&loop_paths, rx, &loop_shared, hosted, &opts);
    });

    let admin = Peer { account: Some("TEST\\amr".into()), admin: true, same_account: false, id: None };
    let user = Peer { account: Some("TEST\\guest".into()), admin: false, same_account: false, id: None };
    let status = || ask(&shared, &user, r#"{"cmd":"status"}"#)["data"].clone();
    wait_for("the startup scan", SLOW_MACHINE, || !status()["report"].is_null());
    assert_eq!(status()["report"]["score"]["failed"], 1);
    assert_eq!(status()["new_problems"][0]["fix"]["action_id"], "t.fix");

    // Anyone may list and plan.
    let list = ask(&shared, &user, r#"{"cmd":"list_actions"}"#);
    assert_eq!(list["data"][0]["id"], "t.fix");
    let planned = ask(&shared, &user, r#"{"cmd":"plan_action","action_id":"t.fix","args":{"what":"thing"}}"#);
    assert_eq!(planned["ok"], true, "{planned}");
    let plan_id = planned["data"]["plan_id"].as_str().unwrap().to_owned();
    assert_eq!(planned["data"]["plan"]["items"][0]["name"], "thing");

    // Only an administrator may apply; the approver is the verified account.
    let apply = format!(r#"{{"cmd":"apply_action","plan_id":"{plan_id}","approved_by":"Mallory"}}"#);
    assert_eq!(ask(&shared, &user, &apply)["error"], crate::acl::NEEDS_ADMIN);
    let started = ask(&shared, &admin, &apply);
    assert_eq!(started["ok"], true, "{started}");
    let run_id = started["data"]["run_id"].as_str().unwrap().to_owned();
    assert_eq!(ask(&shared, &admin, &apply)["ok"], false, "a plan id works once");

    let run_status = || ask(&shared, &user, &format!(r#"{{"cmd":"action_status","run_id":"{run_id}"}}"#))["data"].clone();
    wait_for("the run to finish", SLOW_MACHINE, || run_status()["state"] == "finished");
    let outcome = run_status()["outcome"].clone();
    assert_eq!((outcome["status"].clone(), outcome["approved_by"].clone()), (Value::from("succeeded"), Value::from("TEST\\amr")));

    let audit = ask(&shared, &user, r#"{"cmd":"audit_log"}"#)["data"].clone();
    assert_eq!(audit.as_array().unwrap().len(), 1);
    assert_eq!(audit[0]["approved_by"], "TEST\\amr");
    assert_eq!(shared.with_store(|s| s.audit_state(&run_id)).unwrap(), Some(("finished".into(), Some("succeeded".into()))));

    // The finished action triggers a rescan of the check that pointed at it.
    wait_for("the rescan", SLOW_MACHINE, || status()["report"]["score"]["failed"] == 0);
    assert_eq!(runs.load(Ordering::SeqCst), 2);
    assert_eq!(status()["report"]["score"]["passed"], 1);

    // The monitor failed once, was restarted after its backoff, and its event
    // reached the events table and the status's new problems.
    wait_for("the monitor event", SLOW_MACHINE, || shared.with_store(|s| s.event_count()) == 1);
    let events = ask(&shared, &user, r#"{"cmd":"recent_events","limit":5}"#)["data"].clone();
    assert_eq!(events[0]["summary"], "camera turned on");
    wait_for("the event in status", SLOW_MACHINE, || {
        status()["new_problems"].as_array().unwrap().iter().any(|p| p["check_id"] == "t.camera")
    });
    assert_eq!(status()["monitors"], serde_json::json!(["t.camera"]));

    // Accepting the event's monitor finding does not matter for the score,
    // but accepting a check does; covered in ipc and state tests.

    tx.send(Command::Stop).unwrap();
    let t = Instant::now();
    agent.join().unwrap();
    assert!(t.elapsed() < Duration::from_secs(5), "monitors stop promptly");
    assert!(shared.monitors_running().is_empty());

    let kinds: Vec<String> = {
        let conn = rusqlite::Connection::open(paths.db()).unwrap();
        let mut stmt = conn.prepare("SELECT kind FROM runs ORDER BY id").unwrap();
        stmt.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
    };
    assert_eq!(kinds, ["startup", "action"]);
    drop(shared);
    let _ = std::fs::remove_dir_all(&dir);
}
