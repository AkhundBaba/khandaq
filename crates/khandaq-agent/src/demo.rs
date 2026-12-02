//! Harmless stand-ins for trying actions and monitors end to end
//! (`--features demo`). Nothing here touches the machine: the "fix" flips a
//! flag in memory.
//!
//! - Check `demo.state` warns until action `demo.noop` has run, then passes.
//! - Action `demo.noop` "applies" three items, 400 ms each, honouring cancel.
//! - Monitor `demo.ticker` emits an Info event every 60 s.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use khandaq_core::{
    Action, ActionMeta, ActionOutcome, ActionPlan, Check, CheckContext, CheckError, CheckMeta, Domain, EventSink, Finding, FixRef,
    ItemOutcome, Monitor, MonitorMeta, OutcomeStatus, PlanItem, Progress, Severity, Status, StopToken, Targets,
};
use khandaq_time::UtcTimestamp;

static FIXED: AtomicBool = AtomicBool::new(false);

const ITEMS: [&str; 3] = ["Demo item one", "Demo item two", "Demo item three"];

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![Box::new(DemoCheck(CheckMeta {
        id: "demo.state",
        title: "Demo state",
        domain: Domain::Software,
        targets: Targets::EVERYWHERE,
        severity: Severity::Low,
        description: "Warns until the demo action has run",
        requires_admin: false,
        interval: Duration::from_secs(3600),
    }))]
}

pub fn actions() -> Vec<Box<dyn Action>> {
    vec![Box::new(DemoAction(ActionMeta {
        id: "demo.noop",
        title: "Run the demo action",
        domain: Domain::Software,
        targets: Targets::EVERYWHERE,
        description: "Pretends to fix the demo finding; changes nothing on the machine",
        requires_admin: false,
        reversible: true,
    }))]
}

pub fn monitors() -> Vec<Box<dyn Monitor>> {
    vec![Box::new(DemoMonitor(MonitorMeta {
        id: "demo.ticker",
        title: "Demo ticker",
        domain: Domain::Software,
        targets: Targets::EVERYWHERE,
        description: "Emits an Info event every minute",
        requires_admin: false,
    }))]
}

struct DemoCheck(CheckMeta);

impl Check for DemoCheck {
    fn meta(&self) -> &CheckMeta {
        &self.0
    }
    fn run(&self, _: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(vec![if FIXED.load(Ordering::SeqCst) {
            self.0.pass("The demo action has run")
        } else {
            self.0.warn("The demo action has not run yet").fix(FixRef::new("demo.noop").arg("level", "full"))
        }])
    }
}

struct DemoAction(ActionMeta);

impl Action for DemoAction {
    fn meta(&self) -> &ActionMeta {
        &self.0
    }

    fn plan(&self, _: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        Ok(ActionPlan {
            action_id: self.0.id.into(),
            args: args.clone(),
            summary: format!("Run {} demo steps (nothing on this computer changes)", ITEMS.len()),
            items: ITEMS.iter().map(|n| PlanItem { name: (*n).into(), from: Some("not run".into()), to: Some("run".into()) }).collect(),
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
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        let started_at = UtcTimestamp::now();
        let mut items = Vec::new();
        let mut was_cancelled = false;
        for (done, item) in plan.items.iter().enumerate() {
            if cancelled() {
                was_cancelled = true;
                break;
            }
            progress(Progress { current: item.name.clone(), done, total: plan.items.len() });
            std::thread::sleep(Duration::from_millis(400));
            items.push(ItemOutcome { name: item.name.clone(), succeeded: true, detail: None });
        }
        if !was_cancelled {
            FIXED.store(true, Ordering::SeqCst);
        }
        Ok(ActionOutcome {
            action_id: plan.action_id.clone(),
            status: if was_cancelled { OutcomeStatus::Cancelled } else { ActionOutcome::status_from(&items) },
            started_at,
            finished_at: UtcTimestamp::now(),
            items,
            reboot_required: false,
            approved_by: approved_by.into(),
        })
    }
}

struct DemoMonitor(MonitorMeta);

impl Monitor for DemoMonitor {
    fn meta(&self) -> &MonitorMeta {
        &self.0
    }
    fn run(&self, _: &CheckContext, sink: &dyn EventSink, stop: &StopToken) -> Result<(), CheckError> {
        let mut n = 0u64;
        loop {
            n += 1;
            sink.emit(self.0.event(Severity::Info, Status::Pass, format!("Demo tick {n}")));
            if stop.wait(Duration::from_secs(60)) {
                return Ok(());
            }
        }
    }
}
