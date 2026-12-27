//! The antivirus's automatic policies.
//!
//! - `av-response`: quarantines (stopping the processes running the file
//!   first) the detections `khandaq_av::respond::auto_candidates` picks:
//!   Malicious ones from the file watch, removable drives and scheduled
//!   scans; Suspicious ones too only when the settings say so. The file watch
//!   wakes it, so it acts within seconds. Each file is tried once per agent
//!   run; a failure is left for a person.
//!   It also stops and quarantines what behaviour protection froze
//!   (`av.behaviour.contain`, within seconds: the monitor wakes it), and
//!   blocks C2 addresses (`av.net.block`) when `block_c2` is on.
//! - `av-schedule`: starts the scheduled quick scan (`trigger=scheduled`)
//!   when `khandaq_av::schedule::due_now` says so.
//!
//! Both run without a licence, like every single-machine action.
//! Runs are audited with approver `policy:av-response` / `policy:av-schedule`.

use std::collections::HashSet;
use std::sync::Mutex;
use std::time::Duration;

use khandaq_av::config::AvConfig;
use khandaq_core::{ActionPlan, FixRef, Report};
use khandaq_time::UtcTimestamp;

use crate::policy::AutoPolicy;

#[derive(Default)]
pub struct AvResponsePolicy {
    /// (path, sha256) already attempted.
    tried: Mutex<HashSet<(String, String)>>,
    /// Behaviour detection ids already acted on.
    tried_behaviour: Mutex<HashSet<String>>,
}

impl AutoPolicy for AvResponsePolicy {
    fn name(&self) -> &str {
        "av-response"
    }

    fn every(&self) -> Duration {
        Duration::from_secs(60)
    }

    fn candidates(&self, _report: &Report) -> Vec<FixRef> {
        let cfg = AvConfig::load();
        let open = khandaq_av::scan::unresolved(khandaq_av::scan::load_detections());
        let tried = self.tried.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = khandaq_av::respond::auto_candidates(&open, &cfg.auto_response, &tried);
        let tried_b = self.tried_behaviour.lock().unwrap_or_else(|e| e.into_inner());
        out.extend(khandaq_av::behaviour::respond::auto_candidates(&khandaq_av::behaviour::store::load(), &cfg.behaviour, &tried_b));
        out
    }

    fn decide(&self, plan: &ActionPlan, _now: UtcTimestamp) -> Option<ActionPlan> {
        matches!(plan.action_id.as_str(), "av.quarantine" | "av.behaviour.contain" | "av.net.block").then(|| plan.clone())
    }

    fn urgent(&self) -> bool {
        khandaq_av::respond::take_wake()
    }

    fn started(&self, fix: &FixRef, ok: bool) {
        if fix.action_id != "av.quarantine" {
            if let Some(id) = fix.args.get("id") {
                self.tried_behaviour.lock().unwrap_or_else(|e| e.into_inner()).insert(id.clone());
                if !ok {
                    tracing::warn!(detection = %id, action = %fix.action_id, "automatic behaviour response could not start; left for a person");
                }
            }
            return;
        }
        if let (Some(path), Some(sha)) = (fix.args.get("path"), fix.args.get("sha256")) {
            self.tried.lock().unwrap_or_else(|e| e.into_inner()).insert((path.clone(), sha.clone()));
            if !ok {
                tracing::warn!(path = %path, "automatic quarantine could not start; left for a person");
            }
        }
    }
}

pub struct AvSchedulePolicy;

impl AutoPolicy for AvSchedulePolicy {
    fn name(&self) -> &str {
        "av-schedule"
    }

    fn every(&self) -> Duration {
        Duration::from_secs(10 * 60)
    }

    fn candidates(&self, _report: &Report) -> Vec<FixRef> {
        let cfg = AvConfig::load();
        match khandaq_av::schedule::due_now(&cfg.schedule) {
            khandaq_av::schedule::Decision::Start => vec![FixRef::new("av.scan.quick").arg("trigger", "scheduled")],
            other => {
                tracing::debug!(decision = ?other, "scheduled scan not started");
                Vec::new()
            }
        }
    }

    fn decide(&self, plan: &ActionPlan, _now: UtcTimestamp) -> Option<ActionPlan> {
        (plan.action_id == "av.scan.quick" && plan.args.get("trigger").map(String::as_str) == Some("scheduled")).then(|| plan.clone())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn plan(id: &str, args: &[(&str, &str)]) -> ActionPlan {
        ActionPlan {
            action_id: id.into(),
            args: args.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<BTreeMap<_, _>>(),
            summary: String::new(),
            items: Vec::new(),
            reboot_may_be_required: false,
            warnings: Vec::new(),
            planned_at: UtcTimestamp::now(),
        }
    }

    #[test]
    fn policies_only_approve_their_own_action() {
        let r = AvResponsePolicy::default();
        assert!(r.decide(&plan("av.quarantine", &[]), UtcTimestamp::now()).is_some());
        assert!(r.decide(&plan("av.delete", &[]), UtcTimestamp::now()).is_none());
        assert!(r.decide(&plan("av.folder_access.allow", &[]), UtcTimestamp::now()).is_none(), "only a person allows it");
        assert!(r.decide(&plan("av.behaviour.contain", &[("id", "1-2")]), UtcTimestamp::now()).is_some());
        assert!(
            r.decide(&plan("av.behaviour.release", &[("id", "1-2")]), UtcTimestamp::now()).is_none(),
            "a person releases, never the policy"
        );
        assert!(r.decide(&plan("av.net.block.undo", &[]), UtcTimestamp::now()).is_none());
        let s = AvSchedulePolicy;
        assert!(s.decide(&plan("av.scan.quick", &[("trigger", "scheduled")]), UtcTimestamp::now()).is_some());
        assert!(s.decide(&plan("av.scan.quick", &[]), UtcTimestamp::now()).is_none(), "only the scheduled scan");
        assert!(s.decide(&plan("av.scan.full", &[("trigger", "scheduled")]), UtcTimestamp::now()).is_none());
    }

    #[test]
    fn a_tried_file_is_not_offered_again() {
        let r = AvResponsePolicy::default();
        let fix = FixRef::new("av.quarantine").arg("path", "C:\\x.exe").arg("sha256", "ab");
        r.started(&fix, false);
        assert!(r.tried.lock().unwrap().contains(&("C:\\x.exe".to_string(), "ab".to_string())));
        r.started(&FixRef::new("av.behaviour.contain").arg("id", "9-9"), true);
        assert!(r.tried_behaviour.lock().unwrap().contains("9-9"));
    }
}
