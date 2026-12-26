//! Freezing for a decision, on real processes this test starts itself: what
//! each answer, a restart and a stopping agent do to them.
//!
//! One test in a file of its own: it moves the data folder for the whole process.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use khandaq_av::behaviour::respond::{Contain, Release, auto_candidates};
use khandaq_av::behaviour::store::{self, Detection, State};
use khandaq_av::behaviour::{ask, contain};
use khandaq_av::procs;
use khandaq_core::{Action, CheckContext, OutcomeStatus};

/// The program that is frozen: writes a byte every 20 ms.
#[test]
#[ignore = "started by the other test"]
fn ticker() {
    let Some(file) = std::env::var_os("KHANDAQ_TEST_TICKS") else { return };
    for n in 1..3_000 {
        std::fs::write(&file, vec![b'.'; n]).unwrap();
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn ticks(file: &Path) -> u64 {
    std::fs::metadata(file).map_or(0, |m| m.len())
}

fn runs(file: &Path) -> bool {
    let before = ticks(file);
    std::thread::sleep(Duration::from_millis(600));
    ticks(file) != before
}

struct Program(Child);
impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts the program, freezes it and records the question.
fn frozen(id: &str, file: &Path) -> Program {
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "ticker"])
        .env("KHANDAQ_TEST_TICKS", file)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    let program = Program(child);
    for _ in 0..100 {
        if ticks(file) > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(runs(file));
    let suspended: Vec<u32> = contain::suspend_tree(pid).into_iter().filter(|t| t.ok).map(|t| t.pid).collect();
    assert!(suspended.contains(&pid));
    // Freezing twice must not need resuming twice.
    contain::suspend_tree(pid);
    std::thread::sleep(Duration::from_millis(100));
    assert!(!runs(file), "nothing more is written");
    let started: BTreeMap<u32, u64> = suspended.iter().filter_map(|p| Some((*p, procs::started(*p)?))).collect();
    let d: Detection = serde_json::from_value(serde_json::json!({
        "id": id, "at": khandaq_time::UtcTimestamp::now(), "kind": "ransomware", "title": "t", "level": "critical",
        "rule_author": "Al-Khandaq", "rule_license": "GPL-3.0-only", "pid": pid, "image": std::env::current_exe().unwrap(),
        "tree": [], "summary": "s", "state": "held", "suspended": suspended, "started": started,
        "evidence": {(ask::SIGNED_BY): "Example Browser Inc", (ask::ROOT): pid.to_string()},
    }))
    .unwrap();
    store::record(d).unwrap();
    program
}

fn answer(action: &dyn Action, args: &[(&str, &str)]) -> Result<OutcomeStatus, String> {
    let ctx = CheckContext::detect();
    let args = args.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    let plan = action.plan(&ctx, &args).map_err(|e| e.to_string())?;
    assert!(!plan.warnings.is_empty(), "says what the answer means");
    let out = action.apply(&ctx, &plan, r"PC\admin", &|_| {}, &|| false).map_err(|e| e.to_string())?;
    Ok(out.status)
}

#[test]
fn every_way_a_question_ends() {
    let dir = tempfile::tempdir().unwrap();
    // SAFETY: no other thread of this process reads or changes the environment now.
    unsafe { std::env::set_var("KHANDAQ_AV_DIR", dir.path()) };
    let state = |id: &str| store::get(id).unwrap().state;
    let file = |id: &str| dir.path().join(format!("{id}.ticks"));

    // No answer, and the agent restarts: still frozen, still asked, never stopped by the policy.
    let mut p = frozen("continue", &file("continue"));
    ask::settle();
    assert_eq!(state("continue"), State::Held);
    assert_eq!(ask::answer(p.0.id()), Some(State::Held));
    assert!(auto_candidates(&store::load(), &Default::default(), &Default::default()).is_empty());

    // "Let it continue": this run only, never an exemption.
    let e = answer(&Release::new(), &[("id", "continue"), ("allow", "1")]).unwrap_err();
    assert!(e.contains("only the program as it runs now"), "{e}");
    assert_eq!(answer(&Release::new(), &[("id", "continue")]), Ok(OutcomeStatus::Succeeded));
    assert!(runs(&file("continue")));
    assert_eq!(ask::answer(p.0.id()), Some(State::Released));
    assert!(khandaq_av::config::AvConfig::load().behaviour.allow_programs.is_empty());
    p.0.kill().unwrap();
    p.0.wait().unwrap();
    assert_eq!(ask::answer(p.0.id()), None, "the run is over");

    // "Stop it": gone, its program file left in place.
    let mut p = frozen("stop", &file("stop"));
    assert_eq!(answer(&Contain::new(), &[("id", "stop")]), Ok(OutcomeStatus::Succeeded));
    assert!(!p.0.wait().unwrap().success());
    assert_eq!((state("stop"), store::get("stop").unwrap().quarantined), (State::Contained, None));
    assert!(std::env::current_exe().unwrap().is_file());

    // It exits, or the person signs out: nothing is left to answer.
    let mut p = frozen("exit", &file("exit"));
    p.0.kill().unwrap();
    p.0.wait().unwrap();
    ask::settle();
    assert_eq!(state("exit"), State::Ended);

    // The agent stops: so does the program, neither running unwatched nor frozen for good.
    let mut p = frozen("agent", &file("agent"));
    ask::stop_held();
    assert!(!p.0.wait().unwrap().success());
    let d = store::get("agent").unwrap();
    assert_eq!((d.state, d.evidence.get("contained_by").map(String::as_str)), (State::Contained, Some(ask::AGENT_STOPPING)));
}
