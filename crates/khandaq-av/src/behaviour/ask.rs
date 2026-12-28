//! Weak ransomware evidence against a trusted, signed program: freeze the
//! whole program and let a person decide ([`State::Held`]).
//!
//! | What happens | Outcome |
//! |---|---|
//! | "Let it continue" (`av.behaviour.release`) | It runs on. Weak evidence is not asked about again for this run; clear evidence still stops it |
//! | "Stop it" (`av.behaviour.contain`) | It is stopped; its signed program file stays where it is |
//! | Clear evidence while frozen | Stopped at once by the automatic response |
//! | Another program resumes it | Frozen again: only the agent's action answers |
//! | No answer | It stays frozen |
//! | It exits, the person signs out, the PC restarts | The question closes ([`settle`]) |
//! | The agent restarts after a crash | The question is still there, and so is the frozen program |
//! | The agent is stopped | The program is stopped ([`stop_held`]): resumed, nobody would watch it; left frozen, nobody could resume it |
//!
//! A run of a program is a pid with its start time, so an answer never
//! reaches a process that got the same pid later.

use super::store::{self, Detection, State};
use super::{contain, event};

/// Evidence: the program's signer. Marks a detection a person decides about.
pub const SIGNED_BY: &str = "signed_by";
/// Evidence: the top process of what is stopped or resumed.
pub const ROOT: &str = "containment_root";
/// `contained_by` when the agent stopped the program because it was stopping itself.
pub const AGENT_STOPPING: &str = "agent:stopping";

pub fn is_question(d: &Detection) -> bool {
    d.evidence.contains_key(SIGNED_BY)
}

pub fn root_of(d: &Detection) -> u32 {
    d.evidence.get(ROOT).and_then(|r| r.parse().ok()).unwrap_or(d.pid)
}

/// Whether `pid` is still the process `d` was about. A start time may differ
/// by a second between two readings.
pub fn same_run(d: &Detection, pid: u32, started: &dyn Fn(u32) -> Option<u64>) -> bool {
    match (d.started.get(&pid), started(pid)) {
        (Some(then), Some(now)) => then.abs_diff(now) <= 1,
        (None, Some(_)) => !is_question(d),
        (_, None) => false,
    }
}

/// What a person was asked (`Held`) or allowed (`Released`) about this run of `root`.
pub fn answer_in(list: &[Detection], root: u32, started: &dyn Fn(u32) -> Option<u64>) -> Option<State> {
    list.iter()
        .find(|d| is_question(d) && root_of(d) == root && matches!(d.state, State::Held | State::Released) && same_run(d, root, started))
        .map(|d| d.state)
}

pub fn answer(root: u32) -> Option<State> {
    answer_in(&store::load(), root, &crate::procs::started)
}

/// Closes a question whose program is gone. Returns whether `d` changed.
pub fn close_if_gone(d: &mut Detection, started: &dyn Fn(u32) -> Option<u64>) -> bool {
    let gone = d.state == State::Held && !d.started.keys().any(|pid| same_run(d, *pid, started));
    if gone {
        d.state = State::Ended;
    }
    gone
}

/// Closes every question whose program has exited.
pub fn settle() {
    if store::load().iter().any(|d| d.state == State::Held)
        && let Err(e) = store::update_all(|d| close_if_gone(d, &crate::procs::started))
    {
        tracing::warn!(error = %e, "could not close an answered question");
    }
}

/// A clear detection stopped the program: its open question is answered.
pub fn close_answered(by: &Detection, approver: &str) {
    let root = root_of(by);
    let _ = store::update_all(|d| {
        let same = d.state == State::Held && d.id != by.id && root_of(d) == root;
        if same {
            d.state = State::Contained;
            d.evidence.insert("contained_by".into(), approver.into());
        }
        same
    });
}

/// Which of `pids` still run. A stopped process needs a moment to be gone, so this waits up to two seconds.
fn still_running(d: &Detection, mut pids: Vec<u32>) -> Vec<u32> {
    for _ in 0..40 {
        pids.retain(|pid| same_run(d, *pid, &crate::procs::started));
        if pids.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    pids
}

/// The agent is stopping: stops what still waits for an answer.
pub fn stop_held() {
    for d in store::load().into_iter().filter(|d| d.state == State::Held) {
        let targets = super::respond::stop_targets(&d);
        for pid in &targets {
            contain::kill_tree(*pid);
        }
        let left = still_running(&d, targets);
        if !left.is_empty() {
            // Cannot be stopped: running is better than frozen for good.
            contain::resume_pids(&left);
        }
        tracing::warn!(
            program = event::file_name(&d.image).unwrap_or_default(),
            left = left.len(),
            "stopped a frozen program: the agent is stopping"
        );
        let _ = store::update(&d.id, |r| {
            r.state = if left.is_empty() { State::Contained } else { State::Failed };
            r.evidence.insert("contained_by".into(), AGENT_STOPPING.into());
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn question(state: State) -> Detection {
        let mut d = store::sample("q", state);
        d.evidence.insert(SIGNED_BY.into(), "Example Browser Inc".into());
        d.evidence.insert(ROOT.into(), "4000".into());
        d.started = [(4000, 100), (4242, 105)].into();
        d
    }

    #[test]
    fn an_answer_covers_this_run_only() {
        let list = [question(State::Released)];
        assert_eq!(answer_in(&list, 4000, &|_| Some(100)), Some(State::Released));
        assert_eq!(answer_in(&list, 4000, &|_| Some(900)), None, "started again, or another program with the same pid");
        assert_eq!(answer_in(&list, 4242, &|_| Some(105)), None, "asked about the whole program, not one of its processes");
        assert_eq!(answer_in(&[question(State::Contained)], 4000, &|_| Some(100)), None);
        assert_eq!(answer_in(&[store::sample("s", State::Released)], 4242, &|_| Some(1)), None, "an ordinary false alarm is no answer");
    }

    #[test]
    fn a_restart_keeps_the_question_while_the_program_is_there() {
        let mut d = question(State::Held);
        assert!(!close_if_gone(&mut d, &|_| Some(100)), "the agent restarted, the program is still frozen");
        assert_eq!(answer_in(std::slice::from_ref(&d), 4000, &|_| Some(100)), Some(State::Held));
        assert!(!close_if_gone(&mut d, &|p| (p == 4242).then_some(105)), "one of its processes is left to resume");
        // Signed out or restarted: the pids belong to others now.
        assert!(close_if_gone(&mut d, &|_| Some(5000)));
        assert_eq!(d.state, State::Ended);
        let mut d = question(State::Held);
        assert!(close_if_gone(&mut d, &|_| None), "it exited");
        assert!(!close_if_gone(&mut question(State::Contained), &|_| None));
    }
}
