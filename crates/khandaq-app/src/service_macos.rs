//! macOS agent service recovery through launchd and the installed agent.

use std::path::{Path, PathBuf};
use std::process::Command;

use super::{Agent, Found, SERVICE, State, Step};

const AGENT: &str = "/usr/local/libexec/al-khandaq/khandaq-agent";
const PLIST: &str = "/Library/LaunchDaemons/org.alkhandaq.agent.plist";
const LAUNCHCTL: &str = "/bin/launchctl";

// launchctl indents the job's own fields with one tab. Nested dictionaries
// contain other state/program keys that must not describe the service itself.
fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|line| line.strip_prefix('\t')?.strip_prefix(key)?.strip_prefix(" = ").map(str::trim))
}

fn parse_state(text: &str) -> State {
    match field(text, "state") {
        Some("running") => State::Running,
        Some("spawn scheduled" | "spawn pending" | "spawning" | "spawned") => State::Starting,
        Some("stopping" | "exiting" | "SIGTERMed" | "SIGKILLed") => State::Stopping,
        Some("waiting" | "exited" | "not running" | "unspawned") => State::Stopped,
        _ => State::Unknown,
    }
}

fn parse_disabled(text: &str, name: &str) -> Option<bool> {
    // An absent override means launchd uses the plist's enabled default.
    if !text.lines().any(|line| line.trim() == "disabled services = {") || text.lines().last()?.trim() != "}" {
        return None;
    }
    let key = format!("\"{name}\" => ");
    match text.lines().find_map(|line| line.trim().strip_prefix(&key)) {
        Some("disabled" | "true") => Some(true),
        Some("enabled" | "false") | None => Some(false),
        _ => None,
    }
}

pub fn installed_agent() -> Agent {
    let path = PathBuf::from(AGENT);
    Agent { present: path.is_file(), trusted: crate::elevate::unsafe_ancestor(&path).is_none(), path }
}

/// Read only, including when the daemon has been unloaded by `service stop`.
pub fn query(name: &str) -> Found {
    let unknown = Found { state: State::Unknown, disabled: false, masked: false, program_missing: false };
    let Ok(overrides) = Command::new(LAUNCHCTL).args(["print-disabled", "system"]).output() else { return unknown };
    if !overrides.status.success() {
        return unknown;
    }
    let Some(disabled) = parse_disabled(&String::from_utf8_lossy(&overrides.stdout), name) else { return unknown };
    let Ok(out) = Command::new(LAUNCHCTL).args(["print", &format!("system/{name}")]).output() else { return unknown };
    if out.status.code() == Some(113) {
        return Found { state: State::Missing, disabled, ..unknown };
    }
    if !out.status.success() {
        return unknown;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let program_missing = name == SERVICE
        && (field(&text, "program") != Some(AGENT)
            || field(&text, "path") != Some(PLIST)
            || !Path::new(AGENT).is_file()
            || crate::elevate::unsafe_ancestor(Path::new(PLIST)).is_some());
    Found { state: parse_state(&text), disabled, masked: false, program_missing }
}

fn run(program: &Path, args: &[&str]) -> Result<(), String> {
    let out = Command::new(program).args(args).output().map_err(|e| format!("cannot run {}: {e}", program.display()))?;
    if out.status.success() {
        return Ok(());
    }
    let said = String::from_utf8_lossy(if out.stderr.is_empty() { &out.stdout } else { &out.stderr }).trim().to_owned();
    Err(format!("`{} {}` failed ({}): {said}", program.display(), args.join(" "), out.status))
}

/// Runs as root through the same protected approval helper as fixes.
pub fn apply(step: Step, agent: &Path) -> Result<(), String> {
    // Recheck immediately before every operation, including after a stop.
    if agent != Path::new(AGENT) || !agent.is_file() || crate::elevate::unsafe_ancestor(agent).is_some() {
        return Err("the installed agent is missing or not protected; run the Al-Khandaq installer again".into());
    }
    let service = format!("system/{SERVICE}");
    match step {
        Step::Register | Step::Repoint => {
            // A disabled override survives bootout and reinstall. Enable before
            // the agent writes its fixed plist and bootstraps the daemon.
            run(Path::new(LAUNCHCTL), &["enable", &service])?;
            run(agent, &["service", "install"])
        }
        Step::Enable => run(Path::new(LAUNCHCTL), &["enable", &service]),
        Step::Stop => {
            if query(SERVICE).state == State::Missing {
                return Ok(());
            }
            run(agent, &["service", "stop"])
        }
        Step::Start => {
            let found = query(SERVICE);
            if found.program_missing {
                return Err("the agent service configuration changed; repair Al-Khandaq".into());
            }
            if found.state == State::Running {
                return Ok(());
            }
            // The bootstrap operation reads this plist as root.
            if crate::elevate::unsafe_ancestor(Path::new(PLIST)).is_some() {
                return Err("the agent service configuration is missing or not protected; repair Al-Khandaq".into());
            }
            run(agent, &["service", "start"])
        }
    }
}

pub fn reinstall() -> Result<(), String> {
    Err("run the Al-Khandaq installer again".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_job_state_without_confusing_nested_fields() {
        assert_eq!(parse_state("system/test = {\n\tstate = running\n\tcoalition = {\n\t\tstate = waiting\n\t}\n}"), State::Running);
        assert_eq!(parse_state("system/test = {\n\tcoalition = {\n\t\tstate = running\n\t}\n}"), State::Unknown);
        for state in ["spawn scheduled", "spawn pending", "spawning", "spawned"] {
            assert_eq!(parse_state(&format!("\tstate = {state}\n")), State::Starting);
        }
        assert_eq!(parse_state("\tstate = exiting\n"), State::Stopping);
        assert_eq!(parse_state("\tstate = SIGTERMed\n"), State::Stopping);
        for state in ["waiting", "exited", "not running", "unspawned"] {
            assert_eq!(parse_state(&format!("\tstate = {state}\n")), State::Stopped);
        }
        assert_eq!(parse_state("\tstate = future-state\n"), State::Unknown);
    }

    #[test]
    fn reads_only_the_requested_disabled_override() {
        let text = "\tdisabled services = {\n\t\t\"org.alkhandaq.agent\" => disabled\n\t\t\"other\" => enabled\n\t}\n";
        assert_eq!(parse_disabled(text, SERVICE), Some(true));
        assert_eq!(parse_disabled(text, "other"), Some(false));
        assert_eq!(parse_disabled(text, "absent"), Some(false));
        assert_eq!(parse_disabled(&text.replace("disabled\n", "true\n"), SERVICE), Some(true));
        assert_eq!(parse_disabled(&text.replace("disabled\n", "unexpected\n"), SERVICE), None);
        assert_eq!(parse_disabled("permission denied", SERVICE), None);
        assert_eq!(parse_disabled("disabled services = {", SERVICE), None);
    }

    #[test]
    fn an_unprotected_agent_cannot_be_used_for_any_step() {
        let file = std::env::current_exe().unwrap();
        for step in [Step::Register, Step::Repoint, Step::Enable, Step::Stop, Step::Start] {
            assert!(apply(step, &file).is_err());
        }
    }

    #[test]
    fn reads_the_live_system_domain_without_administrator_rights() {
        assert_eq!(query("org.alkhandaq.test-service-that-does-not-exist").state, State::Missing);
        assert_eq!(query("com.apple.syslogd").state, State::Running);
    }
}
