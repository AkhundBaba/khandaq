//! Running an approved change outside the agent's own sandbox (Linux).
//!
//! The systemd unit keeps the agent's file system read-only except its
//! state, log, cache and runtime folders and the places the antivirus must
//! be able to quarantine from (`khandaq-agent.service`). Package installs
//! and removals legitimately write most of the OS tree, so the agent does
//! not run them itself: [`outside_agent_sandbox`] turns the command into
//! `systemd-run --wait --pipe ...`, and PID 1 runs it as a transient
//! `khandaq-change-*` unit with the ordinary root environment. The agent
//! still decides what runs (absolute program path, validated arguments,
//! after approval and an audit record), reads its output and exit status.
//!
//! This applies only when the unit says so (`KHANDAQ_UNIT_SANDBOX=1`, set
//! with `Environment=` in the unit) and `systemd-run` exists; console runs
//! and other platforms run the command unchanged.

use std::process::Command;

/// The environment variable the unit sets.
pub const UNIT_SANDBOX_ENV: &str = "KHANDAQ_UNIT_SANDBOX";
const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";

/// Whether commands that change the system must leave the agent's sandbox.
pub fn sandboxed() -> bool {
    cfg!(target_os = "linux") && std::env::var_os(UNIT_SANDBOX_ENV).is_some_and(|v| v == "1") && std::path::Path::new(SYSTEMD_RUN).exists()
}

/// `command` as `systemd-run` would run it outside the unit; unchanged
/// unless [`sandboxed`]. Program, arguments and explicitly set environment
/// variables carry over; the working directory does not (it is `/`).
pub fn outside_agent_sandbox(command: Command) -> Command {
    if !sandboxed() {
        return command;
    }
    wrap(&command)
}

/// The `systemd-run` form of `command` (exposed for tests).
pub fn wrap(command: &Command) -> Command {
    let mut run = Command::new(SYSTEMD_RUN);
    run.args(["--wait", "--pipe", "--quiet", "--collect", "--service-type=exec"]);
    run.arg("--description=Al-Khandaq approved change");
    run.arg(format!("--unit=khandaq-change-{}", std::process::id()));
    for (k, v) in command.get_envs() {
        if let Some(v) = v {
            let mut kv = std::ffi::OsString::from("--setenv=");
            kv.push(k);
            kv.push("=");
            kv.push(v);
            run.arg(kv);
        }
    }
    run.arg("--");
    run.arg(command.get_program());
    run.args(command.get_args());
    run
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_keeps_program_args_and_env() {
        let mut c = Command::new("/usr/bin/apt-get");
        c.args(["install", "-y", "--", "openssl"]).env("DEBIAN_FRONTEND", "noninteractive");
        let w = wrap(&c);
        assert_eq!(w.get_program(), SYSTEMD_RUN);
        let args: Vec<String> = w.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        let dashdash = args.iter().position(|a| a == "--").unwrap();
        assert_eq!(&args[dashdash + 1..], ["/usr/bin/apt-get", "install", "-y", "--", "openssl"]);
        assert!(args.contains(&"--setenv=DEBIAN_FRONTEND=noninteractive".to_string()));
        assert!(args.contains(&"--wait".to_string()) && args.contains(&"--pipe".to_string()));
    }

    #[test]
    fn unchanged_without_the_unit_marker() {
        if std::env::var_os(UNIT_SANDBOX_ENV).is_none() {
            let c = outside_agent_sandbox(Command::new("/bin/true"));
            assert_eq!(c.get_program(), "/bin/true");
        }
    }
}
