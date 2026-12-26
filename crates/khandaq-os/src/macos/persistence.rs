//! `os.persistence.services` on macOS: third-party launchd jobs, the way
//! programs (and malware) start themselves at boot or login. Apple's own jobs
//! live under `/System` and are not listed.

use khandaq_core::finding::Watched;
use khandaq_core::{Check, CheckMeta, Finding, Severity};
use serde::Deserialize;

use super::{Spec, probe};
use crate::linux::join_capped;
use crate::util::with_severity;

/// System-wide daemons and agents; users' `~/Library/LaunchAgents` are added at run time.
pub const LAUNCH_DIRS: &[&str] = &["/Library/LaunchDaemons", "/Library/LaunchAgents"];

/// Home folders whose `Library/LaunchAgents` to read: every account under
/// `/Users` when running as root (the agent), else only the caller's own.
pub fn user_agent_dirs(elevated: bool, users: &[String], home: Option<&str>) -> Vec<String> {
    if elevated {
        users
            .iter()
            .filter(|u| !u.starts_with('.') && u.as_str() != "Shared" && u.as_str() != "Guest")
            .map(|u| format!("/Users/{u}/Library/LaunchAgents"))
            .collect()
    } else {
        home.map(|h| format!("{}/Library/LaunchAgents", h.trim_end_matches('/'))).into_iter().collect()
    }
}

/// Places a legitimate installer would not run a program from.
const SUSPICIOUS: &[&str] = &["/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/folders/", "/Users/Shared/", "/Downloads/"];

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Spec {
            id: "os.persistence.services",
            title: "Launch daemons and agents",
            severity: Severity::Info,
            description: "Third-party programs that launchd starts at boot (daemons) or at any user's login (agents).",
            requires_admin: false,
            interval_mins: 60,
        }
        .build(probe!(live::launch_items)),
    ]
}

/// The fields of a launchd plist that say what runs.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct LaunchJob {
    #[serde(rename = "Label", default)]
    #[allow(dead_code)] // Read from the plist; findings name the file instead.
    pub label: String,
    #[serde(rename = "Program")]
    pub program: Option<String>,
    #[serde(rename = "ProgramArguments", default)]
    pub arguments: Vec<String>,
    #[serde(rename = "Disabled", default)]
    pub disabled: bool,
}

impl LaunchJob {
    pub fn command(&self) -> String {
        match (&self.program, self.arguments.is_empty()) {
            (Some(p), true) => p.clone(),
            (Some(p), false) => format!("{p} {}", self.arguments[1..].join(" ")).trim_end().to_string(),
            (None, _) => self.arguments.join(" "),
        }
    }
}

/// Parses `plutil -convert json -o - <plist>`.
pub fn parse_job(json: &str) -> Option<LaunchJob> {
    serde_json::from_str(json).ok()
}

/// A job runs a program from a temporary, shared or hidden location.
pub fn suspicious(command: &str) -> bool {
    SUSPICIOUS.iter().any(|d| command.contains(d)) || command.split_whitespace().next().is_some_and(|p| p.contains("/."))
}

/// One summary finding over `(plist path, job)` pairs. Disabled jobs, and
/// empty ones that name no program (updaters leave `{}` stubs behind), run
/// nothing: they are counted, not listed.
pub fn evaluate(meta: &CheckMeta, entries: &[(String, LaunchJob)], unreadable: &[String]) -> Finding {
    let runs = |j: &LaunchJob| !j.disabled && !j.command().is_empty();
    let active: Vec<&(String, LaunchJob)> = entries.iter().filter(|(_, j)| runs(j)).collect();
    let lines: Vec<String> = active.iter().map(|(path, j)| format!("{path}: {}", j.command())).collect();
    let flagged: Vec<String> =
        active.iter().filter(|(_, j)| suspicious(&j.command())).map(|(path, j)| format!("{path}: {}", j.command())).collect();
    let mut f = if flagged.is_empty() {
        meta.pass(format!("{} third-party launch daemons and agents", active.len()))
            .key("sum.os.persistence.services.mac_count", &[("n", &active.len().to_string())])
    } else {
        with_severity(
            meta.warn(format!(
                "{} of {} launch daemons and agents run a program from a temporary or hidden location",
                flagged.len(),
                active.len()
            ))
            .key("sum.os.persistence.services.mac_suspicious", &[("n", &flagged.len().to_string()), ("total", &active.len().to_string())])
            .evidence("suspicious", join_capped(&flagged, 20))
            .remediation(
                "Check where these came from; remove the .plist file (and the program) of any you do not recognise, then restart.",
            ),
            Severity::Medium,
        )
    };
    f = f.evidence("entries", join_capped(&lines, 40));
    f.watched = active.iter().map(|(path, j)| Watched::new(path, path).state("command", j.command())).collect();
    let idle = entries.len() - active.len();
    if idle > 0 {
        f = f.evidence("disabled_or_empty", idle);
    }
    if !unreadable.is_empty() {
        f = f.evidence("unreadable", join_capped(unreadable, 20));
    }
    f
}

#[cfg(target_os = "macos")]
mod live {
    use std::path::PathBuf;
    use std::time::Duration;

    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};

    use super::{LAUNCH_DIRS, evaluate, parse_job, user_agent_dirs};
    use crate::macos::sys;

    pub fn launch_items(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let mut dirs: Vec<PathBuf> = LAUNCH_DIRS.iter().map(PathBuf::from).collect();
        let home = std::env::var("HOME").ok();
        dirs.extend(user_agent_dirs(ctx.is_elevated, &sys::list_dir("/Users"), home.as_deref()).into_iter().map(PathBuf::from));
        let (mut entries, mut unreadable) = (Vec::new(), Vec::new());
        for dir in dirs {
            for name in sys::list_dir(&dir).into_iter().filter(|n| n.ends_with(".plist")) {
                let path = dir.join(&name).to_string_lossy().into_owned();
                let job = sys::run("plutil", &["-convert", "json", "-o", "-", &path], Duration::from_secs(10))
                    .ok()
                    .filter(|o| o.ok())
                    .and_then(|o| parse_job(&o.stdout));
                match job {
                    Some(job) => entries.push((path, job)),
                    None => unreadable.push(path),
                }
            }
        }
        Ok(vec![evaluate(meta, &entries, &unreadable)])
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;
    use crate::macos::tests::meta;

    // Shapes seen on a Mac: Program only (Docker), ProgramArguments only (Homebrew).
    const DOCKER: &str = r#"{"Label":"com.docker.vmnetd","Program":"/Library/PrivilegedHelperTools/com.docker.vmnetd","ProgramArguments":["/Library/PrivilegedHelperTools/com.docker.vmnetd"],"KeepAlive":true}"#;
    const REDIS: &str = r#"{"Label":"homebrew.mxcl.redis","ProgramArguments":["/opt/homebrew/opt/redis/bin/redis-server","/opt/homebrew/etc/redis.conf"],"RunAtLoad":true}"#;
    const DROPPER: &str = r#"{"Label":"com.update.helper","ProgramArguments":["/bin/sh","-c","/Users/Shared/.u/run"]}"#;

    #[test]
    fn commands() {
        assert_eq!(parse_job(DOCKER).unwrap().command(), "/Library/PrivilegedHelperTools/com.docker.vmnetd");
        assert_eq!(parse_job(REDIS).unwrap().command(), "/opt/homebrew/opt/redis/bin/redis-server /opt/homebrew/etc/redis.conf");
        assert!(suspicious(&parse_job(DROPPER).unwrap().command()));
        assert!(suspicious("/Users/a/.hidden/agent --run"));
        assert!(!suspicious("/Applications/Docker.app/Contents/MacOS/com.docker.backend"));
        assert!(parse_job("not json").is_none());
    }

    #[test]
    fn whose_agents_are_read() {
        let users: Vec<String> = ["Shared", ".localized", "example5", "example2", "Guest"].iter().map(|s| s.to_string()).collect();
        assert_eq!(
            user_agent_dirs(true, &users, Some("/var/root")),
            vec!["/Users/example5/Library/LaunchAgents", "/Users/example2/Library/LaunchAgents"]
        );
        assert_eq!(user_agent_dirs(false, &users, Some("/Users/example5/")), vec!["/Users/example5/Library/LaunchAgents"]);
        assert!(user_agent_dirs(false, &users, None).is_empty());
    }

    #[test]
    fn evaluation() {
        let m = meta(Severity::Info);
        let job = |j: &str| parse_job(j).unwrap();
        let clean =
            vec![("/Library/LaunchDaemons/a.plist".to_string(), job(DOCKER)), ("~/Library/LaunchAgents/b.plist".to_string(), job(REDIS))];
        let f = evaluate(&m, &clean, &[]);
        assert_eq!((f.status, f.summary.as_str()), (Status::Pass, "2 third-party launch daemons and agents"));

        let mut bad = clean.clone();
        bad.push(("/Library/LaunchAgents/c.plist".to_string(), job(DROPPER)));
        let f = evaluate(&m, &bad, &["/Library/LaunchAgents/broken.plist".to_string()]);
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Medium));
        assert!(f.evidence.contains_key("unreadable"));

        let mut off = job(DROPPER);
        off.disabled = true;
        let f = evaluate(&m, &[("x".into(), off), ("stub".into(), job("{}"))], &[]);
        assert_eq!(
            (f.status, f.summary.as_str()),
            (Status::Pass, "0 third-party launch daemons and agents"),
            "disabled and empty jobs do not run"
        );
        assert_eq!(f.evidence["disabled_or_empty"], "2");
    }
}
