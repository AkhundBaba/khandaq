//! Responding to behaviour detections:
//!
//! | Action | What |
//! |--------|------|
//! | `av.behaviour.contain` | Stop the detected process tree and quarantine its program |
//! | `av.behaviour.release` | False alarm: resume what was frozen, optionally allow the program |
//! | `av.net.block` / `av.net.block.undo` | Firewall rule blocking a C2 address, and its rollback |
//!
//! The agent's `av-response` policy plans `av.behaviour.contain` on its own
//! for detections the monitor froze ([`auto_candidates`]), and `av.net.block`
//! for C2 detections when `block_c2` is on. Both run without a licence,
//! like quarantine.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use khandaq_core::{
    Action, ActionMeta, ActionOutcome, ActionPlan, CheckContext, CheckError, Domain, FixRef, ItemOutcome, PlanItem, Progress, Targets,
};
use khandaq_time::UtcTimestamp;

use super::store::{self, Detection, Kind, State};
use super::{ask, contain};
use crate::quarantine::{self as qstore, Quarantine, Reason};

fn arg<'a>(args: &'a BTreeMap<String, String>, key: &str) -> Result<&'a str, CheckError> {
    args.get(key).map(|s| s.trim()).filter(|s| !s.is_empty()).ok_or_else(|| CheckError::Other(format!("missing argument `{key}`")))
}

pub(crate) fn finish(meta: &ActionMeta, started: khandaq_time::UtcTimestamp, approved_by: &str, items: Vec<ItemOutcome>) -> ActionOutcome {
    ActionOutcome {
        action_id: meta.id.into(),
        status: ActionOutcome::status_from(&items),
        started_at: started,
        finished_at: UtcTimestamp::now(),
        items,
        reboot_required: false,
        approved_by: approved_by.into(),
    }
}

fn norm(p: &str) -> String {
    let p = p.replace('\\', "/");
    if cfg!(windows) { p.to_lowercase() } else { p }
}

/// Whether a detected program may be moved into quarantine: not part of the
/// operating system, not an installed signed program, not Al-Khandaq. A
/// LOLBin like `powershell.exe` is stopped but never quarantined.
pub fn quarantinable(image: &Path) -> Result<(), String> {
    if !image.is_file() {
        return Err("the program file is gone".into());
    }
    let p = norm(&image.to_string_lossy());
    let system: Vec<String> = if cfg!(windows) {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        let pf86 = std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".into());
        vec![norm(&root), norm(&pf), norm(&pf86)]
    } else {
        ["/usr/", "/bin/", "/sbin/", "/lib", "/System/", "/Applications/", "/opt/"].iter().map(|s| s.to_string()).collect()
    };
    if system.iter().any(|s| p.starts_with(s.as_str())) {
        return Err("it is part of the operating system or an installed program; stopped but not quarantined".into());
    }
    if let Ok(me) = std::env::current_exe()
        && norm(&me.to_string_lossy()) == p
    {
        return Err("it is Al-Khandaq itself".into());
    }
    if crate::trust::signer(image).is_some_and(|s| s.microsoft) {
        return Err("it is signed by Microsoft; stopped but not quarantined".into());
    }
    Ok(())
}

/// The processes to stop (or resume) for a detection: its tree, plus anything
/// frozen. A pid that belongs to another program by now is left alone.
pub(crate) fn stop_targets(d: &Detection) -> Vec<u32> {
    stop_targets_in(d, &crate::procs::snapshot(), &crate::procs::started)
}

fn stop_targets_in(d: &Detection, snap: &[crate::procs::ProcInfo], started: &dyn Fn(u32) -> Option<u64>) -> Vec<u32> {
    let root = ask::root_of(d);
    let alive = |pid: u32| snap.iter().find(|p| p.pid == pid);
    let image_ok = |pid: u32| {
        let want = d.tree.iter().find(|n| n.pid == pid).map(|n| norm(&n.image));
        match (alive(pid), want) {
            (Some(p), Some(w)) if !w.is_empty() => p.exe.as_ref().is_none_or(|e| norm(&e.to_string_lossy()) == w),
            (Some(_), _) => true,
            (None, _) => false,
        }
    };
    // A question may wait for days: there the start time decides.
    let ours = |pid: u32| !ask::is_question(d) || ask::same_run(d, pid, started);
    let mut out: Vec<u32> = Vec::new();
    if image_ok(root) && ours(root) {
        out.extend(contain::group(snap, root));
    }
    for pid in &d.suspended {
        if alive(*pid).is_some() && ours(*pid) && !out.contains(pid) {
            out.push(*pid);
        }
    }
    out
}

/// `av.behaviour.contain`: stops a detected process tree and quarantines its program.
pub struct Contain {
    meta: ActionMeta,
    store: Quarantine,
}

impl Contain {
    pub fn new() -> Self {
        Self::with_store(Quarantine::system())
    }

    pub fn with_store(store: Quarantine) -> Self {
        Self {
            meta: ActionMeta {
                id: "av.behaviour.contain",
                title: "Stop a detected program",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                description: "Stops the process a behaviour detection flagged, with everything it started, and quarantines its program file when that is safe.",
                requires_admin: true,
                reversible: false,
            },
            store,
        }
    }
}

impl Default for Contain {
    fn default() -> Self {
        Self::new()
    }
}

impl Action for Contain {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, _ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let id = arg(args, "id")?;
        let d = store::get(id).ok_or_else(|| CheckError::Other(format!("no behaviour detection {id}")))?;
        let snap = crate::procs::snapshot();
        let mut items: Vec<PlanItem> = stop_targets(&d)
            .into_iter()
            .map(|pid| {
                let name = snap.iter().find(|p| p.pid == pid).map(|p| p.name.clone()).unwrap_or_default();
                PlanItem { name: format!("{name} (process {pid})"), from: Some("running".into()), to: Some("stopped".into()) }
            })
            .collect();
        let mut args = args.clone();
        let mut warnings = Vec::new();
        let image = PathBuf::from(&d.image);
        match quarantinable(&image) {
            _ if ask::is_question(&d) => {
                warnings
                    .push("Work not saved in this program is lost. Its program file stays where it is, so it can be started again.".into());
            }
            Ok(()) => {
                let (sha, size) = qstore::fingerprint(&image).map_err(|e| CheckError::Other(format!("{}: {e}", image.display())))?;
                args.insert("sha256".into(), sha.clone());
                args.insert("path".into(), d.image.clone());
                items.push(PlanItem {
                    name: d.image.clone(),
                    from: Some(format!("{size} bytes, SHA-256 {sha}")),
                    to: Some(self.store.root().display().to_string()),
                });
            }
            Err(why) if !d.image.is_empty() => warnings.push(format!("{}: {why}", d.image)),
            Err(_) => {}
        }
        Ok(ActionPlan {
            action_id: self.meta.id.into(),
            args,
            summary: format!("Stop {} and what it started", super::event::file_name(&d.image).unwrap_or("the detected program")),
            items,
            reboot_may_be_required: false,
            warnings,
            planned_at: UtcTimestamp::now(),
        })
    }

    fn apply(
        &self,
        _ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        progress: &dyn Fn(Progress),
        _cancelled: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        let started = UtcTimestamp::now();
        let id = arg(&plan.args, "id")?;
        let d = store::get(id).ok_or_else(|| CheckError::Other(format!("no behaviour detection {id}")))?;
        // The exception may have been added after the detection: honour it
        // here too, so neither the stop nor the quarantine happens.
        if excepted(&d.image) {
            contain::resume_pids(&d.suspended);
            let _ = store::update(id, |r| r.state = State::Allowed);
            let item = ItemOutcome {
                name: d.image.clone(),
                succeeded: true,
                detail: Some("left alone: the user made an exception for it".into()),
            };
            return Ok(finish(&self.meta, started, approved_by, vec![item]));
        }
        progress(Progress { current: d.image.clone(), done: 0, total: 2 });
        let mut items = Vec::new();
        let targets = stop_targets(&d);
        let snap = crate::procs::snapshot();
        for pid in &targets {
            let name = snap.iter().find(|p| p.pid == *pid).map(|p| p.name.clone()).unwrap_or_default();
            // A short-lived process (a compiler) often exits between the
            // snapshot and the kill: gone counts as stopped.
            let ok =
                contain::kill_tree(*pid).iter().any(|t| t.pid == *pid && t.ok) || !crate::procs::snapshot().iter().any(|p| p.pid == *pid);
            items.push(ItemOutcome {
                name: format!("{name} (process {pid})"),
                succeeded: ok,
                detail: Some(if ok { "stopped" } else { "could not be stopped" }.into()),
            });
        }
        if items.is_empty() {
            items.push(ItemOutcome { name: format!("process {}", d.pid), succeeded: true, detail: Some("had already exited".into()) });
        }
        let mut quarantined = None;
        if let (Some(path), Some(sha)) = (plan.args.get("path"), plan.args.get("sha256")) {
            // Give the OS a moment to release the image of a just-killed process.
            std::thread::sleep(std::time::Duration::from_millis(500));
            let path = PathBuf::from(path);
            let reason = Reason {
                rule: Some(d.title.clone()),
                rule_source: Some(format!("behaviour: {}", d.rule_author)),
                detected_by: Some(super::MONITOR_ID.into()),
            };
            let mut result = self.store.quarantine(&path, sha, reason.clone());
            for _ in 0..4 {
                if result.is_ok() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(500));
                result = self.store.quarantine(&path, sha, reason.clone());
            }
            items.push(match result {
                Ok(q) => {
                    quarantined = Some(q.id.clone());
                    ItemOutcome { name: path.display().to_string(), succeeded: true, detail: Some(format!("quarantined as {}", q.id)) }
                }
                Err(e) => ItemOutcome { name: path.display().to_string(), succeeded: false, detail: Some(e.to_string()) },
            });
        }
        let ok = items.iter().all(|i| i.succeeded);
        let _ = store::update(id, |r| {
            r.state = if ok { State::Contained } else { State::Failed };
            r.quarantined = quarantined.clone().or(r.quarantined.take());
            r.evidence.insert("contained_by".into(), approved_by.into());
        });
        if ok {
            ask::close_answered(&d, approved_by);
        }
        progress(Progress { current: d.image.clone(), done: 2, total: 2 });
        Ok(finish(&self.meta, started, approved_by, items))
    }
}

/// Whether the user excepted `image`: behaviour allowlist or scanner exclusion.
fn excepted(image: &str) -> bool {
    super::on_allow_list(image, &crate::config::AvConfig::load().behaviour.allow_programs) || super::excluded_by_settings(image)
}

/// `av.behaviour.release`: resumes frozen processes; `allow=1` also adds the
/// program to the behaviour allowlist.
pub struct Release {
    meta: ActionMeta,
}

impl Release {
    pub fn new() -> Self {
        Self {
            meta: ActionMeta {
                id: "av.behaviour.release",
                title: "Mark a behaviour detection as a false alarm",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                description: "Resumes processes behaviour protection froze and, if asked, stops flagging that program.",
                requires_admin: true,
                reversible: false,
            },
        }
    }
}

impl Default for Release {
    fn default() -> Self {
        Self::new()
    }
}

impl Action for Release {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, _ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let id = arg(args, "id")?;
        let d = store::get(id).ok_or_else(|| CheckError::Other(format!("no behaviour detection {id}")))?;
        let question = d.state == State::Held;
        let frozen = if question { stop_targets(&d) } else { d.suspended.clone() };
        if question && frozen.is_empty() {
            return Err(CheckError::Other("this program has already closed, so there is nothing to continue".into()));
        }
        let mut items: Vec<PlanItem> = frozen
            .iter()
            .map(|pid| PlanItem { name: format!("process {pid}"), from: Some("frozen".into()), to: Some("running".into()) })
            .collect();
        let mut warnings = Vec::new();
        if question && args.get("allow").is_some_and(|v| v == "1" || v == "true") {
            return Err(CheckError::Other("this answer covers only the program as it runs now; leave `allow` out".into()));
        }
        if question {
            warnings.push(
                "If this is ransomware, it goes on encrypting files. This covers only the program as it runs now: \
                 Al-Khandaq still stops it on clear signs, and asks again after it is started anew."
                    .into(),
            );
        }
        if args.get("allow").is_some_and(|v| v == "1" || v == "true") && !d.image.is_empty() {
            items.push(PlanItem { name: d.image.clone(), from: None, to: Some("allowed by behaviour protection".into()) });
        }
        Ok(ActionPlan {
            action_id: self.meta.id.into(),
            args: args.clone(),
            summary: format!(
                "{} {}",
                if question { "Let it continue:" } else { "Release" },
                super::event::file_name(&d.image).unwrap_or("the program")
            ),
            items,
            reboot_may_be_required: false,
            warnings,
            planned_at: UtcTimestamp::now(),
        })
    }

    fn apply(
        &self,
        _ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        _p: &dyn Fn(Progress),
        _c: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        let started = UtcTimestamp::now();
        let id = arg(&plan.args, "id")?;
        let d = store::get(id).ok_or_else(|| CheckError::Other(format!("no behaviour detection {id}")))?;
        let question = d.state == State::Held;
        let frozen = if question { stop_targets(&d) } else { d.suspended.clone() };
        if question {
            // The answer first: a process that runs without one is frozen again.
            store::update(id, |r| r.state = State::Released).map_err(|e| CheckError::Other(format!("could not record the answer: {e}")))?;
        }
        let resumed = contain::resume_pids(&frozen);
        let mut items: Vec<ItemOutcome> = resumed
            .iter()
            .map(|t| ItemOutcome {
                name: format!("{} (process {})", t.name, t.pid),
                succeeded: t.ok,
                detail: Some(if t.ok { "resumed" } else { "could not be resumed" }.into()),
            })
            .collect();
        // Still frozen, whole or in part: the question stays, to be answered again.
        let stuck = question && resumed.iter().any(|t| !t.ok && crate::procs::started(t.pid).is_some());
        let want_allow = plan.args.get("allow").is_some_and(|v| v == "1" || v == "true") && !d.image.is_empty();
        let learning = crate::config::AvConfig::load().behaviour.learning(UtcTimestamp::now());
        if want_allow && learning && super::image_matches_rule(&d.image) {
            items.push(ItemOutcome {
                name: d.image.clone(),
                succeeded: false,
                detail: Some("not added to the allowlist: this program matches a detection rule and learning mode is on".into()),
            });
        } else if want_allow {
            let mut cfg = crate::config::AvConfig::load_local();
            if !cfg.behaviour.allow_programs.iter().any(|a| a.eq_ignore_ascii_case(&d.image)) {
                cfg.behaviour.allow_programs.push(d.image.clone());
            }
            let saved = cfg.save();
            items.push(ItemOutcome {
                name: d.image.clone(),
                succeeded: saved.is_ok(),
                detail: Some(saved.err().map_or("allowed".into(), |e| e.to_string())),
            });
        }
        let _ = store::update(id, |r| {
            r.state = if stuck { State::Held } else { State::Released };
            r.evidence.insert("released_by".into(), approved_by.into());
        });
        if items.is_empty() {
            items.push(ItemOutcome { name: id.into(), succeeded: true, detail: Some("marked as a false alarm".into()) });
        }
        Ok(finish(&self.meta, started, approved_by, items))
    }
}

// ------------------------------------------------------------- firewall

/// Firewall rule name for a blocked address (also how the undo finds it).
pub fn rule_name(ip: &str) -> String {
    format!("Al-Khandaq C2 block {ip}")
}

fn valid_ip(s: &str) -> Result<std::net::IpAddr, CheckError> {
    s.parse().map_err(|_| CheckError::Other(format!("`{s}` is not an IP address")))
}

/// The command that adds (or removes) the block, per OS.
pub fn block_command(ip: &str, add: bool) -> Result<(String, Vec<String>), CheckError> {
    let ip = valid_ip(ip)?.to_string();
    let name = rule_name(&ip);
    if cfg!(windows) {
        let args = if add {
            vec![
                "advfirewall".into(),
                "firewall".into(),
                "add".into(),
                "rule".into(),
                format!("name={name}"),
                "dir=out".into(),
                "action=block".into(),
                format!("remoteip={ip}"),
            ]
        } else {
            vec!["advfirewall".into(), "firewall".into(), "delete".into(), "rule".into(), format!("name={name}")]
        };
        Ok(("netsh".into(), args))
    } else if cfg!(target_os = "linux") {
        let tool = if ip.contains(':') { "ip6tables" } else { "iptables" };
        let op = if add { "-I" } else { "-D" };
        Ok((
            tool.into(),
            vec![
                op.into(),
                "OUTPUT".into(),
                "-d".into(),
                ip,
                "-j".into(),
                "DROP".into(),
                "-m".into(),
                "comment".into(),
                "--comment".into(),
                name,
            ],
        ))
    } else {
        Err(CheckError::Other("blocking an address needs pf rules, which Al-Khandaq does not manage on macOS yet".into()))
    }
}

pub struct NetBlock {
    meta: ActionMeta,
    add: bool,
}

impl NetBlock {
    pub fn block() -> Self {
        Self {
            add: true,
            meta: ActionMeta {
                id: "av.net.block",
                title: "Block a botnet server address",
                domain: Domain::Network,
                targets: Targets::EVERYWHERE,
                description: "Adds an outbound firewall rule that blocks the address in `ip`. Undo with av.net.block.undo.",
                requires_admin: true,
                reversible: true,
            },
        }
    }

    pub fn undo() -> Self {
        Self {
            add: false,
            meta: ActionMeta {
                id: "av.net.block.undo",
                title: "Remove a botnet server block",
                domain: Domain::Network,
                targets: Targets::EVERYWHERE,
                description: "Removes the firewall rule av.net.block added for the address in `ip`.",
                requires_admin: true,
                reversible: true,
            },
        }
    }
}

impl Action for NetBlock {
    fn meta(&self) -> &ActionMeta {
        &self.meta
    }

    fn plan(&self, _ctx: &CheckContext, args: &BTreeMap<String, String>) -> Result<ActionPlan, CheckError> {
        let ip = valid_ip(arg(args, "ip")?)?.to_string();
        let (prog, a) = block_command(&ip, self.add)?;
        Ok(ActionPlan {
            action_id: self.meta.id.into(),
            args: args.clone(),
            summary: if self.add { format!("Block connections to {ip}") } else { format!("Allow connections to {ip} again") },
            items: vec![PlanItem {
                name: rule_name(&ip),
                from: Some(format!("{prog} {}", a.join(" "))),
                to: Some(if self.add { "blocked" } else { "removed" }.into()),
            }],
            reboot_may_be_required: false,
            warnings: Vec::new(),
            planned_at: UtcTimestamp::now(),
        })
    }

    fn apply(
        &self,
        _ctx: &CheckContext,
        plan: &ActionPlan,
        approved_by: &str,
        _p: &dyn Fn(Progress),
        _c: &dyn Fn() -> bool,
    ) -> Result<ActionOutcome, CheckError> {
        let started = UtcTimestamp::now();
        let ip = valid_ip(arg(&plan.args, "ip")?)?.to_string();
        let (prog, a) = block_command(&ip, self.add)?;
        // Absolute paths: never whatever `netsh` / `iptables` is first on PATH.
        let exe = if cfg!(windows) {
            PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join("System32").join("netsh.exe")
        } else {
            ["/usr/sbin", "/sbin", "/usr/bin"]
                .iter()
                .map(|d| Path::new(d).join(&prog))
                .find(|p| p.exists())
                .unwrap_or_else(|| PathBuf::from(&prog))
        };
        let mut cmd = std::process::Command::new(&exe);
        cmd.args(&a).stdin(std::process::Stdio::null());
        let out = khandaq_core::host_exec::outside_agent_sandbox(cmd).output();
        let item = match out {
            Ok(o) if o.status.success() => {
                ItemOutcome { name: rule_name(&ip), succeeded: true, detail: Some(if self.add { "blocked" } else { "removed" }.into()) }
            }
            Ok(o) => ItemOutcome {
                name: rule_name(&ip),
                succeeded: false,
                detail: Some(String::from_utf8_lossy(&o.stdout).trim().chars().take(300).collect()),
            },
            Err(e) => ItemOutcome { name: rule_name(&ip), succeeded: false, detail: Some(format!("{prog}: {e}")) },
        };
        Ok(finish(&self.meta, started, approved_by, vec![item]))
    }
}

/// What the automatic response should plan for behaviour detections:
/// stop and quarantine frozen ones, except those a person decides about; block C2 addresses when settings say so.
/// `tried` holds detection ids already attempted.
pub fn auto_candidates(records: &[Detection], cfg: &crate::config::Behaviour, tried: &HashSet<String>) -> Vec<FixRef> {
    let mut out = Vec::new();
    for d in records.iter().filter(|d| !tried.contains(&d.id) && !super::on_allow_list(&d.image, &cfg.allow_programs)) {
        // Failed: the process could not be frozen (often: it had already
        // exited). Its program is still quarantined when that is safe.
        let ransom = matches!(d.kind, Kind::Ransomware | Kind::Canary | Kind::Recovery);
        if d.state == State::Suspended
            || (d.state == State::Failed && ransom && cfg.stop_ransomware && d.quarantined.is_none() && !ask::is_question(d))
        {
            out.push(FixRef::new("av.behaviour.contain").arg("id", &d.id));
        } else if d.kind == Kind::Network
            && cfg.block_c2
            && d.state == State::Alerted
            && let Some(ip) = d.evidence.get("ip")
        {
            out.push(FixRef::new("av.net.block").arg("ip", ip).arg("id", &d.id));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidates_cover_frozen_and_opted_in_blocks() {
        let mut net = store::sample("n1", State::Alerted);
        net.kind = Kind::Network;
        net.evidence.insert("ip".into(), "192.0.2.7".into());
        let recs = vec![store::sample("s1", State::Suspended), store::sample("c1", State::Contained), net];
        let mut gone = vec![store::sample("f1", State::Failed)];
        assert_eq!(
            auto_candidates(&gone, &crate::config::Behaviour::default(), &HashSet::new()).len(),
            1,
            "exited before it could be frozen: quarantine anyway"
        );
        gone[0].quarantined = Some("q".into());
        assert!(auto_candidates(&gone, &crate::config::Behaviour::default(), &HashSet::new()).is_empty());
        let mut cfg = crate::config::Behaviour::default();
        let tried = HashSet::new();
        let ids: Vec<String> = auto_candidates(&recs, &cfg, &tried).iter().map(|f| f.action_id.clone()).collect();
        assert_eq!(ids, ["av.behaviour.contain"]);
        cfg.block_c2 = true;
        let c = auto_candidates(&recs, &cfg, &tried);
        assert_eq!(c.len(), 2);
        assert_eq!(c[1].args.get("ip").map(String::as_str), Some("192.0.2.7"));
        let tried: HashSet<String> = ["s1".to_string()].into();
        assert_eq!(auto_candidates(&recs, &cfg, &tried).len(), 1);
    }

    #[test]
    fn a_held_program_waits_for_a_person() {
        let cfg = crate::config::Behaviour::default();
        let mut d = store::sample("h1", State::Held);
        assert!(auto_candidates(std::slice::from_ref(&d), &cfg, &HashSet::new()).is_empty());
        d.state = State::Failed;
        d.evidence.insert(ask::SIGNED_BY.into(), "Example Browser Inc".into());
        assert!(auto_candidates(&[d], &cfg, &HashSet::new()).is_empty(), "could not be frozen: still not stopped unasked");
    }

    #[test]
    fn a_late_answer_reaches_only_the_run_it_is_about() {
        let proc = |pid, parent, exe: &str| crate::procs::ProcInfo {
            pid,
            parent,
            name: "x".into(),
            exe: Some(exe.into()),
            cmd: String::new(),
            args: Vec::new(),
        };
        let mut d = store::sample("h2", State::Held);
        d.evidence.insert(ask::SIGNED_BY.into(), "Example Browser Inc".into());
        d.evidence.insert(ask::ROOT.into(), "4242".into());
        d.tree[1].image = d.image.clone();
        d.suspended = vec![4242, 4243];
        d.started = [(4242, 100), (4243, 101)].into();
        let mut there = vec![proc(4242, None, &d.image), proc(4243, Some(4242), "/opt/child"), proc(4244, Some(4242), "/opt/later")];
        let then = |p: u32| Some(u64::from(p) - 4142);
        let mut got = stop_targets_in(&d, &there, &then);
        got.sort_unstable();
        assert_eq!(got, [4242, 4243, 4244], "and what it started since");
        there.remove(0);
        assert_eq!(stop_targets_in(&d, &there, &then), [4243], "its top process is gone, a frozen one is left");
        // The PC restarted: even the same program with the same pid is another run.
        assert!(stop_targets_in(&d, &[proc(4242, None, &d.image), proc(4243, None, "/opt/other")], &|_| Some(9000)).is_empty());
    }

    #[test]
    fn excepted_programs_get_no_automatic_response() {
        let mut d = store::sample("r1", State::Failed);
        d.image = r"C:\Users\a\.rustup\toolchains\stable\bin\rustc.exe".into();
        let mut cfg = crate::config::Behaviour::default();
        assert_eq!(auto_candidates(std::slice::from_ref(&d), &cfg, &HashSet::new()).len(), 1);
        cfg.allow_programs = vec!["rustc.exe".into()];
        assert!(auto_candidates(std::slice::from_ref(&d), &cfg, &HashSet::new()).is_empty(), "by name");
        d.state = State::Suspended;
        cfg.allow_programs = vec![d.image.to_uppercase()];
        assert!(auto_candidates(&[d], &cfg, &HashSet::new()).is_empty(), "by full path");
    }

    #[test]
    fn system_programs_are_never_quarantined() {
        if cfg!(windows) {
            assert!(quarantinable(Path::new(r"C:\Windows\System32\cmd.exe")).is_err());
        } else {
            assert!(quarantinable(Path::new("/bin/sh")).is_err());
        }
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("dropped.exe");
        std::fs::write(&f, b"x").unwrap();
        assert!(quarantinable(&f).is_ok());
        assert!(quarantinable(&dir.path().join("gone.exe")).is_err());
    }

    #[test]
    fn firewall_commands_validate_the_address() {
        assert!(block_command("not an ip; rm -rf /", true).is_err());
        if cfg!(windows) {
            let (p, a) = block_command("192.0.2.7", true).unwrap();
            assert_eq!(p, "netsh");
            assert!(a.contains(&"remoteip=192.0.2.7".to_string()) && a.contains(&"dir=out".to_string()));
            let (_, undo) = block_command("192.0.2.7", false).unwrap();
            assert!(undo.contains(&"delete".to_string()) && undo.contains(&format!("name={}", rule_name("192.0.2.7"))));
        }
        if cfg!(target_os = "linux") {
            let (p, a) = block_command("2001:db8::1", true).unwrap();
            assert_eq!(p, "ip6tables");
            assert_eq!(a[0], "-I");
        }
    }
}
