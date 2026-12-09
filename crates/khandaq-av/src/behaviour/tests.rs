//! Engine tests with scripted side effects: event streams in, detections
//! and containment decisions out.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use super::event::{Category, Event, Source};
use super::store::{Kind, State};
use super::*;

#[derive(Default)]
struct Fake {
    suspended: Vec<u32>,
    /// path suffix -> (encrypted, simulated)
    samples: HashMap<String, (bool, bool)>,
    signers: HashMap<String, String>,
    replanted: Vec<PathBuf>,
    /// Programs a user exclusion covers.
    excluded: Vec<String>,
}

impl Effects for Fake {
    fn suspend(&mut self, root: u32) -> Vec<u32> {
        self.suspended.push(root);
        vec![root]
    }
    fn sample(&mut self, path: &Path) -> Option<(bool, bool)> {
        let p = path.display().to_string();
        self.samples.iter().find(|(k, _)| p.ends_with(k.as_str())).map(|(_, v)| *v).or(Some((true, false)))
    }
    fn signer(&mut self, image: &str) -> Option<String> {
        self.signers.get(image).cloned()
    }
    fn replant(&mut self, path: &Path) {
        self.replanted.push(path.to_path_buf());
    }
    fn excluded(&mut self, image: &str) -> bool {
        self.excluded.iter().any(|x| x == image)
    }
}

fn cfg(learning: bool) -> config::Behaviour {
    config::Behaviour { learning_days: if learning { 3 } else { 0 }, learning_started: Some(UtcTimestamp::now()), ..Default::default() }
}

fn start(e: &mut Engine, fx: &mut Fake, pid: u32, parent: u32, image: &str, cmd: &str) -> Output {
    let mut out = Output::default();
    let ev = Event::new(Category::ProcessCreation, Source::Test, pid)
        .with("Image", image)
        .with("CommandLine", cmd)
        .with("ParentProcessId", parent.to_string());
    e.handle(ev, fx, &mut out);
    out
}

/// Feeds a write+rename burst and drains the sampler.
fn encrypt_burst(e: &mut Engine, fx: &mut Fake, pid: u32, n: usize) -> Output {
    encrypt_burst_with(e, fx, pid, n)
}

fn encrypt_burst_with(e: &mut Engine, fx: &mut dyn Effects, pid: u32, n: usize) -> Output {
    let mut out = Output::default();
    for i in 0..n {
        let file = format!(r"C:\Users\a\Documents\f{i}.docx");
        e.handle(Event::new(Category::FileEvent, Source::Test, pid).with("TargetFilename", file.clone()), fx, &mut out);
        e.handle(
            Event::new(Category::FileRename, Source::Test, pid)
                .with("TargetFilename", format!("{file}.locked"))
                .with("SourceFilename", file),
            fx,
            &mut out,
        );
    }
    std::thread::sleep(SAMPLE_DELAY + Duration::from_millis(50));
    for _ in 0..10 {
        e.tick(fx, &mut out);
    }
    out
}

fn engine(learning: bool) -> Engine {
    let mut e = Engine::new(cfg(learning), RuleSet::bundled("windows"));
    e.set_own_pid(1);
    e.procs.seed([event::ProcessInfo { pid: 100, parent: None, image: r"C:\Windows\explorer.exe".into(), ..Default::default() }]);
    e
}

#[test]
fn ransomware_is_suspended_with_tree_and_attribution() {
    let mut e = engine(false);
    let mut fx = Fake::default();
    start(&mut e, &mut fx, 500, 100, r"C:\Users\a\Downloads\invoice.exe", "invoice.exe");
    let out = encrypt_burst(&mut e, &mut fx, 500, 20);
    let d = out.detections.iter().find(|d| d.kind == Kind::Ransomware).expect("ransomware detection");
    assert_eq!(d.state, State::Suspended);
    assert_eq!(fx.suspended, [500]);
    assert_eq!(d.tree_label(), "explorer.exe (100) › invoice.exe (500)");
    assert_eq!(d.rule_author, "Al-Khandaq");
    assert_eq!(d.evidence.get("new_extension").map(String::as_str), Some("locked"));
    assert!(out.memory_scans.iter().any(|(p, _)| *p == 500));
    let f = finding(d);
    assert_eq!(f.status, Status::Fail);
    assert_eq!(f.evidence.get("response").map(String::as_str), Some("suspended"));
}

/// A script of side effects in which every program matches a YARA rule.
struct RuleMatch(Fake);

impl Effects for RuleMatch {
    fn suspend(&mut self, root: u32) -> Vec<u32> {
        self.0.suspend(root)
    }
    fn sample(&mut self, path: &Path) -> Option<(bool, bool)> {
        self.0.sample(path)
    }
    fn signer(&mut self, image: &str) -> Option<String> {
        self.0.signer(image)
    }
    fn replant(&mut self, path: &Path) {
        self.0.replant(path)
    }
    fn matches_rule(&mut self, _image: &str) -> bool {
        true
    }
}

#[test]
fn user_exclusions_and_allowlist_prevent_the_freeze() {
    let rustc = r"C:\Users\a\.rustup\toolchains\stable\bin\rustc.exe";
    let mut e = engine(false);
    let mut fx = Fake { excluded: vec![rustc.into()], ..Default::default() };
    start(&mut e, &mut fx, 700, 100, rustc, "rustc.exe");
    let out = encrypt_burst(&mut e, &mut fx, 700, 20);
    let d = out.detections.iter().find(|d| d.kind == Kind::Ransomware).expect("still reported");
    assert_eq!(d.state, State::Allowed);
    assert!(fx.suspended.is_empty(), "a scanner exclusion must stop the freeze");

    let mut e = Engine::new(config::Behaviour { allow_programs: vec!["rustc.exe".into()], ..cfg(false) }, RuleSet::bundled("windows"));
    e.set_own_pid(1);
    let mut fx = Fake::default();
    start(&mut e, &mut fx, 701, 100, rustc, "rustc.exe");
    let out = encrypt_burst(&mut e, &mut fx, 701, 20);
    assert!(out.detections.iter().all(|d| d.state == State::Allowed));
    assert!(fx.suspended.is_empty());
}

#[test]
fn learning_mode_alerts_without_stopping() {
    let mut e = engine(true);
    let mut fx = Fake::default();
    start(&mut e, &mut fx, 500, 100, r"C:\Users\a\Downloads\tool.exe", "tool.exe");
    let out = encrypt_burst(&mut e, &mut fx, 500, 20);
    let d = out.detections.iter().find(|d| d.kind == Kind::Ransomware).unwrap();
    assert_eq!(d.state, State::Learning);
    assert!(fx.suspended.is_empty());
}

#[test]
fn signed_backup_tools_are_allowed_but_unsigned_namesakes_are_not() {
    let mut e = engine(false);
    let mut fx = Fake::default();
    let good = r"C:\Users\a\AppData\Local\Microsoft\OneDrive\OneDrive.exe";
    fx.signers.insert(good.into(), "Microsoft Corporation".into());
    start(&mut e, &mut fx, 600, 100, good, "OneDrive.exe");
    let out = encrypt_burst(&mut e, &mut fx, 600, 20);
    assert_eq!(out.detections.iter().find(|d| d.kind == Kind::Ransomware).map(|d| d.state), Some(State::Allowed));
    assert!(fx.suspended.is_empty());
    // Same name, no signature.
    let fake = r"C:\Users\a\AppData\Local\Temp\OneDrive.exe";
    start(&mut e, &mut fx, 601, 100, fake, "OneDrive.exe");
    let out = encrypt_burst(&mut e, &mut fx, 601, 20);
    assert_eq!(out.detections.iter().find(|d| d.kind == Kind::Ransomware).map(|d| d.state), Some(State::Suspended));
}

#[test]
fn canary_acts_even_while_learning_and_explorer_only_replants() {
    let mut e = engine(true);
    let mut fx = Fake::default();
    let canary = PathBuf::from(r"C:\Users\a\Documents\~$khandaq-canary-0.docx");
    e.tracker.set_canaries([canary.clone()]);
    let mut out = Output::default();
    e.handle(Event::new(Category::FileDelete, Source::Test, 100).with("TargetFilename", canary.display().to_string()), &mut fx, &mut out);
    assert!(out.detections.is_empty(), "Explorer deleting it is not an attack");
    // Explorer is pid 100 in the table; the event has no Image of its own, enrich adds it.
    assert_eq!(fx.replanted, std::slice::from_ref(&canary));
    start(&mut e, &mut fx, 700, 100, r"C:\Users\a\x.exe", "x.exe");
    let mut out = Output::default();
    e.handle(Event::new(Category::FileEvent, Source::Test, 700).with("TargetFilename", canary.display().to_string()), &mut fx, &mut out);
    let d = out.detections.first().expect("canary detection");
    assert_eq!((d.kind, d.state), (Kind::Canary, State::Suspended));
}

#[test]
fn shadow_copy_deletion_contains_the_parent_not_the_shell() {
    let mut e = engine(true);
    let mut fx = Fake::default();
    start(&mut e, &mut fx, 800, 100, r"C:\Users\a\AppData\Local\Temp\locker.exe", "locker.exe");
    let out = start(&mut e, &mut fx, 801, 800, r"C:\Windows\System32\vssadmin.exe", "vssadmin.exe delete shadows /all /quiet");
    let d = out.detections.iter().find(|d| d.kind == Kind::Recovery).expect("recovery detection");
    assert_eq!(d.state, State::Suspended, "acts from day one, learning or not");
    assert_eq!(fx.suspended, [800], "the program that ran vssadmin");
    assert!(d.rule_author.contains("Florian Roth"));
    assert_eq!(d.rule_license, "DRL-1.1");
    assert!(d.attack.contains(&"T1490".to_string()));
    // Typed by a person in a console started from Explorer: cmd.exe is the
    // parent and is contained (the console session), never Explorer.
    let mut fx = Fake::default();
    start(&mut e, &mut fx, 900, 100, r"C:\Windows\System32\cmd.exe", "cmd.exe");
    start(&mut e, &mut fx, 901, 900, r"C:\Windows\System32\vssadmin.exe", "vssadmin delete shadows /for=c:");
    assert_eq!(fx.suspended, [900]);
    let mut fx = Fake::default();
    start(&mut e, &mut fx, 902, 100, r"C:\Windows\System32\vssadmin.exe", "vssadmin delete shadows /all");
    assert_eq!(fx.suspended, [902], "under Explorer itself: only vssadmin");
}

#[test]
fn rules_alert_only_by_default_and_are_not_repeated() {
    let mut e = engine(false);
    let mut fx = Fake::default();
    start(&mut e, &mut fx, 1000, 100, r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE", "winword a.docm");
    let out = start(&mut e, &mut fx, 1001, 1000, r"C:\Windows\System32\cmd.exe", "cmd /c whoami");
    let d = out.detections.first().expect("office child");
    assert_eq!(d.title, "Suspicious Microsoft Office Child Process");
    assert_eq!(d.state, State::Alerted);
    assert!(fx.suspended.is_empty());
    assert!(d.evidence.contains_key("ParentImage"));
    // The same rule for the same process is reported once.
    let mut out = Output::default();
    e.handle(
        Event::new(Category::ProcessCreation, Source::Test, 1001)
            .with("Image", r"C:\Windows\System32\cmd.exe")
            .with("ParentProcessId", "1000"),
        &mut fx,
        &mut out,
    );
    assert!(out.detections.is_empty());
    // With stop_on_rules, High rules suspend.
    e.cfg.stop_on_rules = true;
    let out = start(&mut e, &mut fx, 1002, 1000, r"C:\Windows\System32\cmd.exe", "cmd /c whoami");
    assert_eq!(out.detections[0].state, State::Suspended);
}

#[test]
fn c2_addresses_from_connections_and_dns_answers() {
    let mut e = engine(false);
    e.set_c2(&[crate::ioc::C2Ip { ip: "192.0.2.7".into(), port: 443, malware: "Emotet".into() }]);
    let mut fx = Fake::default();
    start(&mut e, &mut fx, 1100, 100, r"C:\Users\a\x.exe", "x.exe");
    let mut out = Output::default();
    e.handle(
        Event::new(Category::NetworkConnection, Source::Test, 1100).with("DestinationIp", "192.0.2.7").with("DestinationPort", "443"),
        &mut fx,
        &mut out,
    );
    e.handle(
        Event::new(Category::NetworkConnection, Source::Test, 1100).with("DestinationIp", "192.0.2.7").with("DestinationPort", "443"),
        &mut fx,
        &mut out,
    );
    e.handle(
        Event::new(Category::DnsQuery, Source::Test, 1100).with("QueryName", "bad.example").with("QueryResults", "::ffff:192.0.2.7;"),
        &mut fx,
        &mut out,
    );
    let net: Vec<_> = out.detections.iter().filter(|d| d.kind == Kind::Network).collect();
    assert_eq!(net.len(), 1, "once per process and address");
    assert_eq!(net[0].rule_license, "CC0-1.0");
    assert_eq!(net[0].evidence.get("malware").map(String::as_str), Some("Emotet"));
    let mut out = Output::default();
    e.handle(
        Event::new(Category::DnsQuery, Source::Test, 1101).with("QueryName", "bad.example").with("QueryResults", "::ffff:192.0.2.7;"),
        &mut fx,
        &mut out,
    );
    assert!(out.detections[0].summary.contains("resolved bad.example"));
}

#[test]
fn own_events_and_scan_workers_are_ignored() {
    let mut e = engine(false);
    let mut fx = Fake::default();
    let out = start(&mut e, &mut fx, 1, 100, r"C:\x\khandaq-agent.exe", "vssadmin delete shadows /all");
    assert!(out.detections.is_empty());
    let out = start(&mut e, &mut fx, 1200, 1, r"C:\x\khandaq-scan-worker.exe", "worker");
    assert!(out.detections.is_empty() && e.procs.get(1200).is_none());
}

/// A program that also matches a rule gets no learning-mode leniency.
#[test]
fn learning_mode_does_not_spare_a_program_that_matches_a_rule() {
    let mut e = engine(true);
    let mut fx = RuleMatch(Fake::default());
    start(&mut e, &mut fx.0, 500, 100, r"C:\Users\a\Downloads\tool.exe", "tool.exe");
    let out = encrypt_burst_with(&mut e, &mut fx, 500, 20);
    let d = out.detections.iter().find(|d| d.kind == Kind::Ransomware).unwrap();
    assert_eq!(d.state, State::Suspended);
    assert_eq!(fx.0.suspended, [500]);
}
