//! `khandaq-agent simulate ransomware|lolbin`: proves behaviour protection
//! end to end with a harmless simulation (see `khandaq_av::behaviour::simulate`).
//!
//! By default the detection side runs in this process ("standalone"): the
//! same engine and event sources as the service's `av.behaviour` monitor,
//! with a throw-away data folder, learning off and canaries only in the
//! simulation folder, and the containment the `av-response` policy would
//! run (stop the process tree, quarantine its program). On Windows this
//! works without elevation for members of Performance Log Users (ETW);
//! otherwise run it as an administrator. `--service` instead leaves
//! detection to the running agent and watches its records.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use khandaq_av::behaviour::{self, simulate as sim, store};
use khandaq_core::{Action, CheckContext, EventSink, Finding, StopToken};

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Scenario {
    Ransomware,
    Lolbin,
    /// No attack: measures the engine's CPU use at idle for `--seconds`.
    Idle,
}

struct Print;

impl EventSink for Print {
    fn emit(&self, f: Finding) {
        println!("  event  [{:?}/{:?}] {}", f.severity, f.status, f.summary);
    }
}

pub fn main(scenario: Scenario, canary: bool, service: bool, keep: bool, seconds: u64) -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
        .with_writer(std::io::stderr)
        .try_init();
    let base = std::env::temp_dir();
    if service {
        return via_service(scenario, &base);
    }
    let data = base.join(format!("khandaq-sim-data-{}", std::process::id()));
    if let Err(e) = std::fs::create_dir_all(&data) {
        eprintln!("cannot create {}: {e}", data.display());
        return ExitCode::FAILURE;
    }
    // Everything the engine and quarantine write goes here (must be set before first use).
    // SAFETY: single-threaded at this point; nothing else reads the environment concurrently.
    unsafe { std::env::set_var("KHANDAQ_AV_DIR", &data) };
    let code = standalone(scenario, canary, &base, &data, seconds);
    if !keep {
        let _ = std::fs::remove_dir_all(&data);
    } else {
        println!("kept: {}", data.display());
    }
    code
}

fn wait_running(limit: Duration) -> Option<store::Status> {
    let t = Instant::now();
    while t.elapsed() < limit {
        let s = store::load_status();
        if s.running {
            return Some(s);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    None
}

/// CPU time of this process so far.
fn cpu_now() -> Option<Duration> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
    let mut sys = System::new().ok()?;
    let me = Pid::from_u32(std::process::id());
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[me]), false, ProcessRefreshKind::nothing().with_cpu());
    sys.process(me).map(|p| Duration::from_millis(p.accumulated_cpu_time()))
}

fn standalone(scenario: Scenario, canary: bool, base: &Path, data: &Path, seconds: u64) -> ExitCode {
    let folder = match sim::prepare(base) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("cannot prepare the simulation folder: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!("Al-Khandaq behaviour simulation ({scenario:?}), harmless: only dummy files in {}", folder.display());
    let mut cfg = khandaq_av::config::Behaviour { learning_days: 0, canaries: canary, ..Default::default() };
    cfg.learning_started = Some(khandaq_time::UtcTimestamp::now());
    let opts = behaviour::RunOptions { canary_folders: Some(if canary { vec![folder.clone()] } else { Vec::new() }) };
    if canary {
        // Canaries go first in the worker's list, as the first files it meets.
        let manifest = folder.join(sim::MANIFEST);
        let old = std::fs::read_to_string(&manifest).unwrap_or_default();
        let names = behaviour::canary::NAMES.join("\n");
        let _ = std::fs::write(&manifest, format!("{names}\n{old}"));
    }
    let stop = StopToken::new();
    let (dtx, drx) = mpsc::channel::<store::Detection>();
    let engine_stop = stop.clone();
    let engine = std::thread::spawn(move || {
        let r = behaviour::run_engine(cfg, opts, &Print, &engine_stop, |d| {
            let _ = store::record(d.clone());
            let _ = dtx.send(d.clone());
        });
        if let Err(e) = r {
            eprintln!("behaviour engine: {e}");
        }
    });
    let Some(status) = wait_running(Duration::from_secs(20)) else {
        eprintln!("behaviour protection did not start (on Windows: run as an administrator, or join Performance Log Users)");
        stop.stop();
        let _ = engine.join();
        let _ = std::fs::remove_dir_all(&folder);
        return ExitCode::FAILURE;
    };
    println!("  sources: {}; {} rules; canaries: {}", status.sources.join(", "), status.rules, status.canaries.len());
    // ETW delivers events about a second late; let the session settle.
    std::thread::sleep(Duration::from_millis(1500));
    let quarantine = khandaq_av::quarantine::Quarantine::new(data.join("quarantine"));
    let started = Instant::now();
    let mut detections = Vec::new();
    let mut contained = Vec::new();
    let mut code = ExitCode::SUCCESS;
    match scenario {
        Scenario::Ransomware => {
            let exe = match std::env::current_exe().and_then(|e| sim::stage_binary(&e, &folder)) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("cannot stage the simulator: {e}");
                    stop.stop();
                    let _ = engine.join();
                    return ExitCode::FAILURE;
                }
            };
            let mut child = match std::process::Command::new(&exe).args(["simulate-worker", &folder.display().to_string()]).spawn() {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("cannot start the simulator: {e}");
                    stop.stop();
                    let _ = engine.join();
                    return ExitCode::FAILURE;
                }
            };
            let child_pid = child.id();
            println!("  simulated ransomware started: {} (process {child_pid})", exe.display());
            let mut exited = None;
            while started.elapsed() < Duration::from_secs(90) {
                if let Ok(d) = drx.recv_timeout(Duration::from_millis(100)) {
                    // What the av-response policy would act on.
                    let act = d.state == store::State::Suspended || (d.state == store::State::Failed && d.quarantined.is_none());
                    print_detection(&d, started);
                    if act {
                        contained.extend(contain(&d, &quarantine));
                    }
                    detections.push(d);
                }
                if exited.is_none()
                    && let Ok(Some(st)) = child.try_wait()
                {
                    exited = Some(st);
                    // A few more seconds for late events and the response.
                    if !detections.is_empty() {
                        std::thread::sleep(Duration::from_millis(500));
                    }
                }
                if exited.is_some() && (detections.iter().any(|d| d.pid == child_pid) || started.elapsed() > Duration::from_secs(20)) {
                    while let Ok(d) = drx.recv_timeout(Duration::from_millis(1500)) {
                        print_detection(&d, started);
                        detections.push(d);
                    }
                    break;
                }
            }
            let status = exited.or_else(|| {
                let _ = child.kill();
                child.wait().ok()
            });
            let encrypted = sim::encrypted_count(&folder);
            let stopped = status.is_some_and(|s| !s.success());
            let image_gone = !exe.exists();
            println!();
            println!("Result");
            println!("  files \"encrypted\" before it was stopped: {encrypted} of {}", sim::FILES);
            println!("  simulator stopped by Al-Khandaq: {}", yes(stopped && detections.iter().any(|d| d.pid == child_pid)));
            println!("  simulator program quarantined: {}", yes(image_gone));
            println!("  time from start to stop: {:.1} s", started.elapsed().as_secs_f64());
            for c in &contained {
                println!("  response: {c}");
            }
            if !(stopped && image_gone && encrypted < sim::FILES) {
                code = ExitCode::from(3);
            }
        }
        Scenario::Idle => {
            // Startup (rule parsing, process snapshot) is excluded: measure from here.
            let (c0, t0) = (cpu_now(), Instant::now());
            println!("  measuring idle CPU for {seconds} s (use the computer normally meanwhile)...");
            while t0.elapsed() < Duration::from_secs(seconds) {
                if let Ok(d) = drx.recv_timeout(Duration::from_millis(500)) {
                    print_detection(&d, started);
                    detections.push(d);
                }
            }
            if let (Some(a), Some(b)) = (c0, cpu_now()) {
                let pct = b.saturating_sub(a).as_secs_f64() / t0.elapsed().as_secs_f64() * 100.0;
                let cores = std::thread::available_parallelism().map_or(1, |n| n.get()) as f64;
                println!();
                println!(
                    "Result: behaviour engine CPU {pct:.2} % of one core = {:.3} % of this {cores}-core machine, over {seconds} s",
                    pct / cores
                );
                #[cfg(windows)]
                println!("  ETW raw events: {}", khandaq_av::behaviour::sources::etw::counters());
            }
        }
        Scenario::Lolbin => {
            for (prog, args) in sim::lolbin_commands(&folder) {
                match std::process::Command::new(&prog)
                    .args(&args)
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                {
                    Ok(c) => println!("  started {} (process {})", prog, c.id()),
                    Err(e) => println!("  could not start {prog}: {e}"),
                }
            }
            while started.elapsed() < Duration::from_secs(10) {
                if let Ok(d) = drx.recv_timeout(Duration::from_millis(200)) {
                    print_detection(&d, started);
                    detections.push(d);
                }
            }
            println!();
            println!("Result: {} detection(s)", detections.len());
            if detections.is_empty() {
                code = ExitCode::from(3);
            }
        }
    }
    stop.stop();
    let _ = engine.join();
    let final_status = store::load_status();
    println!(
        "  behaviour engine: {} events in {:.0} s, CPU {:.2} % of one core (whole simulate process){}",
        final_status.events_seen,
        final_status.started_at.map_or(0.0, |t| (khandaq_time::UtcTimestamp::now() - t).num_milliseconds() as f64 / 1000.0),
        final_status.cpu_percent,
        final_status.sources.iter().filter(|s| s.starts_with("dropped")).map(|s| format!("; {s}")).collect::<String>()
    );
    let _ = std::fs::remove_dir_all(&folder);
    code
}

fn yes(b: bool) -> &'static str {
    if b { "yes" } else { "NO" }
}

fn print_detection(d: &store::Detection, t0: Instant) {
    println!(
        "  +{:.1}s DETECTION {} [{}] {} | rule by {} ({}) | process tree: {} | response: {}",
        t0.elapsed().as_secs_f64(),
        d.title,
        d.level,
        d.summary,
        d.rule_author,
        d.rule_license,
        d.tree_label(),
        behaviour::state_name(d.state)
    );
}

/// What the `av-response` policy does for a frozen detection.
fn contain(d: &store::Detection, q: &khandaq_av::quarantine::Quarantine) -> Vec<String> {
    let action = behaviour::respond::Contain::with_store(q.clone());
    let ctx = CheckContext::detect();
    let args = [("id".to_string(), d.id.clone())].into_iter().collect();
    let plan = match action.plan(&ctx, &args) {
        Ok(p) => p,
        Err(e) => return vec![format!("plan failed: {e}")],
    };
    match action.apply(&ctx, &plan, "simulate:av-response", &|_| {}, &|| false) {
        Ok(o) => o.items.iter().map(|i| format!("{} — {}", i.name, i.detail.clone().unwrap_or_default())).collect(),
        Err(e) => vec![format!("containment failed: {e}")],
    }
}

/// The simulated ransomware itself (the staged copy runs this).
pub fn worker(dir: &Path) -> ExitCode {
    // Paced like ransomware working through a disk with real files.
    match sim::encrypt_folder(dir, Duration::from_millis(150)) {
        Ok(n) => {
            println!("simulator finished: {n} files");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("simulator: {e}");
            ExitCode::from(2)
        }
    }
}

/// `--service`: run the simulation and watch the agent's own records.
fn via_service(scenario: Scenario, base: &Path) -> ExitCode {
    let before: Vec<String> = store::load().into_iter().map(|d| d.id).collect();
    let folder = match sim::prepare(base) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let t0 = Instant::now();
    let mut child = None;
    match scenario {
        Scenario::Ransomware => {
            let exe: PathBuf = match std::env::current_exe().and_then(|e| sim::stage_binary(&e, &folder)) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            };
            child = std::process::Command::new(&exe).args(["simulate-worker", &folder.display().to_string()]).spawn().ok();
        }
        Scenario::Lolbin => {
            for (prog, args) in sim::lolbin_commands(&folder) {
                let _ = std::process::Command::new(prog).args(args).spawn();
            }
        }
        Scenario::Idle => {
            eprintln!("`idle` measures the in-process engine; run it without --service");
            return ExitCode::from(2);
        }
    }
    let mut found = Vec::new();
    while t0.elapsed() < Duration::from_secs(60) && found.is_empty() {
        std::thread::sleep(Duration::from_secs(1));
        found = store::load().into_iter().filter(|d| !before.contains(&d.id)).collect();
    }
    std::thread::sleep(Duration::from_secs(5));
    found = store::load().into_iter().filter(|d| !before.contains(&d.id)).collect();
    for d in &found {
        print_detection(d, t0);
    }
    if let Some(mut c) = child {
        let (stopped, _) = sim::wait_child(&mut c, Duration::from_secs(5));
        println!("files \"encrypted\": {} of {}; stopped by the agent: {}", sim::encrypted_count(&folder), sim::FILES, yes(stopped));
    }
    let _ = std::fs::remove_dir_all(&folder);
    if found.is_empty() { ExitCode::from(3) } else { ExitCode::SUCCESS }
}
