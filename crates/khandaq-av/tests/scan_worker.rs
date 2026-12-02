//! The real scan worker (`khandaq-scan-worker`), started sandboxed the
//! way the agent starts it: detections come back, a worker that crashes or
//! hangs fails only its own item, and the next item gets a fresh worker.
//!
//! `cargo test -p khandaq-av --test scan_worker -- --ignored --nocapture`
//! also runs the overhead measurement.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use khandaq_av::engine::Engine;
use khandaq_av::worker::{self, Launch, Mode};
use khandaq_av::{FileOutcome, ScanOptions};
use khandaq_core::Check;

fn use_worker(mode: Mode) {
    // Release validation can exercise a separately signed copy of the worker.
    let exe = std::env::var_os("KHANDAQ_TEST_SCAN_WORKER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_khandaq-scan-worker")));
    worker::configure(Launch { exe, args: vec![], mode });
}

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("kq-worker-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The EICAR test string, assembled at runtime so this file is not itself flagged.
fn eicar() -> Vec<u8> {
    let parts = ["X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"];
    parts.concat().into_bytes()
}

fn zip_with(name: &str, bytes: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut out = Vec::new();
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(&mut out));
    w.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
    w.write_all(bytes).unwrap();
    w.finish().unwrap();
    out
}

fn scan(engine: &Engine, opts: &ScanOptions, path: &Path) -> khandaq_av::FileReport {
    match engine.scanner(opts.clone()).scan_path(path) {
        FileOutcome::Scanned(r) => r,
        other => panic!("{path:?} not scanned: {other:?}"),
    }
}

/// [`scan`] of the EICAR sample, or `None` when the sample has gone: a
/// real-time antivirus (Defender on Windows) may delete it from the temp
/// folder at any moment. That is the machine's antivirus doing its job, not a
/// worker fault, so the test stops there and says why instead of failing.
fn scan_sample(engine: &Engine, opts: &ScanOptions, path: &Path) -> Option<khandaq_av::FileReport> {
    match engine.scanner(opts.clone()).scan_path(path) {
        FileOutcome::Scanned(r) if path.exists() || r.error.is_none() => Some(r),
        _ if !path.exists() => {
            eprintln!("SKIPPED: {path:?} was removed, probably by real-time antivirus; exclude the temp folder to run this test fully");
            None
        }
        other => panic!("{path:?} not scanned: {other:?}"),
    }
}

/// Stops the test (it passes) when [`scan_sample`] found the sample gone.
macro_rules! sample_or_skip {
    ($scan:expr, $dir:expr) => {
        match $scan {
            Some(r) => r,
            None => {
                worker::shutdown_idle();
                let _ = std::fs::remove_dir_all(&$dir);
                return;
            }
        }
    };
}

#[test]
fn the_sandboxed_worker_scans_and_survives_its_own_crashes() {
    let engine = Engine::compile(None).expect("own rules compile");
    let dir = temp("e2e");
    let opts = ScanOptions { timeout: Duration::from_secs(2), ..ScanOptions::default() };
    use_worker(Mode::Require);

    // A detection inside a zip comes back from the worker, attributed.
    let zipped = dir.join("parcel.zip");
    if std::fs::write(&zipped, zip_with("eicar.com", &eicar())).is_err() {
        eprintln!("SKIPPED: could not write the EICAR sample, probably blocked by real-time antivirus");
        return;
    }
    let r = sample_or_skip!(scan_sample(&engine, &opts, &zipped), dir);
    assert!(r.error.is_none(), "{:?} {:?}", r.error, worker::status());
    assert!(r.detections.iter().any(|d| d.member.is_some() && !d.info.source.is_empty()), "{:?}", r.detections);
    let s = worker::status();
    assert!(s.started >= 1, "{s:?}");
    let sandbox = s.sandbox.clone().unwrap_or_default();
    println!("worker sandbox: {sandbox}");
    if cfg!(windows) {
        assert!(sandbox.starts_with("AppContainer"), "{sandbox}");
    }
    if cfg!(target_os = "linux") {
        assert!(sandbox.contains("seccomp:"), "{sandbox}");
    }
    if cfg!(target_os = "macos") {
        assert!(sandbox.contains("seatbelt:") && !sandbox.contains("NO seatbelt"), "{sandbox}");
    }

    if cfg!(debug_assertions) {
        // A worker that crashes on one file: that file fails, unconfirmed (never clean)...
        let crash = dir.join("crash.bin");
        std::fs::write(&crash, [worker::TEST_CRASH, b" rest of the file"].concat()).unwrap();
        let r = scan(&engine, &opts, &crash);
        assert!(r.error.is_some() && r.timed_out, "{r:?}");
        // ... and the next file is scanned by a new worker.
        let r = sample_or_skip!(scan_sample(&engine, &opts, &zipped), dir);
        assert!(r.error.is_none() && !r.detections.is_empty(), "{r:?}");

        // A worker that hangs is killed at the deadline.
        let hang = dir.join("hang.bin");
        std::fs::write(&hang, [worker::TEST_HANG, b" rest"].concat()).unwrap();
        let started = Instant::now();
        let r = scan(&engine, &opts, &hang);
        assert!(r.error.is_some(), "{r:?}");
        assert!(started.elapsed() < Duration::from_secs(60), "{:?}", started.elapsed());
        let r = sample_or_skip!(scan_sample(&engine, &opts, &zipped), dir);
        assert!(r.error.is_none() && !r.detections.is_empty());
        assert!(worker::status().failed >= 2);
    } else {
        // Production workers compile out fault-injection markers.
        for (name, marker) in [("crash.bin", worker::TEST_CRASH), ("hang.bin", worker::TEST_HANG)] {
            let path = dir.join(name);
            std::fs::write(&path, [marker, b" rest of the file"].concat()).unwrap();
            let report = scan(&engine, &opts, &path);
            assert!(report.error.is_none() && !report.timed_out, "{report:?}");
        }
    }

    // Fail closed: with no worker able to start, nothing is scanned (the
    // agent itself never parses the file), the outage is announced once,
    // and the status check says scanning is paused.
    let changes = Arc::new(Mutex::new(Vec::<(bool, String)>::new()));
    let seen = changes.clone();
    worker::on_availability(Arc::new(move |up, error| seen.lock().unwrap().push((up, error.to_string()))));
    worker::configure(Launch { exe: dir.join("no-such-agent.exe"), args: vec![], mode: Mode::Require });
    let refused_before = worker::status().refused;
    for _ in 0..3 {
        let r = sample_or_skip!(scan_sample(&engine, &opts, &zipped), dir);
        assert!(r.error.is_some() && r.detections.is_empty(), "{r:?}");
    }
    let s = worker::status();
    assert!(s.down_since.is_some(), "{s:?}");
    assert!(s.refused - refused_before >= 3, "{s:?}");
    assert_eq!(s.in_process_fallbacks, 0, "nothing was parsed in the agent: {s:?}");
    {
        let c = changes.lock().unwrap();
        assert_eq!(c.len(), 1, "announced once, not per file: {c:?}");
        assert!(!c[0].0 && c[0].1.contains("cannot start"), "{c:?}");
    }
    let check = worker::check::WorkerStatus::new();
    let ctx = khandaq_core::CheckContext::detect();
    let f = &check.run(&ctx).unwrap()[0];
    assert_eq!(f.status, khandaq_core::Status::Fail, "{f:?}");
    assert!(f.summary.starts_with("Scanning is paused"), "{}", f.summary);

    // The worker comes back: the check's probe sees it, and the change is announced.
    use_worker(Mode::Require);
    let f = &check.run(&ctx).unwrap()[0];
    assert_eq!(f.status, khandaq_core::Status::Pass, "{f:?}");
    assert!(worker::status().down_since.is_none());
    assert!(changes.lock().unwrap().last().is_some_and(|(up, _)| *up));
    assert!(sample_or_skip!(scan_sample(&engine, &opts, &zipped), dir).error.is_none());

    // `prefer` (an explicit admin choice) falls back to scanning in the agent instead.
    worker::configure(Launch { exe: dir.join("no-such-agent.exe"), args: vec![], mode: Mode::Prefer });
    assert!(!sample_or_skip!(scan_sample(&engine, &opts, &zipped), dir).detections.is_empty());
    assert!(worker::status().in_process_fallbacks >= 1);
    assert_eq!(check.run(&ctx).unwrap()[0].status, khandaq_core::Status::Warn);
    worker::shutdown_idle();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Overhead of the worker against scanning in the agent: start-up, and per
/// file over a mix of small and larger files.
#[test]
#[ignore = "measurement; run with --ignored --nocapture"]
fn measure_worker_overhead() {
    let engine = Engine::compile(None).expect("own rules compile");
    let dir = temp("bench");
    let mut files = Vec::new();
    for i in 0..400 {
        let p = dir.join(format!("f{i}.txt"));
        std::fs::write(&p, format!("plain text file {i} ").repeat(50)).unwrap();
        files.push(p);
    }
    for i in 0..20 {
        let p = dir.join(format!("big{i}.bin"));
        std::fs::write(&p, vec![(i % 251) as u8; 4 * 1024 * 1024]).unwrap();
        files.push(p);
    }
    for i in 0..20 {
        let p = dir.join(format!("z{i}.zip"));
        std::fs::write(&p, zip_with("a.txt", &vec![b'a'; 256 * 1024])).unwrap();
        files.push(p);
    }
    let opts = ScanOptions { archives: true, ..ScanOptions::default() };
    let run = |label: &str| {
        let started = Instant::now();
        let mut s = engine.scanner(opts.clone());
        for f in &files {
            let _ = s.scan_path(f);
        }
        let took = started.elapsed();
        println!("{label:<22} {:>8.1} ms total, {:>6.3} ms/file", took.as_secs_f64() * 1e3, took.as_secs_f64() * 1e3 / files.len() as f64);
        took
    };
    use_worker(Mode::Off);
    run("in the agent (warm)");
    let local = run("in the agent");
    use_worker(Mode::Require);
    let first = run("worker, cold start");
    let warm = run("worker, warm");
    println!(
        "worker start ~{:.0} ms; per-file overhead {:+.3} ms ({:+.0}%)",
        (first.as_secs_f64() - warm.as_secs_f64()) * 1e3,
        (warm.as_secs_f64() - local.as_secs_f64()) * 1e3 / files.len() as f64,
        (warm.as_secs_f64() / local.as_secs_f64() - 1.0) * 100.0
    );
    worker::shutdown_idle();
    let _ = std::fs::remove_dir_all(&dir);
}
