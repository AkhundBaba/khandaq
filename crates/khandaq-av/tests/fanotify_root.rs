//! Syscall glue of `av.realtime.exec`. Needs Linux and root, so it is ignored
//! by default:
//!
//! ```text
//! KHANDAQ_AV_DIR=$(mktemp -d) cargo test -p khandaq-av --test fanotify_root -- --ignored
//! ```
//!
//! Executing the EICAR test file (assembled at runtime, written to a temp
//! dir, deleted afterwards) must fail with EPERM (denied by fanotify) instead
//! of ENOEXEC (not a valid executable); `/bin/true` must still run.
#![cfg(target_os = "linux")]

use std::sync::Mutex;
use std::time::Duration;

use khandaq_core::{CheckContext, EventSink, Finding, Monitor, StopToken};

#[derive(Default)]
struct Sink(Mutex<Vec<Finding>>);

impl EventSink for Sink {
    fn emit(&self, event: Finding) {
        self.0.lock().unwrap().push(event);
    }
}

#[test]
#[ignore = "needs root on Linux"]
fn denies_critical_executable_and_allows_others() {
    let ctx = CheckContext::detect();
    assert!(ctx.is_elevated, "run as root");
    let data_dir = std::env::var_os("KHANDAQ_AV_DIR").expect("set KHANDAQ_AV_DIR to a temp dir");
    std::fs::write(std::path::Path::new(&data_dir).join("av.json"), r#"{"block_exec": true, "block_exec_budget_ms": 2000}"#).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let eicar = dir.path().join("eicar_test");
    let parts = ["X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!", "$H+H*"];
    std::fs::write(&eicar, parts.concat()).unwrap();
    std::fs::set_permissions(&eicar, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();

    let sink = Sink::default();
    let stop = StopToken::new();
    let guard = khandaq_av::fanotify::ExecGuard::new();
    std::thread::scope(|s| {
        let handle = s.spawn(|| guard.run(&ctx, &sink, &stop));
        // Engine compile + marks.
        std::thread::sleep(Duration::from_secs(3));

        let denied = std::process::Command::new(&eicar).status().unwrap_err();
        let allowed = std::process::Command::new("/bin/true").status();
        stop.stop();
        handle.join().unwrap().expect("monitor ran");

        assert_eq!(denied.raw_os_error(), Some(libc_eperm()), "expected EPERM from fanotify, got {denied}");
        assert!(allowed.unwrap().success(), "/bin/true must still run");
    });
    let events = sink.0.lock().unwrap();
    assert!(events.iter().any(|e| e.evidence.get("rule").map(String::as_str) == Some("KQ_EICAR_Test_File")), "{events:?}");
    println!("blocked event: {}", events[0].summary);
}

fn libc_eperm() -> i32 {
    1
}
