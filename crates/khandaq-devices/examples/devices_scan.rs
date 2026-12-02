//! Runs this crate's checks, plans (never applies) its actions against the
//! first matching finding, and runs both monitors for a few seconds.
//! Until the orchestrator wires the crate into `khandaq scan`:
//!
//! ```text
//! cargo run -p khandaq-devices --example devices_scan [-- <monitor seconds>]
//! ```

use std::sync::Mutex;
use std::time::Duration;

use khandaq_core::{CheckContext, EventSink, Finding, StopToken, run_checks};

struct Print(Mutex<()>);

impl EventSink for Print {
    fn emit(&self, e: Finding) {
        let _guard = self.0.lock();
        println!("  [{:?}/{:?}] {} — {}", e.status, e.severity, e.check_id, e.summary);
    }
}

fn main() {
    let ctx = CheckContext::detect();
    println!("{} {} (elevated: {}, wsl: {})", ctx.platform.name, ctx.platform.version, ctx.is_elevated, ctx.platform.wsl);

    let checks: Vec<std::sync::Arc<dyn khandaq_core::Check>> = khandaq_devices::checks().into_iter().map(std::sync::Arc::from).collect();
    let report = run_checks(&checks, &ctx);
    for run in &report.runs {
        println!("\n{} — {} ({} ms)", run.check_id, run.title, run.duration_ms);
        for f in &run.findings {
            println!("  [{:?}/{:?}] {}", f.status, f.severity, f.summary);
            for (k, v) in &f.evidence {
                println!("      {k}: {v}");
            }
            if let Some(fix) = &f.fix {
                println!("      fix: {} {:?}", fix.action_id, fix.args);
            }
        }
    }

    println!("\nAction plans (read-only):");
    let fixes: Vec<_> = report.runs.iter().flat_map(|r| &r.findings).filter_map(|f| f.fix.clone()).collect();
    for action in khandaq_devices::actions() {
        let Some(fix) = fixes.iter().find(|f| f.action_id == action.meta().id) else {
            continue;
        };
        match action.plan(&ctx, &fix.args) {
            Ok(p) => {
                println!("  {}: {}", p.action_id, p.summary);
                for i in &p.items {
                    println!("      {} : {:?} -> {:?}", i.name, i.from, i.to);
                }
                for w in &p.warnings {
                    println!("      ! {w}");
                }
            }
            Err(e) => println!("  {}: error: {e}", action.meta().id),
        }
    }

    let secs: u64 = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(6);
    println!("\nMonitors for {secs} s:");
    let sink = Print(Mutex::new(()));
    let stop = StopToken::new();
    std::thread::scope(|s| {
        for m in khandaq_devices::monitors() {
            let (ctx, sink, stop) = (&ctx, &sink, stop.clone());
            s.spawn(move || {
                if let Err(e) = m.run(ctx, sink, &stop) {
                    println!("  {} failed: {e}", m.meta().id);
                }
            });
        }
        std::thread::sleep(Duration::from_secs(secs));
        stop.stop();
    });
}
