//! Runs the remote-access checks on this machine and prints the findings.
//! `cargo run -p khandaq-remote --example scan`

use std::time::Instant;

use khandaq_core::CheckContext;

fn main() {
    let ctx = CheckContext::detect();
    println!("{} · elevated: {}", ctx.platform.name, ctx.is_elevated);
    for check in khandaq_remote::checks() {
        let started = Instant::now();
        let findings = check.run(&ctx);
        println!("\n== {} ({} ms)", check.meta().id, started.elapsed().as_millis());
        match findings {
            Ok(findings) => {
                for f in findings {
                    println!("[{:?}/{:?}] {}", f.severity, f.status, f.summary);
                    for (k, v) in &f.evidence {
                        println!("    {k}: {v}");
                    }
                    if let Some(fix) = &f.fix {
                        println!("    fix: {} {:?}", fix.action_id, fix.args);
                    }
                }
            }
            Err(e) => println!("error: {e}"),
        }
    }
}
