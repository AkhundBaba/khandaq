//! Live demo of the antivirus actions, without the agent.
//!
//! ```text
//! cargo run -p khandaq-av --example av_demo -- plan-quick
//! cargo run -p khandaq-av --example av_demo -- eicar
//! ```
//!
//! `eicar` writes the EICAR test file (assembled at runtime) into a fresh
//! temp folder, runs `av.scan.path` on it, prints the findings, then deletes
//! the folder. Set `KHANDAQ_AV_DIR` to keep scan logs out of ProgramData.

use std::collections::BTreeMap;

use khandaq_core::{Action, Check, CheckContext};

fn main() {
    let ctx = CheckContext::detect();
    match std::env::args().nth(1).as_deref() {
        Some("plan-quick") => {
            let plan = khandaq_av::scan::ScanAction::quick().plan(&ctx, &BTreeMap::new()).expect("plan");
            println!("{}", serde_json::to_string_pretty(&plan).unwrap());
        }
        Some("eicar") => eicar(&ctx),
        _ => eprintln!("usage: av_demo plan-quick | eicar"),
    }
}

fn eicar(ctx: &CheckContext) {
    let dir = std::env::temp_dir().join(format!("khandaq-eicar-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("readme.txt"), b"nothing to see").unwrap();
    let parts = ["X5O!P%@AP[4\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!", "$H+H*"];
    let eicar = dir.join("eicar_test.com");
    if let Err(e) = std::fs::write(&eicar, parts.concat()) {
        println!("writing the test file failed (another antivirus?): {e}");
    }

    let action = khandaq_av::scan::ScanAction::path();
    let args: BTreeMap<String, String> = [("path".to_string(), dir.display().to_string())].into();
    let plan = action.plan(ctx, &args).expect("plan");
    println!("PLAN\n{}", serde_json::to_string_pretty(&plan).unwrap());
    let outcome =
        action.apply(ctx, &plan, "demo", &|p| println!("progress: {}/{} {}", p.done, p.total, p.current), &|| false).expect("apply");
    println!("OUTCOME\n{}", serde_json::to_string_pretty(&outcome).unwrap());

    let findings = khandaq_av::scan::Detections::new().run(ctx).expect("check");
    println!("FINDINGS (av.scan.detections)\n{}", serde_json::to_string_pretty(&findings).unwrap());

    let _ = std::fs::remove_dir_all(&dir);
    println!("cleaned up {}: {}", dir.display(), !dir.exists());
}
