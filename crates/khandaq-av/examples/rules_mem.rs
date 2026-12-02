//! Measures what the rule engine costs in memory (session 3B).
//!
//!   KHANDAQ_AV_DIR=<folder with rules\yara-rules-core.yar> cargo run --release -p khandaq-av --example rules_mem
//!
//! Prints the process's private bytes after each step: compile the own rules
//! plus the installed Forge pack, serialize them (what a scan worker gets),
//! drop the engine, deserialize the bytes again.

fn private_mb() -> String {
    let pid = std::process::id().to_string();
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &format!("[math]::Round((Get-Process -Id {pid}).PrivateMemorySize64/1MB,1)")])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    format!("{out} MB")
}

fn main() {
    println!("start: {}", private_mb());
    let t = std::time::Instant::now();
    let engine = khandaq_av::Engine::load(&khandaq_av::config::AvConfig::load()).expect("rules compile");
    println!("compiled {} rules in {:?}: {}", engine.rule_count(), t.elapsed(), private_mb());
    let bytes = engine.serialized_rules().expect("serialize");
    println!("serialized: {:.1} MB; process: {}", bytes.len() as f64 / 1_048_576.0, private_mb());
    drop(engine);
    println!("engine dropped (bytes kept): {}", private_mb());
    let t = std::time::Instant::now();
    let rules = yara_x::Rules::deserialize(&bytes[..]).expect("deserialize");
    println!("deserialized in {:?}: {}", t.elapsed(), private_mb());
    drop(bytes);
    println!("bytes dropped, deserialized rules kept: {}", private_mb());
    drop(rules);
    println!("all dropped: {}", private_mb());
}
