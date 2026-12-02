//! Measures what known-bad hash lists cost in memory (session 3B).
//!
//!   cargo run --release -p khandaq-av --example ioc_mem [hashes]
//!
//! Writes a synthetic content-bundle list of N SHA-256 hashes (default
//! 200,000; one family name per 100 hashes, like a MalwareBazaar export),
//! loads it the way the engine does and prints the process's private bytes.

use std::io::Write;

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
    let n: usize = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(200_000);
    let dir = tempfile::tempdir().expect("temp dir");
    let mut f = std::io::BufWriter::new(std::fs::File::create(dir.path().join("bazaar.sha256")).expect("list"));
    for i in 0..n {
        let digest = khandaq_av::engine::sha256_hex(&(i as u64).to_le_bytes());
        writeln!(f, "{digest},Family{}", i / 100).expect("write");
    }
    drop(f);
    let empty = tempfile::tempdir().expect("temp dir");
    println!("start: {}", private_mb());
    let set = khandaq_av::ioc::IocSet::load_with(Some(dir.path()), empty.path());
    println!("{} hashes loaded: {}", set.summary.file_sha256, private_mb());
    let probe = khandaq_av::engine::sha256_hex(&7u64.to_le_bytes());
    assert!(set.file_hash(&probe).is_some());
    drop(set);
    println!("dropped: {}", private_mb());
}
