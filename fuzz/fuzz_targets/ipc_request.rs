//! One IPC request line, as any local user may send it (the agent's `ipc::parse`:
//! legacy words or a JSON `Request`).
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(line) = std::str::from_utf8(data) else { return };
    let line = line.trim();
    if line.starts_with('{') {
        if let Ok(req) = serde_json::from_str::<khandaq_core::ipc::Request>(line) {
            // What is accepted must also go back out (the agent logs and echoes requests).
            let _ = serde_json::to_string(&req).expect("a parsed request serializes");
        }
    }
});
