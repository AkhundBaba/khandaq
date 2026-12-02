//! A quarantine item's JSON sidecar (the folder is root-only, but it is read back after restarts).
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = serde_json::from_slice::<khandaq_av::quarantine::QuarantineItem>(data);
});
