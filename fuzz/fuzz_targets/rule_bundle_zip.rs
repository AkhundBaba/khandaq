//! The YARA Forge rule pack zip (checked against its pinned SHA-256 before
//! this runs in the product; fuzzed anyway) and the release JSON.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = khandaq_av::updater::extract_rules(data);
    let _ = khandaq_av::updater::parse_release(&String::from_utf8_lossy(data), "yara-forge-rules-core.zip");
});
