//! The CISA KEV catalog.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = serde_json::from_slice::<khandaq_software::kev::Catalog>(data);
});
