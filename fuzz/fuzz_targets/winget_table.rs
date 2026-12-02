//! winget's console tables (upgrade/list output, any column layout or language).
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = khandaq_core::winget::parse_table(&String::from_utf8_lossy(data));
});
