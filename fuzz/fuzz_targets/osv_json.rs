//! OSV advisories (Linux package CVEs) and the dpkg status file.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(v) = serde_json::from_slice::<khandaq_software::linux::osv::Vuln>(data) {
        let _ = v.cves();
    }
    let _ = khandaq_software::linux::dpkg::parse_status(&String::from_utf8_lossy(data));
});
