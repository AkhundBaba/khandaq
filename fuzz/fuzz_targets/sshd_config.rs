//! sshd_config (with Include), and `sshd -T` output.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    // Includes resolve to the same text, so nesting and loops are exercised too.
    let again = text.to_string();
    let _ = khandaq_os::fuzzing::parse_sshd_config(&text, &|_| vec![again.clone()]);
    let _ = khandaq_os::fuzzing::parse_sshd_t(&text);
});
