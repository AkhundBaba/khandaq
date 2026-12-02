//! Values read from the registry and NTFS streams of other users: REG_MULTI_SZ
//! package lists, InstallDate strings, consent-store app keys, Zone.Identifier.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let multi: Vec<String> = text.split('\0').map(str::to_string).collect();
    let _ = khandaq_os::fuzzing::lsa_extras(&multi);
    let _ = khandaq_os::fuzzing::parse_installed_on(&text);
    let _ = khandaq_devices::privacy::decode_nonpackaged(&text);
    let _ = khandaq_av::motw::parse_zone(&text);
});
