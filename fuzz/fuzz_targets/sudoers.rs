//! sudoers, passwd, group, PAM, authorized_keys, login.defs, faillock.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = khandaq_os::fuzzing::parse_sudoers(&text);
    let _ = khandaq_os::fuzzing::parse_passwd(&text);
    let _ = khandaq_os::fuzzing::parse_group(&text);
    let _ = khandaq_os::fuzzing::parse_pam("common-auth", &text);
    let _ = khandaq_os::fuzzing::parse_authorized_keys(&text);
    let _ = khandaq_os::fuzzing::parse_login_defs(&text);
    let _ = khandaq_os::fuzzing::parse_faillock(&text, &text);
});
