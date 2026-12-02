//! The container unpacker (zip, OOXML, 7z, CAB, ISO 9660, OLE/VBA, OneNote),
//! with the product's limits. Runs in the scan worker in the product.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The unpacker isolates a panicking archive library with catch_unwind
    // (release builds unwind; the cab crate panics on some damaged
    // cabinets). libfuzzer-sys's panic hook aborts on every panic, caught or
    // not, so replace it once with one that only prints (and stays quiet
    // for the cab crate's known panic, which fires constantly): a panic that
    // escapes `unpack` still aborts in libfuzzer-sys and is reported as a crash.
    static HOOK: std::sync::Once = std::sync::Once::new();
    HOOK.call_once(|| {
        let _ = std::panic::take_hook();
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if !info.location().is_some_and(|l| l.file().contains("/cab-")) {
                default(info);
            }
        }));
    });

    let limits = khandaq_av::unpack::Limits::default();
    let mut members = 0usize;
    let s = khandaq_av::unpack::unpack("input.bin", data, limits, &mut |_, bytes| {
        members += 1;
        assert!(bytes.len() as u64 <= limits.max_member_size, "a member over the size limit was handed out");
    });
    assert!(s.members <= limits.max_members, "more members than the limit");
    assert_eq!(s.members, members);
});
