//! The scan worker protocol, both directions: frame headers, limits, and
//! the result JSON the agent accepts from a (possibly compromised) worker.
#![no_main]
use khandaq_av::worker::{Kind, RawResult, ScanHeader, read_frame};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let all = [Kind::Hello, Kind::Init, Kind::Ready, Kind::Scan, Kind::Result, Kind::Error];
    let mut cur = std::io::Cursor::new(data);
    while let Ok(f) = read_frame(&mut cur, &all) {
        assert!(f.payload.len() as u32 <= f.kind.limit());
        let _ = serde_json::from_slice::<RawResult>(&f.payload);
        let _ = serde_json::from_slice::<ScanHeader>(&f.payload);
    }
    let _ = serde_json::from_slice::<RawResult>(data);
});
