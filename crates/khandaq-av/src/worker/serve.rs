//! The worker's side: `khandaq-agent scan-worker`.

use std::io::{self, BufReader, BufWriter, Read, Write};
use std::time::Duration;

use super::{Hello, Kind, PROTOCOL, ScanHeader, content_scan, read_frame, write_frame};

/// A file starting with this crashes a debug-build worker (tests).
pub const TEST_CRASH: &[u8] = b"KQ-WORKER-TEST-CRASH-7f3a91";
/// A file starting with this hangs a debug-build worker (tests).
pub const TEST_HANG: &[u8] = b"KQ-WORKER-TEST-HANG-7f3a91";

/// Serves scan requests on stdin/stdout until the agent closes stdin.
/// Returns the process exit code.
pub fn serve() -> i32 {
    let sandbox = match super::sandbox::lock_down_self() {
        Ok(sandbox) => sandbox,
        Err(e) => {
            eprintln!("scan worker: {e}");
            return 1;
        }
    };
    let stdin = io::stdin().lock();
    let stdout = io::stdout().lock();
    match serve_on(BufReader::with_capacity(1 << 20, stdin), BufWriter::new(stdout), &sandbox) {
        Ok(()) => 0,
        Err(e) => {
            // stderr goes to the agent's log at debug level.
            eprintln!("scan worker: {e}");
            1
        }
    }
}

/// [`serve`] over any pair of streams (tests run it on in-memory pipes).
pub fn serve_on(mut input: impl Read, mut output: impl Write, sandbox: &str) -> io::Result<()> {
    let hello = Hello { protocol: PROTOCOL, pid: std::process::id(), sandbox: sandbox.to_string() };
    write_frame(&mut output, Kind::Hello, &[&serde_json::to_vec(&hello)?])?;

    let init = read_frame(&mut input, &[Kind::Init])?;
    let (ms, rules) = init.payload.split_at_checked(4).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short init"))?;
    let timeout = Duration::from_millis(u32::from_le_bytes(ms.try_into().expect("4 bytes")).into());
    let rules = match yara_x::Rules::deserialize(rules) {
        Ok(r) => r,
        Err(e) => {
            write_frame(&mut output, Kind::Error, &[format!("cannot load the rules: {e}").as_bytes()])?;
            return Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string()));
        }
    };
    let mut scanner = yara_x::Scanner::new(&rules);
    scanner.set_timeout(timeout);
    write_frame(&mut output, Kind::Ready, &[b"{}"])?;

    let mut background = false;
    loop {
        let frame = match read_frame(&mut input, &[Kind::Scan]) {
            Ok(f) => f,
            // The agent closed the pipe: done.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        let p = &frame.payload;
        let bad = || io::Error::new(io::ErrorKind::InvalidData, "malformed scan request");
        let head_len = p.get(..4).map(|b| u32::from_le_bytes(b.try_into().expect("4 bytes")) as usize).ok_or_else(bad)?;
        let head = p.get(4..4 + head_len).ok_or_else(bad)?;
        let data = &p[4 + head_len..];
        let header: ScanHeader = serde_json::from_slice(head).map_err(|_| bad())?;
        if header.background && !background {
            crate::schedule::background_thread();
            background = true;
        }
        // Debug builds only: stand-ins for a parser bug that crashes or hangs (tests).
        #[cfg(debug_assertions)]
        {
            if data.starts_with(TEST_CRASH) {
                std::process::abort();
            }
            if data.starts_with(TEST_HANG) {
                loop {
                    std::thread::sleep(Duration::from_secs(3600));
                }
            }
        }
        let result = content_scan(&mut scanner, &header, data);
        let json = serde_json::to_vec(&result)?;
        if json.len() > Kind::Result.limit() as usize {
            write_frame(&mut output, Kind::Error, &[b"result too large"])?;
            continue;
        }
        write_frame(&mut output, Kind::Result, &[&json])?;
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use super::*;

    /// A full session over in-memory pipes: hello, init with the own rules,
    /// one scan that matches EICAR inside a zip.
    #[test]
    fn a_session_scans_members_of_a_zip() {
        let engine = crate::engine::tests::starter();
        let rules = engine.serialized_rules().unwrap();
        let mut zip = Vec::new();
        {
            let mut w = zip::ZipWriter::new(io::Cursor::new(&mut zip));
            w.start_file("eicar.com", zip::write::SimpleFileOptions::default()).unwrap();
            w.write_all(&crate::engine::tests::eicar()).unwrap();
            w.finish().unwrap();
        }
        let header = ScanHeader {
            name: "x.zip".into(),
            full: r"C:\x.zip".into(),
            archives: true,
            limits: Limits::default(),
            member_certs: true,
            background: false,
        };
        let head = serde_json::to_vec(&header).unwrap();
        let mut input = Vec::new();
        write_frame(&mut input, Kind::Init, &[&5000u32.to_le_bytes(), &rules]).unwrap();
        write_frame(&mut input, Kind::Scan, &[&(head.len() as u32).to_le_bytes(), &head, &zip]).unwrap();
        let mut output = Vec::new();
        serve_on(io::Cursor::new(input), &mut output, "test").unwrap();

        let mut out = io::Cursor::new(output);
        let hello: Hello = serde_json::from_slice(&read_frame(&mut out, &[Kind::Hello]).unwrap().payload).unwrap();
        assert_eq!(hello.protocol, PROTOCOL);
        read_frame(&mut out, &[Kind::Ready]).unwrap();
        let r: RawResult = serde_json::from_slice(&read_frame(&mut out, &[Kind::Result]).unwrap().payload).unwrap();
        assert!(r.matches.iter().any(|m| m.member.as_deref() == Some("x.zip/eicar.com") || m.member.is_some()), "{r:?}");
        assert_eq!(r.member_sha256.len(), 1);
        assert!(r.validate().is_ok());
    }

    #[test]
    fn garbage_ends_the_session_with_an_error() {
        let mut output = Vec::new();
        assert!(serve_on(io::Cursor::new(b"GET / HTTP/1.1\r\n\r\n".to_vec()), &mut output, "test").is_err());
        let engine = crate::engine::tests::starter();
        let mut input = Vec::new();
        write_frame(&mut input, Kind::Init, &[&1000u32.to_le_bytes(), &engine.serialized_rules().unwrap()]).unwrap();
        // A scan frame whose header length points past the payload.
        write_frame(&mut input, Kind::Scan, &[&u32::MAX.to_le_bytes(), b"{}"]).unwrap();
        assert!(serve_on(io::Cursor::new(input), &mut Vec::new(), "test").is_err());
    }
}
