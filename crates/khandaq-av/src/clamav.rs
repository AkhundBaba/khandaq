//! Optional second engine: a running `clamd`, spoken to over its socket.
//!
//! ClamAV is GPL-2.0, so it is never linked: we only talk to an already
//! running daemon through its documented socket protocol (INSTREAM) and read
//! back the signature name. Linux only; on Windows Defender plays this role.

#[cfg(unix)]
use std::io::{Read, Write};
use std::path::PathBuf;
#[cfg(unix)]
use std::time::Duration;

use khandaq_core::Severity;

use crate::engine::Detection;
use crate::rules::RuleInfo;

/// clamd's default `StreamMaxLength` is 25 MB; larger files are not sent.
const MAX_STREAM: usize = 25 * 1024 * 1024;
const CHUNK: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct Clamd {
    #[cfg_attr(not(unix), allow(dead_code))]
    socket: PathBuf,
}

impl Clamd {
    /// Finds a clamd socket that answers PING, or `None`.
    pub fn detect() -> Option<Self> {
        if !cfg!(target_os = "linux") {
            return None;
        }
        ["/run/clamav/clamd.ctl", "/var/run/clamav/clamd.ctl", "/run/clamd.scan/clamd.sock", "/var/run/clamd.scan/clamd.sock"]
            .iter()
            .map(|p| Self { socket: PathBuf::from(p) })
            .find(|c| c.socket.exists() && c.ping())
    }

    fn ping(&self) -> bool {
        self.exchange(&[b"zPING\0"]).is_ok_and(|r| r.trim_end_matches('\0').trim() == "PONG")
    }

    /// Streams `data` to clamd. `Ok(Some(signature))` on a match.
    pub fn scan(&self, data: &[u8]) -> Result<Option<String>, String> {
        if data.len() > MAX_STREAM {
            return Ok(None);
        }
        let frames = instream_frames(data);
        let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
        parse_reply(&self.exchange(&refs)?)
    }

    #[cfg(unix)]
    fn exchange(&self, frames: &[&[u8]]) -> Result<String, String> {
        let mut s = std::os::unix::net::UnixStream::connect(&self.socket).map_err(|e| e.to_string())?;
        s.set_read_timeout(Some(Duration::from_secs(30))).map_err(|e| e.to_string())?;
        s.set_write_timeout(Some(Duration::from_secs(30))).map_err(|e| e.to_string())?;
        for f in frames {
            s.write_all(f).map_err(|e| e.to_string())?;
        }
        let mut reply = String::new();
        s.read_to_string(&mut reply).map_err(|e| e.to_string())?;
        Ok(reply)
    }

    #[cfg(not(unix))]
    fn exchange(&self, _frames: &[&[u8]]) -> Result<String, String> {
        Err("clamd is only used on Linux".into())
    }
}

/// `zINSTREAM\0`, then `<u32 big-endian length><bytes>` chunks, then a zero length.
pub fn instream_frames(data: &[u8]) -> Vec<Vec<u8>> {
    let mut frames = vec![b"zINSTREAM\0".to_vec()];
    for chunk in data.chunks(CHUNK) {
        let mut f = (chunk.len() as u32).to_be_bytes().to_vec();
        f.extend_from_slice(chunk);
        frames.push(f);
    }
    frames.push(0u32.to_be_bytes().to_vec());
    frames
}

/// `stream: OK` -> None; `stream: Eicar-Test-Signature FOUND` -> Some.
pub fn parse_reply(reply: &str) -> Result<Option<String>, String> {
    let r = reply.trim_end_matches('\0').trim();
    let body = r.strip_prefix("stream:").map(str::trim).unwrap_or(r);
    if body == "OK" {
        Ok(None)
    } else if let Some(sig) = body.strip_suffix("FOUND") {
        Ok(Some(sig.trim().to_string()))
    } else {
        Err(format!("clamd: {body}"))
    }
}

pub fn detection(signature: &str) -> Detection {
    // ClamAV names unwanted software `PUA.*`; everything else is a malware signature.
    let pua = signature.starts_with("PUA.");
    Detection {
        engine: "clamd".into(),
        info: RuleInfo {
            rule: signature.to_string(),
            namespace: "clamav".into(),
            severity: if pua { Severity::Low } else { Severity::High },
            confidence: if pua { crate::rules::Confidence::Pua } else { crate::rules::Confidence::Malicious },
            author: "ClamAV signature authors (Cisco Talos and community)".into(),
            source: "ClamAV daemon (clamd), queried over its socket".into(),
            source_url: None,
            license: "ClamAV signature database terms".into(),
            description: None,
        },
        member: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies() {
        assert_eq!(parse_reply("stream: OK\0"), Ok(None));
        assert_eq!(parse_reply("stream: Win.Test.EICAR_HDB-1 FOUND\0"), Ok(Some("Win.Test.EICAR_HDB-1".into())));
        assert!(parse_reply("INSTREAM size limit exceeded. ERROR\0").is_err());
    }

    #[test]
    fn frames() {
        let data = vec![7u8; CHUNK + 3];
        let f = instream_frames(&data);
        assert_eq!(f.len(), 4);
        assert_eq!(f[0], b"zINSTREAM\0");
        assert_eq!(&f[1][..4], &(CHUNK as u32).to_be_bytes());
        assert_eq!(&f[2][..4], &3u32.to_be_bytes());
        assert_eq!(f[3], [0, 0, 0, 0]);
    }
}
