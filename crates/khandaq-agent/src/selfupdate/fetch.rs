//! Where channel files come from: the update server, a mirror over HTTP(S),
//! or a folder (a USB stick, a UNC share). Nothing here is trusted: every
//! byte is checked against the signed manifest afterwards. HTTP goes
//! through `[network] proxy` (exported as HTTPS_PROXY/HTTP_PROXY, which
//! ureq reads) and the OS certificate store. Plain-http mirrors are allowed
//! on purpose (internal mirrors without TLS); the default URL must be https.
//!
//! Large downloads resume: the bytes so far are kept in `<dest>.part` and
//! continued with an HTTP `Range` request, with up to [`ATTEMPTS`] tries
//! and doubling backoff. A server that answers 200 instead of 206 restarts
//! the file. Nothing is trusted until the whole file's hash is checked.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub enum Source {
    Http { base: String, agent: ureq::Agent, backoff: Duration },
    Dir(PathBuf),
}

/// Tries per download (the first and four retries).
pub const ATTEMPTS: u32 = 5;
const BACKOFF: Duration = Duration::from_secs(2);

fn agent(timeout: Duration, https_only: bool) -> ureq::Agent {
    // ring has no post-quantum key exchange; moving to aws-lc-rs is tracked separately (planned change)
    #[allow(deprecated)]
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(timeout))
        .https_only(https_only)
        .user_agent(concat!("khandaq-agent/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

impl Source {
    /// `https://…` or `http://…` (mirrors only: the default URL must be
    /// https), `file:///…`, or a plain folder path.
    pub fn new(base: &str, timeout: Duration) -> Self {
        let lower = base.to_ascii_lowercase();
        if lower.starts_with("https://") || lower.starts_with("http://") {
            Source::Http {
                base: base.trim_end_matches('/').to_string(),
                agent: agent(timeout, lower.starts_with("https://")),
                backoff: BACKOFF,
            }
        } else if let Some(p) = base.strip_prefix("file://") {
            // file:///C:/mirror and file:///srv/mirror
            let p = if cfg!(windows) { p.trim_start_matches('/') } else { p };
            Source::Dir(PathBuf::from(p))
        } else {
            Source::Dir(PathBuf::from(base))
        }
    }

    pub fn describe(&self, rel: &str) -> String {
        match self {
            Source::Http { base, .. } => format!("{base}/{rel}"),
            Source::Dir(d) => d.join(local(rel)).display().to_string(),
        }
    }

    /// A small file (manifest, signature), at most `limit` bytes.
    pub fn get(&self, rel: &str, limit: u64) -> Result<Vec<u8>, String> {
        let what = self.describe(rel);
        match self {
            Source::Http { base, agent, .. } => {
                let mut resp = agent.get(&format!("{base}/{rel}")).call().map_err(|e| format!("{what}: {e}"))?;
                // ureq refuses a body of exactly `limit` bytes: allow one more and check here.
                let body = resp.body_mut().with_config().limit(limit + 1).read_to_vec().map_err(|e| format!("{what}: {e}"))?;
                if body.len() as u64 > limit {
                    return Err(format!("{what}: larger than {limit} bytes"));
                }
                Ok(body)
            }
            Source::Dir(d) => read_limited(&d.join(local(rel)), limit).map_err(|e| format!("{what}: {e}")),
        }
    }

    /// A large file streamed to `dest`, at most `limit` bytes. Over HTTP,
    /// resumed from `<dest>.part` and retried with backoff.
    pub fn download(&self, rel: &str, dest: &Path, limit: u64) -> Result<(), String> {
        let what = self.describe(rel);
        match self {
            Source::Http { base, agent, backoff } => {
                let part = part_path(dest);
                let url = format!("{base}/{rel}");
                let mut last = String::new();
                for attempt in 0..ATTEMPTS {
                    if attempt > 0 {
                        let wait = *backoff * 2u32.pow(attempt - 1);
                        tracing::info!(%what, attempt, ?wait, error = %last, "download interrupted; retrying");
                        std::thread::sleep(wait);
                    }
                    match http_chunk(agent, &url, &part, limit) {
                        Ok(()) => {
                            std::fs::rename(&part, dest).map_err(|e| format!("{}: {e}", dest.display()))?;
                            return Ok(());
                        }
                        Err(Fatal(e)) => {
                            let _ = std::fs::remove_file(&part);
                            return Err(format!("{what}: {e}"));
                        }
                        Err(Retry(e)) => last = e,
                    }
                }
                Err(format!("{what}: {last} (gave up after {ATTEMPTS} tries; the next attempt resumes)"))
            }
            Source::Dir(d) => {
                let mut out = File::create(dest).map_err(|e| format!("{}: {e}", dest.display()))?;
                let n = File::open(d.join(local(rel)))
                    .and_then(|f| io::copy(&mut f.take(limit + 1), &mut out))
                    .map_err(|e| format!("{what}: {e}"))?;
                out.flush().map_err(|e| format!("{}: {e}", dest.display()))?;
                if n > limit {
                    return Err(format!("{what}: larger than the {limit} bytes the manifest lists"));
                }
                Ok(())
            }
        }
    }
}

fn part_path(dest: &Path) -> PathBuf {
    let mut name = dest.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(".part");
    dest.with_file_name(name)
}

enum Failure {
    /// Worth another try (network, server error); the part file is kept.
    Retry(String),
    /// Not (too large, cannot write).
    Fatal(String),
}
use Failure::{Fatal, Retry};

/// One request: continues `part` from its length, or starts it over.
fn http_chunk(agent: &ureq::Agent, url: &str, part: &Path, limit: u64) -> Result<(), Failure> {
    let have = std::fs::metadata(part).map(|m| m.len()).unwrap_or(0);
    if have > limit {
        let _ = std::fs::remove_file(part);
        return Err(Retry("the partial file was larger than the package".into()));
    }
    if have == limit {
        // Complete already (the rename failed last time); the hash check decides.
        return Ok(());
    }
    let mut req = agent.get(url);
    if have > 0 {
        req = req.header("Range", format!("bytes={have}-"));
    }
    let mut resp = match req.call() {
        Ok(r) => r,
        Err(ureq::Error::StatusCode(416)) => {
            let _ = std::fs::remove_file(part);
            return Err(Retry("the server refused the range; starting over".into()));
        }
        Err(ureq::Error::StatusCode(c)) if (400..500).contains(&c) && c != 408 && c != 429 => return Err(Fatal(format!("HTTP {c}"))),
        Err(e) => return Err(Retry(e.to_string())),
    };
    let resumed = have > 0 && resp.status().as_u16() == 206;
    let mut out = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .append(resumed)
        .truncate(!resumed)
        .open(part)
        .map_err(|e| Fatal(format!("{}: {e}", part.display())))?;
    let start = if resumed { have } else { 0 };
    let remaining = limit - start;
    // ureq errors past its limit; `take` stops one byte short of that, so
    // an oversized body shows as n > remaining, not as a network error.
    let reader = resp.body_mut().with_config().limit(remaining + 2).reader();
    let copied = io::copy(&mut reader.take(remaining + 1), &mut out);
    let _ = out.flush();
    let n = copied.map_err(|e| Retry(e.to_string()))?;
    if start + n > limit {
        let _ = std::fs::remove_file(part);
        return Err(Fatal(format!("larger than the {limit} bytes the manifest lists")));
    }
    if start + n < limit {
        return Err(Retry(format!("the connection ended after {} of {limit} bytes", start + n)));
    }
    Ok(())
}

/// A manifest path (`a/b.msi`, already checked by `khandaq_update::safe_path`) as a local path.
fn local(rel: &str) -> PathBuf {
    rel.split('/').collect()
}

fn read_limited(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut out)?;
    if out.len() as u64 > limit {
        return Err(io::Error::other(format!("larger than {limit} bytes")));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folders_and_urls() {
        let dir = std::env::temp_dir().join(format!("kq-fetch-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("stable")).unwrap();
        std::fs::write(dir.join("stable").join("manifest.json"), b"{}").unwrap();
        let s = Source::new(dir.to_str().unwrap(), Duration::from_secs(5));
        assert_eq!(s.get("stable/manifest.json", 10).unwrap(), b"{}");
        assert!(s.get("stable/manifest.json", 1).is_err(), "limit");
        assert!(s.get("stable/missing.json", 10).is_err());
        let dest = dir.join("out.bin");
        s.download("stable/manifest.json", &dest, 2).unwrap();
        assert!(s.download("stable/manifest.json", &dest, 1).is_err());
        let _ = std::fs::remove_dir_all(dir);
        assert!(
            matches!(Source::new("https://x.example/a/", Duration::from_secs(1)), Source::Http { ref base, .. } if base == "https://x.example/a")
        );
        assert!(matches!(Source::new("file:///C:/m", Duration::from_secs(1)), Source::Dir(_)));
    }

    /// A one-file HTTP server: the first answer stops halfway, later ones
    /// honour `Range` (or, with `ignore_range`, send everything with 200).
    fn serve(body: &'static [u8], ignore_range: bool) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::{BufRead, BufReader};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for (i, conn) in listener.incoming().enumerate() {
                let Ok(mut conn) = conn else { return };
                let mut range = None;
                let mut reader = BufReader::new(conn.try_clone().unwrap());
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(r) = line.to_ascii_lowercase().strip_prefix("range: bytes=") {
                        range = r.trim().trim_end_matches('-').parse::<usize>().ok();
                    }
                }
                log.lock().unwrap().push(format!("{range:?}"));
                let (status, from) = match range {
                    Some(n) if !ignore_range => ("206 Partial Content", n),
                    _ => ("200 OK", 0),
                };
                let rest = &body[from..];
                let head = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", rest.len());
                let _ = conn.write_all(head.as_bytes());
                // The first answer breaks off halfway.
                let send = if i == 0 { &rest[..rest.len() / 2] } else { rest };
                let _ = conn.write_all(send);
                let _ = conn.flush();
            }
        });
        (format!("http://{addr}"), seen)
    }

    fn quick(base: &str) -> Source {
        match Source::new(base, Duration::from_secs(5)) {
            Source::Http { base, agent, .. } => Source::Http { base, agent, backoff: Duration::from_millis(1) },
            s => s,
        }
    }

    #[test]
    fn interrupted_downloads_resume_with_range() {
        const BODY: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz";
        let dir = std::env::temp_dir().join(format!("kq-resume-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for ignore_range in [false, true] {
            let (base, seen) = serve(BODY, ignore_range);
            let dest = dir.join(format!("pkg-{ignore_range}.bin"));
            quick(&base).download("stable/1.1.0/pkg.bin", &dest, BODY.len() as u64).unwrap();
            assert_eq!(std::fs::read(&dest).unwrap(), BODY);
            assert!(!part_path(&dest).exists());
            let seen = seen.lock().unwrap().clone();
            assert_eq!(seen[0], "None");
            assert_eq!(seen[1], format!("Some({})", BODY.len() / 2), "the retry asks for the rest only");
        }
        // Larger than the manifest says: refused, nothing kept.
        let (base, _) = serve(BODY, false);
        let dest = dir.join("small.bin");
        assert!(quick(&base).download("x", &dest, 10).is_err());
        assert!(!part_path(&dest).exists() && !dest.exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}
