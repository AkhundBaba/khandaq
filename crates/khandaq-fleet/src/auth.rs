//! Admin and agent authentication.
//!
//! Admins: local accounts, argon2id password hashes, a random session token
//! in a `__Host-` cookie (`Secure; HttpOnly; SameSite=Strict; Path=/`) whose
//! SHA-256 is the database key, and a per-session CSRF token every POST form
//! must echo. The login form itself is protected by a short-lived
//! double-submit cookie. Failed logins are rate limited per user name and per
//! client address.
//!
//! Agents: `Authorization: Bearer kqm_<64 hex>`; the server stores only the
//! key's SHA-256, so a database leak does not leak working keys.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use axum::http::HeaderMap;

use crate::util;

pub const SESSION_COOKIE: &str = "__Host-kq_session";
pub const LOGIN_COOKIE: &str = "__Host-kq_login";
pub const SESSION_HOURS: i64 = 12;
pub const MACHINE_KEY_PREFIX: &str = "kqm_";
pub const ENROLL_TOKEN_PREFIX: &str = "kqe_";
pub const MIN_PASSWORD_LEN: usize = 12;

/// argon2id with the crate's defaults (OWASP: m=19 MiB, t=2, p=1).
pub fn hash_password(password: &str) -> Result<String, String> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|e| e.to_string())?;
    let salt = SaltString::encode_b64(&salt).map_err(|e| e.to_string())?;
    Argon2::default().hash_password(password.as_bytes(), &salt).map(|h| h.to_string()).map_err(|e| e.to_string())
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|h| Argon2::default().verify_password(password.as_bytes(), &h).is_ok())
}

/// A hash to verify against when the user name does not exist, so the
/// response time does not reveal which names are real.
pub fn dummy_hash() -> &'static str {
    static HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HASH.get_or_init(|| hash_password("not-a-real-password-0000").expect("argon2 works"))
}

pub fn valid_username(name: &str) -> bool {
    (1..=64).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
}

pub fn password_problem(password: &str) -> Option<&'static str> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        Some("Use at least 12 characters.")
    } else if password.len() > 1024 {
        Some("Use at most 1024 bytes.")
    } else {
        None
    }
}

/// Value of one cookie from the request headers.
pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

pub fn set_cookie(name: &str, value: &str, max_age_secs: i64) -> String {
    format!("{name}={value}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={max_age_secs}")
}

pub fn clear_cookie(name: &str) -> String {
    set_cookie(name, "", 0)
}

/// Rejects requests a browser marks as cross-site. Belt and braces on top of
/// SameSite=Strict cookies and the CSRF token.
pub fn cross_site(headers: &HeaderMap) -> bool {
    headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()).is_some_and(|v| v == "cross-site")
}

pub fn check_csrf(expected: &str, given: &str) -> bool {
    !expected.is_empty() && util::ct_eq(expected, given)
}

/// Sliding-window limiter for failed logins.
pub struct LoginLimiter {
    window: Duration,
    per_user: usize,
    per_addr: usize,
    failures: Mutex<HashMap<String, Vec<Instant>>>,
}

impl Default for LoginLimiter {
    fn default() -> Self {
        Self::new(Duration::from_secs(15 * 60), 5, 20)
    }
}

impl LoginLimiter {
    pub fn new(window: Duration, per_user: usize, per_addr: usize) -> Self {
        Self { window, per_user, per_addr, failures: Mutex::new(HashMap::new()) }
    }

    fn keys(user: &str, addr: IpAddr) -> [String; 2] {
        [format!("u:{}", user.to_ascii_lowercase()), format!("a:{addr}")]
    }

    /// True when another attempt is allowed now.
    pub fn allowed(&self, user: &str, addr: IpAddr, now: Instant) -> bool {
        let mut map = self.failures.lock().unwrap_or_else(|p| p.into_inner());
        let [uk, ak] = Self::keys(user, addr);
        let window = self.window;
        let mut recent = |k: &str| {
            map.get_mut(k).map_or(0, |v| {
                v.retain(|t| now.duration_since(*t) < window);
                v.len()
            })
        };
        recent(&uk) < self.per_user && recent(&ak) < self.per_addr
    }

    pub fn record_failure(&self, user: &str, addr: IpAddr, now: Instant) {
        let mut map = self.failures.lock().unwrap_or_else(|p| p.into_inner());
        if map.len() > 10_000 {
            let window = self.window;
            map.retain(|_, v| v.last().is_some_and(|t| now.duration_since(*t) < window));
        }
        for k in Self::keys(user, addr) {
            map.entry(k).or_default().push(now);
        }
    }

    pub fn record_success(&self, user: &str) {
        let mut map = self.failures.lock().unwrap_or_else(|p| p.into_inner());
        map.remove(&format!("u:{}", user.to_ascii_lowercase()));
    }
}

/// The API key from an `Authorization: Bearer` header, if well formed.
pub fn bearer_key(headers: &HeaderMap) -> Option<&str> {
    let v = headers.get(axum::http::header::AUTHORIZATION)?.to_str().ok()?;
    let key = v.strip_prefix("Bearer ")?.trim();
    util::is_token(key, MACHINE_KEY_PREFIX, 64).then_some(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2_round_trip() {
        let h = hash_password("correct horse battery staple").unwrap();
        assert!(h.starts_with("$argon2id$v=19$"));
        assert!(verify_password("correct horse battery staple", &h));
        assert!(!verify_password("correct horse battery stapler", &h));
        assert!(!verify_password("x", "not a hash"));
        assert_ne!(h, hash_password("correct horse battery staple").unwrap(), "salted");
    }

    #[test]
    fn limiter_blocks_after_failures_and_resets_on_success() {
        let l = LoginLimiter::new(Duration::from_secs(60), 3, 10);
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let now = Instant::now();
        for _ in 0..3 {
            assert!(l.allowed("amr", ip, now));
            l.record_failure("amr", ip, now);
        }
        assert!(!l.allowed("amr", ip, now));
        assert!(!l.allowed("AMR", ip, now), "case-insensitive");
        assert!(l.allowed("other", ip, now));
        assert!(l.allowed("amr", ip, now + Duration::from_secs(61)));
        l.record_success("amr");
        assert!(l.allowed("amr", ip, now));
    }

    #[test]
    fn limiter_caps_per_address() {
        let l = LoginLimiter::new(Duration::from_secs(60), 100, 2);
        let ip: IpAddr = "10.0.0.2".parse().unwrap();
        let now = Instant::now();
        l.record_failure("a", ip, now);
        l.record_failure("b", ip, now);
        assert!(!l.allowed("c", ip, now));
    }

    #[test]
    fn cookies_and_csrf() {
        let mut h = HeaderMap::new();
        h.insert(axum::http::header::COOKIE, "a=1; __Host-kq_session=abc; b=2".parse().unwrap());
        assert_eq!(cookie(&h, SESSION_COOKIE), Some("abc"));
        assert_eq!(cookie(&h, LOGIN_COOKIE), None);
        assert!(set_cookie(SESSION_COOKIE, "v", 60).contains("Secure; HttpOnly; SameSite=Strict"));
        assert!(check_csrf("tok", "tok"));
        assert!(!check_csrf("tok", "tok2"));
        assert!(!check_csrf("", ""));
    }

    #[test]
    fn bearer_parsing() {
        let key = util::random_token(MACHINE_KEY_PREFIX, 32);
        let mut h = HeaderMap::new();
        h.insert(axum::http::header::AUTHORIZATION, format!("Bearer {key}").parse().unwrap());
        assert_eq!(bearer_key(&h), Some(key.as_str()));
        h.insert(axum::http::header::AUTHORIZATION, "Bearer kqe_123".parse().unwrap());
        assert_eq!(bearer_key(&h), None);
    }

    #[test]
    fn username_and_password_rules() {
        assert!(valid_username("amr"));
        assert!(!valid_username("amr smith"));
        assert!(password_problem("short").is_some());
        assert!(password_problem("long enough password").is_none());
    }
}
