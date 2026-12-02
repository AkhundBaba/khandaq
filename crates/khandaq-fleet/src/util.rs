//! Secrets and small helpers.

use sha2::{Digest, Sha256};

/// `prefix` + 2·`bytes` lowercase hex characters of OS randomness.
pub fn random_token(prefix: &str, bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).expect("the OS random number generator is available");
    format!("{prefix}{}", hex(&buf))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_hex(s: &str) -> String {
    hex(&Sha256::digest(s.as_bytes()))
}

/// Constant-time equality for secrets of public length.
pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// True when `s` is `prefix` followed by exactly `hex_len` lowercase hex characters.
pub fn is_token(s: &str, prefix: &str, hex_len: usize) -> bool {
    s.strip_prefix(prefix).is_some_and(|h| h.len() == hex_len && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// Ids the server issues: a short prefix, `_`, lowercase hex.
pub fn valid_id(s: &str) -> bool {
    (3..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_random_and_well_formed() {
        let a = random_token("kqm_", 32);
        let b = random_token("kqm_", 32);
        assert_ne!(a, b);
        assert!(is_token(&a, "kqm_", 64));
        assert!(!is_token(&a, "kqe_", 64));
        assert!(!is_token("kqm_ABC", "kqm_", 3));
    }

    #[test]
    fn constant_time_eq() {
        assert!(ct_eq("abc", "abc"));
        assert!(!ct_eq("abc", "abd"));
        assert!(!ct_eq("abc", "abcd"));
    }

    #[test]
    fn id_validation() {
        assert!(valid_id("m_0123abcd"));
        assert!(!valid_id("m_../../x"));
        assert!(!valid_id("M_1"));
    }
}
