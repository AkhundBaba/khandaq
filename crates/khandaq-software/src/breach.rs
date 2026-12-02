//! Opt-in breach checks with Have I Been Pwned (<https://haveibeenpwned.com>).
//!
//! Nothing here runs during a scan. The app calls it only when the person has
//! turned the breach check on and typed something in.
//!
//! - **Pwned Passwords** (free, no key): the password is hashed with SHA-1 on
//!   this computer and only the first 5 hex characters of the hash go to
//!   `api.pwnedpasswords.com/range/<prefix>` (k-anonymity). The service answers
//!   with every suffix sharing that prefix (padded with fake zero-count
//!   entries, `Add-Padding: true`) and the match happens here. The password
//!   and its full hash are never stored, logged or sent.
//! - **Breached account** (the person's own paid HIBP API key): the address is
//!   sent to `haveibeenpwned.com/api/v3/breachedaccount/`, as HIBP's terms
//!   allow for a key holder checking an address. Without a key it is not offered.
//!
//! Data: Pwned Passwords and the breach data are by Troy Hunt, licensed CC BY 4.0;
//! the app shows "Data from Have I Been Pwned" with a link next to every result.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};

pub const RANGE_API: &str = khandaq_core::privacy::connections::PWNED_PASSWORDS.url;
pub const ACCOUNT_API: &str = khandaq_core::privacy::connections::HIBP_ACCOUNT.url;
pub const ATTRIBUTION: &str = "Data from Have I Been Pwned (haveibeenpwned.com), CC BY 4.0";

/// Upper-case hex SHA-1, split into the 5-character prefix that is sent and
/// the 35-character suffix that is not.
pub fn split_hash(password: &str) -> (String, String) {
    let digest = Sha1::digest(password.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02X}")).collect();
    let (prefix, suffix) = hex.split_at(5);
    (prefix.to_string(), suffix.to_string())
}

/// How often `suffix` appears in a range response (`SUFFIX:COUNT` lines);
/// 0 when absent or only present as padding.
pub fn count_in_range(body: &str, suffix: &str) -> u64 {
    body.lines()
        .filter_map(|l| l.trim().split_once(':'))
        .find(|(s, _)| s.eq_ignore_ascii_case(suffix))
        .and_then(|(_, n)| n.trim().parse().ok())
        .unwrap_or(0)
}

/// The result of a password lookup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PasswordResult {
    /// Times the password appears in known breaches; 0 = not found.
    pub count: u64,
    /// The only thing that left this computer.
    pub prefix_sent: String,
    pub attribution: &'static str,
}

/// Looks a password up with k-anonymity. The password itself never leaves.
pub fn check_password(password: &str) -> Result<PasswordResult, String> {
    if password.is_empty() {
        return Err("empty password".into());
    }
    let (prefix, suffix) = split_hash(password);
    let mut resp = crate::http::agent(Duration::from_secs(20))
        .get(format!("{RANGE_API}{prefix}"))
        .header("Add-Padding", "true")
        .call()
        .map_err(|e| format!("Pwned Passwords request failed: {e}"))?;
    let body = resp
        .body_mut()
        .with_config()
        .limit(4 * 1024 * 1024)
        .read_to_string()
        .map_err(|e| format!("Pwned Passwords response unreadable: {e}"))?;
    Ok(PasswordResult { count: count_in_range(&body, &suffix), prefix_sent: prefix, attribution: ATTRIBUTION })
}

/// One breach an address appears in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Breach {
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Title", default)]
    pub title: String,
    #[serde(rename = "Domain", default)]
    pub domain: String,
    #[serde(rename = "BreachDate", default)]
    pub breach_date: String,
    #[serde(rename = "DataClasses", default)]
    pub data_classes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccountResult {
    pub breaches: Vec<Breach>,
    pub attribution: &'static str,
}

/// Rough shape check before anything is sent.
pub fn plausible_email(email: &str) -> bool {
    let e = email.trim();
    e.len() <= 254
        && e.split_once('@')
            .is_some_and(|(l, d)| !l.is_empty() && d.contains('.') && !d.starts_with('.') && !e.contains(char::is_whitespace))
}

/// Percent-encodes everything but unreserved characters, for the URL path.
fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Breaches of `email`, with the person's own HIBP API key.
pub fn check_account(email: &str, api_key: &str) -> Result<AccountResult, String> {
    let email = email.trim();
    let key = api_key.trim();
    if key.is_empty() {
        return Err("an HIBP API key is required for the address check".into());
    }
    if !plausible_email(email) {
        return Err("that does not look like an email address".into());
    }
    // Same TLS settings as every other request, but 404 means "no breaches".
    let mut resp = crate::http::agent_with_status(Duration::from_secs(20))
        .get(format!("{ACCOUNT_API}{}", encode(email)))
        .query("truncateResponse", "false")
        .header("hibp-api-key", key)
        .call()
        .map_err(|e| format!("HIBP request failed: {e}"))?;
    match resp.status().as_u16() {
        200 => {
            let body = resp.body_mut().read_to_string().map_err(|e| format!("HIBP response unreadable: {e}"))?;
            let breaches: Vec<Breach> = serde_json::from_str(&body).map_err(|e| format!("HIBP response did not parse: {e}"))?;
            Ok(AccountResult { breaches, attribution: ATTRIBUTION })
        }
        404 => Ok(AccountResult { breaches: Vec::new(), attribution: ATTRIBUTION }),
        401 => Err("HIBP refused the API key".into()),
        429 => Err("HIBP rate limit reached; try again in a minute".into()),
        s => Err(format!("HIBP answered HTTP {s}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_locally_and_splits() {
        // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        let (p, s) = split_hash("password");
        assert_eq!(p, "5BAA6");
        assert_eq!(s, "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
    }

    #[test]
    fn finds_the_suffix_and_ignores_padding() {
        let body = "003D68EB55068C33ACE09247EE4C639306B:3\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:52256179\r\nFFFF0000000000000000000000000000000:0\r\n";
        assert_eq!(count_in_range(body, "1E4C9B93F3F0682250B6CF8331B7EE68FD8"), 52_256_179);
        assert_eq!(count_in_range(body, "1e4c9b93f3f0682250b6cf8331b7ee68fd8"), 52_256_179);
        assert_eq!(count_in_range(body, "FFFF0000000000000000000000000000000"), 0);
        assert_eq!(count_in_range(body, "ABCDEF"), 0);
    }

    #[test]
    fn emails_are_checked_and_encoded() {
        assert!(plausible_email("a.b+c@example.org"));
        assert!(!plausible_email("no-at-sign"));
        assert!(!plausible_email("a@b"));
        assert!(!plausible_email("a b@example.org"));
        assert_eq!(encode("a.b+c@example.org"), "a.b%2Bc%40example.org");
        assert!(check_account("a@example.org", " ").is_err());
    }

    /// Live: `cargo test -p khandaq-software --lib live_pwned_password -- --ignored`.
    /// "password" is the classic known-pwned test value; a random one is not pwned.
    #[test]
    #[ignore = "network"]
    fn live_pwned_password() {
        let hit = check_password("password").unwrap();
        assert_eq!(hit.prefix_sent, "5BAA6");
        assert!(hit.count > 1_000_000, "{hit:?}");
        let fresh = format!("kq-{}-{:?}", std::process::id(), std::time::SystemTime::now());
        assert_eq!(check_password(&fresh).unwrap().count, 0);
    }
}
