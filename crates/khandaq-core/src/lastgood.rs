//! The last good answer of a slow or flaky lookup (winget's list, CVE
//! feeds, a Windows Update search), kept on disk through [`crate::cache`].
//!
//! A lookup that fails or times out must not make a finding vanish and
//! reappear as NEW on the next scan: the caller shows the last good answer,
//! marked stale with its age ([`stale_note`]), for at most the `max_age` it
//! passes to [`load`]. With no good answer (or one too old) the caller
//! reports an error: unknown, never "nothing found".

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::cache;

/// File name in the cache folder for `key` (`winget-machine` → `lastgood-winget-machine.json`).
fn file(key: &str) -> String {
    let safe: String = key.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' }).collect();
    format!("lastgood-{safe}.json")
}

#[derive(Serialize, Deserialize)]
struct Envelope<T> {
    /// Unix seconds when the answer was obtained.
    at: u64,
    value: T,
}

/// Remembers `value` as the last good answer for `key`. Best effort: a
/// cache folder that cannot be written only means no fallback next time.
pub fn save<T: Serialize>(key: &str, value: &T) {
    let at = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    if let Ok(body) = serde_json::to_string(&Envelope { at, value }) {
        cache::store(&file(key), &body);
    }
}

/// The last good answer for `key` and its age, when it is no older than `max_age`.
pub fn load<T: DeserializeOwned>(key: &str, max_age: Duration) -> Option<(T, Duration)> {
    let (path, _) = cache::newest(&file(key))?;
    let env: Envelope<T> = serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    // A time in the future (bad clock, planted file) is not trusted.
    let age = Duration::from_secs(now.checked_sub(env.at)?);
    (age <= max_age).then_some((env.value, age))
}

/// Forgets the last good answer for `key` (it is out of date, e.g. after an install).
pub fn clear(key: &str) {
    for dir in cache::dirs() {
        let _ = std::fs::remove_file(dir.join(file(key)));
    }
}

/// "5 days", "3 hours", "12 minutes", "40 seconds".
pub fn age_words(age: Duration) -> String {
    let plural = |n: u64, unit: &str| format!("{n} {unit}{}", if n == 1 { "" } else { "s" });
    match age.as_secs() {
        s if s >= 86_400 => plural(s / 86_400, "day"),
        s if s >= 3_600 => plural(s / 3_600, "hour"),
        s if s >= 60 => plural(s / 60, "minute"),
        s => plural(s, "second"),
    }
}

/// The suffix a finding built from a stale answer carries.
pub fn stale_note(age: Duration, why: &str) -> String {
    format!("as of {} ago; {why}", age_words(age))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn age_is_said_in_one_unit() {
        assert_eq!(age_words(Duration::from_secs(40)), "40 seconds");
        assert_eq!(age_words(Duration::from_secs(61)), "1 minute");
        assert_eq!(age_words(Duration::from_secs(7_300)), "2 hours");
        assert_eq!(age_words(Duration::from_secs(3 * 86_400 + 5)), "3 days");
    }

    #[test]
    fn keys_cannot_escape_the_cache_folder() {
        assert_eq!(file("../x/y"), "lastgood-___x_y.json");
    }

    #[test]
    fn round_trip_and_max_age() {
        let key = format!("unit-test-{}", std::process::id());
        save(&key, &vec![1u32, 2, 3]);
        let (v, _age): (Vec<u32>, _) = load(&key, Duration::from_secs(60)).expect("saved just now");
        assert_eq!(v, [1, 2, 3]);
        assert!(load::<Vec<u32>>("never-saved-key", Duration::from_secs(60)).is_none());
        for dir in cache::dirs() {
            let _ = std::fs::remove_file(dir.join(file(&key)));
        }
    }
}
