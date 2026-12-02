//! Debian package version ordering, as specified by Debian Policy §5.6.12
//! (`[epoch:]upstream_version[-debian_revision]`).
//!
//! Written from the policy text, not from dpkg's (GPL) source.

use std::cmp::Ordering;

/// A parsed Debian version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebVersion<'a> {
    pub epoch: u64,
    pub upstream: &'a str,
    /// Empty when the version has no `-revision`; compares equal to "0".
    pub revision: &'a str,
}

impl<'a> DebVersion<'a> {
    /// Splits a version string. The epoch is everything before the first
    /// colon (when numeric), the revision everything after the last hyphen.
    pub fn parse(version: &'a str) -> Self {
        let version = version.trim();
        let (epoch, rest) = match version.split_once(':') {
            Some((e, rest)) if !e.is_empty() && e.bytes().all(|b| b.is_ascii_digit()) => (e.parse().unwrap_or(u64::MAX), rest),
            _ => (0, version),
        };
        let (upstream, revision) = rest.rsplit_once('-').unwrap_or((rest, ""));
        DebVersion { epoch, upstream, revision }
    }
}

impl Ord for DebVersion<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| compare_part(self.upstream, other.upstream))
            .then_with(|| compare_part(self.revision, other.revision))
    }
}

impl PartialOrd for DebVersion<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Compares two Debian version strings.
pub fn compare(a: &str, b: &str) -> Ordering {
    DebVersion::parse(a).cmp(&DebVersion::parse(b))
}

/// Sort weight of one character in a non-digit run: `~` sorts before
/// everything, even the end of the string; letters sort before other symbols.
fn weight(c: Option<u8>) -> i32 {
    match c {
        Some(b'~') => -1,
        None => 0,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => i32::from(c),
        Some(c) => i32::from(c) + 256,
    }
}

/// Policy algorithm for the upstream and revision parts: alternate between
/// non-digit runs (compared by [`weight`]) and digit runs (compared as numbers).
fn compare_part(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        // Non-digit prefix.
        while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit()) {
            let wa = weight(a.get(i).copied().filter(|c| !c.is_ascii_digit()));
            let wb = weight(b.get(j).copied().filter(|c| !c.is_ascii_digit()));
            if wa != wb {
                return wa.cmp(&wb);
            }
            if i < a.len() && !a[i].is_ascii_digit() {
                i += 1;
            }
            if j < b.len() && !b[j].is_ascii_digit() {
                j += 1;
            }
        }
        // Digit run, compared numerically without overflow.
        let start_a = i;
        while i < a.len() && a[i].is_ascii_digit() {
            i += 1;
        }
        let start_b = j;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
        let order = compare_digits(&a[start_a..i], &b[start_b..j]);
        if order.is_ne() {
            return order;
        }
    }
    Ordering::Equal
}

fn compare_digits(a: &[u8], b: &[u8]) -> Ordering {
    let trim = |s: &[u8]| -> usize { s.iter().take_while(|&&c| c == b'0').count() };
    let (a, b) = (&a[trim(a)..], &b[trim(b)..]);
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Ordering::{Equal, Greater, Less};

    #[test]
    fn splits_epoch_upstream_revision() {
        let v = DebVersion::parse("1:9.6p1-3ubuntu13.5");
        assert_eq!((v.epoch, v.upstream, v.revision), (1, "9.6p1", "3ubuntu13.5"));
        let v = DebVersion::parse("2.39-0ubuntu8.6");
        assert_eq!((v.epoch, v.upstream, v.revision), (0, "2.39", "0ubuntu8.6"));
        // Hyphens inside upstream: only the last one starts the revision.
        let v = DebVersion::parse("1.2-beta-3");
        assert_eq!((v.upstream, v.revision), ("1.2-beta", "3"));
        // Native package: no revision.
        let v = DebVersion::parse("20240318");
        assert_eq!((v.upstream, v.revision), ("20240318", ""));
    }

    #[test]
    fn policy_ordering() {
        let cases = [
            ("1.0", "1.0", Equal),
            ("1.0", "1.0-0", Equal),
            ("1.0~rc1", "1.0", Less),
            ("1.0~rc1", "1.0~rc2", Less),
            ("1.0~~", "1.0~", Less),
            ("1.0~", "1.0", Less),
            ("1.0", "1.0a", Less),
            ("1.0a", "1.0+", Less), // letters before symbols
            ("1.0+dfsg", "1.0.1", Less),
            ("1.10", "1.9", Greater),
            ("1.010", "1.10", Equal),
            ("1:0.1", "9.9", Greater), // epoch wins
            ("0:1.2", "1.2", Equal),
            ("2.39-0ubuntu8.4", "2.39-0ubuntu8.6", Less),
            ("2.39-0ubuntu8.10", "2.39-0ubuntu8.6", Greater),
            ("3.0.13-0ubuntu3.5", "3.0.13-0ubuntu3", Greater),
            ("1:9.6p1-3ubuntu13.4", "1:9.6p1-3ubuntu13.5", Less),
            ("1.2.3-1ubuntu0.1~esm1", "1.2.3-1ubuntu0.1", Less),
            ("1.2.3-1ubuntu0.1+esm1", "1.2.3-1ubuntu0.1", Greater),
            ("12.22.9~dfsg-1ubuntu3", "12.22.9~dfsg-1ubuntu3.1", Less),
            ("4.5.1+git230720-4ubuntu2.4", "4.5.1+git230720-4ubuntu2.10", Less),
            ("99999999999999999999999.1", "99999999999999999999999.2", Less), // no overflow
        ];
        for (a, b, want) in cases {
            assert_eq!(compare(a, b), want, "{a} vs {b}");
            assert_eq!(compare(b, a), want.reverse(), "{b} vs {a}");
        }
    }
}
