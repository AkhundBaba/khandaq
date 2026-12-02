//! Loose version parsing and comparison for registry `DisplayVersion` strings.
//!
//! Vendors are inconsistent ("24.09", "142.0.7444.175", "8.0.4310.11",
//! "7.13.0", "v3.0.21"), so a version is reduced to its runs of digits and
//! compared numerically, with missing trailing components treated as zero.

use std::cmp::Ordering;

/// Numeric components of a version string, e.g. "7-Zip 24.09" -> [7, 24, 9]
/// and "142.0.7444.175" -> [142, 0, 7444, 175]. Callers pass the version
/// field only, never the display name.
pub fn parse(version: &str) -> Vec<u64> {
    version
        .split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .map(|part| part.parse::<u64>().unwrap_or(u64::MAX))
        .collect()
}

/// Compares two versions component by component; "1.2" == "1.2.0".
pub fn compare(a: &str, b: &str) -> Ordering {
    let (a, b) = (parse(a), parse(b));
    let len = a.len().max(b.len());
    (0..len).map(|i| a.get(i).copied().unwrap_or(0).cmp(&b.get(i).copied().unwrap_or(0))).find(|o| o.is_ne()).unwrap_or(Ordering::Equal)
}

/// First numeric component, used to pick a release branch (e.g. Firefox ESR 128).
pub fn major(version: &str) -> Option<u64> {
    parse(version).first().copied()
}

/// Whether `installed` lacks a fix, given the first fixed version of each
/// maintained branch (e.g. Firefox `["115.16.1", "128.3.1", "131.0.2"]`).
///
/// A version on a branch that has its own fix is compared against that fix;
/// any other version must reach the newest fix. Returns the floor it was
/// compared against when it is below it.
pub fn below_fixed<'a>(installed: &str, fixed: &[&'a str]) -> Option<&'a str> {
    if parse(installed).is_empty() {
        return None;
    }
    let installed_major = major(installed);
    let floor =
        fixed.iter().copied().find(|f| major(f) == installed_major).or_else(|| fixed.iter().copied().max_by(|a, b| compare(a, b)))?;
    (compare(installed, floor) == Ordering::Less).then_some(floor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vendor_formats() {
        assert_eq!(parse("142.0.7444.175"), [142, 0, 7444, 175]);
        assert_eq!(parse("24.09"), [24, 9]);
        assert_eq!(parse("v3.0.21"), [3, 0, 21]);
        assert_eq!(parse("8.0.4310.11"), [8, 0, 4310, 11]);
        assert!(parse("unknown").is_empty());
    }

    #[test]
    fn compares_numerically_with_padding() {
        assert_eq!(compare("1.2", "1.2.0"), Ordering::Equal);
        assert_eq!(compare("1.10", "1.9"), Ordering::Greater);
        assert_eq!(compare("24.08", "24.09"), Ordering::Less);
        assert_eq!(compare("142.0.7444.162", "142.0.7444.175"), Ordering::Less);
        assert_eq!(compare("143.0.1", "142.0.7444.175"), Ordering::Greater);
    }

    #[test]
    fn branch_aware_floors() {
        let firefox = ["115.16.1", "128.3.1", "131.0.2"];
        assert_eq!(below_fixed("128.3.0", &firefox), Some("128.3.1"));
        assert_eq!(below_fixed("128.5.0", &firefox), None);
        // 129 has no fix of its own, so it must reach the newest branch fix.
        assert_eq!(below_fixed("129.0", &firefox), Some("131.0.2"));
        assert_eq!(below_fixed("132.0", &firefox), None);
        assert_eq!(below_fixed("115.0", &firefox), Some("115.16.1"));
        // Unparseable versions are never reported as vulnerable.
        assert_eq!(below_fixed("", &firefox), None);
        assert_eq!(below_fixed("24.09", &["24.09"]), None);
        assert_eq!(below_fixed("23.01", &["24.09"]), Some("24.09"));
    }
}
