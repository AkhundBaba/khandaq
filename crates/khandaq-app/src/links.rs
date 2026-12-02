//! `alkhandaq:` links, as toasts and their buttons open the app.
//!
//! Any program, and any web page the person agrees to, can open such a link,
//! so a link only ever picks a screen: it never runs a scan, applies a fix or
//! records a decision. Anything that does not parse exactly is ignored.
//!
//! - `alkhandaq:overview`, `alkhandaq:history`, ... (a section)
//! - `alkhandaq:findings` or `alkhandaq:findings/crit` (a list filter)
//! - `alkhandaq:finding/<check id>[?subject=<subject>]` (one finding)
//! - `alkhandaq:fix/<check id>[?subject=<subject>]` (one finding, its fix
//!   offered; approving it is still the person's step in the app)

use serde::Serialize;

const SECTIONS: &[&str] = &["overview", "findings", "expert", "protection", "updates", "devices", "remote", "history", "settings", "about"];
const FILTERS: &[&str] = &["all", "crit", "bad", "warn", "unknown"];

/// Where a link asks the app to go; sent to the page as `kq:navigate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Target {
    Section { section: String },
    Findings { filter: String },
    Finding { check_id: String, subject: Option<String>, fix: bool },
}

pub fn parse(link: &str) -> Option<Target> {
    let rest = link.strip_prefix("alkhandaq:")?.trim_start_matches("//").trim_end_matches('/');
    if rest.len() > 600 {
        return None;
    }
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    let mut parts = path.splitn(2, '/');
    let head = parts.next()?;
    let tail = parts.next();
    match (head, tail) {
        ("findings", Some(filter)) if FILTERS.contains(&filter) => Some(Target::Findings { filter: filter.to_owned() }),
        (section, None) if SECTIONS.contains(&section) => Some(Target::Section { section: section.to_owned() }),
        (verb @ ("finding" | "fix"), Some(id)) => {
            let check_id = decode(id)?;
            let id_ok = !check_id.is_empty()
                && check_id.len() <= 128
                && check_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
            if !id_ok {
                return None;
            }
            let subject = match query.strip_prefix("subject=") {
                Some(s) => Some(decode(s).filter(|s| s.chars().count() <= 256 && !s.chars().any(char::is_control))?),
                None if query.is_empty() => None,
                None => return None,
            };
            Some(Target::Finding { check_id, subject, fix: verb == "fix" })
        }
        _ => None,
    }
}

/// Percent-decoding into UTF-8; `None` on a bad escape or bad UTF-8.
fn decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sections_filters_and_findings() {
        assert_eq!(parse("alkhandaq:history"), Some(Target::Section { section: "history".into() }));
        assert_eq!(parse("alkhandaq://overview/"), Some(Target::Section { section: "overview".into() }));
        assert_eq!(parse("alkhandaq:findings/crit"), Some(Target::Findings { filter: "crit".into() }));
        assert_eq!(
            parse("alkhandaq:fix/sw.winrar.vuln?subject=C%3A%5Cx%20y"),
            Some(Target::Finding { check_id: "sw.winrar.vuln".into(), subject: Some("C:\\x y".into()), fix: true })
        );
        assert_eq!(parse("alkhandaq:finding/os.rdp"), Some(Target::Finding { check_id: "os.rdp".into(), subject: None, fix: false }));
    }

    #[test]
    fn anything_else_is_ignored() {
        for bad in [
            "",
            "https://example.com",
            "alkhandaq:",
            "alkhandaq:scan_now",
            "alkhandaq:findings/everything",
            "alkhandaq:finding/",
            "alkhandaq:finding/a b",
            "alkhandaq:finding/os.rdp?cmd=apply",
            "alkhandaq:finding/os.rdp?subject=%ZZ",
            "alkhandaq:finding/os.rdp?subject=%0Aline",
            "alkhandaq:finding/os%2Frdp",
            "alkhandaq:settings/licence",
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
        assert_eq!(parse(&format!("alkhandaq:finding/{}", "a".repeat(700))), None);
    }
}
