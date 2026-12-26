//! `alkhandaq:` links, as toasts and their buttons open the app.
//!
//! Any program, and any web page the person agrees to, can open such a link,
//! so a link only ever picks a screen: it never runs a scan, applies a fix or
//! records a decision. Anything that does not parse exactly is ignored.
//!
//! - `alkhandaq:overview`, `alkhandaq:history`, ... (a section)
//! - `alkhandaq:findings` or `alkhandaq:findings/crit` (a list filter)
//! - `alkhandaq:problems/<check id>~<mark>[~<mark>...][,<check id>~...]`:
//!   exactly these problems (`khandaq_tray::notify::problems_link`)
//! - `alkhandaq:finding/<check id>[?subject=<subject>]` and `alkhandaq:fix/...`:
//!   one problem, as older toasts still in the notification centre say it. Approving a fix is the person's step in the app.

use serde::Serialize;

const SECTIONS: &[&str] = &["overview", "findings", "expert", "protection", "updates", "devices", "remote", "history", "settings", "about"];
const FILTERS: &[&str] = &["all", "crit", "bad", "warn", "unknown"];

/// Where a link asks the app to go; sent to the page as `kq:navigate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Target {
    Section { section: String },
    Findings { filter: String },
    Problems { items: Vec<Problem> },
}

/// One problem a link names. The page finds it, or says it is gone; the link
/// itself is never shown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Problem {
    pub check_id: String,
    pub mark: Option<String>,
    pub subject: Option<String>,
}

fn is_check_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn problems(list: &str) -> Option<Vec<Problem>> {
    let mut items = Vec::new();
    for group in list.split(',') {
        let (id, marks) = group.split_once('~')?;
        for mark in marks.split('~') {
            if !is_check_id(id) || mark.len() != 8 || !mark.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return None;
            }
            items.push(Problem { check_id: id.to_owned(), mark: Some(mark.to_owned()), subject: None });
        }
    }
    Some(items)
}

pub fn parse(link: &str) -> Option<Target> {
    let rest = link.strip_prefix("alkhandaq:")?.trim_start_matches("//").trim_end_matches('/');
    // The tray writes no more than 1,900 (`khandaq_tray::notify::MAX_LINK`).
    if rest.len() > 1900 {
        return None;
    }
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    let mut parts = path.splitn(2, '/');
    let head = parts.next()?;
    let tail = parts.next();
    match (head, tail) {
        ("findings", Some(filter)) if FILTERS.contains(&filter) => Some(Target::Findings { filter: filter.to_owned() }),
        (section, None) if SECTIONS.contains(&section) => Some(Target::Section { section: section.to_owned() }),
        ("problems", Some(list)) if query.is_empty() => Some(Target::Problems { items: problems(list)? }),
        ("finding" | "fix", Some(id)) => {
            let check_id = decode(id).filter(|id| is_check_id(id))?;
            let subject = match query.strip_prefix("subject=") {
                Some(s) => Some(decode(s).filter(|s| s.chars().count() <= 256 && !s.chars().any(char::is_control))?),
                None if query.is_empty() => None,
                None => return None,
            };
            Some(Target::Problems { items: vec![Problem { check_id, mark: None, subject }] })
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
            Some(Target::Problems {
                items: vec![Problem { check_id: "sw.winrar.vuln".into(), mark: None, subject: Some("C:\\x y".into()) }]
            })
        );
        assert_eq!(
            parse("alkhandaq:finding/os.rdp"),
            Some(Target::Problems { items: vec![Problem { check_id: "os.rdp".into(), mark: None, subject: None }] })
        );
    }

    /// What the tray writes is what the app reads: one problem, and several of which two share a check.
    #[test]
    fn the_trays_problem_links_come_back_whole() {
        use khandaq_core::{Domain, Finding, Severity, Status};
        let f = |id: &str, s: &str| Finding::new(id, Domain::Os, Severity::High, Status::Fail, s);
        let (a, b, c) = (f("sw.eol", "Office"), f("os.rdp", "open"), f("sw.eol", "Visio"));
        let ids = |link: &str| match parse(link) {
            Some(Target::Problems { items }) => items.into_iter().map(|p| (p.check_id, p.mark.unwrap())).collect::<Vec<_>>(),
            other => panic!("{link}: {other:?}"),
        };
        let mark = khandaq_tray::notify::mark;
        assert_eq!(ids(&khandaq_tray::notify::problems_link(&[&a])), [("sw.eol".to_owned(), mark(&a))]);
        assert_eq!(
            ids(&khandaq_tray::notify::problems_link(&[&a, &b, &c])),
            [("sw.eol".to_owned(), mark(&a)), ("sw.eol".to_owned(), mark(&c)), ("os.rdp".to_owned(), mark(&b))]
        );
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
            "alkhandaq:problems",
            "alkhandaq:problems/",
            "alkhandaq:problems/os.rdp",
            "alkhandaq:problems/os.rdp~",
            "alkhandaq:problems/os.rdp~1234567",
            "alkhandaq:problems/os.rdp~1234567g",
            "alkhandaq:problems/os.rdp~12345678,",
            "alkhandaq:problems/a b~12345678",
            "alkhandaq:problems/<b>~12345678",
            "alkhandaq:problems/os.rdp~12345678?cmd=apply",
            "alkhandaq:approve/12345678",
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
        assert_eq!(parse(&format!("alkhandaq:finding/{}", "a".repeat(2000))), None);
    }
}
