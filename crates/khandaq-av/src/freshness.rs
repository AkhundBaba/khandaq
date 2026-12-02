//! `av.content.age`: how old each kind of detection content is.
//!
//! Without a signed content bundle the rules, indicator lists and behaviour
//! rules are frozen when Al-Khandaq is built, so they age silently. This
//! check gives one line with a date for each, and warns when any is past
//! [`WARN_DAYS`].

use std::path::Path;
use std::time::{Duration, SystemTime};

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};
use khandaq_time::{Date, UtcTimestamp};

use crate::config;
use crate::content::{self, Entry};
use crate::ioc::{BUNDLED_FEODO, BUNDLED_SSLBL};

/// Content older than this is flagged.
pub const WARN_DAYS: i64 = 30;

/// When the content compiled into this build (own rules, behaviour rules) was
/// last reviewed. Update it with the rules. Forgetting makes the date too
/// old, so the error is a needless warning and never false reassurance.
pub const BUILTIN_CONTENT_DATE: &str = "2026-11-08";

/// One kind of content and when it was published, if known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub name: &'static str,
    pub date: Option<UtcTimestamp>,
}

fn midnight(date: &str) -> Option<UtcTimestamp> {
    UtcTimestamp::midnight(Date::strptime("%Y-%m-%d", date).ok()?)
}

/// The date in a bundled list's `(fetched YYYY-MM-DD)` header.
pub fn fetched_date(csv: &str) -> Option<UtcTimestamp> {
    let rest = csv.lines().take_while(|l| l.starts_with('#')).find_map(|l| l.split_once("(fetched ").map(|(_, r)| r))?;
    midnight(rest.get(..10)?)
}

fn modified(path: &Path) -> Option<UtcTimestamp> {
    std::fs::metadata(path).ok()?.modified().ok().map(UtcTimestamp::from)
}

/// The live bundle's date, if it carries any file of `role`.
fn bundle_date(bundle: Option<&Entry>, role: &str) -> Option<UtcTimestamp> {
    bundle.filter(|e| e.files.iter().any(|f| f.role.as_deref() == Some(role))).map(|e| e.issued_at)
}

fn ioc_date(bundle: Option<&Entry>, dir: &Path) -> Option<UtcTimestamp> {
    let local = ["sslbl.csv", "feodo.csv"].iter().filter_map(|f| modified(&dir.join(f)));
    let built_in = [fetched_date(BUNDLED_SSLBL), fetched_date(BUNDLED_FEODO)].into_iter().flatten();
    bundle_date(bundle, "ioc").into_iter().chain(local).chain(built_in).max()
}

fn kev_date(bundle: Option<&Entry>, cached_age: Option<Duration>, now: SystemTime) -> Option<UtcTimestamp> {
    let cached = cached_age.and_then(|age| now.checked_sub(age)).map(UtcTimestamp::from);
    bundle_date(bundle, "kev").into_iter().chain(cached).max()
}

/// The ages this machine has right now.
pub fn collect(rules_date: UtcTimestamp) -> Vec<Item> {
    let bundle = content::active();
    let bundle = bundle.as_ref();
    let builtin = midnight(BUILTIN_CONTENT_DATE);
    let cached_kev = khandaq_core::cache::newest("cisa_kev.json").map(|(_, age)| age);
    vec![
        Item { name: "YARA", date: Some(rules_date) },
        Item { name: "IOC", date: ioc_date(bundle, &config::iocs_dir()) },
        Item { name: "Sigma", date: bundle_date(bundle, content::ROLE_SIGMA).or(builtin) },
        Item { name: "KEV", date: kev_date(bundle, cached_kev, SystemTime::now()) },
    ]
}

/// `YARA 2026-10-26 (13d) · IOC 2026-11-04 (4d) · KEV -`
pub fn line(items: &[Item], now: UtcTimestamp) -> String {
    let one = |i: &Item| match i.date {
        Some(d) => format!("{} {} ({}d)", i.name, d.strftime("%Y-%m-%d"), (now - d).num_days()),
        None => format!("{} -", i.name),
    };
    items.iter().map(one).collect::<Vec<_>>().join(" · ")
}

pub fn evaluate(meta: &CheckMeta, items: &[Item], now: UtcTimestamp) -> Finding {
    let text = line(items, now);
    let stale: Vec<&str> = items.iter().filter(|i| i.date.is_some_and(|d| (now - d).num_days() > WARN_DAYS)).map(|i| i.name).collect();
    let mut f = if stale.is_empty() {
        meta.pass(format!("Detection content: {text}")).key("sum.av.content.age.ok", &[("line", &text)])
    } else {
        let list = stale.join(", ");
        meta.warn(format!("Detection content is over {WARN_DAYS} days old ({list}): {text}"))
            .key("sum.av.content.age.stale", &[("limit", &WARN_DAYS.to_string()), ("list", &list), ("line", &text)])
            .remediation("Check for updates or import a content bundle with \"khandaq feeds import\".")
    };
    for i in items {
        f = f.evidence(i.name, i.date.map_or_else(|| "unknown".to_string(), |d| d.to_rfc3339()));
    }
    f
}

pub struct ContentAge {
    meta: CheckMeta,
}

impl ContentAge {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "av.content.age",
                title: "Detection content age",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                severity: Severity::Medium,
                description: "How old the antivirus rules, indicator lists, behaviour rules and the exploited-vulnerability catalogue are.",
                requires_admin: false,
                interval: Duration::from_secs(6 * 3600),
            },
        }
    }
}

impl Default for ContentAge {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for ContentAge {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let engine = crate::engine::shared()?;
        let rules =
            engine.pack().map(crate::updater::released).or_else(|| midnight(BUILTIN_CONTENT_DATE)).unwrap_or_else(UtcTimestamp::now);
        Ok(vec![evaluate(&self.meta, &collect(rules), UtcTimestamp::now())])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    fn items(yara: Option<UtcTimestamp>, kev: Option<UtcTimestamp>) -> Vec<Item> {
        vec![Item { name: "YARA", date: yara }, Item { name: "KEV", date: kev }]
    }

    #[test]
    fn warns_only_past_the_limit_and_names_what_is_old() {
        let meta = ContentAge::new().meta;
        let now = midnight("2026-11-08").unwrap();
        let days = |n| Some(now - khandaq_time::Duration::days(n));
        let f = evaluate(&meta, &items(days(30), days(1)), now);
        assert_eq!(f.status, Status::Pass);
        assert_eq!(f.summary, "Detection content: YARA 2026-10-09 (30d) · KEV 2026-11-07 (1d)");
        let f = evaluate(&meta, &items(days(31), days(1)), now);
        assert_eq!(f.status, Status::Warn);
        assert!(f.summary.contains("(YARA)"), "{}", f.summary);
        let f = evaluate(&meta, &items(days(1), None), now);
        assert_eq!(f.status, Status::Pass, "never downloaded is not old");
        assert!(f.summary.ends_with("KEV -"));
    }

    #[test]
    fn reads_the_date_of_the_bundled_lists() {
        assert_eq!(fetched_date("# a\n# Source: x (fetched 2026-11-04)\n# b\n1,2\n"), midnight("2026-11-04"));
        assert_eq!(fetched_date("1,2\n# (fetched 2026-11-04)\n"), None, "header only");
        assert!(fetched_date(BUNDLED_SSLBL).is_some() && fetched_date(BUNDLED_FEODO).is_some());
        assert!(midnight(BUILTIN_CONTENT_DATE).is_some());
    }

    #[test]
    fn kev_age_comes_from_the_cache() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(10 * 86_400);
        let d = kev_date(None, Some(Duration::from_secs(86_400)), now).unwrap();
        assert_eq!(d.timestamp(), 9 * 86_400);
        assert_eq!(kev_date(None, None, now), None);
    }
}
