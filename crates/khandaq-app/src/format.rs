//! Formatting shared by the tray and tests: the tray state, times and the
//! translated strings. Strings come from the same `ui/i18n/<lang>.json` files
//! the web UI uses, so each language lives in exactly one file.

use std::collections::HashMap;

use khandaq_core::score::Verdict;
use khandaq_time::UtcTimestamp;

const EN: &str = include_str!("../ui/i18n/en.json");
const PS: &str = include_str!("../ui/i18n/ps.json");
const FA_AF: &str = include_str!("../ui/i18n/fa-AF.json");

/// The app's languages: English, Pashto and Dari (Afghan Persian).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    Ps,
    FaAf,
}

impl Lang {
    pub const ALL: [Lang; 3] = [Lang::En, Lang::Ps, Lang::FaAf];

    /// From a UI code (`en`, `ps`, `fa-AF`) or a system locale (`ps_AF.UTF-8`,
    /// `prs-AF`, `fa-IR`). Any Persian locale gets Dari, the only Persian we
    /// ship; anything unknown gets English.
    pub fn parse(code: &str) -> Self {
        let code = code.trim().to_ascii_lowercase();
        match code.split(['-', '_', '.', '@']).next().unwrap_or("") {
            "ps" => Lang::Ps,
            "fa" | "prs" => Lang::FaAf,
            _ => Lang::En,
        }
    }

    /// The code the UI and the i18n file names use.
    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Ps => "ps",
            Lang::FaAf => "fa-AF",
        }
    }

    pub fn rtl(self) -> bool {
        self != Lang::En
    }

    fn source(self) -> &'static str {
        match self {
            Lang::En => EN,
            Lang::Ps => PS,
            Lang::FaAf => FA_AF,
        }
    }
}

/// One language's strings; missing keys fall back to English, then to the key.
pub struct Strings {
    #[cfg_attr(not(windows), allow(dead_code))] // read by the Windows confirm box (RTL)
    lang: Lang,
    map: HashMap<String, String>,
    fallback: HashMap<String, String>,
}

impl Strings {
    pub fn load(lang: Lang) -> Self {
        let parse = |s: &str| serde_json::from_str::<HashMap<String, String>>(s).expect("i18n file is a flat string map");
        let fallback = parse(EN);
        let map = if lang == Lang::En { fallback.clone() } else { parse(lang.source()) };
        Self { lang, map, fallback }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn lang(&self) -> Lang {
        self.lang
    }

    /// Looks up `key` and replaces each `{name}` with its value from `vars`.
    pub fn t(&self, key: &str, vars: &[(&str, String)]) -> String {
        let template = self.map.get(key).or_else(|| self.fallback.get(key)).map_or(key, String::as_str);
        let mut out = template.to_owned();
        for (name, value) in vars {
            out = out.replace(&format!("{{{name}}}"), value);
        }
        out
    }
}

/// What the tray icon shows. Offline wins over any stale verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayState {
    Safe,
    AtRisk,
    Critical,
    /// Some important checks could not run; drawn like `Offline` (○) with its own word.
    Incomplete,
    Offline,
}

impl TrayState {
    pub fn from(online: bool, verdict: Option<Verdict>) -> Self {
        match (online, verdict) {
            (false, _) | (true, None) => TrayState::Offline,
            (true, Some(Verdict::Safe)) => TrayState::Safe,
            (true, Some(Verdict::AtRisk)) => TrayState::AtRisk,
            (true, Some(Verdict::Critical)) => TrayState::Critical,
            (true, Some(Verdict::Incomplete)) => TrayState::Incomplete,
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            TrayState::Safe => "safe",
            TrayState::AtRisk => "at_risk",
            TrayState::Critical => "critical",
            TrayState::Incomplete => "incomplete",
            TrayState::Offline => "offline",
        }
    }

    /// File in `icons/tray/`; `dark_taskbar` picks the light-ink cut.
    pub fn icon_name(self, dark_taskbar: bool) -> String {
        // Incomplete has no icon of its own: the hollow offline disc says "unknown".
        let key = if self == TrayState::Incomplete { TrayState::Offline.key() } else { self.key() };
        let state = key.replace('_', "-");
        format!("tray-{state}-{}.ico", if dark_taskbar { "dark" } else { "light" })
    }
}

/// "10:42" in local time.
pub fn clock(at: UtcTimestamp) -> String {
    at.strftime_local("%H:%M").to_string()
}

/// "31 Oct 2026" in local time.
pub fn date(at: UtcTimestamp) -> String {
    at.strftime_local("%-d %b %Y").to_string()
}

/// "7.0 s", "2 min 5 s", "2 h 14 min".
pub fn duration_ms(ms: u64) -> String {
    let secs = ms / 1000;
    match secs {
        0..60 => format!("{:.1} s", ms as f64 / 1000.0),
        60..3600 => format!("{} min {} s", secs / 60, secs % 60),
        _ => format!("{} h {} min", secs / 3600, secs % 3600 / 60),
    }
}

/// Age of a report for staleness labels: "just now", "4 min ago", "3 h ago", "2 days ago".
pub fn ago(strings: &Strings, seconds: i64) -> String {
    let n = |v: i64| vars("n", v.to_string());
    match seconds.max(0) {
        0..60 => strings.t("time.just_now", &[]),
        s @ 60..3600 => strings.t("time.min_ago", &n(s / 60)),
        s @ 3600..86400 => strings.t("time.h_ago", &n(s / 3600)),
        s => strings.t("time.days_ago", &n(s / 86400)),
    }
}

/// A report older than this is shown as stale (▲).
pub const STALE_AFTER_SECS: i64 = 2 * 3600;

fn vars(name: &'static str, value: String) -> [(&'static str, String); 1] {
    [(name, value)]
}

/// Tray tooltip: "Al-Khandaq: at risk · 71/100", or the offline line.
pub fn tooltip(strings: &Strings, state: TrayState, score: Option<u8>) -> String {
    let verdict = strings.t(&format!("verdict.{}", state.key()), &[]);
    match (state, score) {
        (TrayState::Offline, _) | (_, None) => strings.t("tray.tooltip_offline", &[]),
        (_, Some(score)) => strings.t("tray.tooltip", &[("verdict", verdict), ("score", score.to_string())]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_state_prefers_offline() {
        assert_eq!(TrayState::from(false, Some(Verdict::Safe)), TrayState::Offline);
        assert_eq!(TrayState::from(true, None), TrayState::Offline);
        assert_eq!(TrayState::from(true, Some(Verdict::Critical)), TrayState::Critical);
        assert_eq!(TrayState::from(true, Some(Verdict::Incomplete)), TrayState::Incomplete);
        assert_eq!(TrayState::Incomplete.icon_name(true), "tray-offline-dark.ico");
        assert_eq!(TrayState::Incomplete.key(), "incomplete");
        assert_eq!(TrayState::AtRisk.icon_name(true), "tray-at-risk-dark.ico");
        assert_eq!(TrayState::Safe.icon_name(false), "tray-safe-light.ico");
    }

    #[test]
    fn durations_carry_units() {
        assert_eq!(duration_ms(7_049), "7.0 s");
        assert_eq!(duration_ms(125_000), "2 min 5 s");
        assert_eq!(duration_ms(8_040_000), "2 h 14 min");
    }

    #[test]
    fn ages_in_both_languages() {
        let en = Strings::load(Lang::En);
        assert_eq!(ago(&en, 12), "just now");
        assert_eq!(ago(&en, 4 * 60 + 3), "4 min ago");
        assert_eq!(ago(&en, 3 * 3600), "3 h ago");
        assert_eq!(ago(&en, 2 * 86400), "2 days ago");
        for lang in [Lang::Ps, Lang::FaAf] {
            let s = Strings::load(lang);
            assert!(ago(&s, 3 * 3600).contains('3'), "{lang:?} keeps Latin digits");
            assert_ne!(ago(&s, 3 * 3600), ago(&en, 3 * 3600));
        }
    }

    #[test]
    fn tooltip_and_placeholders() {
        let en = Strings::load(Lang::En);
        assert_eq!(tooltip(&en, TrayState::AtRisk, Some(71)), "Al-Khandaq: At risk · 71/100");
        assert_eq!(tooltip(&en, TrayState::Offline, Some(71)), "Al-Khandaq: service offline");
        assert_eq!(en.t("no.such.key", &[]), "no.such.key");
    }

    #[test]
    fn languages_parse_from_codes_and_locales() {
        assert_eq!(Lang::parse("ps"), Lang::Ps);
        assert_eq!(Lang::parse("ps_AF.UTF-8"), Lang::Ps);
        assert_eq!(Lang::parse("fa-AF"), Lang::FaAf);
        assert_eq!(Lang::parse("prs-AF"), Lang::FaAf);
        assert_eq!(Lang::parse("fa_IR"), Lang::FaAf);
        assert_eq!(Lang::parse("ar-EG"), Lang::En);
        assert_eq!(Lang::parse("psx"), Lang::En);
        assert_eq!(Lang::parse(""), Lang::En);
        for lang in Lang::ALL {
            assert_eq!(Lang::parse(lang.code()), lang);
        }
    }

    fn placeholders(s: &str) -> Vec<&str> {
        let mut v: Vec<&str> = s.match_indices('{').filter_map(|(i, _)| s[i..].find('}').map(|j| &s[i..i + j + 1])).collect();
        v.sort_unstable();
        v
    }

    #[test]
    fn every_language_has_every_key_and_placeholder() {
        let parse = |s: &str| serde_json::from_str::<HashMap<String, String>>(s).unwrap();
        let en = parse(EN);
        // Plural forms (key_one, key_few, ...) are per language; the bare key is required.
        let plural = |k: &str| ["_zero", "_one", "_two", "_few", "_many"].iter().any(|s| k.ends_with(s));
        for lang in [Lang::Ps, Lang::FaAf] {
            let other = parse(lang.source());
            let missing: Vec<_> = en.keys().filter(|k| !plural(k) && !other.contains_key(*k)).collect();
            assert!(missing.is_empty(), "missing in {}.json: {missing:?}", lang.code());
            let extra: Vec<_> = other.keys().filter(|k| !plural(k) && !en.contains_key(*k)).collect();
            assert!(extra.is_empty(), "only in {}.json: {extra:?}", lang.code());
            for (k, v) in &other {
                let Some(e) = en.get(k) else { continue };
                // A plural form may drop or add {n} ("one problem"); other names must match.
                let (mut a, mut b) = (placeholders(e), placeholders(v));
                if plural(k) {
                    a.retain(|p| *p != "{n}");
                    b.retain(|p| *p != "{n}");
                }
                assert_eq!(a, b, "{}.json {k}", lang.code());
            }
        }
    }

    /// Every `t("literal.key")` in the UI scripts has a string, so nothing falls back to a bare key.
    #[test]
    fn every_key_the_ui_asks_for_exists() {
        fn scripts(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    scripts(&p, out);
                } else if p.extension().is_some_and(|x| x == "js") {
                    out.push(p);
                }
            }
        }
        let en: HashMap<String, String> = serde_json::from_str(EN).unwrap();
        let mut files = Vec::new();
        scripts(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui/js"), &mut files);
        let mut missing = Vec::new();
        for f in files {
            let text = std::fs::read_to_string(&f).unwrap();
            for (i, _) in text.match_indices("t(\"") {
                if text[..i].ends_with(|c: char| c.is_alphanumeric() || c == '_' || c == '.') {
                    continue; // another function ending in t(
                }
                let rest = &text[i + 3..];
                let Some(end) = rest.find('"') else { continue };
                let key = &rest[..end];
                let plural = ["_zero", "_one", "_two", "_few", "_many"].iter().any(|s| en.contains_key(&format!("{key}{s}")));
                if key.contains('.') && !key.contains('{') && !en.contains_key(key) && !plural {
                    missing.push(format!("{}: {key}", f.file_name().unwrap().to_string_lossy()));
                }
            }
        }
        assert!(missing.is_empty(), "keys used by the UI but not in en.json: {missing:?}");
    }

    #[test]
    fn rtl_text_uses_afghan_letters() {
        // Arabic kaf (ك) for ک and bidi marks are typos in both; Arabic yeh (ي)
        // is a Pashto letter but not a Dari one; Pashto writes ګ, not گ.
        for lang in [Lang::Ps, Lang::FaAf] {
            let bad: Vec<char> = lang
                .source()
                .chars()
                .filter(|c| matches!(c, '\u{0643}' | '\u{200E}' | '\u{200F}') || (lang == Lang::FaAf && *c == '\u{064A}'))
                .collect();
            assert!(bad.is_empty(), "{}: {bad:?}", lang.code());
        }
        assert!(!PS.contains('\u{06AF}'), "Pashto uses U+06AB, not U+06AF");
    }

    #[test]
    fn dates_are_day_month_year() {
        let at = UtcTimestamp::parse_from_rfc3339("2026-10-31T12:00:00Z").unwrap();
        assert!(date(at).ends_with("Oct 2026"));
        assert_eq!(clock(at).len(), 5);
    }
}
