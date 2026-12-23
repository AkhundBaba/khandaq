//! Console languages: English, Pashto and Dari (Afghan Persian).
//!
//! Strings live in `assets/i18n/{en,ps,fa-AF}.json`, flat `key -> text` maps
//! compiled into the binary. `{name}` marks a placeholder; a key ending in
//! `_one` is the singular form of the key without it (used when n == 1).
//! Numbers, scores, ids and times stay in Latin digits in every language.
//!
//! The Akhund Baba endorsement strings are not in the tables: they are the
//! company's own wording and must be copied, never re-translated.

use std::collections::HashMap;
use std::fmt::Display;
use std::sync::OnceLock;

use khandaq_time::{Date, UtcTimestamp};
use maud::{Html, html};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub enum Lang {
    #[default]
    En,
    /// Pashto, right to left.
    Ps,
    /// Dari (Afghan Persian), right to left.
    FaAf,
}

const EN: &str = include_str!("../assets/i18n/en.json");
const PS: &str = include_str!("../assets/i18n/ps.json");
const FA_AF: &str = include_str!("../assets/i18n/fa-AF.json");

fn table(lang: Lang) -> &'static HashMap<String, String> {
    static EN_T: OnceLock<HashMap<String, String>> = OnceLock::new();
    static PS_T: OnceLock<HashMap<String, String>> = OnceLock::new();
    static FA_T: OnceLock<HashMap<String, String>> = OnceLock::new();
    let (cell, src) = match lang {
        Lang::En => (&EN_T, EN),
        Lang::Ps => (&PS_T, PS),
        Lang::FaAf => (&FA_T, FA_AF),
    };
    cell.get_or_init(|| serde_json::from_str(src).expect("translation tables are valid JSON"))
}

impl Lang {
    pub const ALL: [Lang; 3] = [Lang::En, Lang::Ps, Lang::FaAf];

    /// BCP 47 tag, as stored and as written in `<html lang>`.
    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Ps => "ps",
            Lang::FaAf => "fa-AF",
        }
    }

    pub fn from_code(s: &str) -> Option<Lang> {
        Lang::ALL.into_iter().find(|l| l.code().eq_ignore_ascii_case(s.trim()))
    }

    pub fn is_rtl(self) -> bool {
        self != Lang::En
    }

    pub fn dir(self) -> &'static str {
        if self.is_rtl() { "rtl" } else { "ltr" }
    }

    /// The language's name in itself, for the picker.
    pub fn native_name(self) -> &'static str {
        match self {
            Lang::En => "English",
            Lang::Ps => "پښتو",
            Lang::FaAf => "دری",
        }
    }

    /// Picks a language from an `Accept-Language` header: Pashto for `ps`,
    /// Dari for `fa` or `prs`, English otherwise. Honours `q` weights.
    pub fn negotiate(header: Option<&str>) -> Lang {
        let Some(h) = header else { return Lang::En };
        let mut tags: Vec<(f32, usize, &str)> = h
            .split(',')
            .enumerate()
            .filter_map(|(i, part)| {
                let mut it = part.split(';');
                let tag = it.next()?.trim();
                let q = it.find_map(|p| p.trim().strip_prefix("q=").map(|v| v.trim().parse::<f32>().unwrap_or(0.0))).unwrap_or(1.0);
                (!tag.is_empty() && q > 0.0).then_some((q, i, tag))
            })
            .collect();
        tags.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
        for (_, _, tag) in tags {
            let primary = tag.split(['-', '_']).next().unwrap_or("").to_ascii_lowercase();
            match primary.as_str() {
                "ps" => return Lang::Ps,
                "fa" | "prs" => return Lang::FaAf,
                "en" => return Lang::En,
                _ => {}
            }
        }
        Lang::En
    }

    /// The text for `key`; English if this language lacks it; the key itself
    /// if nobody has it (tests make sure that never ships).
    pub fn t(self, key: &str) -> &'static str {
        table(self)
            .get(key)
            .or_else(|| table(Lang::En).get(key))
            .map(String::as_str)
            .unwrap_or_else(|| Box::leak(key.to_owned().into_boxed_str()))
    }

    /// `key_one` when `n == 1`, else `key`.
    pub fn n(self, key: &str, n: usize) -> &'static str {
        if n == 1 {
            let one = format!("{key}_one");
            if table(Lang::En).contains_key(&one) {
                return self.t(&one);
            }
        }
        self.t(key)
    }

    /// Plain text with `{name}` placeholders filled (for attributes and titles).
    pub fn f(self, key: &str, args: &[(&str, &dyn Display)]) -> String {
        fill(
            self.t(key),
            |lit, out| out.push_str(lit),
            |name, out| match args.iter().find(|(k, _)| *k == name) {
                Some((_, v)) => out.push_str(&v.to_string()),
                None => {
                    out.push('{');
                    out.push_str(name);
                    out.push('}');
                }
            },
        )
    }

    /// Like [`Lang::f`] with the plural rule of [`Lang::n`].
    pub fn fn_(self, key: &str, n: usize, args: &[(&str, &dyn Display)]) -> String {
        let k = if n == 1 && table(Lang::En).contains_key(&format!("{key}_one")) { format!("{key}_one") } else { key.to_owned() };
        self.f(&k, args)
    }

    /// Html: literal text is escaped, arguments are inserted as given, so a
    /// time or host name can be wrapped in `dir="ltr"` inside a sentence.
    pub fn m(self, key: &str, args: &[(&str, Html)]) -> Html {
        Self::render(self.t(key), args)
    }

    /// [`Lang::m`] with the plural rule of [`Lang::n`].
    pub fn mn(self, key: &str, n: usize, args: &[(&str, Html)]) -> Html {
        Self::render(self.n(key, n), args)
    }

    fn render(tpl: &str, args: &[(&str, Html)]) -> Html {
        Html::from_already_escaped(fill(
            tpl,
            |lit, out| out.push_str(&html! { (lit) }.into_string()),
            |name, out| match args.iter().find(|(k, _)| *k == name) {
                Some((_, v)) => out.push_str(&v.clone().into_string()),
                None => out.push_str(&html! { "{" (name) "}" }.into_string()),
            },
        ))
    }

    // ---------- dates and times (Latin digits everywhere) ----------

    pub fn date(self, t: UtcTimestamp) -> String {
        match self {
            Lang::En => t.strftime("%-d %b %Y").to_string(),
            _ => t.strftime("%Y-%m-%d").to_string(),
        }
    }

    pub fn datetime(self, t: UtcTimestamp) -> String {
        match self {
            Lang::En => t.strftime("%-d %b %Y %H:%M").to_string(),
            _ => t.strftime("%Y-%m-%d %H:%M").to_string(),
        }
    }

    pub fn day(self, d: Date) -> String {
        match self {
            Lang::En => d.strftime("%-d %b").to_string(),
            _ => d.strftime("%m-%d").to_string(),
        }
    }

    /// "just now", "12 min ago", "3 h ago", "4 days ago".
    pub fn ago(self, t: UtcTimestamp, now: UtcTimestamp) -> String {
        let secs = (now - t).num_seconds().max(0);
        match secs {
            0..60 => self.t("time.just_now").to_owned(),
            60..3600 => self.f("time.min_ago", &[("n", &(secs / 60))]),
            3600..172_800 => self.f("time.h_ago", &[("n", &(secs / 3600))]),
            _ => self.f("time.days_ago", &[("n", &(secs / 86_400))]),
        }
    }

    // ---------- Akhund Baba endorsement (copied, never re-translated) ----------

    pub fn company(self) -> &'static str {
        match self {
            Lang::En => "Akhund Baba",
            Lang::Ps | Lang::FaAf => "آخند بابا",
        }
    }

    pub fn endorsement(self) -> &'static str {
        match self {
            Lang::En => "A product of Akhund Baba",
            Lang::FaAf => "محصولی از آخند بابا",
            Lang::Ps => "د آخند بابا محصول",
        }
    }

    pub fn copyright(self) -> &'static str {
        match self {
            Lang::En => "© 2026 Akhund Baba",
            Lang::Ps | Lang::FaAf => "© ۲۰۲۶ آخند بابا",
        }
    }
}

/// Walks a template, calling `lit` for literal runs and `arg` for `{name}`.
fn fill(tpl: &str, mut lit: impl FnMut(&str, &mut String), mut arg: impl FnMut(&str, &mut String)) -> String {
    let mut out = String::with_capacity(tpl.len() + 16);
    let mut rest = tpl;
    while let Some(open) = rest.find('{') {
        match rest[open..].find('}') {
            Some(close) if is_name(&rest[open + 1..open + close]) => {
                lit(&rest[..open], &mut out);
                arg(&rest[open + 1..open + close], &mut out);
                rest = &rest[open + close + 1..];
            }
            _ => {
                lit(&rest[..=open], &mut out);
                rest = &rest[open + 1..];
            }
        }
    }
    lit(rest, &mut out);
    out
}

fn is_name(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Placeholder names in a template, sorted.
pub fn placeholders(tpl: &str) -> Vec<String> {
    let mut names = Vec::new();
    fill(tpl, |_, _| {}, |name, _| names.push(name.to_owned()));
    names.sort();
    names.dedup();
    names
}

/// Every key of a language's table (for tests and tooling).
pub fn keys(lang: Lang) -> Vec<&'static str> {
    let mut k: Vec<&'static str> = table(lang).keys().map(String::as_str).collect();
    k.sort_unstable();
    k
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiates_from_accept_language() {
        assert_eq!(Lang::negotiate(None), Lang::En);
        assert_eq!(Lang::negotiate(Some("")), Lang::En);
        assert_eq!(Lang::negotiate(Some("ps")), Lang::Ps);
        assert_eq!(Lang::negotiate(Some("ps-AF,ps;q=0.9,en;q=0.8")), Lang::Ps);
        assert_eq!(Lang::negotiate(Some("fa-AF,fa;q=0.9")), Lang::FaAf);
        assert_eq!(Lang::negotiate(Some("fa")), Lang::FaAf);
        assert_eq!(Lang::negotiate(Some("prs-AF")), Lang::FaAf);
        assert_eq!(Lang::negotiate(Some("fa-IR")), Lang::FaAf);
        assert_eq!(Lang::negotiate(Some("de-DE,de;q=0.9")), Lang::En);
        assert_eq!(Lang::negotiate(Some("en-US,en;q=0.9,ps;q=0.8")), Lang::En);
        // Weights win over order; q=0 means "not this one".
        assert_eq!(Lang::negotiate(Some("en;q=0.5, fa;q=0.9")), Lang::FaAf);
        assert_eq!(Lang::negotiate(Some("ps;q=0, en")), Lang::En);
        // Unknown first, a supported one later.
        assert_eq!(Lang::negotiate(Some("ar, ps;q=0.7")), Lang::Ps);
        assert_eq!(Lang::negotiate(Some("PS-af")), Lang::Ps);
    }

    #[test]
    fn codes_round_trip() {
        for l in Lang::ALL {
            assert_eq!(Lang::from_code(l.code()), Some(l));
        }
        assert_eq!(Lang::from_code("fa-af"), Some(Lang::FaAf));
        assert_eq!(Lang::from_code("fa"), None);
        assert_eq!(Lang::En.dir(), "ltr");
        assert_eq!(Lang::Ps.dir(), "rtl");
        assert_eq!(Lang::FaAf.dir(), "rtl");
    }

    #[test]
    fn every_key_is_in_every_language_with_the_same_placeholders() {
        let en = keys(Lang::En);
        assert!(en.len() > 150, "English table looks truncated: {}", en.len());
        for l in [Lang::Ps, Lang::FaAf] {
            let other = keys(l);
            let missing: Vec<_> = en.iter().filter(|k| !other.contains(k)).collect();
            let extra: Vec<_> = other.iter().filter(|k| !en.contains(k)).collect();
            assert!(missing.is_empty(), "{} lacks {missing:?}", l.code());
            assert!(extra.is_empty(), "{} has keys English lacks: {extra:?}", l.code());
            for k in &en {
                // A singular form may spell "1" as a word or keep `{n}` (Dari
                // keeps the noun singular after any number); `{n}` is always
                // supplied for those, so it may differ. Nothing else may.
                let norm = |mut p: Vec<String>| {
                    if k.ends_with("_one") {
                        p.retain(|n| n != "n");
                    }
                    p
                };
                assert_eq!(norm(placeholders(Lang::En.t(k))), norm(placeholders(l.t(k))), "placeholders differ for {k} in {}", l.code());
                assert!(!l.t(k).trim().is_empty(), "{k} is empty in {}", l.code());
            }
        }
    }

    #[test]
    fn translations_use_afghan_forms() {
        for l in [Lang::Ps, Lang::FaAf] {
            for k in keys(l) {
                let s = l.t(k);
                // Iranian Farsi words Afghans do not use, and the Arabic kaf
                // (ك) instead of ک. Dari also never uses the Arabic yeh (ي);
                // Pashto does (e.g. "دي"), so it is allowed there.
                let mut bad = vec!["رایانه", "اینترنت", "ك"];
                if l == Lang::FaAf {
                    bad.push("ي");
                }
                for b in bad {
                    assert!(!s.contains(b), "{k} in {} uses {b:?}: {s}", l.code());
                }
                // Latin digits only (the brand's © line is not in the tables).
                assert!(
                    !s.chars().any(|c| ('\u{06F0}'..='\u{06F9}').contains(&c) || ('\u{0660}'..='\u{0669}').contains(&c)),
                    "{k} in {} uses Eastern Arabic digits: {s}",
                    l.code()
                );
            }
        }
    }

    #[test]
    fn placeholders_fill_and_escape() {
        let m = Lang::render("a {x} <b> {y} {missing} {not a name}", &[("x", html! { span dir="ltr" { "1" } }), ("y", html! { ("<i>") })]);
        assert_eq!(m.into_string(), "a <span dir=\"ltr\">1</span> &lt;b&gt; &lt;i&gt; {missing} {not a name}");
        assert_eq!(Lang::En.f("time.min_ago", &[("n", &12)]), "12 min ago");
        assert_eq!(placeholders("{a} and {b}, {a}"), vec!["a".to_owned(), "b".to_owned()]);
    }

    #[test]
    fn plural_picks_the_one_form() {
        assert_eq!(Lang::En.fn_("strip.stale", 1, &[("n", &1)]), "1 machine hasn't reported in 24 h");
        assert_eq!(Lang::En.fn_("strip.stale", 3, &[("n", &3)]), "3 machines haven't reported in 24 h");
    }

    #[test]
    fn endorsement_strings_are_exact() {
        assert_eq!(Lang::En.endorsement(), "A product of Akhund Baba");
        assert_eq!(Lang::En.copyright(), "© 2026 Akhund Baba");
        assert_eq!(Lang::FaAf.endorsement(), "محصولی از آخند بابا");
        assert_eq!(Lang::Ps.endorsement(), "د آخند بابا محصول");
        assert_eq!(Lang::Ps.copyright(), "© ۲۰۲۶ آخند بابا");
        assert_eq!(Lang::FaAf.copyright(), "© ۲۰۲۶ آخند بابا");
        for l in Lang::ALL {
            assert!(l.endorsement().contains(l.company()));
        }
    }

    #[test]
    fn times_keep_latin_digits() {
        let t = UtcTimestamp::parse_from_rfc3339("2026-10-31T09:05:00Z").unwrap();
        assert_eq!(Lang::En.datetime(t), "31 Oct 2026 09:05");
        assert_eq!(Lang::Ps.datetime(t), "2026-10-31 09:05");
        assert_eq!(Lang::FaAf.date(t), "2026-10-31");
        let ago = Lang::Ps.ago(t - khandaq_time::Duration::minutes(12), t);
        assert!(ago.contains("12"), "{ago}");
    }
}
