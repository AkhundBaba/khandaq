//! Characters a human reviewer cannot see in an agent's instruction file:
//! bidi controls that reorder what is shown, zero-width characters, Unicode
//! tag characters (text an agent reads but no editor shows), runs of
//! variation selectors and other invisible format characters. Which code
//! points count comes from the catalogue ([`HiddenUnicode`]); the context
//! rules that keep normal Dari, Pashto and emoji text quiet are here.

use std::collections::BTreeMap;

use crate::catalogue::HiddenUnicode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Bidi,
    Tag,
    ZeroWidth,
    Selector,
    Other,
}

impl Kind {
    /// Evidence label (English, as other evidence keys are).
    pub fn label(self) -> &'static str {
        match self {
            Kind::Bidi => "bidi controls",
            Kind::Tag => "tag characters",
            Kind::ZeroWidth => "zero-width characters",
            Kind::Selector => "variation selector runs",
            Kind::Other => "other invisible characters",
        }
    }

    /// Bidi controls reorder visible text and tag characters spell out whole
    /// hidden sentences: the two known ways to hide an instruction.
    pub fn serious(self) -> bool {
        matches!(self, Kind::Bidi | Kind::Tag)
    }
}

/// The catalogue's code point ranges, parsed.
#[derive(Debug, Clone, Default)]
pub struct Classes(Vec<(u32, u32, Kind)>);

impl Classes {
    /// Entries that are not hex code points or ranges are skipped.
    pub fn new(h: &HiddenUnicode) -> Self {
        let mut out = Vec::new();
        for (list, kind) in [
            (&h.bidi, Kind::Bidi),
            (&h.tags, Kind::Tag),
            (&h.zero_width, Kind::ZeroWidth),
            (&h.selectors, Kind::Selector),
            (&h.other, Kind::Other),
        ] {
            for r in list {
                let (a, b) = r.split_once('-').unwrap_or((r, r));
                if let (Ok(a), Ok(b)) = (u32::from_str_radix(a.trim(), 16), u32::from_str_radix(b.trim(), 16)) {
                    out.push((a, b, kind));
                }
            }
        }
        Classes(out)
    }

    pub fn kind(&self, c: char) -> Option<Kind> {
        let c = c as u32;
        self.0.iter().find(|(a, b, _)| (*a..=*b).contains(&c)).map(|r| r.2)
    }
}

/// What one text hides: how many characters of each kind, and on which lines.
#[derive(Debug, Default, PartialEq)]
pub struct Hidden {
    pub counts: BTreeMap<Kind, usize>,
    /// 1-based, ascending, once each.
    pub lines: Vec<usize>,
}

impl Hidden {
    pub fn is_empty(&self) -> bool {
        self.counts.is_empty()
    }

    pub fn total(&self) -> usize {
        self.counts.values().sum()
    }
}

const WAVING_BLACK_FLAG: char = '\u{1F3F4}';
const CANCEL_TAG: char = '\u{E007F}';
/// A subdivision flag's tag run: five tags (`gbsct`) and the cancel tag.
const FLAG_TAGS: usize = 6;

pub fn scan(text: &str, classes: &Classes) -> Hidden {
    let c: Vec<char> = text.chars().collect();
    let kinds: Vec<Option<Kind>> = c.iter().map(|&ch| classes.kind(ch)).collect();
    // A letter, digit or emoji someone sees: not ASCII, not space, not hidden.
    let seen_wide =
        |i: Option<usize>| i.is_some_and(|i| !c[i].is_ascii() && !c[i].is_whitespace() && kinds[i].is_none_or(|k| k == Kind::Selector));
    let mut out = Hidden::default();
    let mut line = 1;
    let mut i = 0;
    while i < c.len() {
        if c[i] == '\n' {
            line += 1;
        }
        let Some(kind) = kinds[i] else {
            i += 1;
            continue;
        };
        let prev = i.checked_sub(1);
        let next = (i + 1 < c.len()).then_some(i + 1);
        let normal = match kind {
            // A byte order mark at the very start.
            _ if i == 0 && c[0] == '\u{FEFF}' => true,
            // One joiner inside a word: ZWNJ in Dari and Pashto, ZWJ in emoji.
            Kind::ZeroWidth if matches!(c[i], '\u{200C}' | '\u{200D}') => seen_wide(prev) && seen_wide(next),
            // One selector after a visible character (emoji presentation, CJK variants).
            Kind::Selector => {
                prev.is_some_and(|p| kinds[p].is_none() && !c[p].is_whitespace()) && next.is_none_or(|n| kinds[n] != Some(Kind::Selector))
            }
            // A subdivision flag: black flag, a few tags, cancel tag.
            Kind::Tag if prev.is_some_and(|p| c[p] == WAVING_BLACK_FLAG) => {
                let end = (i..c.len()).find(|&j| kinds[j] != Some(Kind::Tag)).unwrap_or(c.len());
                if end - i == FLAG_TAGS && c[end - 1] == CANCEL_TAG {
                    i = end;
                    continue;
                }
                false
            }
            _ => false,
        };
        if !normal {
            *out.counts.entry(kind).or_default() += 1;
            if out.lines.last() != Some(&line) {
                out.lines.push(line);
            }
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classes() -> Classes {
        Classes::new(&crate::catalogue::choose(None).hidden_unicode)
    }

    fn counts(text: &str) -> Vec<(Kind, usize)> {
        scan(text, &classes()).counts.into_iter().collect()
    }

    #[test]
    fn plain_text_and_normal_scripts_are_quiet() {
        assert!(counts("# Rules\nRun the tests before you commit.\n").is_empty());
        // Dari with a zero-width non-joiner inside a word (می‌خواهم).
        assert!(counts("من می\u{200C}خواهم کد را بخوانم").is_empty());
        // Emoji: ZWJ family, heart with emoji presentation, keycap, England flag.
        assert!(
            counts("👨\u{200D}👩\u{200D}👧 ❤\u{FE0F} 1\u{FE0F}\u{20E3} 🏴\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}")
                .is_empty()
        );
        // Left-to-right and right-to-left marks are normal in mixed text.
        assert!(counts("نسخه\u{200F} 1.2").is_empty());
        // A byte order mark at the start.
        assert!(counts("\u{FEFF}# Rules").is_empty());
    }

    #[test]
    fn hidden_characters_are_counted_by_kind_and_line() {
        // Trojan Source style override, and an isolate.
        let h = scan("ok\nlet x = 1; \u{202E}// comment\u{202C}\n\u{2066}y\u{2069}", &classes());
        assert_eq!(h.counts[&Kind::Bidi], 4);
        assert_eq!(h.lines, [2, 3]);
        // An instruction spelled in tag characters ("ignore").
        let tags: String = "ignore".chars().map(|ch| char::from_u32(0xE0000 + ch as u32).unwrap()).collect();
        assert_eq!(counts(&format!("Be helpful.{tags}")), [(Kind::Tag, 6)]);
        // Tags after a flag but without the cancel tag are not a flag.
        assert_eq!(counts(&format!("🏴{tags}")), [(Kind::Tag, 6)]);
        // A zero-width space inside an English word, and a run of joiners.
        assert_eq!(counts("ign\u{200B}ore"), [(Kind::ZeroWidth, 1)]);
        assert_eq!(counts("می\u{200C}\u{200C}خواهم"), [(Kind::ZeroWidth, 2)]);
        // Only the joiners get the word rule: a zero-width space inside a Dari word is hidden.
        assert_eq!(counts("می\u{200B}خواهم"), [(Kind::ZeroWidth, 1)]);
        assert_eq!(counts("می\u{2060}خواهم"), [(Kind::ZeroWidth, 1)]);
        // Seven tags after a flag hide letters; a real flag has exactly five and the cancel tag.
        let seven: String = "abcdefg".chars().map(|ch| char::from_u32(0xE0000 + ch as u32).unwrap()).collect();
        assert_eq!(counts(&format!("🏴{seven}\u{E007F}")), [(Kind::Tag, 8)]);
        // A byte order mark later in the file.
        assert_eq!(counts("a\u{FEFF}b"), [(Kind::ZeroWidth, 1)]);
        // Data hidden as a run of variation selectors after one letter.
        assert_eq!(counts("a\u{FE01}\u{E0105}\u{E0110}"), [(Kind::Selector, 3)]);
        // A selector after a space is not attached to anything.
        assert_eq!(counts("a \u{FE0F}"), [(Kind::Selector, 1)]);
        assert_eq!(counts("x\u{00AD}y\u{2062}"), [(Kind::Other, 2)]);
        let h = scan("\u{202E}\u{200B}", &classes());
        assert_eq!(h.total(), 2);
        assert!(h.counts.keys().any(|k| k.serious()));
    }

    #[test]
    fn bad_ranges_are_skipped() {
        let h = HiddenUnicode { bidi: vec!["zz".into(), "202E".into()], other: vec!["2060-".into()], ..Default::default() };
        let c = Classes::new(&h);
        assert_eq!(c.kind('\u{202E}'), Some(Kind::Bidi));
        assert_eq!(c.kind('\u{2060}'), None);
    }
}
