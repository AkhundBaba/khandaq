//! A small, safe Sigma evaluator.
//!
//! Supports what the curated rules (and most of SigmaHQ's process, file,
//! DNS and network rules) use:
//!
//! - selections as a map (every field must match) or a list of maps (any
//!   map), and keyword lists (any field contains the value);
//! - values: strings with `*` / `?` wildcards (case-insensitive unless
//!   `cased`), numbers, booleans, `null`; a list of values is "any of";
//! - modifiers `contains`, `startswith`, `endswith`, `all`, `windash`,
//!   `cased`, `re` (with `i`, `m`, `s`), `cidr`, `exists`, `base64`,
//!   `base64offset`, `wide`/`utf16le`, `lt`/`lte`/`gt`/`gte`;
//! - conditions with `and`, `or`, `not`, parentheses, `1 of x*`,
//!   `any of x*`, `all of x*`, `1 of them`, `all of them`.
//!
//! Anything else (aggregations with `|`, `near`, `fieldref`, unknown
//! modifiers) makes the rule fail to load with a reason, so a rule is never
//! evaluated with a meaning it does not have. Input is size-limited and the
//! YAML parser does not expand aliases, so a hostile rule file cannot blow up
//! memory or time; evaluation is linear in the rule and event size (regexes
//! use the `regex` crate, which has no backtracking).

use std::collections::BTreeMap;
use std::fmt;

use base64::Engine as _;
use yaml_rust2::{Yaml, YamlLoader};

use super::event::{Category, Event};

/// Longest rule file accepted.
pub const MAX_RULE_BYTES: usize = 128 * 1024;
const MAX_VALUES: usize = 4096;
const MAX_COND_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl Level {
    fn parse(s: &str) -> Option<Self> {
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "informational" | "info" => Self::Informational,
            "low" => Self::Low,
            "medium" => Self::Medium,
            "high" => Self::High,
            "critical" => Self::Critical,
            _ => return None,
        })
    }

    /// One level up (Critical stays Critical).
    pub fn raised(self) -> Self {
        match self {
            Self::Informational => Self::Low,
            Self::Low => Self::Medium,
            Self::Medium => Self::High,
            Self::High | Self::Critical => Self::Critical,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Informational => "informational",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// A loaded rule.
#[derive(Debug, Clone)]
pub struct Rule {
    pub id: String,
    pub title: String,
    pub description: String,
    /// As written in the rule (DRL 1.1 requires showing it with detections).
    pub author: String,
    /// SPDX-style licence id, e.g. `DRL-1.1`.
    pub license: String,
    /// Where the rule came from: `bundled`, `content <sequence>`, a URL.
    pub source: String,
    pub level: Level,
    pub status: String,
    pub category: Category,
    pub product: Option<String>,
    pub references: Vec<String>,
    pub tags: Vec<String>,
    pub falsepositives: Vec<String>,
    selections: BTreeMap<String, Selection>,
    condition: Cond,
}

#[derive(Debug, Clone)]
enum Selection {
    /// Any of these groups; each group needs every field to match.
    Groups(Vec<Vec<FieldMatch>>),
    /// Any field of the event matches any of these.
    Keywords(Vec<Matcher>),
}

#[derive(Debug, Clone)]
struct FieldMatch {
    field: String,
    /// Every matcher must match (`|all`), else any.
    all: bool,
    matchers: Vec<Matcher>,
}

#[derive(Debug, Clone)]
enum Matcher {
    Text { mode: Mode, needle: String, cased: bool },
    Regex(regex::Regex),
    Cidr(ipnet::IpNet),
    Exists(bool),
    Null,
    Num(NumOp, f64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Exact,
    Contains,
    Starts,
    Ends,
    /// The needle holds `*` / `?` wildcards; matched whole.
    Glob,
}

#[derive(Debug, Clone, Copy)]
enum NumOp {
    Lt,
    Lte,
    Gt,
    Gte,
}

#[derive(Debug, Clone)]
enum Cond {
    Sel(String),
    Not(Box<Cond>),
    And(Vec<Cond>),
    Or(Vec<Cond>),
    /// `1 of pattern` / `all of pattern`; pattern `them` = every selection.
    Of {
        all: bool,
        pattern: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadError(pub String);

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn err<T>(msg: impl Into<String>) -> Result<T, LoadError> {
    Err(LoadError(msg.into()))
}

fn str_of(y: &Yaml) -> Option<String> {
    match y {
        Yaml::String(s) | Yaml::Real(s) => Some(s.clone()),
        Yaml::Integer(i) => Some(i.to_string()),
        Yaml::Boolean(b) => Some(b.to_string()),
        _ => None,
    }
}

fn list_of(y: &Yaml) -> Vec<String> {
    match y {
        Yaml::Array(a) => a.iter().filter_map(str_of).collect(),
        other => str_of(other).into_iter().collect(),
    }
}

/// Parses every YAML document in `text` (Sigma files may hold several
/// separated by `---`). `default_license` applies when a rule has no
/// `license` key.
pub fn parse(text: &str, source: &str, default_license: &str) -> Result<Vec<Rule>, LoadError> {
    if text.len() > MAX_RULE_BYTES {
        return err(format!("rule file larger than {} KB", MAX_RULE_BYTES / 1024));
    }
    let docs = YamlLoader::load_from_str(text).map_err(|e| LoadError(format!("YAML: {e}")))?;
    let mut out = Vec::new();
    for doc in docs.iter().filter(|d| !d.is_null()) {
        out.push(parse_rule(doc, source, default_license)?);
    }
    if out.is_empty() {
        return err("no rule in file");
    }
    Ok(out)
}

fn parse_rule(doc: &Yaml, source: &str, default_license: &str) -> Result<Rule, LoadError> {
    let title = doc["title"].as_str().map(str::to_string).ok_or_else(|| LoadError("rule has no title".into()))?;
    let ctx = |m: String| LoadError(format!("{title}: {m}"));
    let id = doc["id"].as_str().unwrap_or_default().to_string();
    let logsource = &doc["logsource"];
    let category_name = logsource["category"].as_str().unwrap_or_default();
    let category = Category::from_sigma(category_name).ok_or_else(|| ctx(format!("unsupported logsource category `{category_name}`")))?;
    let product = logsource["product"].as_str().map(|s| s.to_ascii_lowercase());
    let level = doc["level"].as_str().and_then(Level::parse).unwrap_or(Level::Medium);
    let detection = &doc["detection"];
    let Yaml::Hash(det) = detection else { return Err(ctx("no detection block".into())) };
    let mut selections = BTreeMap::new();
    let mut condition_src: Vec<String> = Vec::new();
    for (k, v) in det {
        let Some(name) = k.as_str() else { return Err(ctx("selection names must be strings".into())) };
        if name == "condition" {
            condition_src = list_of(v);
            continue;
        }
        if name == "timeframe" {
            return Err(ctx("timeframe (correlation) is not supported".into()));
        }
        selections.insert(name.to_string(), parse_selection(v).map_err(|e| ctx(format!("{name}: {}", e.0)))?);
    }
    if condition_src.is_empty() {
        return Err(ctx("no condition".into()));
    }
    let mut conds = Vec::new();
    for c in &condition_src {
        let cond = parse_condition(c).map_err(|e| ctx(format!("condition `{c}`: {}", e.0)))?;
        check_refs(&cond, &selections).map_err(|e| ctx(e.0))?;
        conds.push(cond);
    }
    let condition = if conds.len() == 1 { conds.remove(0) } else { Cond::Or(conds) };
    Ok(Rule {
        id,
        description: doc["description"].as_str().unwrap_or_default().trim().to_string(),
        author: doc["author"].as_str().unwrap_or("unknown").trim().to_string(),
        license: doc["license"].as_str().unwrap_or(default_license).to_string(),
        source: source.to_string(),
        level,
        status: doc["status"].as_str().unwrap_or_default().to_string(),
        category,
        product,
        references: list_of(&doc["references"]),
        tags: list_of(&doc["tags"]),
        falsepositives: list_of(&doc["falsepositives"]),
        title,
        selections,
        condition,
    })
}

fn parse_selection(v: &Yaml) -> Result<Selection, LoadError> {
    match v {
        Yaml::Hash(_) => Ok(Selection::Groups(vec![parse_group(v)?])),
        Yaml::Array(items) if items.iter().all(|i| matches!(i, Yaml::Hash(_))) => {
            Ok(Selection::Groups(items.iter().map(parse_group).collect::<Result<_, _>>()?))
        }
        Yaml::Array(items) => {
            let mut ms = Vec::new();
            for i in items {
                let s = str_of(i).ok_or_else(|| LoadError("keyword lists hold strings".into()))?;
                ms.push(text_matcher(&s, Mode::Contains, false));
            }
            Ok(Selection::Keywords(ms))
        }
        other => match str_of(other) {
            Some(s) => Ok(Selection::Keywords(vec![text_matcher(&s, Mode::Contains, false)])),
            None => err("empty selection"),
        },
    }
}

fn parse_group(v: &Yaml) -> Result<Vec<FieldMatch>, LoadError> {
    let Yaml::Hash(h) = v else { return err("expected a map") };
    let mut out = Vec::new();
    for (k, val) in h {
        let key = k.as_str().ok_or_else(|| LoadError("field names must be strings".into()))?;
        out.push(parse_field(key, val)?);
    }
    Ok(out)
}

fn parse_field(key: &str, val: &Yaml) -> Result<FieldMatch, LoadError> {
    let mut parts = key.split('|');
    let field = parts.next().unwrap_or_default().to_string();
    let mut mode = Mode::Exact;
    let (mut all, mut cased, mut windash, mut wide, mut b64, mut b64off) = (false, false, false, false, false, false);
    let (mut re, mut re_flags) = (false, String::new());
    let (mut cidr, mut exists) = (false, false);
    let mut num: Option<NumOp> = None;
    for m in parts {
        match m {
            "contains" => mode = Mode::Contains,
            "startswith" => mode = Mode::Starts,
            "endswith" => mode = Mode::Ends,
            "all" => all = true,
            "cased" => cased = true,
            "windash" => windash = true,
            "wide" | "utf16le" | "utf16" => wide = true,
            "base64" => b64 = true,
            "base64offset" => b64off = true,
            "re" => re = true,
            "i" | "m" | "s" if re => re_flags.push_str(m),
            "cidr" => cidr = true,
            "exists" => exists = true,
            "lt" => num = Some(NumOp::Lt),
            "lte" => num = Some(NumOp::Lte),
            "gt" => num = Some(NumOp::Gt),
            "gte" => num = Some(NumOp::Gte),
            other => return err(format!("modifier `{other}` is not supported")),
        }
    }
    let raw: Vec<&Yaml> = match val {
        Yaml::Array(a) => a.iter().collect(),
        other => vec![other],
    };
    if raw.len() > MAX_VALUES {
        return err("too many values");
    }
    let mut matchers = Vec::new();
    for y in raw {
        if exists {
            let Yaml::Boolean(b) = y else { return err("exists takes true or false") };
            matchers.push(Matcher::Exists(*b));
            continue;
        }
        if y.is_null() {
            matchers.push(Matcher::Null);
            continue;
        }
        let s = str_of(y).ok_or_else(|| LoadError(format!("{field}: unsupported value")))?;
        if let Some(op) = num {
            let n: f64 = s.parse().map_err(|_| LoadError(format!("{field}: `{s}` is not a number")))?;
            matchers.push(Matcher::Num(op, n));
        } else if re {
            let flags = if re_flags.is_empty() { String::new() } else { format!("(?{re_flags})") };
            let r = regex::RegexBuilder::new(&format!("{flags}{s}"))
                .size_limit(1 << 20)
                .build()
                .map_err(|e| LoadError(format!("{field}: regex: {e}")))?;
            matchers.push(Matcher::Regex(r));
        } else if cidr {
            let net: ipnet::IpNet = s.parse().map_err(|_| LoadError(format!("{field}: `{s}` is not a CIDR range")))?;
            matchers.push(Matcher::Cidr(net));
        } else if b64 || b64off {
            let bytes = if wide { s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>() } else { s.clone().into_bytes() };
            let variants = if b64off { base64_offsets(&bytes) } else { vec![base64::engine::general_purpose::STANDARD.encode(&bytes)] };
            for v in variants {
                // Encoded text is case-sensitive.
                matchers.push(text_matcher(&v, if mode == Mode::Exact { Mode::Exact } else { mode }, true));
            }
        } else if windash {
            for v in windash_variants(&s) {
                matchers.push(text_matcher(&v, mode, cased));
            }
        } else {
            matchers.push(text_matcher(&s, mode, cased));
        }
    }
    if matchers.is_empty() {
        return err(format!("{field}: no values"));
    }
    if windash && all {
        // `all` over windash variants would need every dash style at once; Sigma
        // means "each listed value, in any dash style". Not used by our rules.
        return err(format!("{field}: windash with all is not supported"));
    }
    Ok(FieldMatch { field, all, matchers })
}

/// pySigma's `base64offset`: the value base64-encoded at each of the three
/// alignments it can take inside a longer encoded string, trimmed to the
/// characters that do not depend on its neighbours.
fn base64_offsets(value: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for i in 0..3usize {
        let mut padded = vec![b' '; i];
        padded.extend_from_slice(value);
        let enc = base64::engine::general_purpose::STANDARD.encode(&padded);
        let start = [0usize, 2, 3][i];
        let trim_end = [0usize, 3, 2][(value.len() + i) % 3];
        if enc.len() > start + trim_end {
            out.push(enc[start..enc.len() - trim_end].to_string());
        }
    }
    out
}

/// `-x` written with every dash Windows programs accept as a switch prefix.
fn windash_variants(s: &str) -> Vec<String> {
    if !s.contains('-') && !s.contains('/') {
        return vec![s.to_string()];
    }
    let mut out = Vec::new();
    for d in ['-', '/', '\u{2013}', '\u{2014}', '\u{2015}'] {
        let v: String = s.chars().map(|c| if c == '-' { d } else { c }).collect();
        if !out.contains(&v) {
            out.push(v);
        }
    }
    out
}

/// Unescapes Sigma's `\*`, `\?` and `\\` and decides whether real wildcards remain.
fn text_matcher(s: &str, mode: Mode, cased: bool) -> Matcher {
    let mut has_wild = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if matches!(chars.peek(), Some('*' | '?' | '\\')) => {
                chars.next();
            }
            '*' | '?' => has_wild = true,
            _ => {}
        }
    }
    let fold = |t: String| if cased { t } else { t.to_lowercase() };
    if has_wild {
        // Wildcards: turn the mode into a whole-string glob.
        let body = match mode {
            Mode::Contains => format!("*{s}*"),
            Mode::Starts => format!("{s}*"),
            Mode::Ends => format!("*{s}"),
            _ => s.to_string(),
        };
        return Matcher::Text { mode: Mode::Glob, needle: fold(body), cased };
    }
    let mut lit = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && matches!(chars.peek(), Some('*' | '?' | '\\')) {
            lit.push(chars.next().unwrap_or('\\'));
        } else {
            lit.push(c);
        }
    }
    Matcher::Text { mode, needle: fold(lit), cased }
}

/// Whole-string glob with `*` and `?`, honouring `\*`, `\?`, `\\` escapes.
fn glob(pattern: &str, text: &str) -> bool {
    #[derive(Clone, Copy, PartialEq)]
    enum T {
        Lit(char),
        Any,
        Star,
    }
    let mut toks = Vec::new();
    let mut it = pattern.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\\' if matches!(it.peek(), Some('*' | '?' | '\\')) => toks.push(T::Lit(it.next().unwrap_or('\\'))),
            '*' => {
                if toks.last() != Some(&T::Star) {
                    toks.push(T::Star)
                }
            }
            '?' => toks.push(T::Any),
            c => toks.push(T::Lit(c)),
        }
    }
    let text: Vec<char> = text.chars().collect();
    // Iterative wildcard match with single backtrack point: O(n*m) worst case.
    let (mut p, mut t) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while t < text.len() {
        match toks.get(p) {
            Some(T::Lit(c)) if *c == text[t] => {
                p += 1;
                t += 1;
            }
            Some(T::Any) => {
                p += 1;
                t += 1;
            }
            Some(T::Star) => {
                star = Some(p);
                mark = t;
                p += 1;
            }
            _ => match star {
                Some(s) => {
                    p = s + 1;
                    mark += 1;
                    t = mark;
                }
                None => return false,
            },
        }
    }
    while toks.get(p) == Some(&T::Star) {
        p += 1;
    }
    p == toks.len()
}

impl Matcher {
    fn matches(&self, value: Option<&str>) -> bool {
        match self {
            Self::Exists(want) => value.is_some() == *want,
            Self::Null => value.is_none_or(str::is_empty),
            Self::Text { mode, needle, cased } => {
                let Some(v) = value else { return false };
                let hay = if *cased { std::borrow::Cow::Borrowed(v) } else { std::borrow::Cow::Owned(v.to_lowercase()) };
                match mode {
                    Mode::Exact => hay.as_ref() == needle,
                    Mode::Contains => hay.contains(needle.as_str()),
                    Mode::Starts => hay.starts_with(needle.as_str()),
                    Mode::Ends => hay.ends_with(needle.as_str()),
                    Mode::Glob => glob(needle, &hay),
                }
            }
            Self::Regex(r) => value.is_some_and(|v| r.is_match(v)),
            Self::Cidr(net) => value.and_then(|v| v.trim().parse::<std::net::IpAddr>().ok()).is_some_and(|ip| net.contains(&ip)),
            Self::Num(op, n) => value.and_then(|v| v.trim().parse::<f64>().ok()).is_some_and(|x| match op {
                NumOp::Lt => x < *n,
                NumOp::Lte => x <= *n,
                NumOp::Gt => x > *n,
                NumOp::Gte => x >= *n,
            }),
        }
    }
}

impl FieldMatch {
    fn matches(&self, e: &Event) -> bool {
        let v = e.get(&self.field);
        if self.all { self.matchers.iter().all(|m| m.matches(v)) } else { self.matchers.iter().any(|m| m.matches(v)) }
    }
}

impl Selection {
    fn matches(&self, e: &Event) -> bool {
        match self {
            Self::Groups(groups) => groups.iter().any(|g| g.iter().all(|f| f.matches(e))),
            Self::Keywords(ms) => ms.iter().any(|m| e.all_values().any(|v| m.matches(Some(v)))),
        }
    }
}

// ---- conditions ----

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    And,
    Or,
    Not,
    Open,
    Close,
    OneOf,
    AllOf,
}

fn lex(s: &str) -> Result<Vec<Tok>, LoadError> {
    if s.contains('|') {
        return err("aggregations (`|`) are not supported");
    }
    let mut words = Vec::new();
    let mut cur = String::new();
    for c in s.chars() {
        match c {
            '(' | ')' => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
                words.push(c.to_string());
            }
            c if c.is_whitespace() => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    let mut toks = Vec::new();
    let mut i = 0;
    while i < words.len() {
        let w = words[i].as_str();
        let next_is_of = words.get(i + 1).is_some_and(|n| n.eq_ignore_ascii_case("of"));
        match w.to_ascii_lowercase().as_str() {
            "and" => toks.push(Tok::And),
            "or" => toks.push(Tok::Or),
            "not" => toks.push(Tok::Not),
            "(" => toks.push(Tok::Open),
            ")" => toks.push(Tok::Close),
            "1" | "any" if next_is_of => {
                toks.push(Tok::OneOf);
                i += 1;
            }
            "all" if next_is_of => {
                toks.push(Tok::AllOf);
                i += 1;
            }
            "near" => return err("`near` is not supported"),
            _ if next_is_of => return err(format!("`{w} of` is not supported")),
            _ => toks.push(Tok::Ident(w.to_string())),
        }
        i += 1;
    }
    Ok(toks)
}

struct CondParser {
    toks: Vec<Tok>,
    pos: usize,
    depth: usize,
}

impl CondParser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        self.pos += 1;
        t
    }

    fn or(&mut self) -> Result<Cond, LoadError> {
        let mut parts = vec![self.and()?];
        while self.peek() == Some(&Tok::Or) {
            self.pos += 1;
            parts.push(self.and()?);
        }
        Ok(if parts.len() == 1 { parts.remove(0) } else { Cond::Or(parts) })
    }

    fn and(&mut self) -> Result<Cond, LoadError> {
        let mut parts = vec![self.unary()?];
        while self.peek() == Some(&Tok::And) {
            self.pos += 1;
            parts.push(self.unary()?);
        }
        Ok(if parts.len() == 1 { parts.remove(0) } else { Cond::And(parts) })
    }

    fn unary(&mut self) -> Result<Cond, LoadError> {
        self.depth += 1;
        if self.depth > MAX_COND_DEPTH {
            return err("condition nested too deeply");
        }
        let r = match self.next() {
            Some(Tok::Not) => Ok(Cond::Not(Box::new(self.unary()?))),
            Some(Tok::Open) => {
                let inner = self.or()?;
                match self.next() {
                    Some(Tok::Close) => Ok(inner),
                    _ => err("missing `)`"),
                }
            }
            Some(Tok::OneOf) | Some(Tok::AllOf) => {
                let all = self.toks[self.pos - 1] == Tok::AllOf;
                match self.next() {
                    Some(Tok::Ident(p)) => Ok(Cond::Of { all, pattern: p }),
                    _ => err("`of` needs a selection name or `them`"),
                }
            }
            Some(Tok::Ident(name)) => Ok(Cond::Sel(name)),
            other => err(format!("unexpected {other:?}")),
        };
        self.depth -= 1;
        r
    }
}

fn parse_condition(s: &str) -> Result<Cond, LoadError> {
    let mut p = CondParser { toks: lex(s)?, pos: 0, depth: 0 };
    let c = p.or()?;
    if p.pos != p.toks.len() {
        return err("trailing words");
    }
    Ok(c)
}

fn pattern_names<'a>(pattern: &str, sels: &'a BTreeMap<String, Selection>) -> Vec<&'a String> {
    if pattern == "them" {
        // Sigma: `them` covers every selection except those starting with `_`.
        return sels.keys().filter(|k| !k.starts_with('_')).collect();
    }
    sels.keys().filter(|k| glob(pattern, k)).collect()
}

fn check_refs(c: &Cond, sels: &BTreeMap<String, Selection>) -> Result<(), LoadError> {
    match c {
        Cond::Sel(n) if !sels.contains_key(n) => err(format!("unknown selection `{n}`")),
        Cond::Sel(_) => Ok(()),
        Cond::Not(x) => check_refs(x, sels),
        Cond::And(xs) | Cond::Or(xs) => xs.iter().try_for_each(|x| check_refs(x, sels)),
        Cond::Of { pattern, .. } if pattern_names(pattern, sels).is_empty() => err(format!("`{pattern}` names no selection")),
        Cond::Of { .. } => Ok(()),
    }
}

fn eval(c: &Cond, sels: &BTreeMap<String, Selection>, e: &Event) -> bool {
    match c {
        Cond::Sel(n) => sels.get(n).is_some_and(|s| s.matches(e)),
        Cond::Not(x) => !eval(x, sels, e),
        Cond::And(xs) => xs.iter().all(|x| eval(x, sels, e)),
        Cond::Or(xs) => xs.iter().any(|x| eval(x, sels, e)),
        Cond::Of { all, pattern } => {
            let names = pattern_names(pattern, sels);
            if *all { names.iter().all(|n| sels[*n].matches(e)) } else { names.iter().any(|n| sels[*n].matches(e)) }
        }
    }
}

impl Rule {
    /// Whether this rule applies to events from `platform` (`windows`, `linux`, `macos`).
    pub fn applies_to(&self, category: Category, platform: &str) -> bool {
        self.category == category && self.product.as_deref().is_none_or(|p| p == platform)
    }

    pub fn matches(&self, e: &Event) -> bool {
        e.category == self.category && eval(&self.condition, &self.selections, e)
    }

    /// The fields the rule's selections test, for the detection's evidence.
    pub fn fields(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        for s in self.selections.values() {
            if let Selection::Groups(gs) = s {
                for f in gs.iter().flatten() {
                    if !out.contains(&f.field.as_str()) {
                        out.push(&f.field);
                    }
                }
            }
        }
        out
    }

    /// `attack.t1490` style tags turned into technique ids (`T1490`).
    /// Literal text the rule's selections (not its `filter*` ones) test
    /// `field` against, lowercased (the longest fixed piece of a wildcard pattern). Sources use these to forward only
    /// the file opens a `file_access` rule could match; a regex or
    /// keyword-only rule gives none.
    pub fn text_needles(&self, field: &str) -> Vec<String> {
        let mut out = Vec::new();
        // `filter*` selections are what the rule excludes and `scope*` ones only narrow
        // another selection, so neither is what it looks for.
        for (_, s) in self.selections.iter().filter(|(n, _)| !n.starts_with("filter") && !n.starts_with("scope")) {
            let Selection::Groups(gs) = s else { continue };
            for m in gs.iter().flatten().filter(|f| f.field.eq_ignore_ascii_case(field)).flat_map(|f| &f.matchers) {
                if let Matcher::Text { mode, needle, .. } = m {
                    let piece = match mode {
                        Mode::Glob => needle.split(['*', '?']).max_by_key(|p| p.len()).unwrap_or_default(),
                        _ => needle.as_str(),
                    };
                    if !piece.is_empty() && !out.iter().any(|o: &String| o.eq_ignore_ascii_case(piece)) {
                        out.push(piece.to_lowercase());
                    }
                }
            }
        }
        out
    }

    pub fn attack_ids(&self) -> Vec<String> {
        self.tags.iter().filter_map(|t| t.strip_prefix("attack.t")).map(|t| format!("T{}", t.to_ascii_uppercase())).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::behaviour::event::Source;

    fn proc(image: &str, cmd: &str) -> Event {
        Event::new(Category::ProcessCreation, Source::Test, 1).with("Image", image).with("CommandLine", cmd)
    }

    const SHADOW: &str = r#"
title: Shadow Copies Deletion Using Operating Systems Utilities
id: c947b146-0abc-4c87-9c64-b17e9d7274a2
author: Florian Roth (Nextron Systems)
logsource:
    category: process_creation
    product: windows
detection:
    selection1_img:
        - Image|endswith:
              - '\powershell.exe'
              - '\vssadmin.exe'
        - OriginalFileName:
              - 'VSSADMIN.EXE'
    selection1_cli:
        CommandLine|contains|all:
            - 'shadow'
            - 'delete'
    condition: (all of selection1*)
level: high
"#;

    #[test]
    fn list_of_maps_or_and_contains_all() {
        let r = &parse(SHADOW, "test", "DRL-1.1").unwrap()[0];
        assert_eq!(r.level, Level::High);
        assert_eq!(r.license, "DRL-1.1");
        assert!(r.author.starts_with("Florian Roth"));
        assert!(r.matches(&proc(r"C:\Windows\System32\vssadmin.exe", "vssadmin.exe Delete Shadows /all /quiet")));
        assert!(r.matches(&proc(r"C:\x\renamed.exe", "x delete shadows").with("OriginalFileName", "VSSADMIN.EXE")));
        assert!(!r.matches(&proc(r"C:\Windows\System32\vssadmin.exe", "vssadmin list shadows")));
        assert!(!r.matches(&proc(r"C:\Windows\System32\cmd.exe", "echo delete shadow")));
        assert_eq!(r.attack_ids(), Vec::<String>::new());
    }

    #[test]
    fn not_filters_windash_and_one_of() {
        let text = r#"
title: Encode
logsource: {category: process_creation, product: windows}
detection:
    selection_img:
        Image|endswith: '\certutil.exe'
    selection_cli:
        CommandLine|contains|windash: '-encode'
    filter_optional_x:
        CommandLine|contains: 'allowed'
    condition: all of selection_* and not 1 of filter_optional_*
tags: [attack.t1027]
"#;
        let r = &parse(text, "t", "x").unwrap()[0];
        assert!(r.matches(&proc(r"C:\W\certutil.exe", "certutil -encode a b")));
        assert!(r.matches(&proc(r"C:\W\certutil.exe", "certutil /encode a b")));
        assert!(r.matches(&proc(r"C:\W\certutil.exe", "certutil \u{2013}encode a b")));
        assert!(!r.matches(&proc(r"C:\W\certutil.exe", "certutil -encode allowed")));
        assert!(!r.matches(&proc(r"C:\W\certutil.exe", "certutil -decode a b")));
        assert_eq!(r.attack_ids(), vec!["T1027"]);
    }

    #[test]
    fn wildcards_null_exists_regex_cidr_numbers() {
        let text = r#"
title: Mixed
logsource: {category: network_connection}
detection:
    sel_glob:
        Image: '*\temp\\*.exe'
    sel_null:
        User: null
    sel_exists:
        DestinationHostname|exists: false
    sel_re:
        Image|re: '(?i)\\temp\\[a-z]{3}\.exe$'
    sel_net:
        DestinationIp|cidr: '10.0.0.0/8'
    sel_port:
        DestinationPort|gte: 1024
    condition: all of them
"#;
        let r = &parse(text, "t", "x").unwrap()[0];
        let e = Event::new(Category::NetworkConnection, Source::Test, 1)
            .with("Image", r"C:\Users\a\AppData\Local\Temp\abc.exe")
            .with("DestinationIp", "10.1.2.3")
            .with("DestinationPort", "4444");
        assert!(r.matches(&e));
        assert!(!r.matches(&e.clone().with("User", "bob")));
        assert!(!r.matches(&e.clone().with("DestinationIp", "192.0.2.1")));
        assert!(!r.matches(&e.clone().with("DestinationPort", "80")));
        assert!(!r.matches(&e.with("DestinationHostname", "x")));
    }

    #[test]
    fn base64offset_finds_encoded_text_at_any_alignment() {
        let text = r#"
title: B64
logsource: {category: process_creation}
detection:
    sel:
        CommandLine|base64offset|contains: 'IEX ('
    condition: sel
"#;
        let r = &parse(text, "t", "x").unwrap()[0];
        for prefix in ["", "a", "ab", "abc"] {
            let enc = base64::engine::general_purpose::STANDARD.encode(format!("{prefix}IEX (New-Object)"));
            assert!(r.matches(&proc("p.exe", &format!("p -e {enc}"))), "prefix {prefix:?} -> {enc}");
        }
    }

    #[test]
    fn unsupported_features_are_refused_with_a_reason() {
        let base = |det: &str| format!("title: X\nlogsource: {{category: process_creation}}\ndetection:\n{det}\n");
        let cases = [
            ("    sel:\n        Image|fieldref: x\n    condition: sel", "fieldref"),
            ("    sel:\n        Image: x\n    condition: sel | count() > 5", "aggregations"),
            ("    sel:\n        Image: x\n    condition: nope", "unknown selection"),
            ("    sel:\n        Image|re: '('\n    condition: sel", "regex"),
        ];
        for (det, why) in cases {
            let e = parse(&base(det), "t", "x").unwrap_err();
            assert!(e.0.contains(why), "{} should mention {why}", e.0);
        }
        assert!(
            parse("title: X\nlogsource: {category: registry_set}\ndetection: {sel: {a: b}, condition: sel}", "t", "x")
                .unwrap_err()
                .0
                .contains("registry_set")
        );
        assert!(parse(&"a".repeat(MAX_RULE_BYTES + 1), "t", "x").is_err());
    }

    #[test]
    fn glob_handles_escapes_and_backtracking() {
        assert!(glob("a*b*c", "axxbyyc"));
        assert!(!glob("a*b*c", "axxbyy"));
        assert!(glob(r"a\*b", "a*b"));
        assert!(!glob(r"a\*b", "axb"));
        assert!(glob("?bc", "abc"));
        assert!(glob("*", ""));
        assert!(glob(&"*a".repeat(20), &"a".repeat(40)));
    }

    #[test]
    fn keywords_search_every_field() {
        let text =
            "title: K\nlogsource: {category: process_creation}\ndetection:\n    keywords:\n        - 'mimikatz'\n    condition: keywords\n";
        let r = &parse(text, "t", "x").unwrap()[0];
        assert!(r.matches(&proc("a.exe", "run MimiKatz.exe")));
        assert!(!r.matches(&proc("a.exe", "run b")));
    }
}
