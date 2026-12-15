//! What the agent's `sw.ai.fix` changes in an AI tool's own settings file,
//! and the new text. Three kinds, each the smallest change that clears a
//! finding, and only where the catalogue says what is risky:
//!
//! - `setting`: a catalogue rule key (`sw.ai.config`, and `sw.ai.mcp`'s
//!   "every project server approved"): the risky values are removed, so the
//!   tool's own default (ask first, sandbox on) applies again. A list loses
//!   only the matching items (`Bash(*)` out of `permissions.allow`).
//! - `server`: one MCP server entry the user picked, removed from the map it
//!   is in (`scope` names the project for `projects.*.mcpServers`).
//! - `bind`: a gateway's bind setting (`net.ai.openclaw`) set to the
//!   catalogue's first local value.
//!
//! Text is edited where it stands: JSON, JSONC and JSON5 by the spans of the
//! member or item, TOML with `toml_edit`, YAML block mappings by lines.
//! Comments and layout elsewhere stay. Every result is parsed again and must
//! equal the old file with exactly that change; anything else is refused, so
//! a file is never written in a shape it was not in. Plan items name keys and
//! catalogue values only, never the user's own text (a server entry may hold
//! a token).

use std::collections::BTreeMap;

use serde_json::Value;

use crate::catalogue::{Format, Tool};
use crate::scan;

/// What the user asked to change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ask {
    Setting(String),
    Server { name: String, scope: Option<String> },
    Bind(String),
}

/// The plan's arguments as an [`Ask`]: exactly one of `setting`, `server` or `bind`.
pub fn ask(args: &BTreeMap<String, String>) -> Result<Ask, String> {
    let get = |k: &str| args.get(k).filter(|v| !v.is_empty() && v.len() <= 1024 && !v.chars().any(char::is_control)).cloned();
    match (get("setting"), get("server"), get("bind")) {
        (Some(s), None, None) => Ok(Ask::Setting(s)),
        (None, Some(name), None) => Ok(Ask::Server { name, scope: get("scope") }),
        (None, None, Some(b)) => Ok(Ask::Bind(b)),
        _ => Err("name one setting, MCP server or bind setting to change".into()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    Remove,
    /// Remove the list items equal (ignoring case) to one of these.
    RemoveItems(Vec<String>),
    Set(String),
}

/// One change at a concrete key path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit {
    pub path: Vec<String>,
    pub op: Op,
    /// Shown in the plan: what is there now and what it becomes.
    pub from: String,
    pub to: String,
}

impl Edit {
    /// The key path as one dotted name, for the plan.
    pub fn key(&self) -> String {
        self.path.join(".")
    }
}

const REMOVED: &str = "removed (the tool's own default applies)";

/// The edits `ask` makes in `text` (a `format` file of `tool`, with MCP
/// servers under `mcp_keys`) and the new text. No edits: already safe.
pub fn plan(tool: &Tool, format: Format, mcp_keys: &[String], text: &str, ask: &Ask) -> Result<(Vec<Edit>, String), String> {
    let v = scan::parse(format, text).ok_or("the file does not parse, so it was left alone")?;
    let edits = match ask {
        Ask::Setting(key) => {
            let rule =
                tool.rules.iter().find(|r| &r.key == key).ok_or_else(|| format!("{key} is not a setting checked for {}", tool.name))?;
            paths(&v, key)
                .into_iter()
                .filter_map(|(path, _)| {
                    let x = at(&v, &path)?;
                    match x {
                        Value::Array(a) => {
                            let hits: Vec<String> = a.iter().filter(|i| matches(i, &rule.values)).filter_map(scalar).collect();
                            (!hits.is_empty()).then(|| Edit {
                                path,
                                op: Op::RemoveItems(rule.values.clone()),
                                from: hits.join(", "),
                                to: "those entries removed".into(),
                            })
                        }
                        _ if matches(x, &rule.values) => Some(Edit { path, op: Op::Remove, from: scalar(x)?, to: REMOVED.into() }),
                        _ => None,
                    }
                })
                .collect()
        }
        Ask::Server { name, scope } => {
            let mut found: Vec<(Vec<String>, Option<String>)> = Vec::new();
            for k in mcp_keys {
                for (mut path, star) in paths(&v, k) {
                    if at(&v, &path).and_then(|m| m.get(name)).is_some_and(Value::is_object) && (scope.is_none() || *scope == star) {
                        path.push(name.clone());
                        found.push((path, star));
                    }
                }
            }
            found.dedup();
            match found.len() {
                0 => return Err(format!("there is no MCP server {name} in this file")),
                1 => {}
                _ => return Err(format!("the MCP server {name} is listed more than once in this file; name its project")),
            }
            let (path, star) = found.remove(0);
            let from = match star {
                Some(p) => format!("MCP server {name} (project {p})"),
                None => format!("MCP server {name}"),
            };
            vec![Edit { path, op: Op::Remove, from, to: "removed".into() }]
        }
        Ask::Bind(key) => {
            let g =
                tool.gateway.as_ref().filter(|g| &g.bind_key == key).ok_or_else(|| format!("{key} is not {}'s bind setting", tool.name))?;
            let local = g.local.first().ok_or("the catalogue names no local value")?;
            paths(&v, key)
                .into_iter()
                .filter_map(|(path, _)| {
                    let now = at(&v, &path)?.as_str()?;
                    (!g.local.iter().any(|l| l.eq_ignore_ascii_case(now.trim()))).then(|| Edit {
                        path,
                        op: Op::Set(local.clone()),
                        from: now.chars().take(64).collect(),
                        to: local.clone(),
                    })
                })
                .collect()
        }
    };
    let new = if edits.is_empty() { text.to_string() } else { rewrite(format, text, &edits)? };
    Ok((edits, new))
}

/// `text` with `edits` made, checked by parsing it again.
pub fn rewrite(format: Format, text: &str, edits: &[Edit]) -> Result<String, String> {
    const REFUSED: &str = "the change could not be made without risking the rest of the file, so it was left alone";
    if format == Format::Yaml && yaml::documents(text) > 1 {
        // The check below compares the first document only.
        return Err("the file holds more than one YAML document, so it was left alone".into());
    }
    let mut expected = scan::parse(format, text).ok_or("the file does not parse, so it was left alone")?;
    for e in edits {
        if !change_value(&mut expected, e) {
            return Err(REFUSED.into());
        }
    }
    let (bom, body) = match text.strip_prefix('\u{feff}') {
        Some(rest) => ("\u{feff}", rest),
        None => ("", text),
    };
    let mut out = body.to_string();
    for e in edits {
        out = match format {
            Format::Json | Format::Jsonc | Format::Json5 => json::edit(&out, e, format == Format::Json5),
            Format::Toml => toml(&out, e),
            Format::Yaml => yaml::edit(&out, e),
        }
        .ok_or(REFUSED)?;
    }
    let out = format!("{bom}{out}");
    match scan::parse(format, &out) {
        Some(v) if v == expected && out != text => Ok(out),
        _ => Err(REFUSED.into()),
    }
}

/// Concrete key paths a dotted pattern reaches, as `scan::get_all` reads it
/// (a flat key that contains dots wins; `*` is any one key), each with the
/// key a `*` matched.
pub fn paths(v: &Value, pattern: &str) -> Vec<(Vec<String>, Option<String>)> {
    fn walk(v: &Value, rest: &str, at: Vec<String>, star: Option<String>, out: &mut Vec<(Vec<String>, Option<String>)>) {
        if rest.is_empty() {
            out.push((at, star));
            return;
        }
        let Some(obj) = v.as_object() else { return };
        let with = |k: &str| at.iter().cloned().chain(std::iter::once(k.to_string())).collect::<Vec<_>>();
        if obj.contains_key(rest) {
            out.push((with(rest), star));
            return;
        }
        let (head, tail) = rest.split_once('.').unwrap_or((rest, ""));
        if head == "*" {
            for (k, x) in obj {
                walk(x, tail, with(k), Some(k.clone()), out);
            }
        } else if let Some(x) = obj.get(head) {
            walk(x, tail, with(head), star, out);
        }
    }
    let mut out = Vec::new();
    walk(v, pattern, Vec::new(), None, &mut out);
    out
}

fn at<'a>(v: &'a Value, path: &[String]) -> Option<&'a Value> {
    path.iter().try_fold(v, |x, k| x.get(k))
}

fn scalar(x: &Value) -> Option<String> {
    match x {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn matches(x: &Value, values: &[String]) -> bool {
    scalar(x).is_some_and(|s| values.iter().any(|w| w.eq_ignore_ascii_case(s.trim())))
}

/// The edit on the parsed value: what the file must parse to afterwards.
fn change_value(v: &mut Value, e: &Edit) -> bool {
    let Some((last, parents)) = e.path.split_last() else { return false };
    let Some(obj) = parents.iter().try_fold(v, |x, k| x.get_mut(k)).and_then(Value::as_object_mut) else { return false };
    match &e.op {
        Op::Remove => obj.remove(last).is_some(),
        Op::RemoveItems(values) => match obj.get_mut(last).and_then(Value::as_array_mut) {
            Some(a) => {
                a.retain(|x| !matches(x, values));
                true
            }
            None => false,
        },
        Op::Set(s) => match obj.get_mut(last) {
            Some(x) => {
                *x = Value::String(s.clone());
                true
            }
            None => false,
        },
    }
}

fn toml(text: &str, e: &Edit) -> Option<String> {
    let mut doc: toml_edit::DocumentMut = text.parse().ok()?;
    let (last, parents) = e.path.split_last()?;
    let mut item = doc.as_item_mut();
    for p in parents {
        item = item.get_mut(p.as_str())?;
    }
    let table = item.as_table_like_mut()?;
    match &e.op {
        Op::Remove => {
            table.remove(last)?;
        }
        Op::RemoveItems(values) => {
            let a = table.get_mut(last)?.as_array_mut()?;
            a.retain(|x| {
                let s = match x {
                    toml_edit::Value::String(s) => s.value().clone(),
                    toml_edit::Value::Boolean(b) => b.value().to_string(),
                    toml_edit::Value::Integer(i) => i.value().to_string(),
                    _ => return true,
                };
                !values.iter().any(|w| w.eq_ignore_ascii_case(s.trim()))
            });
        }
        Op::Set(s) => {
            let x = table.get_mut(last)?.as_value_mut()?;
            let decor = x.decor().clone();
            *x = toml_edit::Value::from(s.as_str());
            *x.decor_mut() = decor;
        }
    }
    // A `[a.b]`-only parent left empty would vanish from the text; keep it as `[a]`.
    if let Some(t) = item.as_table_mut().filter(|t| t.is_empty()) {
        t.set_implicit(false);
    }
    Some(doc.to_string())
}

/// JSON, JSONC and JSON5 by spans: a member or list item is cut out with the
/// comma and space that separate it from the next one (or, the last one,
/// from the one before), and its whole line when nothing else is on it.
mod json {
    use super::{Edit, Op};

    enum Node {
        Obj(Vec<(String, usize, Spanned)>),
        Arr(Vec<Spanned>),
        Scalar,
    }

    struct Spanned {
        start: usize,
        end: usize,
        node: Node,
    }

    struct P<'a> {
        b: &'a [u8],
        i: usize,
        json5: bool,
    }

    impl P<'_> {
        fn ws(&mut self) {
            loop {
                while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() {
                    self.i += 1;
                }
                match (self.b.get(self.i), self.b.get(self.i + 1)) {
                    (Some(b'/'), Some(b'/')) => {
                        while self.i < self.b.len() && self.b[self.i] != b'\n' {
                            self.i += 1;
                        }
                    }
                    (Some(b'/'), Some(b'*')) => {
                        self.i += 2;
                        while self.i + 1 < self.b.len() && !(self.b[self.i] == b'*' && self.b[self.i + 1] == b'/') {
                            self.i += 1;
                        }
                        self.i += 2;
                    }
                    _ => return,
                }
            }
        }

        /// A quoted string from its opening quote; its text with simple escapes read.
        fn string(&mut self) -> Option<String> {
            let q = self.b[self.i];
            let start = self.i;
            self.i += 1;
            while self.i < self.b.len() && self.b[self.i] != q {
                self.i += if self.b[self.i] == b'\\' { 2 } else { 1 };
            }
            if self.i >= self.b.len() {
                return None;
            }
            self.i += 1;
            let raw = std::str::from_utf8(&self.b[start..self.i]).ok()?;
            if q == b'"' { serde_json::from_str(raw).ok() } else { Some(raw[1..raw.len() - 1].replace("\\'", "'").replace("\\\\", "\\")) }
        }

        fn key(&mut self) -> Option<String> {
            match self.b.get(self.i)? {
                b'"' => self.string(),
                b'\'' if self.json5 => self.string(),
                _ if self.json5 => {
                    let start = self.i;
                    while self.i < self.b.len() && (self.b[self.i].is_ascii_alphanumeric() || matches!(self.b[self.i], b'_' | b'$')) {
                        self.i += 1;
                    }
                    (self.i > start).then(|| String::from_utf8_lossy(&self.b[start..self.i]).into_owned())
                }
                _ => None,
            }
        }

        fn value(&mut self) -> Option<Spanned> {
            let start = self.i;
            let node = match *self.b.get(self.i)? {
                b'{' => {
                    self.i += 1;
                    let mut members = Vec::new();
                    loop {
                        self.ws();
                        if self.b.get(self.i) == Some(&b'}') {
                            break;
                        }
                        let at = self.i;
                        let k = self.key()?;
                        self.ws();
                        if self.b.get(self.i) != Some(&b':') {
                            return None;
                        }
                        self.i += 1;
                        self.ws();
                        members.push((k, at, self.value()?));
                        self.ws();
                        match self.b.get(self.i) {
                            Some(b',') => self.i += 1,
                            Some(b'}') => break,
                            _ => return None,
                        }
                    }
                    self.i += 1;
                    Node::Obj(members)
                }
                b'[' => {
                    self.i += 1;
                    let mut items = Vec::new();
                    loop {
                        self.ws();
                        if self.b.get(self.i) == Some(&b']') {
                            break;
                        }
                        items.push(self.value()?);
                        self.ws();
                        match self.b.get(self.i) {
                            Some(b',') => self.i += 1,
                            Some(b']') => break,
                            _ => return None,
                        }
                    }
                    self.i += 1;
                    Node::Arr(items)
                }
                b'"' => {
                    self.string()?;
                    Node::Scalar
                }
                b'\'' if self.json5 => {
                    self.string()?;
                    Node::Scalar
                }
                _ => {
                    while self.i < self.b.len()
                        && !matches!(self.b[self.i], b',' | b'}' | b']' | b'/')
                        && !self.b[self.i].is_ascii_whitespace()
                    {
                        self.i += 1;
                    }
                    if self.i == start {
                        return None;
                    }
                    Node::Scalar
                }
            };
            Some(Spanned { start, end: self.i, node })
        }
    }

    fn parse(text: &str, json5: bool) -> Option<Spanned> {
        let mut p = P { b: text.as_bytes(), i: 0, json5 };
        p.ws();
        let v = p.value()?;
        p.ws();
        (p.i >= p.b.len()).then_some(v)
    }

    /// The span that removes element `k` of `spans` ((start, end) of each),
    /// grown to whole lines when the element had its line to itself.
    fn cut(text: &str, spans: &[(usize, usize)], k: usize) -> (usize, usize) {
        let b = text.as_bytes();
        let (mut a, mut z) = if k + 1 < spans.len() {
            // To just after the comma (and the rest of its line when that is only
            // spaces or a comment about this member): comments above the next key stay.
            let mut j = spans[k].1;
            while j < b.len() && (b[j] == b' ' || b[j] == b'\t') {
                j += 1;
            }
            if b.get(j) != Some(&b',') {
                (spans[k].0, spans[k + 1].0)
            } else {
                j += 1;
                while j < b.len() && (b[j] == b' ' || b[j] == b'\t') {
                    j += 1;
                }
                if text[j..].starts_with("//") {
                    j = text[j..].find('\n').map_or(text.len(), |n| j + n);
                }
                (spans[k].0, j.min(spans[k + 1].0))
            }
        } else if k > 0 {
            (spans[k - 1].1, spans[k].1)
        } else {
            let mut z = spans[k].1;
            let mut j = z;
            while j < b.len() && b[j].is_ascii_whitespace() && b[j] != b'\n' {
                j += 1;
            }
            if b.get(j) == Some(&b',') {
                z = j + 1;
            }
            (spans[k].0, z)
        };
        let line_start = text[..a].rfind('\n').map_or(0, |n| n + 1);
        let line_end = text[z..].find('\n').map_or(text.len(), |n| z + n);
        if text[line_start..a].trim().is_empty() && text[z..line_end].trim().is_empty() {
            a = line_start;
            z = (line_end + 1).min(text.len());
        }
        (a, z)
    }

    pub fn edit(text: &str, e: &Edit, json5: bool) -> Option<String> {
        let mut out = text.to_string();
        // A list loses its matching items one at a time, re-reading the spans each time.
        loop {
            let root = parse(&out, json5)?;
            let (last, parents) = e.path.split_last()?;
            let mut node = &root;
            for p in parents {
                let Node::Obj(m) = &node.node else { return None };
                node = &m.iter().find(|(k, _, _)| k == p)?.2;
            }
            let Node::Obj(members) = &node.node else { return None };
            let k = members.iter().position(|(key, _, _)| key == last)?;
            let value = &members[k].2;
            let (a, z, with) = match &e.op {
                Op::Remove => {
                    let spans: Vec<(usize, usize)> = members.iter().map(|(_, at, v)| (*at, v.end)).collect();
                    let (a, z) = cut(&out, &spans, k);
                    (a, z, String::new())
                }
                Op::Set(s) => (value.start, value.end, serde_json::to_string(s).ok()?),
                Op::RemoveItems(values) => {
                    let Node::Arr(items) = &value.node else { return None };
                    let hit = items.iter().position(|i| {
                        let raw = &out[i.start..i.end];
                        let s = serde_json::from_str::<serde_json::Value>(raw)
                            .ok()
                            .and_then(|v| super::scalar(&v))
                            .unwrap_or_else(|| raw.trim_matches(['\'', '"']).to_string());
                        matches!(i.node, Node::Scalar) && values.iter().any(|w| w.eq_ignore_ascii_case(s.trim()))
                    });
                    let Some(h) = hit else { return Some(out) };
                    let spans: Vec<(usize, usize)> = items.iter().map(|i| (i.start, i.end)).collect();
                    let (a, z) = cut(&out, &spans, h);
                    (a, z, String::new())
                }
            };
            out.replace_range(a..z, &with);
            if !matches!(e.op, Op::RemoveItems(_)) {
                return Some(out);
            }
        }
    }
}

/// YAML block mappings by lines: the key's line and every more-indented line
/// after it. Flow style (`{a: 1}`), lists and anchors are not found or do not
/// parse back the same, and are refused by the caller.
mod yaml {
    /// Documents in a YAML stream: a `---` or `...` line after content starts another.
    pub fn documents(text: &str) -> usize {
        let (mut n, mut content) = (0, false);
        for l in text.lines() {
            let t = l.trim_end();
            if t == "---" || t.starts_with("--- ") || t == "..." {
                content = false;
            } else if !content && !t.trim().is_empty() && !t.trim_start().starts_with('#') && !t.starts_with('%') {
                (n, content) = (n + 1, true);
            }
        }
        n
    }

    use super::{Edit, Op};

    fn indent(l: &str) -> usize {
        l.len() - l.trim_start_matches(' ').len()
    }

    fn content(l: &str) -> bool {
        let t = l.trim();
        !t.is_empty() && !t.starts_with('#')
    }

    fn key(l: &str) -> Option<String> {
        let t = l.trim_start();
        let (k, rest) = match t.chars().next()? {
            q @ ('"' | '\'') => {
                let end = t[1..].find(q)? + 1;
                (t[1..end].to_string(), &t[end + 1..])
            }
            '-' | '#' | '{' | '[' => return None,
            _ => {
                let colon = t.find(": ").or_else(|| t.trim_end().ends_with(':').then(|| t.trim_end().len() - 1))?;
                (t[..colon].trim_end().to_string(), &t[colon..])
            }
        };
        rest.starts_with(':').then_some(k)
    }

    pub fn edit(text: &str, e: &Edit) -> Option<String> {
        if e.op != Op::Remove {
            return None;
        }
        let mut lines: Vec<String> = text.split_inclusive('\n').map(str::to_string).collect();
        let (mut lo, mut hi) = (0, lines.len());
        let mut found = None;
        for seg in &e.path {
            let first = (lo..hi).find(|&i| content(&lines[i]))?;
            let ind = indent(&lines[first]);
            let at = (lo..hi).find(|&i| content(&lines[i]) && indent(&lines[i]) == ind && key(&lines[i]).as_deref() == Some(seg))?;
            let end = (at + 1..hi).find(|&i| content(&lines[i]) && indent(&lines[i]) <= ind).unwrap_or(hi);
            found = Some((at, end, ind));
            (lo, hi) = (at + 1, end);
        }
        let (at, end, ind) = found?;
        // Through the last line that belongs to the entry; comments after it at its level belong to the next key.
        let last = (at..end).rev().find(|&i| i == at || (!lines[i].trim().is_empty() && indent(&lines[i]) > ind))?;
        lines.drain(at..=last);
        // A parent left with no children would read as null: give it an empty map.
        if e.path.len() > 1
            && let Some(p) = (0..at).rev().find(|&i| content(&lines[i]) && indent(&lines[i]) < ind)
            && (p + 1..lines.len()).find(|&i| content(&lines[i])).is_none_or(|n| indent(&lines[n]) <= indent(&lines[p]))
        {
            let l = &lines[p];
            let body = l.trim_end_matches(['\n', '\r']);
            if !body.trim_end().ends_with(':') {
                return None;
            }
            let eol = &l[body.len()..];
            lines[p] = format!("{} {{}}{eol}", body.trim_end());
        }
        Some(lines.concat())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalogue::choose;

    fn tool(id: &str) -> Tool {
        choose(None).tool(id).unwrap().clone()
    }

    fn setting(id: &str, format: Format, text: &str, key: &str) -> Result<(Vec<Edit>, String), String> {
        plan(&tool(id), format, &[], text, &Ask::Setting(key.into()))
    }

    #[test]
    fn claude_bypass_is_removed_and_the_rest_kept() {
        let text = "{\n  // mine\n  \"permissions\": {\n    \"defaultMode\": \"bypassPermissions\",\n    \"allow\": [\"Read\", \"Bash\", \"Bash(*)\"]\n  },\n  \"model\": \"x\"\n}\n";
        let (e, out) = setting("claude-code", Format::Jsonc, text, "permissions.defaultMode").unwrap();
        assert_eq!((e[0].key(), e[0].from.as_str()), ("permissions.defaultMode".into(), "bypassPermissions"));
        assert_eq!(
            out,
            "{\n  // mine\n  \"permissions\": {\n    \"allow\": [\"Read\", \"Bash\", \"Bash(*)\"]\n  },\n  \"model\": \"x\"\n}\n"
        );
        let (e, out) = setting("claude-code", Format::Jsonc, &out, "permissions.allow").unwrap();
        assert_eq!(e[0].from, "Bash, Bash(*)");
        assert!(out.contains("\"allow\": [\"Read\"]"), "{out}");
        // Already safe: nothing to do.
        assert!(setting("claude-code", Format::Jsonc, &out, "permissions.defaultMode").unwrap().0.is_empty());
    }

    #[test]
    fn last_and_only_members_take_their_comma_and_line() {
        let text = "{\n  \"model\": \"x\",\n  \"enableAllProjectMcpServers\": true\n}\n";
        let (_, out) = setting("claude-code", Format::Json, text, "enableAllProjectMcpServers").unwrap();
        assert_eq!(out, "{\n  \"model\": \"x\"\n}\n");
        let (_, out) =
            setting("claude-code", Format::Json, "{\n  \"enableAllProjectMcpServers\": true\n}\n", "enableAllProjectMcpServers").unwrap();
        assert_eq!(out, "{\n}\n");
        let (_, out) =
            setting("claude-code", Format::Json, "{\"a\":1,\"enableAllProjectMcpServers\":true,\"b\":2}", "enableAllProjectMcpServers")
                .unwrap();
        assert_eq!(out, "{\"a\":1,\"b\":2}");
        // A comment above the next key stays; one on the removed member's own line goes with it.
        let text = "{\n  \"enableAllProjectMcpServers\": true, // on\n  // about model\n  \"model\": \"x\"\n}\n";
        let (_, out) = setting("claude-code", Format::Jsonc, text, "enableAllProjectMcpServers").unwrap();
        assert_eq!(out, "{\n  // about model\n  \"model\": \"x\"\n}\n");
        let (_, out) =
            setting("claude-code", Format::Json, "{ \"enableAllProjectMcpServers\": true, \"b\": 2 }", "enableAllProjectMcpServers")
                .unwrap();
        assert_eq!(out, "{ \"b\": 2 }");
    }

    #[test]
    fn codex_toml_keeps_comments() {
        let text = "# my config\nmodel = \"o\"\nsandbox_mode = \"danger-full-access\" # yolo\napproval_policy = \"never\"\n\n[mcp_servers.fs]\ncommand = \"npx\"\n\n[mcp_servers.other]\ncommand = \"x\"\n";
        let (_, out) = setting("codex", Format::Toml, text, "sandbox_mode").unwrap();
        assert_eq!(
            out,
            "# my config\nmodel = \"o\"\napproval_policy = \"never\"\n\n[mcp_servers.fs]\ncommand = \"npx\"\n\n[mcp_servers.other]\ncommand = \"x\"\n"
        );
        let keys = vec!["mcp_servers".to_string()];
        let (e, out) = plan(&tool("codex"), Format::Toml, &keys, &out, &Ask::Server { name: "fs".into(), scope: None }).unwrap();
        assert_eq!(e[0].from, "MCP server fs");
        assert!(!out.contains("fs") && out.contains("[mcp_servers.other]") && out.starts_with("# my config\n"), "{out}");
        let (_, out) = plan(&tool("codex"), Format::Toml, &keys, &out, &Ask::Server { name: "other".into(), scope: None }).unwrap();
        assert_eq!(out, "# my config\nmodel = \"o\"\napproval_policy = \"never\"\n\n[mcp_servers]\n");
    }

    #[test]
    fn servers_in_projects_need_their_scope_when_named_twice() {
        let text =
            r#"{"mcpServers":{"fs":{"command":"a"}},"projects":{"/p/one":{"mcpServers":{"fs":{"command":"b"},"git":{"command":"c"}}}}}"#;
        let keys: Vec<String> = vec!["mcpServers".into(), "projects.*.mcpServers".into()];
        let ask = |name: &str, scope: Option<&str>| Ask::Server { name: name.into(), scope: scope.map(Into::into) };
        let t = tool("claude-code");
        assert!(plan(&t, Format::Json, &keys, text, &ask("fs", None)).unwrap_err().contains("more than once"));
        let (e, out) = plan(&t, Format::Json, &keys, text, &ask("fs", Some("/p/one"))).unwrap();
        assert_eq!(e[0].path, ["projects", "/p/one", "mcpServers", "fs"]);
        assert_eq!(out, r#"{"mcpServers":{"fs":{"command":"a"}},"projects":{"/p/one":{"mcpServers":{"git":{"command":"c"}}}}}"#);
        assert!(plan(&t, Format::Json, &keys, text, &ask("nope", None)).is_err());
    }

    #[test]
    fn goose_yaml_extension_is_removed_by_lines() {
        let text = "# goose\nGOOSE_MODEL: x\nextensions:\n  fs:\n    cmd: npx\n    args:\n    - a\n  # keep me\n  git:\n    cmd: g\n";
        let keys = vec!["extensions".to_string()];
        let (_, out) = plan(&tool("goose"), Format::Yaml, &keys, text, &Ask::Server { name: "fs".into(), scope: None }).unwrap();
        assert_eq!(out, "# goose\nGOOSE_MODEL: x\nextensions:\n  # keep me\n  git:\n    cmd: g\n");
        let (_, out) = plan(&tool("goose"), Format::Yaml, &keys, &out, &Ask::Server { name: "git".into(), scope: None }).unwrap();
        assert_eq!(out, "# goose\nGOOSE_MODEL: x\nextensions: {}\n  # keep me\n");
        // Flow style is refused, not guessed.
        let flow = "extensions: {fs: {cmd: npx}}\n";
        assert!(plan(&tool("goose"), Format::Yaml, &keys, flow, &Ask::Server { name: "fs".into(), scope: None }).is_err());
        // A second document is refused: the check after the edit sees only the first.
        let two = "---\n# one\nextensions:\n  fs:\n    cmd: npx\n---\nextensions:\n  fs:\n    cmd: npx\n";
        let e = plan(&tool("goose"), Format::Yaml, &keys, two, &Ask::Server { name: "fs".into(), scope: None }).unwrap_err();
        assert!(e.contains("more than one YAML document"), "{e}");
        assert_eq!(yaml::documents("---\n# c\na: 1\n...\n"), 1);
    }

    #[test]
    fn openclaw_gateway_goes_back_to_loopback() {
        let text = "{\n  // gateway\n  gateway: { bind: 'lan', auth: { mode: 'token' } },\n}\n";
        let t = tool("openclaw");
        let (e, out) = plan(&t, Format::Json5, &[], text, &Ask::Bind("gateway.bind".into())).unwrap();
        assert_eq!((e[0].from.as_str(), e[0].to.as_str()), ("lan", "loopback"));
        assert_eq!(out, "{\n  // gateway\n  gateway: { bind: \"loopback\", auth: { mode: 'token' } },\n}\n");
        assert!(plan(&t, Format::Json5, &[], text, &Ask::Bind("gateway.auth.mode".into())).is_err(), "only the bind key");
    }

    #[test]
    fn malformed_or_unknown_is_refused() {
        assert!(setting("claude-code", Format::Json, "{\"permissions\": {", "permissions.defaultMode").is_err());
        assert!(setting("claude-code", Format::Json, "{}", "model").is_err(), "not a catalogue rule");
        let args = |kv: &[(&str, &str)]| kv.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<BTreeMap<_, _>>();
        assert!(ask(&args(&[("setting", "a"), ("server", "b")])).is_err());
        assert!(ask(&args(&[("server", "a\nb")])).is_err());
        assert_eq!(ask(&args(&[("bind", "gateway.bind")])).unwrap(), Ask::Bind("gateway.bind".into()));
    }

    #[test]
    fn a_bom_and_crlf_stay() {
        let text = "\u{feff}{\r\n  \"permissions\": {\r\n    \"defaultMode\": \"bypassPermissions\"\r\n  }\r\n}\r\n";
        let (_, out) = setting("claude-code", Format::Json, text, "permissions.defaultMode").unwrap();
        assert_eq!(out, "\u{feff}{\r\n  \"permissions\": {\r\n  }\r\n}\r\n");
    }
}
