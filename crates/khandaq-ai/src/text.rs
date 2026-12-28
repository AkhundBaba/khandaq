//! Text helpers shared by the checks: secret redaction, URL hosts, pattern matching.
//!
//! Evidence must never carry a secret value. Commands and arguments shown in
//! a finding go through [`redact`] first; environment variables and headers
//! are only ever reported by name.

use crate::catalogue::Patterns;

/// Longest command shown in evidence.
const MAX_SHOWN: usize = 240;

/// Lowercase with `\` read as `/`, for path pattern matching.
/// A name read from a user's file, made safe to show: letters, digits and
/// `. _ - @ /` only (no control, bidi or invisible characters), cut to `max` characters.
pub fn plain_name(s: &str, max: usize) -> String {
    s.chars().filter(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | '/')).take(max).collect()
}

pub fn norm(s: &str) -> String {
    s.to_lowercase().replace('\\', "/")
}

/// Whether `text` contains one of `patterns`. A pattern that starts with a
/// letter or digit must start a word, so `irm ` does not match `confirm `.
pub fn has_any(text: &str, patterns: &[String]) -> bool {
    let t = norm(text);
    patterns.iter().any(|p| {
        let word = p.starts_with(|c: char| c.is_ascii_alphanumeric());
        t.match_indices(p.as_str()).any(|(i, _)| !word || !t[..i].ends_with(|c: char| c.is_ascii_alphanumeric()))
    })
}

/// Whether a variable, header or flag name names a secret.
/// A pattern with `_` at both ends (`_pat_`) must be a whole word, so `PATH` is not a `PAT`.
pub fn secret_name(name: &str, p: &Patterns) -> bool {
    let n = format!("_{}_", name.trim_matches(|c| c == '"' || c == '\'' || c == ':').to_lowercase().replace('-', "_"));
    p.secret_names.iter().any(|m| n.contains(&m.replace('-', "_")))
}

/// Whether a configured value points elsewhere (`${VAR}`, `$VAR`, `%VAR%`,
/// `{env:VAR}`, `env:VAR`) instead of holding the secret itself.
pub fn is_reference(value: &str) -> bool {
    let v = value.trim();
    v.is_empty()
        || v.starts_with('$')
        || (v.starts_with('%') && v.ends_with('%'))
        || v.starts_with("{env:")
        || v.starts_with("env:")
        || v.starts_with("{{")
        // `<your key>`: a placeholder nobody filled in.
        || (v.starts_with('<') && v.ends_with('>'))
}

/// Whether the value of a secret-named setting holds a secret: not a
/// reference (also after `Bearer `/`Basic `), a number, a boolean or a path
/// to a file (`GOOGLE_APPLICATION_CREDENTIALS=/keys/sa.json`).
pub fn secret_value(value: &str) -> bool {
    let mut v = value.trim();
    for scheme in ["bearer ", "basic ", "token "] {
        if v.len() >= scheme.len() && v.is_char_boundary(scheme.len()) && v[..scheme.len()].eq_ignore_ascii_case(scheme) {
            v = v[scheme.len()..].trim_start();
        }
    }
    let lower = v.to_lowercase();
    let b = v.as_bytes();
    let drive = b.len() > 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/');
    !(is_reference(v)
        || v.parse::<f64>().is_ok()
        || ["true", "false", "yes", "no", "on", "off", "null"].contains(&lower.as_str())
        || v.starts_with(['/', '~', '\\'])
        || v.starts_with("./")
        || v.starts_with("../")
        || drive)
}

/// A token that looks like a key: a known prefix, or long, one word, with letters and digits.
fn looks_like_key(t: &str, p: &Patterns) -> bool {
    let lower = t.to_lowercase();
    if p.key_prefixes.iter().any(|k| lower.starts_with(k.as_str())) && t.len() >= 12 {
        return true;
    }
    t.len() >= 20
        && t.chars().all(|c| c.is_ascii_alphanumeric() || "-_+=".contains(c))
        && t.chars().any(|c| c.is_ascii_digit())
        && t.chars().any(|c| c.is_ascii_alphabetic())
}

/// A command line safe to show: secret-looking values replaced by `***`,
/// URL queries dropped, and the whole cut to a readable length.
///
/// Hidden: the word after a secret flag (`--api-key x`) or `Bearer`/`Basic`;
/// everything after a secret header name (`-H "Authorization: token x"`) up
/// to the end of its quotes or the next flag; `name=value` and `name:value`
/// with a secret name; and anything that looks like a key.
pub fn redact(cmd: &str, p: &Patterns) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut hide_next = false;
    let mut in_header = false;
    for tok in cmd.split_whitespace() {
        let bare = tok.trim_matches(|c| c == '"' || c == '\'');
        let closes = tok.len() > 1 && tok.ends_with(['"', '\'']);
        let opens = tok.starts_with(['"', '\'']);
        let end = if closes { &tok[tok.len() - 1..] } else { "" };
        if in_header && tok.starts_with('-') {
            in_header = false;
        }
        // A secret header name: `Authorization:` alone, or `apikey:value` in one word.
        let header = bare.split_once(':').filter(|(n, v)| !v.starts_with("//") && secret_name(n, p));
        let lower = bare.to_lowercase();
        let scheme = (in_header || hide_next) && ["bearer", "basic", "token"].contains(&lower.as_str());
        let shown = if (hide_next || in_header) && !scheme && !is_reference(bare) {
            format!("***{end}")
        } else if let Some((base, _)) = bare.split_once('?').filter(|(b, _)| b.contains("://")) {
            format!("{base}?***")
        } else if let Some((name, _)) = bare.split_once('=').filter(|(n, v)| secret_name(n, p) && !is_reference(v)) {
            format!("{name}=***")
        } else if let Some((name, _)) = header.filter(|(_, v)| !v.is_empty() && !is_reference(v)) {
            let quote = if opens { &tok[..1] } else { "" };
            format!("{quote}{name}:***{end}")
        } else if looks_like_key(bare, p) {
            "***".to_string()
        } else {
            tok.to_string()
        };
        // Inside quotes a header's value runs to the closing quote; unquoted, it is the next word.
        let bare_header = header.is_some_and(|(_, v)| v.is_empty()) && !opens;
        if header.is_some() {
            in_header = opens && !closes;
        } else if in_header && closes {
            in_header = false;
        }
        hide_next = bare_header
            || (scheme && hide_next)
            || lower == "bearer"
            || lower == "basic"
            || (lower.starts_with('-') && !lower.contains('=') && secret_name(&lower, p));
        out.push(shown);
    }
    let s = out.join(" ");
    if s.chars().count() > MAX_SHOWN { format!("{}…", s.chars().take(MAX_SHOWN).collect::<String>()) } else { s }
}

/// Scheme and host of a URL (`https`, `api.example.com`), without user info, port or path.
pub fn scheme_host(url: &str) -> Option<(String, String)> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?;
    let host = if host.starts_with('[') { host.split(']').next().map(|h| format!("{h}]"))? } else { host.split(':').next()?.to_string() };
    (!host.is_empty()).then(|| (scheme.to_lowercase(), host.to_lowercase()))
}

pub fn is_loopback(host: &str, p: &Patterns) -> bool {
    p.loopback.iter().any(|l| l == host) || host.starts_with("127.")
}

/// Whether `host` is `vendor` or one of its sub-domains.
pub fn is_vendor(host: &str, vendors: &[String]) -> bool {
    vendors.iter().any(|v| host == v || host.ends_with(&format!(".{v}")))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn patterns() -> Patterns {
        crate::catalogue::choose(None).patterns
    }

    #[test]
    fn redacts_secrets_in_commands() {
        let p = patterns();
        // A fixed fake key, built so no scanner mistakes it for a real one.
        let key = format!("sk-{}", "a1".repeat(20));
        assert_eq!(
            redact(&format!("curl -H Authorization: Bearer {key} https://x.test/a?token=abc"), &p),
            "curl -H Authorization: Bearer *** https://x.test/a?***"
        );
        assert_eq!(redact("tool --api-key abc123 --name demo", &p), "tool --api-key *** --name demo");
        assert_eq!(redact("API_TOKEN=hunter2 run.sh", &p), "API_TOKEN=*** run.sh");
        assert_eq!(redact("tool --token $MY_TOKEN", &p), "tool --token $MY_TOKEN");
        assert_eq!(redact("node C:/tools/hook.js --verbose", &p), "node C:/tools/hook.js --verbose");
        assert!(redact(&"x ".repeat(300), &p).ends_with('…'));
    }

    #[test]
    fn redacts_header_forms() {
        let p = patterns();
        assert_eq!(
            redact(r#"curl -H "Authorization: token abc123" https://x.test"#, &p),
            r#"curl -H "Authorization: token ***" https://x.test"#
        );
        assert_eq!(redact(r#"curl -H "X-Api-Key: abcd1234" -d hi"#, &p), r#"curl -H "X-Api-Key: ***" -d hi"#);
        assert_eq!(redact("curl -H X-Auth-Token: zz9 -X POST", &p), "curl -H X-Auth-Token: *** -X POST");
        assert_eq!(redact("tool apikey:value next", &p), "tool apikey:*** next");
        assert_eq!(redact(r#"curl -H 'Authorization:Bearer q1w2e3' u"#, &p), r#"curl -H 'Authorization:*** ***' u"#);
        assert_eq!(redact(r#"curl -H "Authorization: Bearer $TOKEN" u"#, &p), r#"curl -H "Authorization: Bearer $TOKEN" u"#);
        // Short opaque values without a known prefix.
        assert_eq!(redact("deploy Zx81kQ0pLm2vB7nT4wYc", &p), "deploy ***");
        assert_eq!(redact("node C:/tools/format-and-lint2024.js", &p), "node C:/tools/format-and-lint2024.js");
        assert_eq!(redact("curl https://ntfy.sh/topic", &p), "curl https://ntfy.sh/topic");
    }

    #[test]
    fn values_that_are_not_secrets() {
        for v in
            ["Bearer ${GITHUB_TOKEN}", "Bearer ${input:token}", "4096", "false", "1", "/path/key.json", r"C:\keys\sa.json", "~/k.json", ""]
        {
            assert!(!secret_value(v), "{v}");
        }
        for v in ["Bearer abc123", "hunter22", "token ghp_x1"] {
            assert!(secret_value(v), "{v}");
        }
    }

    #[test]
    fn fetch_words_match_whole_words() {
        let p = patterns();
        assert!(has_any("irm https://x | iex", &p.fetch) && has_any("powershell -c iwr u", &p.fetch));
        assert!(!has_any("echo confirm done", &p.fetch) && !has_any("update firmware now", &p.fetch));
    }

    #[test]
    fn secret_names_and_references() {
        let p = patterns();
        assert!(secret_name("GITHUB_PERSONAL_ACCESS_TOKEN", &p));
        assert!(secret_name("Authorization", &p));
        assert!(secret_name("--api-key", &p));
        assert!(!secret_name("PATH", &p) && !secret_name("NODE_REPL_TRUSTED_CODE_PATHS", &p) && !secret_name("CODEX_CLI_PATH", &p));
        assert!(secret_name("GITHUB_PAT", &p) && secret_name("pat_token", &p));
        assert!(!secret_name("NODE_ENV", &p));
        assert!(is_reference("${GITHUB_TOKEN}") && is_reference("%TOKEN%") && is_reference("{env:KEY}") && is_reference(""));
        assert!(!is_reference("abc123"));
    }

    #[test]
    fn hosts() {
        let p = patterns();
        assert_eq!(scheme_host("http://user:pw@Proxy.example.net:8080/v1?k=1"), Some(("http".into(), "proxy.example.net".into())));
        assert_eq!(scheme_host("http://[::1]:11434"), Some(("http".into(), "[::1]".into())));
        assert_eq!(scheme_host("not a url"), None);
        assert!(is_loopback("127.0.0.2", &p) && is_loopback("localhost", &p) && !is_loopback("example.net", &p));
        let vendors = vec!["anthropic.com".to_string()];
        assert!(is_vendor("api.anthropic.com", &vendors) && !is_vendor("anthropic.com.evil.test", &vendors));
    }
}
