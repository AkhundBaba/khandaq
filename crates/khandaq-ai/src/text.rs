//! Text helpers shared by the checks: secret redaction, URL hosts, pattern matching.
//!
//! Evidence must never carry a secret value. Commands and arguments shown in
//! a finding go through [`redact`] first; environment variables and headers
//! are only ever reported by name.

use crate::catalogue::Patterns;

/// Longest command shown in evidence.
const MAX_SHOWN: usize = 240;

/// Lowercase with `\` read as `/`, for path pattern matching.
pub fn norm(s: &str) -> String {
    s.to_lowercase().replace('\\', "/")
}

pub fn has_any(text: &str, patterns: &[String]) -> bool {
    let t = norm(text);
    patterns.iter().any(|p| t.contains(p.as_str()))
}

/// Whether a variable, header or flag name names a secret.
/// A pattern with `_` at both ends (`_pat_`) must be a whole word, so `PATH` is not a `PAT`.
pub fn secret_name(name: &str, p: &Patterns) -> bool {
    let n = format!("_{}_", name.to_lowercase().replace('-', "_"));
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
}

/// A token that looks like a key: long, one word, mixed letters and digits, or a known prefix.
fn looks_like_key(t: &str) -> bool {
    let known = ["sk-", "sk_", "ghp_", "gho_", "ghs_", "github_pat_", "xoxb-", "xoxp-", "glpat-", "akia", "aiza", "hf_", "npm_"];
    let lower = t.to_lowercase();
    if known.iter().any(|k| lower.starts_with(k)) && t.len() >= 12 {
        return true;
    }
    t.len() >= 32
        && t.chars().all(|c| c.is_ascii_alphanumeric() || "-_+/=.".contains(c))
        && t.chars().any(|c| c.is_ascii_digit())
        && t.chars().any(|c| c.is_ascii_alphabetic())
        && !t.contains('/')
}

/// A command line safe to show: secret-looking values replaced by `***`,
/// URL queries dropped, and the whole cut to a readable length.
pub fn redact(cmd: &str, p: &Patterns) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut hide_next = false;
    for tok in cmd.split_whitespace() {
        let bare = tok.trim_matches(|c| c == '"' || c == '\'');
        let shown = if hide_next && !is_reference(bare) {
            "***".to_string()
        } else if let Some((base, _)) = bare.split_once('?').filter(|(b, _)| b.contains("://")) {
            format!("{base}?***")
        } else if let Some((name, _)) = bare.split_once('=').filter(|(n, v)| secret_name(n, p) && !is_reference(v)) {
            format!("{name}=***")
        } else if looks_like_key(bare) {
            "***".to_string()
        } else {
            tok.to_string()
        };
        let lower = bare.to_lowercase();
        hide_next = lower == "bearer" || lower == "basic" || (lower.starts_with('-') && !lower.contains('=') && secret_name(&lower, p));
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
