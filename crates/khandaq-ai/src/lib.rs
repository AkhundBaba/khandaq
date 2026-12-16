//! AI coding agents and harnesses: which are installed (`sw.ai.tools`),
//! risky agent settings (`sw.ai.config`), configured MCP servers
//! (`sw.ai.mcp`), installed skills and plugins (`sw.ai.skills`), hidden
//! characters in agent instruction files (`sw.ai.rules`), AI editor
//! extensions (`sw.ai.extensions`), pickle model files that would run
//! code when loaded (`sw.ai.models`), and the space AI tools take
//! (`os.storage.ai`, report only), and tools or MCP servers outside the
//! organisation's approved list (`sw.ai.approved`, managed policy `[ai]`),
//! and dev servers and MCP servers left running or started twice
//! (`os.health.leftovers`, report only).
//!
//! [`fix`] works out the agent's `sw.ai.fix` edits (risky setting, MCP
//! server, gateway bind) and [`triage`] lists agent transcripts and
//! credential files changed lately, for "my AI agent did something".
//!
//! The `sw.ai.changes` monitor ([`monitor`]) reports new tools, MCP
//! servers, unsafe settings and tunnels as they appear.
//!
//! What to look for lives in `data/catalogue.toml` ([`catalogue`]), not in
//! code. Every check only reads files; secret values are never kept or
//! reported (environment variables and headers by name only, commands
//! redacted by [`text::redact`]).

use khandaq_core::{Check, Monitor};

mod approved;
pub mod catalogue;
mod config;
mod extensions;
pub mod fix;
pub mod leftovers;
mod mcp;
mod models;
pub mod monitor;
pub mod net;
pub mod pickle;
mod rules;
pub mod scan;
mod skills;
pub mod storage;
mod text;
mod tools;
pub mod triage;
pub mod unicode;

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![
        Box::new(tools::AiTools::new()),
        Box::new(config::AiConfig::new()),
        Box::new(mcp::AiMcp::new()),
        Box::new(skills::AiSkills::new()),
        Box::new(rules::AiRules::new()),
        Box::new(extensions::AiExtensions::new()),
        Box::new(models::AiModels::new()),
        Box::new(net::AiServers::new()),
        Box::new(net::AiOpenClaw::new()),
        Box::new(net::AiEnv::new()),
        Box::new(net::AiTunnels::new()),
        Box::new(storage::AiStorage::new()),
        Box::new(approved::AiApproved::new()),
        Box::new(leftovers::Leftovers::new()),
    ]
}

pub fn monitors() -> Vec<Box<dyn Monitor>> {
    vec![Box::new(monitor::AiChanges::new())]
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    /// Every `sum.sw.ai.*` and `rem.sw.ai.*` key this crate can produce, in every language.
    /// The workspace i18n test only sees literal keys; the cases here are built at run time.
    #[test]
    fn every_case_has_strings() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../khandaq-app/ui/i18n");
        let problems = [
            "config.bypass",
            "config.broad_allow",
            "config.auto_approve",
            "config.hook_temp",
            "config.hook_fetch",
            "config.base_url",
            "config.base_url_http",
            "mcp.project_auto_approve",
            "mcp.inline_secret",
            "mcp.unpinned",
            "mcp.temp_path",
            "mcp.plain_http",
            "mcp.auto_approve",
            "mcp.known_bad",
            "skills.scripts",
            "rules.hidden",
            "extensions.sideload",
            "extensions.denied",
            "models.dangerous",
            "models.dynamic",
            "approved.tool",
            "approved.mcp",
            "approved.invalid",
        ];
        let info = [
            "tools.user",
            "tools.none",
            "config.hooks",
            "config.unreadable",
            "config.ok",
            "config.none",
            "mcp.listed",
            "mcp.none",
            "skills.listed",
            "skills.none",
            "rules.ok",
            "rules.none",
            "extensions.listed",
            "extensions.none",
            "models.listed",
            "models.none",
            "approved.none",
            "approved.ok",
        ];
        for lang in ["en", "fa-AF", "ps"] {
            let text = std::fs::read_to_string(dir.join(format!("{lang}.json"))).unwrap();
            let map: BTreeMap<String, String> = serde_json::from_str(&text).unwrap();
            for k in problems.iter().chain(&info) {
                assert!(map.contains_key(&format!("sum.sw.ai.{k}")), "{lang}: sum.sw.ai.{k}");
            }
            for k in problems {
                assert!(map.contains_key(&format!("rem.sw.ai.{k}")), "{lang}: rem.sw.ai.{k}");
            }
            for id in ["tools", "config", "mcp", "skills", "rules", "extensions", "models", "approved"] {
                assert!(map.contains_key(&format!("check.sw.ai.{id}")), "{lang}: check.sw.ai.{id}");
            }
            // `net.ai.*`: problem cases need a remedy sentence too.
            let net_problems = [
                "servers.open",
                "servers.open_noauth",
                "servers.mcp",
                "openclaw.vulnerable",
                "openclaw.exposed",
                "openclaw.exposed_noauth",
                "env.host",
                "env.http",
                "env.bind_all",
                "tunnels.agent",
            ];
            let net_info = [
                "servers.none",
                "openclaw.ok",
                "openclaw.unknown",
                "openclaw.none",
                "env.none",
                "env.none_one",
                "tunnels.running",
                "tunnels.none",
            ];
            for k in net_problems.iter().chain(&net_info) {
                assert!(map.contains_key(&format!("sum.net.ai.{k}")), "{lang}: sum.net.ai.{k}");
            }
            for k in net_problems {
                assert!(map.contains_key(&format!("rem.net.ai.{k}")), "{lang}: rem.net.ai.{k}");
            }
            for id in ["servers", "openclaw", "env", "tunnels"] {
                assert!(map.contains_key(&format!("check.net.ai.{id}")), "{lang}: check.net.ai.{id}");
            }
        }
        // Rule cases from the catalogue map onto the keys above.
        for t in &crate::catalogue::choose(None).tools {
            for r in &t.rules {
                let k = match r.case {
                    crate::catalogue::Case::McpAutoApprove => format!("mcp.{}", r.case.as_str()),
                    _ => format!("config.{}", r.case.as_str()),
                };
                assert!(problems.contains(&k.as_str()), "{}: {k}", t.id);
            }
        }
    }
}
