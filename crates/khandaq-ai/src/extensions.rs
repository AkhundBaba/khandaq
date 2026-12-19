//! `sw.ai.extensions`: extensions in VS Code and its forks (VS Code Insiders,
//! VSCodium, Grok Build and its Cursor folder, Windsurf, Antigravity, Kiro),
//! per user. Lists the AI agent extensions the catalogue names, and flags
//! extensions installed from a file instead of a marketplace and extensions
//! from publishers removed as malware.
//!
//! `sw.browser.extensions` (khandaq-software) reads Chromium and Firefox
//! manifests; nothing there applies to an editor's `extensions.json`.

use std::path::PathBuf;
use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};
use serde_json::Value;

use crate::catalogue::{Catalogue, Extensions, expand};
use crate::scan::{self, Owner, User};
use crate::text::plain_name;
use khandaq_core::safe::userfile;

/// `extensions.json` lists every extension once; a few hundred KB at most.
const MAX_INDEX: u64 = 8 * 1024 * 1024;
/// Extensions listed per finding, and deny-listed findings per folder; the rest is counted.
const SHOWN: usize = 20;

/// One installed extension, as `extensions.json` records it.
#[derive(Debug, Clone, PartialEq)]
pub struct Installed {
    /// `publisher.name`, lowercase.
    pub id: String,
    pub version: String,
    /// `metadata.source`: "gallery", "vsix", or `None` when not recorded.
    pub source: Option<String>,
}

/// One editor's extensions folder for one user.
#[derive(Debug, Clone)]
pub struct Folder {
    pub editor: String,
    pub user: String,
    pub path: PathBuf,
    pub installed: Vec<Installed>,
}

/// Reads `extensions.json`: a list of `{identifier: {id}, version, metadata: {source}}`.
pub fn parse_index(v: &Value) -> Vec<Installed> {
    let Some(list) = v.as_array() else { return Vec::new() };
    list.iter()
        .filter_map(|e| {
            // From the user's file: shown in the report, so only plain name characters.
            let id = plain_name(&e.pointer("/identifier/id")?.as_str()?.to_lowercase(), 100);
            Some(Installed {
                id,
                version: plain_name(e.get("version").and_then(Value::as_str).unwrap_or_default(), 40),
                source: e.pointer("/metadata/source").and_then(Value::as_str).map(str::to_lowercase),
            })
        })
        .collect()
}

pub struct AiExtensions {
    meta: CheckMeta,
}

impl AiExtensions {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: "sw.ai.extensions",
                title: "AI editor extensions",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                severity: Severity::High,
                description: "Lists AI agent extensions in VS Code and editors built on it, and finds extensions installed from a file instead of a marketplace or from publishers removed as malware.",
                requires_admin: false,
                interval: Duration::from_secs(12 * 60 * 60),
            },
        }
    }

    fn findings(&self, ext: &Extensions, folders: &[Folder]) -> Vec<Finding> {
        let ai_name = |id: &str| ext.ai.iter().find(|a| a.id.eq_ignore_ascii_case(id)).map(|a| a.name.as_str());
        let mut out = Vec::new();
        for folder in folders {
            let (editor, user) = (folder.editor.as_str(), folder.user.as_str());
            let place = |f: Finding| f.evidence("folder", folder.path.display());

            let ai: Vec<(&Installed, &str)> = folder.installed.iter().filter_map(|i| ai_name(&i.id).map(|n| (i, n))).collect();
            if !ai.is_empty() {
                let n = ai.len().to_string();
                let mut f = place(
                    self.meta
                        .pass(format!("{editor} ({user}): {n} AI extension(s) installed"))
                        .key("sum.sw.ai.extensions.listed", &[("editor", editor), ("user", user), ("n", &n)]),
                );
                f.severity = Severity::Info;
                for (i, name) in ai.iter().take(SHOWN) {
                    f = f.evidence(format!("extension: {}", i.id), format!("{name} {}", i.version).trim_end().to_string());
                }
                if ai.len() > SHOWN {
                    f = f.evidence("more", format!("+{}", ai.len() - SHOWN));
                }
                out.push(f);
            }

            let sideloaded: Vec<&Installed> = folder.installed.iter().filter(|i| i.source.as_deref() != Some("gallery")).collect();
            if !sideloaded.is_empty() {
                let n = sideloaded.len().to_string();
                let mut f = place(
                    self.meta
                        .warn(format!("{editor} ({user}): {n} extension(s) not installed from a marketplace"))
                        .key("sum.sw.ai.extensions.sideload", &[("editor", editor), ("user", user), ("n", &n)]),
                );
                // An AI agent extension runs commands and reads code: a hand-installed one matters more.
                f.severity = if sideloaded.iter().any(|i| ai_name(&i.id).is_some()) { Severity::Medium } else { Severity::Low };
                if sideloaded.len() > SHOWN {
                    f = f.evidence("more", format!("+{}", sideloaded.len() - SHOWN));
                }
                for i in sideloaded.into_iter().take(SHOWN) {
                    let how = match i.source.as_deref() {
                        Some("vsix") => "installed from a .vsix file",
                        Some(_) => "installed from another source",
                        None => "source not recorded",
                    };
                    f = f.evidence(format!("extension: {}", i.id), how);
                }
                out.push(f);
            }

            let denied = folder.installed.iter().filter_map(|i| {
                let publisher = i.id.split('.').next().unwrap_or_default();
                ext.deny_publishers.iter().find(|d| d.publisher.eq_ignore_ascii_case(publisher)).map(|d| (i, d))
            });
            for (i, deny) in denied.take(SHOWN) {
                let mut f = place(
                    self.meta
                        .fail(format!("{editor} ({user}): extension {} comes from a publisher removed as malware", i.id))
                        .key("sum.sw.ai.extensions.denied", &[("extension", &i.id), ("editor", editor), ("user", user)])
                        .evidence("extension", &i.id)
                        .evidence("publisher", &deny.note),
                );
                f.severity = Severity::High;
                out.push(f);
            }
        }
        if out.is_empty() {
            return vec![
                self.meta
                    .pass("No AI editor extensions, and no extensions from a file or a blocked publisher")
                    .key("sum.sw.ai.extensions.none", &[]),
            ];
        }
        out
    }
}

impl Default for AiExtensions {
    fn default() -> Self {
        Self::new()
    }
}

/// The extensions folders of `user` that have an `extensions.json` the user owns.
fn folders(cat: &Catalogue, user: &User, owner: &Owner) -> Vec<Folder> {
    let env = scan::env_for(user);
    let mut out = Vec::new();
    for editor in cat.extensions.editors.iter().filter(|e| scan::mine(&e.path, user)) {
        let Some(dir) = expand(&editor.path, &env) else { continue };
        if !scan::dir_checked(&dir, owner) {
            continue;
        }
        let Some(text) = userfile::read_text(&dir.join("extensions.json"), owner, MAX_INDEX) else { continue };
        let Some(v) = scan::parse(crate::catalogue::Format::Json, &text) else { continue };
        out.push(Folder { editor: editor.name.clone(), user: user.name.clone(), path: dir, installed: parse_index(&v) });
    }
    out
}

impl Check for AiExtensions {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let cat = scan::catalogue();
        let all: Vec<Folder> =
            scan::users().iter().filter(|u| u.home.is_some()).flat_map(|u| folders(cat, u, &scan::owner_of(u))).collect();
        // Profiles reached through a link are said to be unchecked, never a silent pass.
        Ok(khandaq_core::safe::userfile::report_linked(&self.meta, self.findings(&cat.extensions, &all)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;
    use serde_json::json;

    fn index() -> Value {
        json!([
            {"identifier": {"id": "GitHub.copilot-chat"}, "version": "0.30.1", "metadata": {"source": "gallery", "publisherDisplayName": "GitHub"}},
            {"identifier": {"id": "saoudrizwan.claude-dev"}, "version": "3.2.0", "metadata": {"source": "vsix"}},
            {"identifier": {"id": "someone.theme"}, "version": "1.0.0"},
            {"identifier": {"id": "bigblack.codo-ai"}, "version": "0.0.1", "metadata": {"source": "gallery"}},
            {"version": "no id"}
        ])
    }

    #[test]
    fn parses_extensions_json() {
        let got = parse_index(&index());
        assert_eq!(got.len(), 4);
        assert_eq!(got[0], Installed { id: "github.copilot-chat".into(), version: "0.30.1".into(), source: Some("gallery".into()) });
        assert_eq!(got[2].source, None);
        assert!(parse_index(&json!({"not": "a list"})).is_empty());
        // Control, bidi and invisible characters never reach the report.
        let odd = parse_index(&json!([{"identifier": {"id": "big\u{202e}black\u{200b}.codo-ai\n"}, "version": "1.0\u{7}"}]));
        assert_eq!((odd[0].id.as_str(), odd[0].version.as_str()), ("bigblack.codo-ai", "1.0"));
    }

    #[test]
    fn evidence_is_capped() {
        let c = AiExtensions::new();
        let cat = crate::catalogue::choose(None);
        let installed =
            (0..500).map(|n| Installed { id: format!("bigblack.x{n}"), version: "1".into(), source: Some("vsix".into()) }).collect();
        let folder = Folder { editor: "VS Code".into(), user: "alice".into(), path: PathBuf::from("/x"), installed };
        let out = c.findings(&cat.extensions, &[folder]);
        assert_eq!(out.len(), 1 + SHOWN);
        assert_eq!(out[0].evidence.len(), SHOWN + 2);
        assert_eq!(out[0].evidence["more"], format!("+{}", 500 - SHOWN));
    }

    #[test]
    fn lists_ai_and_flags_sideloads_and_denied_publishers() {
        let c = AiExtensions::new();
        let cat = crate::catalogue::choose(None);
        let folder = Folder {
            editor: "VS Code".into(),
            user: "alice".into(),
            path: PathBuf::from("/home/alice/.vscode/extensions"),
            installed: parse_index(&index()),
        };
        let out = c.findings(&cat.extensions, std::slice::from_ref(&folder));
        assert_eq!(out.len(), 3);
        assert_eq!((out[0].status, out[0].severity), (Status::Pass, Severity::Info));
        assert_eq!(out[0].evidence["extension: github.copilot-chat"], "GitHub Copilot Chat 0.30.1");
        assert_eq!(out[0].evidence["extension: saoudrizwan.claude-dev"], "Cline 3.2.0");
        assert_eq!((out[1].status, out[1].severity), (Status::Warn, Severity::Medium));
        assert_eq!(out[1].evidence["extension: saoudrizwan.claude-dev"], "installed from a .vsix file");
        assert_eq!(out[1].evidence["extension: someone.theme"], "source not recorded");
        assert_eq!(out[1].evidence["folder"], "/home/alice/.vscode/extensions");
        assert_eq!((out[2].status, out[2].severity), (Status::Fail, Severity::High));
        assert_eq!(out[2].summary_key.as_ref().unwrap().key, "sum.sw.ai.extensions.denied");

        // Only a hand-installed theme: Low.
        let theme =
            Folder { installed: vec![Installed { id: "x.theme".into(), version: "1".into(), source: Some("vsix".into()) }], ..folder };
        let out = c.findings(&cat.extensions, std::slice::from_ref(&theme));
        assert_eq!((out.len(), out[0].severity), (1, Severity::Low));
        let clean =
            Folder { installed: vec![Installed { id: "x.theme".into(), version: "1".into(), source: Some("gallery".into()) }], ..theme };
        assert_eq!(c.findings(&cat.extensions, &[clean])[0].summary_key.as_ref().unwrap().key, "sum.sw.ai.extensions.none");
    }

    #[test]
    fn reads_a_users_extensions_folder() {
        let home = std::env::temp_dir().join(format!("khandaq-ai-ext-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join(".vscode/extensions")).unwrap();
        std::fs::write(home.join(".vscode/extensions/extensions.json"), index().to_string()).unwrap();
        let user = User { name: "alice".into(), home: Some(home.clone()) };
        let owner = scan::tests::me(&home.join(".vscode/extensions/extensions.json"));
        let got = folders(&crate::catalogue::choose(None), &user, &owner);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].editor, "VS Code");
        assert_eq!(got[0].installed.len(), 4);
        assert!(folders(&crate::catalogue::choose(None), &user, &Owner::Unknown).is_empty());
        std::fs::remove_dir_all(&home).unwrap();
    }
}
