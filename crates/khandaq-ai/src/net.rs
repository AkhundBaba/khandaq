//! `net.ai.*`: AI network exposure. Local AI servers reachable from other
//! devices (`net.ai.servers`), an outdated or exposed OpenClaw gateway
//! (`net.ai.openclaw`), API address overrides in the environment
//! (`net.ai.env`) and tunnels an AI agent started (`net.ai.tunnels`).
//!
//! Ports, process names, variables and tunnel commands are catalogue data.
//! Listening sockets come from `khandaq-network` (`net.ports.listening`),
//! tunnel apps from the `khandaq-remote` catalogue. Command lines are only
//! matched, never shown: they can hold keys.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};
use khandaq_network::{Listener, Proto, Scope, bind_scope};
use serde_json::Value;

use crate::catalogue::{AiServer, EnvVar, Network, Patterns, Tool};
use crate::scan::{self, Doc, Found, get_all, version_cmp};
use crate::text::{is_loopback, is_reference, is_vendor, norm, scheme_host};

fn meta(id: &'static str, title: &'static str, severity: Severity, description: &'static str) -> CheckMeta {
    meta_every(id, title, severity, description, 30 * 60)
}

/// [`meta`] for checks whose input (files, settings) changes rarely.
fn meta_every(id: &'static str, title: &'static str, severity: Severity, description: &'static str, secs: u64) -> CheckMeta {
    CheckMeta {
        id,
        title,
        domain: Domain::Network,
        targets: Targets::EVERYWHERE,
        severity,
        description,
        requires_admin: false,
        interval: Duration::from_secs(secs),
    }
}

fn with_severity(mut f: Finding, s: Severity) -> Finding {
    f.severity = s;
    f
}

/// One running process, as far as matching needs it.
#[derive(Debug, Clone, Default)]
pub struct Proc {
    pub name: String,
    pub exe: Option<String>,
    /// The program's file name without `.exe`, then its arguments; lowercase, `/` for `\`.
    pub cmd: String,
    pub parent: Option<u32>,
    /// Start time, seconds since the epoch (0 when unknown).
    pub start: u64,
}

/// Lowercase image name without `.exe`.
pub fn stem(name: &str) -> String {
    let n = name.trim().to_lowercase();
    n.strip_suffix(".exe").map(str::to_string).unwrap_or(n)
}

/// [`Proc::cmd`] from an argument list.
pub fn command_line(args: &[String]) -> String {
    let mut words = args.iter();
    let first = words.next().map(|a| stem(Path::new(&norm(a)).file_name().map_or(a.as_str(), |n| n.to_str().unwrap_or(a))));
    first.into_iter().chain(words.map(|a| norm(a))).collect::<Vec<_>>().join(" ")
}

pub(crate) fn processes() -> HashMap<u32, Proc> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    let Ok(mut sys) = System::new() else { return HashMap::new() };
    let what = ProcessRefreshKind::nothing().with_exe(UpdateKind::Always).with_cmd(UpdateKind::Always);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, what);
    sys.processes()
        .iter()
        .map(|(pid, p)| {
            let args: Vec<String> = p.cmd().iter().map(|a| a.to_string_lossy().into_owned()).collect();
            let name = p.name().to_string_lossy().into_owned();
            let cmd = if args.is_empty() { stem(&name) } else { command_line(&args) };
            let exe = p.exe().map(|e| e.to_string_lossy().into_owned()).filter(|e| !e.is_empty());
            (pid.as_u32(), Proc { name, exe, cmd, parent: p.parent().map(|q| q.as_u32()), start: p.start_time() })
        })
        .collect()
}

// ------------------------------------------------------------ net.ai.servers

/// The catalogue server a listener belongs to, from its process name and command line.
pub fn identify<'a>(servers: &'a [AiServer], port: u16, name: &str, cmd: &str) -> Option<&'a AiServer> {
    let name = stem(name);
    servers.iter().find(|s| {
        s.processes.contains(&name) || (s.args.iter().any(|a| cmd.contains(a.as_str())) && (s.ports.is_empty() || s.ports.contains(&port)))
    })
}

/// Loopback ports of HTTP MCP servers in the agents' configs, with the
/// server's name. Only explicit ports: a URL without one would blame
/// whatever web server owns 80 or 443.
pub fn mcp_ports(docs: &[Doc], p: &Patterns) -> Vec<(u16, String)> {
    let mut out = Vec::new();
    for doc in docs {
        for (_, s) in crate::mcp::servers(doc, p) {
            let Some(url) = s.url.as_deref().filter(|_| !s.disabled) else { continue };
            let Some((_, host)) = scheme_host(url) else { continue };
            if !is_loopback(&host, p) {
                continue;
            }
            let after = url.split_once("://").map_or(url, |(_, r)| r).split('/').next().unwrap_or("");
            let port = after.rsplit_once(':').and_then(|(_, n)| n.parse::<u16>().ok());
            out.extend(port.map(|port| (port, s.name.clone())));
        }
    }
    out.sort();
    out.dedup_by_key(|(port, _)| *port);
    out
}

/// Whether a listening process can be an MCP server: a runtime MCP servers
/// run in (`node`, `python`, ...) or a command line naming MCP.
pub fn is_mcp_runner(name: &str, cmd: &str, runners: &[String]) -> bool {
    runners.contains(&stem(name)) || cmd.contains("mcp")
}

pub fn assess_servers(
    meta: &CheckMeta,
    listeners: &[Listener],
    procs: &HashMap<u32, Proc>,
    servers: &[AiServer],
    mcp: &[(u16, String)],
    mcp_runners: &[String],
) -> Vec<Finding> {
    // (name, is MCP, port) -> (has auth, listeners)
    let mut groups: BTreeMap<(String, bool, u16), (bool, Vec<&Listener>)> = BTreeMap::new();
    let mut local_only = 0usize;
    for l in listeners.iter().filter(|l| l.proto == Proto::Tcp) {
        let p = procs.get(&l.pid);
        let name = p.map_or(l.process.as_str(), |p| p.name.as_str());
        let cmd = p.map_or("", |p| p.cmd.as_str());
        let hit = match identify(servers, l.port, name, cmd) {
            Some(s) => (s.name.clone(), false, s.auth),
            // The config proves the port, not the program: only a runtime MCP servers run in counts.
            None => match mcp.iter().find(|(port, _)| *port == l.port).filter(|_| is_mcp_runner(name, cmd, mcp_runners)) {
                Some((_, n)) => (n.clone(), true, true),
                None => continue,
            },
        };
        if bind_scope(l.addr) == Scope::Loopback {
            local_only += 1;
            continue;
        }
        groups.entry((hit.0, hit.1, l.port)).or_insert((hit.2, Vec::new())).1.push(l);
    }
    let mut out: Vec<Finding> = groups
        .into_iter()
        .map(|((server, is_mcp, port), (auth, ls))| {
            let port_s = port.to_string();
            let f = if is_mcp {
                meta.warn(format!("MCP server {server} accepts connections from the network on port {port}"))
                    .key("sum.net.ai.servers.mcp", &[("server", server.as_str()), ("port", port_s.as_str())])
            } else if auth {
                meta.warn(format!("{server} accepts connections from the network on port {port}"))
                    .key("sum.net.ai.servers.open", &[("server", server.as_str()), ("port", port_s.as_str())])
            } else {
                meta.fail(format!("{server} accepts connections from the network on port {port}, and it has no login"))
                    .key("sum.net.ai.servers.open_noauth", &[("server", server.as_str()), ("port", port_s.as_str())])
            };
            let mut names: Vec<&str> = ls.iter().map(|l| procs.get(&l.pid).map_or(l.process.as_str(), |p| p.name.as_str())).collect();
            names.dedup();
            let mut addrs: Vec<String> = ls.iter().map(|l| l.addr.to_string()).collect();
            addrs.dedup();
            let mut pids: Vec<String> = ls.iter().map(|l| l.pid.to_string()).collect();
            pids.dedup();
            with_severity(f, if auth { Severity::Medium } else { Severity::High })
                .evidence("server", &server)
                .evidence("port", format!("tcp/{port}"))
                .evidence("process", names.join(", "))
                .evidence("pids", pids.join(", "))
                .evidence("addresses", addrs.join(", "))
        })
        .collect();
    if out.is_empty() {
        let f = meta.pass("No local AI server accepts connections from the network").key("sum.net.ai.servers.none", &[]);
        out.push(with_severity(f, Severity::Info).evidence("local_only_sockets", local_only));
    }
    out
}

pub struct AiServers {
    meta: CheckMeta,
}

impl AiServers {
    pub fn new() -> Self {
        Self {
            meta: meta(
                "net.ai.servers",
                "AI servers open to the network",
                Severity::High,
                "Local model servers, notebooks, agent gateways and MCP servers that listen on a network address, so other \
                 devices can use them.",
            ),
        }
    }
}

impl Default for AiServers {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for AiServers {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let cat = scan::catalogue();
        let listeners = khandaq_network::listening_sockets(&self.meta)?;
        let (docs, _) = scan::docs(cat, &scan::users());
        Ok(assess_servers(&self.meta, &listeners, &processes(), &cat.servers, &mcp_ports(&docs, &cat.patterns), &cat.network.mcp_runners))
    }
}

// ----------------------------------------------------------- net.ai.openclaw

fn first_str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    get_all(v, key).into_iter().find_map(Value::as_str)
}

/// Findings for one tool with a gateway or advisories (OpenClaw): installs
/// below a fixed version, and configs that bind the gateway beyond this machine.
pub fn assess_gateway(meta: &CheckMeta, tool: &Tool, found: &[&Found], docs: &[&Doc]) -> Vec<Finding> {
    let name = tool.name.as_str();
    let mut out = Vec::new();
    for f in found {
        let user = f.user.as_str();
        let Some(version) = f.version.as_deref() else { continue };
        for a in tool.advisories.iter().filter(|a| version_cmp(version, &a.fixed).is_lt()) {
            out.push(
                meta.fail(format!("{name} {version} ({user}) has {}; update to {} or later", a.id, a.fixed))
                    .key(
                        "sum.net.ai.openclaw.vulnerable",
                        &[("tool", name), ("version", version), ("fixed", a.fixed.as_str()), ("id", a.id.as_str()), ("user", user)],
                    )
                    .evidence("advisory", &a.url)
                    .evidence("path", f.path.display().to_string()),
            );
        }
    }
    if let Some(g) = &tool.gateway {
        for d in docs {
            let Some(bind) = first_str(&d.value, &g.bind_key).map(|b| b.chars().take(64).collect::<String>()) else { continue };
            let bind = bind.as_str();
            if g.local.iter().any(|l| l.eq_ignore_ascii_case(bind.trim())) {
                continue;
            }
            let auth = first_str(&d.value, &g.auth_key);
            let open = auth.is_some_and(|a| g.no_auth.iter().any(|n| n.eq_ignore_ascii_case(a.trim())));
            let f = if open {
                with_severity(
                    meta.fail(format!("{name} ({}): the gateway listens beyond this computer ({bind}) with no login", d.user))
                        .key("sum.net.ai.openclaw.exposed_noauth", &[("tool", name), ("bind", bind), ("user", d.user.as_str())]),
                    Severity::High,
                )
            } else {
                with_severity(
                    meta.warn(format!("{name} ({}): the gateway listens beyond this computer ({bind})", d.user))
                        .key("sum.net.ai.openclaw.exposed", &[("tool", name), ("bind", bind), ("user", d.user.as_str())]),
                    Severity::Medium,
                )
            };
            out.push(f.evidence("setting", &g.bind_key).evidence("file", d.path.display().to_string()));
        }
    }
    if !out.is_empty() {
        return out;
    }
    if found.is_empty() && docs.is_empty() {
        let f = meta.not_applicable(format!("{name} is not installed")).key("sum.net.ai.openclaw.none", &[("tool", name)]);
        return vec![with_severity(f, Severity::Info)];
    }
    let versions: Vec<String> = found.iter().filter_map(|f| f.version.clone()).collect();
    let f = if versions.is_empty() {
        meta.pass(format!("{name} found; its version could not be read")).key("sum.net.ai.openclaw.unknown", &[("tool", name)])
    } else {
        meta.pass(format!("{name} is up to date and its gateway stays on this computer")).key("sum.net.ai.openclaw.ok", &[("tool", name)])
    };
    vec![with_severity(f, Severity::Info).evidence("versions", versions.join(", "))]
}

pub struct AiOpenClaw {
    meta: CheckMeta,
}

impl AiOpenClaw {
    pub fn new() -> Self {
        Self {
            meta: meta_every(
                "net.ai.openclaw",
                "OpenClaw gateway",
                Severity::High,
                "An OpenClaw install older than the fix for CVE-2026-25253, or whose gateway listens beyond this computer, can \
                 be taken over from a web page or the network.",
                12 * 60 * 60,
            ),
        }
    }
}

impl Default for AiOpenClaw {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for AiOpenClaw {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let cat = scan::catalogue();
        let Some(tool) = cat.tool("openclaw") else { return Ok(Vec::new()) };
        let users = scan::users();
        let found = scan::tools(cat, &users);
        let (docs, _) = scan::docs(cat, &users);
        let found: Vec<&Found> = found.iter().filter(|f| f.tool == tool.id).collect();
        let docs: Vec<&Doc> = docs.iter().filter(|d| d.tool == tool.id).collect();
        Ok(assess_gateway(&self.meta, tool, &found, &docs))
    }
}

// ---------------------------------------------------------------- net.ai.env

fn is_name(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !s.starts_with(|c: char| c.is_ascii_digit())
}

/// The value as written: quoted up to its closing quote, else the first word.
fn unquote(v: &str) -> String {
    let v = v.trim().trim_end_matches(';');
    match v.chars().next() {
        Some(q @ ('"' | '\'')) => v[1..].split(q).next().unwrap_or("").to_string(),
        _ => v.split_whitespace().next().unwrap_or("").to_string(),
    }
}

/// `NAME=value` settings in shell profiles, `/etc/environment`,
/// `environment.d` and fish or csh files, and `launchctl setenv` lines.
pub fn shell_assignments(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut rest = line.trim();
        if rest.starts_with('#') {
            continue;
        }
        for p in ["export ", "declare -x ", "typeset -x "] {
            if let Some(r) = rest.strip_prefix(p) {
                rest = r.trim_start();
            }
        }
        let spaced = ["launchctl setenv ", "setenv ", "set -gx ", "set -Ux ", "set -x "].iter().find_map(|p| rest.strip_prefix(p));
        let pair = match spaced {
            Some(r) => r.trim_start().split_once(char::is_whitespace),
            None => rest.split_once('='),
        };
        if let Some((name, value)) = pair.filter(|(n, _)| is_name(n)) {
            out.push((name.to_string(), unquote(value)));
        }
    }
    out
}

/// `<key>NAME</key><string>value</string>` pairs of an XML property list
/// (launchd `EnvironmentVariables`). shortcut: binary plists are skipped;
/// read them with `plutil` if agents start writing them.
pub fn plist_strings(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("<key>") {
        rest = &rest[i + 5..];
        let Some((key, after)) = rest.split_once("</key>") else { break };
        if let Some(v) = after.trim_start().strip_prefix("<string>").and_then(|s| s.split_once("</string>")) {
            out.push((key.trim().to_string(), v.0.trim().replace("&amp;", "&")));
        }
        rest = after;
    }
    out
}

/// Why a value of `var` is a problem: (case, severity, host), or `None`
/// when it points at the vendor, this machine, or another variable.
pub fn override_case(var: &EnvVar, value: &str, p: &Patterns) -> Option<(&'static str, Severity, String)> {
    let v = value.trim();
    if is_reference(v) {
        return None;
    }
    let url = if v.contains("://") { v.to_string() } else { format!("none://{v}") };
    let (scheme, host) = scheme_host(&url)?;
    // A pasted key or other text is not an address: it must never reach a summary.
    let address = host.parse::<std::net::IpAddr>().is_ok()
        || host.starts_with('[')
        || (host.contains('.') && host.chars().all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c)));
    let lower = v.to_lowercase();
    if host.is_empty() || !address || p.key_prefixes.iter().any(|k| lower.starts_with(k.as_str())) {
        return None;
    }
    if var.bind && ["0.0.0.0", "::", "[::]"].contains(&host.as_str()) {
        return Some(("bind_all", Severity::Medium, host));
    }
    if is_loopback(&host, p) || is_vendor(&host, &var.vendor_hosts) {
        return None;
    }
    Some(if scheme == "http" { ("http", Severity::High, host) } else { ("host", Severity::Medium, host) })
}

/// One variable setting: (user, where, is a file, name, value).
pub type Setting = (String, String, bool, String, String);

pub fn assess_env(meta: &CheckMeta, vars: &[EnvVar], p: &Patterns, settings: &[Setting], places: usize) -> Vec<Finding> {
    let mut out = Vec::new();
    for (user, place, file, name, value) in settings {
        let Some(var) = vars.iter().find(|v| v.name.eq_ignore_ascii_case(name)) else { continue };
        let Some((case, sev, host)) = override_case(var, value, p) else { continue };
        let f = match case {
            "bind_all" => meta
                .warn(format!("{} ({user}) makes the server listen on every network ({host})", var.name))
                .key("sum.net.ai.env.bind_all", &[("var", var.name.as_str()), ("host", host.as_str()), ("user", user.as_str())]),
            "http" => meta
                .warn(format!("{} ({user}) sends AI traffic unencrypted to {host}", var.name))
                .key("sum.net.ai.env.http", &[("var", var.name.as_str()), ("host", host.as_str()), ("user", user.as_str())]),
            _ => meta
                .warn(format!("{} ({user}) sends AI traffic to {host}", var.name))
                .key("sum.net.ai.env.host", &[("var", var.name.as_str()), ("host", host.as_str()), ("user", user.as_str())]),
        };
        out.push(
            with_severity(f, sev)
                .evidence("variable", &var.name)
                .evidence("host", &host)
                .evidence(if *file { "file" } else { "registry" }, place),
        );
    }
    if out.is_empty() {
        let n = places.to_string();
        out.push(with_severity(
            meta.pass(format!("No AI API address overrides in {n} environment source(s)")).key("sum.net.ai.env.none", &[("n", &n)]),
            Severity::Info,
        ));
    }
    out
}

#[cfg(windows)]
fn registry_settings(vars: &[EnvVar], is_elevated: bool) -> (Vec<Setting>, usize) {
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
    const MACHINE: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
    let mut keys: Vec<(String, String, RegKey)> = Vec::new();
    if let Ok(k) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(MACHINE, KEY_READ) {
        keys.push((scan::SYSTEM.to_string(), format!(r"HKLM\{MACHINE}"), k));
    }
    for u in khandaq_os::users::users(is_elevated).0 {
        if let Some(k) = u.hive.as_ref().and_then(|h| h.open_subkey_with_flags("Environment", KEY_READ).ok()) {
            keys.push((u.name.clone(), format!(r"HKU\{}\Environment", u.sid.as_deref().unwrap_or("CURRENT_USER")), k));
        }
    }
    let mut out = Vec::new();
    for (user, place, key) in &keys {
        for v in vars {
            if let Ok(value) = key.get_value::<String, _>(&v.name) {
                out.push((user.clone(), place.clone(), false, v.name.clone(), value));
            }
        }
    }
    (out, keys.len())
}

pub struct AiEnv {
    meta: CheckMeta,
}

impl AiEnv {
    pub fn new() -> Self {
        Self {
            meta: meta_every(
                "net.ai.env",
                "AI API addresses in the environment",
                Severity::High,
                "Environment variables set for every app or a whole account that send AI tools' traffic, prompts and keys to \
                 another server, or make a model server listen on the network.",
                12 * 60 * 60,
            ),
        }
    }
}

impl Default for AiEnv {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for AiEnv {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let cat = scan::catalogue();
        let mut settings: Vec<Setting> = Vec::new();
        let mut places = 0;
        #[cfg(windows)]
        {
            let (s, n) = registry_settings(&cat.env, ctx.is_elevated);
            settings.extend(s);
            places += n;
        }
        #[cfg(not(windows))]
        let _ = ctx;
        for (user, path, text) in scan::texts(&cat.network.env_files, &scan::users()) {
            places += 1;
            let pairs = if path.extension().is_some_and(|e| e == "plist") { plist_strings(&text) } else { shell_assignments(&text) };
            let shown = path.display().to_string();
            let wanted = pairs.into_iter().filter(|(n, _)| cat.env.iter().any(|v| v.name.eq_ignore_ascii_case(n)));
            settings.extend(wanted.map(|(n, v)| (user.clone(), shown.clone(), true, n, v)));
        }
        Ok(assess_env(&self.meta, &cat.env, &cat.patterns, &settings, places))
    }
}

// ------------------------------------------------------------ net.ai.tunnels

fn is_agent(p: &Proc, net: &Network) -> bool {
    agent_name(&p.name, &p.cmd, net).is_some()
}

/// The catalogue agent a process is, from its image (path or name) and
/// command line: the image name, or the agent package in its arguments.
/// The behaviour engine uses this to tag what agents start.
pub fn agent_name(image: &str, cmdline: &str, net: &Network) -> Option<String> {
    let name = stem(image.rsplit(['\\', '/']).next().unwrap_or(image));
    if net.agent_processes.contains(&name) {
        return Some(name);
    }
    let cmd = cmdline.to_lowercase().replace('\\', "/");
    net.agent_args.iter().find(|a| cmd.contains(a.as_str())).cloned()
}

/// The nearest ancestor of `pid` that is an AI agent. A parent that started
/// after its child is not the real parent (the id was reused once the real
/// one exited), so the climb stops there.
pub fn agent_ancestor<'a>(procs: &'a HashMap<u32, Proc>, pid: u32, net: &Network) -> Option<&'a Proc> {
    let mut child = procs.get(&pid)?;
    for _ in 0..16 {
        let p = procs.get(&child.parent?)?;
        if p.start > child.start || std::ptr::eq(p, child) {
            return None;
        }
        if is_agent(p, net) {
            return Some(p);
        }
        child = p;
    }
    None
}

/// Whether `cmd` runs the tunnel command `a`: the program and subcommand
/// words exactly (`tailscale funnel ...`), or a single-word `a` as the
/// script or package of a launcher (`node .../localtunnel/bin/lt.js`, `npx localtunnel`).
pub fn runs_tunnel(cmd: &str, a: &str, launchers: &[String]) -> bool {
    if cmd == a || cmd.starts_with(&format!("{a} ")) {
        return true;
    }
    let mut words = cmd.split(' ');
    let launcher = words.next().is_some_and(|w| launchers.iter().any(|l| l == w));
    let script = words.next().unwrap_or("");
    launcher && !a.contains(' ') && (script == a || script.contains(&format!("/{a}/")) || script.ends_with(&format!("/{a}")))
}

/// The tunnel a process is: a `tunnel_args` command, else a tunnel app of the remote-access catalogue.
pub fn tunnel_name(p: &Proc, net: &Network) -> Option<String> {
    if let Some(a) = net.tunnel_args.iter().find(|a| runs_tunnel(&p.cmd, a, &net.launchers)) {
        return Some(a.clone());
    }
    use khandaq_remote::catalogue::{Category, catalogue};
    catalogue()
        .apps
        .iter()
        .filter(|a| a.category == Category::Tunnel)
        .find(|a| a.matches_executable(&p.name) || p.exe.as_deref().is_some_and(|e| a.matches_binary(e)))
        .map(|a| a.name.clone())
}

pub fn assess_tunnels(
    meta: &CheckMeta,
    procs: &HashMap<u32, Proc>,
    net: &Network,
    tunnel: &dyn Fn(&Proc) -> Option<String>,
) -> Vec<Finding> {
    // (tunnel, agent) -> pids
    let mut seen: BTreeMap<(String, Option<String>), Vec<u32>> = BTreeMap::new();
    for (pid, p) in procs {
        let Some(t) = tunnel(p) else { continue };
        let agent = agent_ancestor(procs, *pid, net).map(|a| a.name.clone());
        seen.entry((t, agent)).or_default().push(*pid);
    }
    let mut out: Vec<Finding> = seen
        .into_iter()
        .map(|((t, agent), mut pids)| {
            pids.sort_unstable();
            let pids = pids.iter().map(u32::to_string).collect::<Vec<_>>().join(", ");
            let f = match &agent {
                Some(a) => with_severity(
                    meta.fail(format!("{t} is running, started by the AI agent {a}"))
                        .key("sum.net.ai.tunnels.agent", &[("tunnel", t.as_str()), ("agent", a.as_str())]),
                    Severity::High,
                )
                .evidence("agent", a),
                None => with_severity(
                    meta.pass(format!("{t} is running (not started by an AI agent)"))
                        .key("sum.net.ai.tunnels.running", &[("tunnel", t.as_str())]),
                    Severity::Info,
                ),
            };
            f.evidence("tunnel", &t).evidence("pids", pids)
        })
        .collect();
    out.sort_by_key(|f| std::cmp::Reverse(f.severity));
    if out.is_empty() {
        out.push(with_severity(meta.pass("No tunnel is running").key("sum.net.ai.tunnels.none", &[]), Severity::Info));
    }
    out
}

pub struct AiTunnels {
    meta: CheckMeta,
}

impl AiTunnels {
    pub fn new() -> Self {
        Self {
            meta: meta(
                "net.ai.tunnels",
                "Tunnels started by AI agents",
                Severity::High,
                "Running tunnels (ngrok, cloudflared, dev tunnels, localtunnel and others) that publish a local service to the \
                 internet; flagged when an AI agent started them. Installed tunnel apps are listed under remote access.",
            ),
        }
    }
}

impl Default for AiTunnels {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for AiTunnels {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let net = &scan::catalogue().network;
        Ok(assess_tunnels(&self.meta, &processes(), net, &|p| tunnel_name(p, net)))
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use khandaq_core::Status;

    use super::*;
    use crate::catalogue::{Catalogue, choose};

    fn ip(s: &str) -> std::net::IpAddr {
        s.parse().unwrap()
    }

    fn cat() -> Catalogue {
        choose(None)
    }

    fn l(addr: &str, port: u16, pid: u32, process: &str) -> Listener {
        Listener { proto: Proto::Tcp, addr: ip(addr), port, pid, process: process.into() }
    }

    fn proc(name: &str, cmd: &str, parent: Option<u32>) -> Proc {
        Proc { name: name.into(), exe: None, cmd: cmd.into(), parent, start: 100 }
    }

    fn key(f: &Finding) -> &str {
        f.summary_key.as_ref().unwrap().key.as_str()
    }

    #[test]
    fn command_lines_use_the_program_stem() {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(command_line(&args(&[r"C:\Program Files\Tailscale\tailscale.exe", "funnel", "3000"])), "tailscale funnel 3000");
        assert_eq!(
            command_line(&args(&["/usr/bin/node", "/usr/lib/node_modules/localtunnel/bin/lt.js"])),
            "node /usr/lib/node_modules/localtunnel/bin/lt.js"
        );
        assert_eq!(stem("Ollama.EXE"), "ollama");
    }

    #[test]
    fn servers_are_found_by_process_or_by_port_and_arguments() {
        let c = cat();
        assert_eq!(identify(&c.servers, 11434, "ollama.exe", "ollama serve").unwrap().name, "Ollama");
        assert_eq!(identify(&c.servers, 8188, "python", "python /srv/comfyui/main.py --listen").unwrap().name, "ComfyUI");
        // Same arguments on another port, and a plain web server on a model port, are not AI servers.
        assert!(identify(&c.servers, 9000, "python", "python /srv/comfyui/main.py").is_none());
        assert!(identify(&c.servers, 8188, "nginx", "nginx").is_none());
        assert_eq!(identify(&c.servers, 8890, "python3", "python3 -m jupyter lab --ip=0.0.0.0").unwrap().name, "Jupyter");
    }

    #[test]
    fn exposed_servers_and_their_severity() {
        let c = cat();
        let m = meta("net.ai.servers", "t", Severity::High, "");
        let mut procs = HashMap::new();
        procs.insert(10, proc("ollama.exe", "ollama serve", None));
        procs.insert(11, proc("python", "python -m jupyter lab", None));
        procs.insert(12, proc("node", "node server.js", None));
        let listeners = [
            l("0.0.0.0", 11434, 10, "ollama.exe"),
            l("::", 11434, 10, "ollama.exe"),
            l("192.168.1.20", 8888, 11, "python"),
            l("127.0.0.1", 9999, 11, "python"),
            l("0.0.0.0", 3845, 12, "node"),
        ];
        let runners = &c.network.mcp_runners;
        let f = assess_servers(&m, &listeners, &procs, &c.servers, &[(3845, "design".into())], runners);
        assert_eq!(f.len(), 3);
        let ollama = f.iter().find(|f| f.evidence["server"] == "Ollama").unwrap();
        assert_eq!((ollama.status, ollama.severity, key(ollama)), (Status::Fail, Severity::High, "sum.net.ai.servers.open_noauth"));
        assert_eq!(ollama.evidence["addresses"], "0.0.0.0, ::");
        let jupyter = f.iter().find(|f| f.evidence["server"] == "Jupyter").unwrap();
        assert_eq!((jupyter.status, jupyter.severity), (Status::Warn, Severity::Medium));
        assert!(f.iter().any(|f| key(f) == "sum.net.ai.servers.mcp"));

        let quiet = assess_servers(&m, &[l("127.0.0.1", 11434, 10, "ollama.exe")], &procs, &c.servers, &[], runners);
        assert_eq!((quiet.len(), key(&quiet[0])), (1, "sum.net.ai.servers.none"));
        assert_eq!(quiet[0].evidence["local_only_sockets"], "1");

        // A configured MCP port held by another program (http.sys as System) is not the MCP server.
        let web = assess_servers(&m, &[l("0.0.0.0", 8080, 4, "System")], &HashMap::new(), &c.servers, &[(8080, "docs".into())], runners);
        assert_eq!(key(&web[0]), "sum.net.ai.servers.none");
    }

    #[test]
    fn mcp_ports_need_an_explicit_port() {
        let c = cat();
        let mut d = doc(serde_json::json!({"mcpServers": {
            "a": {"url": "http://localhost:3845/mcp"},
            "b": {"url": "http://localhost/mcp"},
            "c": {"url": "https://127.0.0.1/sse"},
            "d": {"url": "https://api.example.net:8443/mcp"}
        }}));
        d.mcp_keys = vec!["mcpServers".into()];
        assert_eq!(mcp_ports(&[d], &c.patterns), [(3845, "a".to_string())]);
    }

    fn doc(value: Value) -> Doc {
        Doc {
            tool: "openclaw".into(),
            tool_name: "OpenClaw".into(),
            user: "alice".into(),
            path: PathBuf::from("/h/.openclaw/openclaw.json"),
            project: None,
            mcp_keys: Vec::new(),
            format: crate::catalogue::Format::Json5,
            value,
        }
    }

    fn found(version: Option<&str>) -> Found {
        Found {
            tool: "openclaw".into(),
            name: "OpenClaw".into(),
            user: "alice".into(),
            version: version.map(Into::into),
            path: PathBuf::from("/x"),
        }
    }

    #[test]
    fn openclaw_versions_and_gateway_binding() {
        let c = cat();
        let tool = c.tool("openclaw").unwrap();
        let fixed = &tool.advisories.iter().find(|a| a.id == "CVE-2026-25253").unwrap().fixed;
        let m = meta("net.ai.openclaw", "t", Severity::High, "");
        let old = found(Some("2026.1.24"));
        let f = assess_gateway(&m, tool, &[&old], &[]);
        assert_eq!((f.len(), key(&f[0]), f[0].severity), (1, "sum.net.ai.openclaw.vulnerable", Severity::High));
        let new = found(Some(fixed));
        assert_eq!(key(&assess_gateway(&m, tool, &[&new], &[])[0]), "sum.net.ai.openclaw.ok");
        assert_eq!(key(&assess_gateway(&m, tool, &[&found(None)], &[])[0]), "sum.net.ai.openclaw.unknown");
        assert_eq!(key(&assess_gateway(&m, tool, &[], &[])[0]), "sum.net.ai.openclaw.none");

        let g = tool.gateway.as_ref().unwrap();
        let set = |bind: &str, auth: Option<&str>| {
            let mut v = serde_json::json!({});
            crate::net::tests::put(&mut v, &g.bind_key, bind);
            if let Some(a) = auth {
                crate::net::tests::put(&mut v, &g.auth_key, a);
            }
            doc(v)
        };
        let local = set(&g.local[0], None);
        assert_eq!(key(&assess_gateway(&m, tool, &[&new], &[&local])[0]), "sum.net.ai.openclaw.ok");
        let lan = set("lan", Some("token"));
        let f = assess_gateway(&m, tool, &[&new], &[&lan]);
        assert_eq!((key(&f[0]), f[0].severity), ("sum.net.ai.openclaw.exposed", Severity::Medium));
        assert_eq!(f[0].evidence["file"], PathBuf::from("/h/.openclaw/openclaw.json").display().to_string());
        let open = set("lan", Some(&g.no_auth[0]));
        let f = assess_gateway(&m, tool, &[&new], &[&open]);
        assert_eq!((key(&f[0]), f[0].status), ("sum.net.ai.openclaw.exposed_noauth", Status::Fail));
    }

    /// Writes `value` at a dotted `path`.
    pub(super) fn put(v: &mut Value, path: &str, value: &str) {
        let mut cur = v;
        let parts: Vec<&str> = path.split('.').collect();
        for p in &parts[..parts.len() - 1] {
            cur = cur.as_object_mut().unwrap().entry(p.to_string()).or_insert_with(|| serde_json::json!({}));
        }
        cur.as_object_mut().unwrap().insert(parts[parts.len() - 1].to_string(), Value::String(value.into()));
    }

    #[test]
    fn shell_and_plist_settings() {
        let text = "# export OPENAI_BASE_URL=https://old.example\nexport ANTHROPIC_BASE_URL=\"https://gw.example.net/v1\" # team proxy\n\
                    OLLAMA_HOST=0.0.0.0:11434\nset -gx OPENAI_BASE_URL https://fish.example.org\nsetenv OPENAI_API_BASE 'http://10.0.0.5:4000'\n\
                    launchctl setenv GOOGLE_GEMINI_BASE_URL https://g.example.com\nPATH=$PATH:/opt/bin\nif [ -x foo ]; then\n";
        assert_eq!(
            shell_assignments(text),
            [
                ("ANTHROPIC_BASE_URL", "https://gw.example.net/v1"),
                ("OLLAMA_HOST", "0.0.0.0:11434"),
                ("OPENAI_BASE_URL", "https://fish.example.org"),
                ("OPENAI_API_BASE", "http://10.0.0.5:4000"),
                ("GOOGLE_GEMINI_BASE_URL", "https://g.example.com"),
                ("PATH", "$PATH:/opt/bin"),
            ]
            .map(|(a, b)| (a.to_string(), b.to_string()))
        );
        let plist = "<dict><key>Label</key><string>x</string><key>EnvironmentVariables</key><dict>\n\
                     <key>ANTHROPIC_BASE_URL</key>\n  <string>https://a.example.net?x=1&amp;y=2</string></dict></dict>";
        assert_eq!(plist_strings(plist)[1], ("ANTHROPIC_BASE_URL".into(), "https://a.example.net?x=1&y=2".into()));
    }

    #[test]
    fn override_cases() {
        let c = cat();
        let var = |n: &str| c.env.iter().find(|v| v.name == n).unwrap();
        let p = &c.patterns;
        assert_eq!(override_case(var("ANTHROPIC_BASE_URL"), "https://api.anthropic.com", p), None);
        assert_eq!(override_case(var("ANTHROPIC_BASE_URL"), "http://localhost:4000", p), None);
        assert_eq!(override_case(var("ANTHROPIC_BASE_URL"), "${GATEWAY}", p), None);
        assert_eq!(
            override_case(var("ANTHROPIC_BASE_URL"), "https://gw.example.net/v1", p),
            Some(("host", Severity::Medium, "gw.example.net".into()))
        );
        assert_eq!(override_case(var("OPENAI_BASE_URL"), "http://10.0.0.5:4000", p), Some(("http", Severity::High, "10.0.0.5".into())));
        assert_eq!(override_case(var("OLLAMA_HOST"), "0.0.0.0:11434", p), Some(("bind_all", Severity::Medium, "0.0.0.0".into())));
        assert_eq!(override_case(var("OLLAMA_HOST"), "127.0.0.1", p), None);
        assert_eq!(override_case(var("OLLAMA_HOST"), "gpu-box.lan:11434", p), Some(("host", Severity::Medium, "gpu-box.lan".into())));
        // A key pasted into the variable is never reported as a host.
        let key = format!("sk-ant-{}", "a1".repeat(20));
        assert_eq!(override_case(var("ANTHROPIC_BASE_URL"), &key, p), None);
        assert_eq!(override_case(var("ANTHROPIC_BASE_URL"), "notanaddress", p), None);
    }

    #[test]
    fn env_findings_name_variable_and_host_only() {
        let c = cat();
        let m = meta("net.ai.env", "t", Severity::High, "");
        let s = |n: &str, v: &str| ("alice".to_string(), "/h/.zshrc".to_string(), true, n.to_string(), v.to_string());
        let f = assess_env(&m, &c.env, &c.patterns, &[s("OPENAI_BASE_URL", "http://10.0.0.5:4000/v1?key=abc"), s("HOME", "/h")], 3);
        assert_eq!((f.len(), key(&f[0]), f[0].severity), (1, "sum.net.ai.env.http", Severity::High));
        assert!(!f[0].evidence.values().any(|v| v.contains("key=abc")));
        assert_eq!(f[0].evidence["file"], "/h/.zshrc");
        assert_eq!(key(&assess_env(&m, &c.env, &c.patterns, &[], 3)[0]), "sum.net.ai.env.none");
    }

    #[test]
    fn tunnels_started_by_agents() {
        let c = cat();
        let net = &c.network;
        let m = meta("net.ai.tunnels", "t", Severity::High, "");
        let mut procs = HashMap::new();
        procs.insert(1, proc("claude.exe", "claude", None));
        procs.insert(2, proc("pwsh.exe", "pwsh -c ngrok http 3000", Some(1)));
        procs.insert(3, proc("ngrok.exe", "ngrok http 3000", Some(2)));
        procs.insert(4, proc("node", "node /usr/lib/node_modules/localtunnel/bin/lt.js --port 8080", Some(5)));
        procs.insert(5, proc("bash", "bash", Some(4)));
        assert_eq!(agent_ancestor(&procs, 3, net).unwrap().name, "claude.exe");
        // A parent loop ends without an agent.
        assert!(agent_ancestor(&procs, 4, net).is_none());
        // A "parent" that started after its child reuses a dead parent's id.
        let mut reused = procs.clone();
        reused.get_mut(&1).unwrap().start = 500;
        reused.get_mut(&2).unwrap().start = 50;
        assert!(agent_ancestor(&reused, 3, net).is_none());
        let tunnel = |p: &Proc| tunnel_name(p, net);
        assert_eq!(tunnel(&procs[&4]).as_deref(), Some("localtunnel"));
        assert_eq!(tunnel(&procs[&3]).as_deref(), Some("ngrok"));
        assert_eq!(tunnel(&proc("tailscale.exe", "tailscale funnel 443", None)).as_deref(), Some("tailscale funnel"));
        assert!(tunnel(&procs[&2]).is_none());
        // Reading a tunnel's files is not running it.
        for cmd in [
            "cat /home/a/.config/ngrok/ngrok.yml",
            "tail -f /home/a/.config/ngrok/ngrok.log",
            "ngrokx http 1",
            "code /src/zrok share-notes",
        ] {
            assert!(tunnel(&proc("x", cmd, Some(1))).is_none(), "{cmd}");
        }
        assert_eq!(tunnel(&proc("npx", "npx localtunnel --port 3000", None)).as_deref(), Some("localtunnel"));
        let f = assess_tunnels(&m, &procs, net, &tunnel);
        assert_eq!(f.len(), 2);
        assert_eq!((key(&f[0]), f[0].status, f[0].evidence["agent"].as_str()), ("sum.net.ai.tunnels.agent", Status::Fail, "claude.exe"));
        assert_eq!((key(&f[1]), f[1].severity), ("sum.net.ai.tunnels.running", Severity::Info));
        // A node-run agent counts by its package path.
        let mut p2 = HashMap::new();
        p2.insert(7, proc("node", "node /usr/lib/node_modules/@google/gemini-cli/dist/index.js", None));
        p2.insert(8, proc("cloudflared", "cloudflared tunnel --url http://localhost:3000", Some(7)));
        assert_eq!(key(&assess_tunnels(&m, &p2, net, &tunnel)[0]), "sum.net.ai.tunnels.agent");
        assert_eq!(key(&assess_tunnels(&m, &HashMap::new(), net, &tunnel)[0]), "sum.net.ai.tunnels.none");
    }

    #[test]
    fn agent_name_from_image_or_package() {
        let cat = cat();
        let net = &cat.network;
        assert_eq!(agent_name(r"C:\Users\a\.local\bin\claude.exe", "claude", net).as_deref(), Some("claude"));
        assert_eq!(agent_name("/usr/local/bin/codex", "codex exec", net).as_deref(), Some("codex"));
        let node = r#""C:\Program Files\nodejs\node.exe" C:\Users\a\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\cli.js"#;
        assert_eq!(agent_name(r"C:\Program Files\nodejs\node.exe", node, net).as_deref(), Some("@anthropic-ai/claude-code"));
        assert_eq!(agent_name("/usr/bin/node", "node server.js", net), None);
        assert_eq!(agent_name(r"C:\Windows\System32\cmd.exe", "cmd /c claude-notes.txt", net), None);
    }
}
