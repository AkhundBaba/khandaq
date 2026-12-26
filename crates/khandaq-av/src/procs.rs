//! Processes running a flagged file, stopped (with everything they
//! started) before the file is quarantined.
//!
//! A process "uses" a file when its image is the file, or when it is a script
//! host or interpreter (a `wscript` running a `.js`, PowerShell running a
//! `.ps1`, `rundll32` loading a DLL, `python`, `sh`, `osascript`...) that was
//! given exactly that path as an argument. A process that merely *mentions*
//! the path somewhere in its command line (Al-Khandaq's own CLI planning the
//! quarantine, an editor with the file open, a terminal, a scan) is not a
//! user of it. The matching and tree logic is pure and tested with fixed
//! process lists; only [`snapshot`] and [`kill`] touch the system. Core system
//! processes, Al-Khandaq's own programs, editors, terminals, file managers,
//! the calling process and its parents are never stopped.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcInfo {
    pub pid: u32,
    pub parent: Option<u32>,
    pub name: String,
    pub exe: Option<PathBuf>,
    /// The command line, arguments joined with spaces.
    pub cmd: String,
    /// The argument list (program first) when the system gives it; empty
    /// when only [`ProcInfo::cmd`] is known.
    pub args: Vec<String>,
}

/// Names that are never stopped, wherever they run from (stopping one
/// crashes or locks the machine). Matched case-insensitively against the
/// process name and its image's file name.
const PROTECTED: &[&str] = &[
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "memcompression",
    "secure system",
    "msmpeng.exe",
    "mpdefendercoreservice.exe",
    "mpcmdrun.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "systemd",
    "init",
    "launchd",
    "kernel_task",
    "kthreadd",
    "loginwindow",
    "windowserver",
    "dock",
    "khandaq-agent.exe",
    "khandaq-agent",
];

/// File managers, terminals, editors and file indexers: they mention paths
/// (an open document, a window, a scan) without running them, so they are
/// never stopped for a file. Interpreters are not listed here: they are
/// matched only by an exact path argument, and their ancestors are spared.
const SOFT_PROTECTED: &[&str] = &[
    // file managers and desktop shells
    "explorer.exe",
    "explorer",
    "nautilus",
    "dolphin",
    "thunar",
    "nemo",
    "pcmanfm",
    "caja",
    "finder",
    "gnome-shell",
    "plasmashell",
    // terminals
    "windowsterminal.exe",
    "wt.exe",
    "openconsole.exe",
    "gnome-terminal",
    "gnome-terminal-",
    "gnome-terminal-server",
    "konsole",
    "xterm",
    "alacritty",
    "kitty",
    "wezterm",
    "wezterm-gui",
    "terminal",
    "iterm2",
    "tmux",
    "screen",
    "sshd",
    "login",
    // editors, viewers and IDEs
    "notepad.exe",
    "notepad++.exe",
    "code.exe",
    "code",
    "code-insiders.exe",
    "cursor.exe",
    "devenv.exe",
    "sublime_text.exe",
    "sublime_text",
    "idea64.exe",
    "pycharm64.exe",
    "rustrover64.exe",
    "clion64.exe",
    "webstorm64.exe",
    "vim",
    "nvim",
    "vi",
    "nano",
    "emacs",
    "gedit",
    "kate",
    "kwrite",
    "mousepad",
    "xed",
    "pluma",
    "less",
    "more",
    "tail",
    "cat",
    "grep",
    "rg",
    "textedit",
    "xcode",
    "claude.exe",
    "claude",
    // indexers, scanners and archivers that read files
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "mdworker",
    "mdworker_shared",
    "mds",
    "tracker-miner-fs-3",
    "7zfm.exe",
    "winrar.exe",
];

/// Interpreters and hosts that run a file given as an argument: stopping one
/// stops the script, library or document it was started with.
const HOSTS: &[&str] = &[
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "powershell.exe",
    "pwsh.exe",
    "pwsh",
    "rundll32.exe",
    "regsvr32.exe",
    "msiexec.exe",
    "python.exe",
    "pythonw.exe",
    "python",
    "python2",
    "python3",
    "py.exe",
    "node.exe",
    "node",
    "java.exe",
    "javaw.exe",
    "java",
    "ruby",
    "ruby.exe",
    "perl",
    "perl.exe",
    "php",
    "php.exe",
    "lua",
    "dotnet.exe",
    "dotnet",
    "cmd.exe",
    "sh",
    "bash",
    "dash",
    "zsh",
    "fish",
    "osascript",
    "open",
    "wine",
    "wine64",
];

/// More programs that run whatever they are given, for [`runs_others_code`]
/// only: file name stems.
const MORE_HOSTS: &[&str] = &[
    "powershell_ise",
    "wsl",
    "deno",
    "bun",
    "tclsh",
    "autoit3",
    "autohotkey",
    "autohotkey64",
    "msbuild",
    "installutil",
    "regasm",
    "regsvcs",
    "wmic",
];

/// Whether a program of this file name is a script host or interpreter: its
/// publisher's signature says nothing about the code it runs.
pub fn runs_others_code(name: &str) -> bool {
    let name = file_name(name);
    let stem = |s: &str| s.split('.').next().unwrap_or_default().to_string();
    let s = stem(&name);
    s.starts_with("python") || MORE_HOSTS.contains(&s.as_str()) || HOSTS.iter().any(|h| stem(h) == s)
}

/// When the process started (Unix seconds); `None` when it is gone, also when
/// only its entry is left until its parent collects it (a zombie). With the
/// pid, this names one run of a program: pids are used again.
pub fn started(pid: u32) -> Option<u64> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessStatus, ProcessesToUpdate, System};
    let mut sys = System::new().ok()?;
    let pid = Pid::from_u32(pid);
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), true, ProcessRefreshKind::nothing());
    sys.process(pid).filter(|p| !matches!(p.status(), ProcessStatus::Zombie | ProcessStatus::Dead)).map(|p| p.start_time())
}

fn norm(s: &str) -> String {
    let s = s.replace('\\', "/");
    if cfg!(windows) { s.to_lowercase() } else { s }
}

/// The lower-case file name of a path, split at both `/` and `\`.
fn file_name(s: &str) -> String {
    s.rsplit(['/', '\\']).next().unwrap_or(s).to_ascii_lowercase()
}

/// The names a process goes by: its reported name and its image's file name
/// (Linux truncates the first to 15 characters).
fn names(p: &ProcInfo) -> Vec<String> {
    let mut v = vec![p.name.to_ascii_lowercase()];
    if let Some(e) = &p.exe {
        v.push(file_name(&e.to_string_lossy()));
    }
    v
}

/// Al-Khandaq's own programs, on every OS: `khandaq.exe`/`khandaq` (the CLI),
/// `khandaq-agent`, `khandaq-app`, `khandaq-tray`, `khandaq-update`,
/// `scan-worker`, and the `Al-Khandaq` app bundle on macOS.
pub fn is_own_binary(p: &ProcInfo) -> bool {
    let by_name = names(p).iter().any(|n| {
        let stem = n.strip_suffix(".exe").unwrap_or(n);
        stem == "khandaq"
            || stem.starts_with("khandaq-")
            || stem.starts_with("khandaq_")
            || stem.starts_with("al-khandaq")
            || stem.starts_with("scan-worker")
    });
    by_name
        || p.exe.as_ref().is_some_and(|e| {
            let e = norm(&e.to_string_lossy());
            e.contains(".app/contents/macos/") && e.contains("khandaq")
        })
}

fn in_list(p: &ProcInfo, list: &[&str]) -> bool {
    names(p).iter().any(|n| list.contains(&n.as_str()))
}

/// Whether `p` must never be stopped: the system's core, this process,
/// Al-Khandaq's own programs, and the desktop's editors, terminals and file
/// managers.
pub fn is_protected(p: &ProcInfo, own_pid: u32) -> bool {
    p.pid <= 4 || p.pid == own_pid || in_list(p, PROTECTED) || in_list(p, SOFT_PROTECTED) || is_own_binary(p)
}

/// Splits a joined command line into arguments, honouring quotes.
fn split_cmd(cmd: &str) -> Vec<String> {
    let (mut out, mut cur, mut quote, mut any) = (Vec::new(), String::new(), None::<char>, false);
    for c in cmd.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                any = true;
            }
            None if c.is_whitespace() => {
                if any || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            None => cur.push(c),
        }
    }
    if any || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// The arguments of `p`, program name left out.
fn arguments(p: &ProcInfo) -> Vec<String> {
    let all = if p.args.is_empty() { split_cmd(&p.cmd) } else { p.args.clone() };
    all.into_iter().skip(1).collect()
}

/// Whether one argument is `target`: the path itself (quotes ignored), or
/// the value of an option (`-File=path`, `/i:path`).
fn arg_is(arg: &str, target: &str) -> bool {
    let strip = |s: &str| norm(s.trim_matches(['"', '\'']));
    let a = strip(arg);
    a == target || arg.split_once(['=', ':']).is_some_and(|(k, v)| (k.starts_with('-') || k.starts_with('/')) && strip(v) == target)
}

/// This process and every ancestor of it (the shell, terminal or app that
/// started us): stopping them would end the very work in progress.
fn lineage(procs: &[ProcInfo], own_pid: u32) -> BTreeSet<u32> {
    let by_pid: HashMap<u32, &ProcInfo> = procs.iter().map(|p| (p.pid, p)).collect();
    let mut set = BTreeSet::from([own_pid]);
    let mut cur = by_pid.get(&own_pid).and_then(|p| p.parent);
    while let Some(pid) = cur {
        if pid == 0 || !set.insert(pid) {
            break;
        }
        cur = by_pid.get(&pid).and_then(|p| p.parent);
    }
    set
}

/// Processes whose image is `file`, or that are a script host or interpreter
/// (see `HOSTS`) given exactly `file` as one argument. A process that only
/// mentions the path (Al-Khandaq's own CLI, an editor, a terminal, a scan)
/// is not a user of it. Protected processes and the caller's lineage are
/// never returned.
pub fn users_of(procs: &[ProcInfo], file: &Path) -> Vec<u32> {
    users_of_as(procs, file, std::process::id())
}

fn users_of_as(procs: &[ProcInfo], file: &Path, own_pid: u32) -> Vec<u32> {
    let target = norm(&file.to_string_lossy());
    if target.len() < 4 {
        return Vec::new();
    }
    let spared = lineage(procs, own_pid);
    procs
        .iter()
        .filter(|p| !spared.contains(&p.pid) && !is_protected(p, own_pid))
        .filter(|p| {
            p.exe.as_ref().is_some_and(|e| norm(&e.to_string_lossy()) == target)
                || (in_list(p, HOSTS) && arguments(p).iter().any(|a| arg_is(a, &target)))
        })
        .map(|p| p.pid)
        .collect()
}

/// `roots` and every process they started (transitively), children first,
/// minus protected processes and the caller's lineage.
pub fn tree(procs: &[ProcInfo], roots: &[u32], own_pid: u32) -> Vec<u32> {
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for p in procs {
        if let Some(parent) = p.parent
            && parent != p.pid
        {
            children.entry(parent).or_default().push(p.pid);
        }
    }
    let by_pid: HashMap<u32, &ProcInfo> = procs.iter().map(|p| (p.pid, p)).collect();
    let mut order = Vec::new();
    let mut seen = BTreeSet::new();
    fn visit(pid: u32, children: &HashMap<u32, Vec<u32>>, seen: &mut BTreeSet<u32>, order: &mut Vec<u32>, depth: u32) {
        if depth > 64 || !seen.insert(pid) {
            return;
        }
        for c in children.get(&pid).into_iter().flatten() {
            visit(*c, children, seen, order, depth + 1);
        }
        order.push(pid);
    }
    for r in roots {
        visit(*r, &children, &mut seen, &mut order, 0);
    }
    let spared = lineage(procs, own_pid);
    order.retain(|pid| by_pid.get(pid).is_some_and(|p| !is_protected(p, own_pid)) && !spared.contains(pid));
    order
}

/// Every running process with its parent, image and command line.
pub fn snapshot() -> Vec<ProcInfo> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    let Ok(mut sys) = System::new() else { return Vec::new() };
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::Always).with_cmd(UpdateKind::Always),
    );
    sys.processes()
        .iter()
        .map(|(pid, p)| {
            let args: Vec<String> = p.cmd().iter().map(|a| a.to_string_lossy().into_owned()).collect();
            ProcInfo {
                pid: pid.as_u32(),
                parent: p.parent().map(|x| x.as_u32()),
                name: p.name().to_string_lossy().into_owned(),
                exe: p.exe().map(Path::to_path_buf).filter(|e| !e.as_os_str().is_empty()),
                cmd: args.join(" "),
                args,
            }
        })
        .collect()
}

/// One stopped (or not) process, for the outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stopped {
    pub pid: u32,
    pub name: String,
    pub ok: bool,
}

/// Stops the processes using `file` and their children. Returns what was tried.
pub fn stop_users(file: &Path) -> Vec<Stopped> {
    let procs = snapshot();
    let own = std::process::id();
    let pids = tree(&procs, &users_of(&procs, file), own);
    kill(&procs, &pids)
}

fn kill(procs: &[ProcInfo], pids: &[u32]) -> Vec<Stopped> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
    let Ok(mut sys) = System::new() else { return Vec::new() };
    let list: Vec<Pid> = pids.iter().map(|p| Pid::from_u32(*p)).collect();
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&list), true, ProcessRefreshKind::nothing());
    pids.iter()
        .map(|pid| {
            let name = procs.iter().find(|p| p.pid == *pid).map(|p| p.name.clone()).unwrap_or_default();
            let ok = sys.process(Pid::from_u32(*pid)).is_some_and(|p| p.kill());
            tracing::warn!(pid, %name, ok, "stopped a process running a flagged file");
            Stopped { pid: *pid, name, ok }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On Unix a killed process keeps its entry until its parent collects it.
    #[test]
    fn a_killed_process_is_gone_before_its_parent_collects_it() {
        let mut child = if cfg!(windows) {
            std::process::Command::new("ping").args(["-n", "60", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap()
        } else {
            std::process::Command::new("sleep").arg("60").spawn().unwrap()
        };
        assert!(started(child.id()).is_some());
        child.kill().unwrap();
        let gone = (0..100).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(50));
            started(child.id()).is_none()
        });
        child.wait().unwrap();
        assert!(gone);
    }

    fn p(pid: u32, parent: u32, name: &str, exe: &str, cmd: &str) -> ProcInfo {
        ProcInfo {
            pid,
            parent: Some(parent),
            name: name.into(),
            exe: (!exe.is_empty()).then(|| PathBuf::from(exe)),
            cmd: cmd.into(),
            args: Vec::new(),
        }
    }

    fn table() -> Vec<ProcInfo> {
        let bad = if cfg!(windows) { r"C:\Users\a\Downloads\evil.exe" } else { "/home/a/Downloads/evil" };
        let script = if cfg!(windows) { r"C:\Users\a\Downloads\run.js" } else { "/home/a/Downloads/run.sh" };
        vec![
            p(4, 0, "System", "", ""),
            p(600, 4, "services.exe", r"C:\Windows\System32\services.exe", ""),
            p(1000, 600, "explorer.exe", r"C:\Windows\explorer.exe", ""),
            p(2000, 1000, "evil.exe", bad, bad),
            p(2001, 2000, "cmd.exe", r"C:\Windows\System32\cmd.exe", "cmd /c whoami"),
            p(2002, 2001, "conhost.exe", r"C:\Windows\System32\conhost.exe", ""),
            p(3000, 1000, "wscript.exe", r"C:\Windows\System32\wscript.exe", &format!("wscript.exe \"{script}\"")),
            p(4000, 2000, "lsass.exe", r"C:\Windows\System32\lsass.exe", "pretend child that must be spared"),
            p(5000, 1000, "notepad.exe", r"C:\Windows\System32\notepad.exe", "notepad"),
        ]
    }

    #[test]
    fn script_hosts_are_known_by_name_and_version() {
        for n in [
            "PowerShell.EXE",
            r"C:\x\pwsh.dll",
            "Cmd.Exe.MUI",
            "python3.12",
            "pythonw.exe",
            "node.exe",
            "wscript.exe",
            "bash.exe",
            "MSBuild.exe",
        ] {
            assert!(runs_others_code(n), "{n}");
        }
        for n in ["browser.exe", "WINWORD.EXE", "", "shell32.dll", "nodepad.exe"] {
            assert!(!runs_others_code(n), "{n}");
        }
    }

    #[test]
    fn finds_users_by_image_and_command_line() {
        let t = table();
        let bad = t[3].exe.clone().unwrap();
        assert_eq!(users_of_as(&t, &bad, 9999), [2000]);
        let script = if cfg!(windows) { r"c:\users\A\downloads\RUN.JS" } else { "/home/a/Downloads/run.sh" };
        assert_eq!(users_of_as(&t, Path::new(script), 9999), [3000], "a script host running the file");
        assert!(users_of_as(&t, Path::new("x"), 9999).is_empty(), "too short to match safely");
    }

    /// Per-OS process lists: (flagged file, processes that merely mention it,
    /// the process that really runs it).
    fn mentions(file: &str, host: (&str, &str), others: &[(&str, &str)]) -> (Vec<ProcInfo>, u32) {
        let mut t = vec![p(1, 0, "init", "", ""), p(100, 1, "terminal", "", ""), p(200, 100, "shell", "", "")];
        let mut pid = 300;
        for (name, exe) in others {
            t.push(p(pid, 100, name, exe, &format!("{exe} plan av.quarantine path={file} kill=1")));
            pid += 1;
            t.push(p(pid, 100, name, exe, &format!("{exe} \"{file}\"")));
            pid += 1;
        }
        t.push(p(900, 100, host.0, host.1, &format!("{} \"{file}\"", host.1)));
        (t, 900)
    }

    #[test]
    fn a_path_in_a_command_line_does_not_make_a_user() {
        // Windows: the planning CLI, an editor, Explorer and a Defender scan.
        let f = r"C:\Users\a\Downloads\bad.exe";
        let (t, host) = mentions(
            f,
            ("wscript.exe", r"C:\Windows\System32\wscript.exe"),
            &[
                ("khandaq.exe", r"C:\Program Files\Al-Khandaq\khandaq.exe"),
                ("notepad.exe", r"C:\Windows\notepad.exe"),
                ("Code.exe", r"C:\Users\a\AppData\Local\Programs\Microsoft VS Code\Code.exe"),
                ("explorer.exe", r"C:\Windows\explorer.exe"),
                ("MpCmdRun.exe", r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MpCmdRun.exe"),
                ("WindowsTerminal.exe", r"C:\Program Files\WindowsApps\Terminal\WindowsTerminal.exe"),
                ("grep.exe", r"C:\tools\grep.exe"),
            ],
        );
        if cfg!(windows) {
            assert_eq!(users_of_as(&t, Path::new(f), 9999), [host]);
        }
        // Linux and macOS.
        let f = "/home/a/Downloads/bad.sh";
        let (t, host) = mentions(
            f,
            ("bash", "/usr/bin/bash"),
            &[
                ("khandaq", "/usr/bin/khandaq"),
                ("khandaq-agent", "/usr/lib/khandaq/khandaq-agent"),
                ("scan-worker", "/usr/lib/khandaq/scan-worker"),
                ("vim", "/usr/bin/vim"),
                ("code", "/usr/share/code/code"),
                ("nautilus", "/usr/bin/nautilus"),
                ("gnome-terminal-", "/usr/libexec/gnome-terminal-server"),
                ("Finder", "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder"),
                ("Al-Khandaq", "/Applications/Al-Khandaq.app/Contents/MacOS/Al-Khandaq"),
                ("Terminal", "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"),
            ],
        );
        if !cfg!(windows) {
            assert_eq!(users_of_as(&t, Path::new(f), 9999), [host]);
        }
        // An interpreter given the path as an argument counts, one that has it as a substring of another argument does not.
        let mut t = vec![
            p(10, 1, "python3", "/usr/bin/python3", "/usr/bin/python3 /home/a/Downloads/bad.py"),
            p(11, 1, "python3", "/usr/bin/python3", "/usr/bin/python3 /home/a/Downloads/bad.py.bak"),
            p(12, 1, "python3", "/usr/bin/python3", "/usr/bin/python3 -c print('/home/a/Downloads/bad.py')"),
        ];
        t[0].args = vec!["/usr/bin/python3".into(), "/home/a/Downloads/bad.py".into()];
        if !cfg!(windows) {
            assert_eq!(users_of_as(&t, Path::new("/home/a/Downloads/bad.py"), 9999), [10]);
        }
    }

    #[test]
    fn never_the_caller_or_its_parents_or_our_own_binaries_by_any_name() {
        let f = if cfg!(windows) { r"C:\Users\a\Downloads\bad.exe" } else { "/home/a/Downloads/bad" };
        // Even when the caller is a host that has the path as an argument, and even when
        // its parents do: they started this planning and are spared.
        let t = vec![
            p(1, 0, "init", "", ""),
            p(50, 1, "bash", "/bin/bash", &format!("bash \"{f}\"")),
            p(60, 50, "python3", "/usr/bin/python3", &format!("python3 \"{f}\"")),
            p(70, 60, "weird-name", "", &format!("weird-name \"{f}\"")),
        ];
        assert!(users_of_as(&t, Path::new(f), 70).is_empty());
        assert!(tree(&t, &[50, 60, 70], 70).is_empty());
        for (name, exe) in [
            ("khandaq.exe", r"C:\Program Files\Al-Khandaq\khandaq.exe"),
            ("khandaq-app.exe", r"C:\Program Files\Al-Khandaq\khandaq-app.exe"),
            ("khandaq-tray.exe", ""),
            ("scan-worker.exe", ""),
            ("khandaq-agent", "/usr/lib/khandaq/khandaq-agent"),
            ("khandaq-cli", "/usr/bin/khandaq"),
            ("app", "/Applications/Al-Khandaq.app/Contents/MacOS/Al-Khandaq"),
            ("renamed", "/usr/bin/khandaq-tray"),
        ] {
            assert!(is_protected(&p(500, 1, name, exe, ""), 9999), "{name}");
        }
        assert!(!is_protected(&p(500, 1, "evil.exe", r"C:\Users\a\Downloads\evil.exe", ""), 9999));
        assert!(!is_protected(&p(500, 1, "khan.exe", "", ""), 9999));
    }

    #[test]
    fn tree_is_children_first_and_spares_protected() {
        let t = table();
        assert_eq!(tree(&t, &[2000], 9999), [2002, 2001, 2000], "lsass is never stopped");
        assert_eq!(tree(&t, &[600], 9999), [2002, 2001, 2000, 3000], "services, editors and Explorer are spared");
        assert_eq!(tree(&t, &[5000], 5000), Vec::<u32>::new(), "never the agent itself");
        // A parent loop does not hang.
        let mut looped = t.clone();
        looped[3].parent = Some(2002);
        assert!(tree(&looped, &[2000], 9999).contains(&2000));
    }

    #[test]
    fn splits_command_lines_with_quotes() {
        assert_eq!(split_cmd(r#"wscript.exe "C:\a b\x.js" //B"#), ["wscript.exe", r"C:\a b\x.js", "//B"]);
        assert!(arg_is("-File=/x/y", "/x/y") && arg_is("\"/x/y\"", "/x/y") && !arg_is("/x/y.bak", "/x/y"));
    }

    #[test]
    fn snapshot_sees_this_process() {
        let me = std::process::id();
        let snap = snapshot();
        let mine = snap.iter().find(|p| p.pid == me).expect("this process");
        // The test binary mentions its own path in its arguments or not, but is never its own user.
        let exe = mine.exe.clone().unwrap_or_default();
        assert!(!users_of(&snap, &exe).contains(&me));
    }
}
