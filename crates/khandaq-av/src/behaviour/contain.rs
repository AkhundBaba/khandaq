//! Suspending, resuming and stopping process trees.
//!
//! Suspension is the first, reversible step: it freezes a process (and what
//! it started) within milliseconds of a ransomware verdict, before the
//! slower, audited kill and quarantine run through the automatic response.
//! Protected processes (`procs::is_protected`) and the agent are never touched.

use crate::procs::{self, ProcInfo};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Touched {
    pub pid: u32,
    pub name: String,
    pub ok: bool,
}

/// `root` and its descendants, children first, minus protected processes.
pub fn tree_of(root: u32) -> (Vec<ProcInfo>, Vec<u32>) {
    let snap = procs::snapshot();
    // The agent's own tree (its scan workers) is never contained.
    if root == std::process::id() {
        return (snap, Vec::new());
    }
    let pids = group(&snap, root);
    (snap, pids)
}

/// `root` and what it started, without Al-Khandaq's own programs and what
/// those started: a browser may have opened the app, where the person answers.
pub fn group(snap: &[ProcInfo], root: u32) -> Vec<u32> {
    let mut pids = procs::tree(snap, &[root], std::process::id());
    let own: Vec<u32> = snap
        .iter()
        .filter(|p| pids.contains(&p.pid) && procs::is_own_binary(p))
        .filter(|p| p.exe.as_ref().is_some_and(|e| super::own_program(&e.to_string_lossy())))
        .map(|p| p.pid)
        .collect();
    if !own.is_empty() {
        let spared = procs::tree(snap, &own, std::process::id());
        pids.retain(|p| !spared.contains(p) && !own.contains(p));
    }
    pids
}

fn name_of(snap: &[ProcInfo], pid: u32) -> String {
    snap.iter().find(|p| p.pid == pid).map(|p| p.name.clone()).unwrap_or_default()
}

/// Freezes `root` and everything it started.
pub fn suspend_tree(root: u32) -> Vec<Touched> {
    let mut out: Vec<Touched> = Vec::new();
    // Again until nothing is new: a process may have started another before it froze.
    for _ in 0..4 {
        let (snap, pids) = tree_of(root);
        let before = out.len();
        // Parents first, so a parent cannot start a new child while we work down.
        for pid in pids.iter().rev() {
            if !out.iter().any(|t| t.pid == *pid) {
                out.push(Touched { pid: *pid, name: name_of(&snap, *pid), ok: imp::suspend(*pid) });
            }
        }
        if out.len() == before {
            break;
        }
    }
    out
}

pub fn resume_pids(pids: &[u32]) -> Vec<Touched> {
    let snap = procs::snapshot();
    pids.iter()
        .filter(|pid| snap.iter().any(|p| p.pid == **pid && !procs::is_protected(p, std::process::id())))
        .map(|pid| Touched { pid: *pid, name: name_of(&snap, *pid), ok: imp::resume(*pid) })
        .collect()
}

/// Stops `root` and its descendants (children first).
pub fn kill_tree(root: u32) -> Vec<Touched> {
    let (snap, pids) = tree_of(root);
    pids.iter().map(|pid| Touched { pid: *pid, name: name_of(&snap, *pid), ok: imp::kill(*pid) }).collect()
}

/// The image of a running process, if it can be read.
pub fn image_of(pid: u32) -> Option<std::path::PathBuf> {
    procs::snapshot().into_iter().find(|p| p.pid == pid).and_then(|p| p.exe)
}

#[cfg(windows)]
mod imp {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, OpenThread, PROCESS_TERMINATE, ResumeThread, SuspendThread, THREAD_SUSPEND_RESUME, TerminateProcess,
    };

    fn threads_of(pid: u32) -> Vec<u32> {
        let mut out = Vec::new();
        // SAFETY: plain Toolhelp enumeration; the snapshot handle is closed below.
        unsafe {
            let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) else { return out };
            let mut e = THREADENTRY32 { dwSize: std::mem::size_of::<THREADENTRY32>() as u32, ..Default::default() };
            if Thread32First(snap, &mut e).is_ok() {
                loop {
                    if e.th32OwnerProcessID == pid {
                        out.push(e.th32ThreadID);
                    }
                    if Thread32Next(snap, &mut e).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
        }
        out
    }

    fn each_thread(pid: u32, f: impl Fn(HANDLE) -> bool) -> bool {
        each_of(threads_of(pid), f)
    }

    fn each_of(threads: Vec<u32>, f: impl Fn(HANDLE) -> bool) -> bool {
        if threads.is_empty() {
            return false;
        }
        let mut all = true;
        for tid in threads {
            // SAFETY: the handle is used for one call and closed.
            unsafe {
                match OpenThread(THREAD_SUSPEND_RESUME, false, tid) {
                    Ok(h) => {
                        all &= f(h);
                        let _ = CloseHandle(h);
                    }
                    Err(_) => all = false,
                }
            }
        }
        all
    }

    pub fn suspend(pid: u32) -> bool {
        let freeze = |h: HANDLE| {
            // SAFETY: valid thread handle from `each_of`.
            match unsafe { SuspendThread(h) } {
                u32::MAX => false,
                0 => true,
                // Frozen before: keep the count at what it was, so one resume always is enough.
                _ => {
                    // SAFETY: as above.
                    unsafe { ResumeThread(h) };
                    true
                }
            }
        };
        let mut done = threads_of(pid);
        let mut ok = each_of(done.clone(), freeze);
        // A thread not yet frozen may have started another one meanwhile.
        for _ in 0..4 {
            let new: Vec<u32> = threads_of(pid).into_iter().filter(|t| !done.contains(t)).collect();
            if new.is_empty() {
                break;
            }
            done.extend(&new);
            ok &= each_of(new, freeze);
        }
        ok
    }

    pub fn resume(pid: u32) -> bool {
        // A thread may have been suspended more than once (by us and by the
        // program itself); resume until its count reaches zero, bounded.
        each_thread(pid, |h| {
            for _ in 0..16 {
                // SAFETY: valid thread handle.
                match unsafe { ResumeThread(h) } {
                    u32::MAX => return false,
                    0 | 1 => return true,
                    _ => {}
                }
            }
            true
        })
    }

    pub fn kill(pid: u32) -> bool {
        // SAFETY: the handle is used for one call and closed.
        unsafe {
            match OpenProcess(PROCESS_TERMINATE, false, pid) {
                Ok(h) => {
                    let ok = TerminateProcess(h, 0xC0DE_0001).is_ok();
                    let _ = CloseHandle(h);
                    ok
                }
                Err(_) => false,
            }
        }
    }
}

#[cfg(unix)]
mod imp {
    fn signal(pid: u32, sig: libc::c_int) -> bool {
        let Ok(pid) = libc::pid_t::try_from(pid) else { return false };
        if pid <= 1 {
            return false;
        }
        // SAFETY: kill(2) with a positive pid and a valid signal number.
        unsafe { libc::kill(pid, sig) == 0 }
    }

    pub fn suspend(pid: u32) -> bool {
        signal(pid, libc::SIGSTOP)
    }

    pub fn resume(pid: u32) -> bool {
        signal(pid, libc::SIGCONT)
    }

    pub fn kill(pid: u32) -> bool {
        // A stopped process still dies on SIGKILL.
        signal(pid, libc::SIGKILL)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suspend_resume_and_kill_a_child_tree() {
        let mut child = if cfg!(windows) {
            std::process::Command::new("cmd").args(["/c", "ping -n 30 127.0.0.1 >NUL"]).spawn().unwrap()
        } else {
            std::process::Command::new("sleep").arg("30").spawn().unwrap()
        };
        let pid = child.id();
        std::thread::sleep(std::time::Duration::from_millis(500));
        let s = suspend_tree(pid);
        assert!(s.iter().any(|t| t.pid == pid && t.ok), "{s:?}");
        let pids: Vec<u32> = s.iter().map(|t| t.pid).collect();
        let r = resume_pids(&pids);
        assert!(r.iter().all(|t| t.ok), "{r:?}");
        let k = kill_tree(pid);
        assert!(k.iter().any(|t| t.pid == pid && t.ok), "{k:?}");
        let status = child.wait().unwrap();
        assert!(!status.success());
    }

    #[test]
    fn never_touches_itself() {
        assert!(suspend_tree(std::process::id()).is_empty());
        assert!(kill_tree(std::process::id()).is_empty());
    }
}
