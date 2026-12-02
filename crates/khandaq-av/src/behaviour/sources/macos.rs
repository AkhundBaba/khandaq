//! macOS event sources without the Endpoint Security entitlement.
//!
//! - **Processes**: the process list is polled every second (sysinfo), so a
//!   process living less than that can be missed.
//! - **Files**: FSEvents (through `notify`) on the home folders. FSEvents
//!   does not say which process changed a file, so file events carry pid 0:
//!   the ransomware heuristics and canaries still raise an alert, but there
//!   is no process to suspend.
//! - **Network**: nothing (needs a Network Extension).
//!
//! The full path is Apple's Endpoint Security framework
//! (`com.apple.developer.endpoint-security.client` entitlement, granted by
//! Apple on request, plus a system extension and Full Disk Access): it gives
//! AUTH_EXEC / NOTIFY_RENAME / NOTIFY_WRITE with the acting process, and the
//! ability to block. See docs/admin-guide.md, "Behaviour protection on macOS".

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use khandaq_core::StopToken;
use notify::{EventKind, RecursiveMode, Watcher};

use super::{Emitter, Started};
use crate::behaviour::event::{Category, Event, Source};

pub fn start(tx: std::sync::mpsc::SyncSender<Event>, stop: &StopToken) -> Started {
    let mut s = Started::default();
    let em = Emitter::new(tx.clone(), "ps");
    let (em2, stop2) = (em.clone(), stop.clone());
    if std::thread::Builder::new().name("behaviour ps".into()).spawn(move || poll(&em2, &stop2)).is_ok() {
        s.names.push("process-poll".into());
        s.emitters.push(em);
    }
    let em = Emitter::new(tx, "fsevents");
    let (em2, stop2) = (em.clone(), stop.clone());
    match std::thread::Builder::new().name("behaviour fsevents".into()).spawn(move || watch(&em2, &stop2)) {
        Ok(_) => {
            s.names.push("fsevents".into());
            s.emitters.push(em);
        }
        Err(e) => s.problems.push(format!("fsevents: {e}")),
    }
    s.problems.push("no Endpoint Security entitlement: processes are polled and file events have no process".into());
    s
}

fn poll(em: &Emitter, stop: &StopToken) {
    let mut known: HashMap<u32, ()> = crate::procs::snapshot().into_iter().map(|p| (p.pid, ())).collect();
    while !stop.wait(Duration::from_secs(1)) {
        let now = crate::procs::snapshot();
        for p in &now {
            if known.contains_key(&p.pid) {
                continue;
            }
            let mut e = Event::new(Category::ProcessCreation, Source::Polling, p.pid)
                .with("Image", p.exe.as_ref().map(|e| e.display().to_string()).unwrap_or_else(|| p.name.clone()))
                .with("CommandLine", p.cmd.clone());
            if let Some(pp) = p.parent {
                e.set("ParentProcessId", pp.to_string());
            }
            if !em.send(e) {
                return;
            }
        }
        let alive: HashMap<u32, ()> = now.iter().map(|p| (p.pid, ())).collect();
        for pid in known.keys().filter(|p| !alive.contains_key(p)) {
            em.send(Event::new(Category::ProcessTermination, Source::Polling, *pid));
        }
        known = alive;
    }
}

fn watch(em: &Emitter, stop: &StopToken) {
    let (tx, rx) = std::sync::mpsc::channel();
    let Ok(mut w) = notify::recommended_watcher(tx) else { return };
    let homes: Vec<PathBuf> = std::fs::read_dir("/Users")
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir() && !p.ends_with("Shared"))
        .collect();
    for h in &homes {
        for sub in ["Documents", "Desktop", "Pictures"] {
            let _ = w.watch(&h.join(sub), RecursiveMode::Recursive);
        }
    }
    while !stop.is_stopped() {
        let Ok(Ok(ev)) = rx.recv_timeout(Duration::from_millis(500)) else { continue };
        let Some(e) = file_event(ev) else { continue };
        if !em.send(e) {
            return;
        }
    }
}

fn file_event(ev: notify::Event) -> Option<Event> {
    let category = match ev.kind {
        EventKind::Modify(notify::event::ModifyKind::Name(_)) => Category::FileRename,
        EventKind::Remove(_) => Category::FileDelete,
        EventKind::Create(_) | EventKind::Modify(_) => Category::FileEvent,
        _ => return None,
    };
    let mut paths = ev.paths.into_iter();
    let first = paths.next()?;
    // FSEvents has no writer PID and may deliver buffered creation or metadata
    // events for our own canaries. Verify their bytes before calling it tampering.
    if category == Category::FileEvent && unchanged_canary(&first) {
        return None;
    }
    let mut event = Event::new(category, Source::FsEvents, 0);
    if category == Category::FileRename
        && let Some(to) = paths.next()
    {
        event.set("SourceFilename", first.display().to_string());
        event.set("TargetFilename", to.display().to_string());
    } else {
        event.set("TargetFilename", first.display().to_string());
    }
    Some(event)
}

fn unchanged_canary(path: &Path) -> bool {
    use std::io::Read;

    let Some(name) = path.file_name().and_then(|name| name.to_str()) else { return false };
    if !crate::behaviour::canary::NAMES.contains(&name) {
        return false;
    }
    let Some(folder) = path.parent() else { return false };
    let expected = crate::behaviour::canary::content(folder);
    // Reuse the link-safe, nonblocking regular-file open. Reading never removes it.
    let Ok(mut file) = crate::safefs::Removal::open(path) else { return false };
    let mut bytes = Vec::new();
    file.file().take((expected.len() + 1) as u64).read_to_end(&mut bytes).is_ok() && bytes == expected
}

#[cfg(test)]
mod tests {
    use super::*;
    use notify::event::{CreateKind, ModifyKind, RemoveKind};

    #[test]
    fn canary_creation_is_ignored_only_while_its_contents_are_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let canaries = crate::behaviour::canary::plant(&[dir.path().to_path_buf()]);
        let path = &canaries[0].path;
        let created = || notify::Event::new(EventKind::Create(CreateKind::File)).add_path(path.clone());
        assert!(file_event(created()).is_none());
        assert!(file_event(notify::Event::new(EventKind::Modify(ModifyKind::Any)).add_path(path.clone())).is_none());
        std::fs::write(path, b"encrypted").unwrap();
        assert!(file_event(created()).is_some(), "changed canary still alerts");
        std::fs::remove_file(path).unwrap();
        assert!(file_event(notify::Event::new(EventKind::Remove(RemoveKind::File)).add_path(path.clone())).is_some());
    }

    #[test]
    fn renames_and_unreadable_canaries_still_produce_events() {
        let dir = tempfile::tempdir().unwrap();
        let canaries = crate::behaviour::canary::plant(&[dir.path().to_path_buf()]);
        let path = &canaries[0].path;
        let renamed = notify::Event::new(EventKind::Modify(ModifyKind::Name(notify::event::RenameMode::Both)))
            .add_path(path.clone())
            .add_path(dir.path().join("moved"));
        let event = file_event(renamed).unwrap();
        assert_eq!(event.category, Category::FileRename);
        assert_eq!(event.get("SourceFilename"), path.to_str());
        let link = dir.path().join(crate::behaviour::canary::NAMES[1]);
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(path, &link).unwrap();
        assert!(file_event(notify::Event::new(EventKind::Modify(ModifyKind::Any)).add_path(link)).is_some());
    }
}
