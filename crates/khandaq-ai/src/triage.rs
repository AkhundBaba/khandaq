//! Files for "my AI agent did something" (`khandaq_core::expert::triage::agent`):
//! which agent transcript folders (catalogue `[[storage]]` of kind
//! `transcripts`) and which credential files (catalogue `[triage]`) changed
//! since a time. Names, counts and modification times only: nothing is
//! opened or read, and a transcript is only shown when the user opens it.
//! Links are never followed; folders must pass `userfile::dir_checked`.

use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use khandaq_core::expert::triage::FileMark;
use khandaq_core::safe::userfile;
use khandaq_os::storage::walk::{Limits, Walker};
use khandaq_time::UtcTimestamp;

use crate::catalogue::{Catalogue, StoreKind, applies, existing, expand};
use crate::scan::{self, User};

/// Directory entries looked at per transcript folder, and how deep.
const MAX_ENTRIES: usize = 5000;
const MAX_DEPTH: usize = 3;
/// Files one credential pattern (`~/.ssh/id_*`) may name.
const MAX_GLOB: usize = 64;

fn stamp(t: SystemTime) -> Option<UtcTimestamp> {
    let d = t.duration_since(UNIX_EPOCH).ok()?;
    UtcTimestamp::from_timestamp(d.as_secs() as i64, d.subsec_nanos())
}

/// Files under `dir` changed at or after `since`: (count, earliest, latest).
/// Walked with the storage walker, which never follows a link or junction.
/// Stops after [`MAX_ENTRIES`] entries or [`MAX_DEPTH`] levels.
pub fn changed(dir: &Path, since: SystemTime) -> Option<(usize, SystemTime, SystemTime)> {
    let limits = Limits { deadline: Instant::now() + Duration::from_secs(5), max_entries: MAX_ENTRIES, max_depth: MAX_DEPTH };
    let mut walker = Walker::new(limits);
    let mut out: Option<(usize, SystemTime, SystemTime)> = None;
    let mut stack = vec![(dir.to_path_buf(), 0)];
    while let Some((d, depth)) = stack.pop() {
        for (path, m) in walker.list(&d) {
            if m.is_dir() && depth < MAX_DEPTH {
                stack.push((path, depth + 1));
            } else if let Some(t) = m.modified().filter(|t| m.is_file() && *t >= since) {
                out = Some(out.map_or((1, t, t), |(n, a, z)| (n + 1, a.min(t), z.max(t))));
            }
        }
        if walker.exhausted() {
            break;
        }
    }
    out
}

/// A plain file (not a link) changed at or after `since`: its modification time.
pub fn file_changed(path: &Path, since: SystemTime) -> Option<SystemTime> {
    std::fs::symlink_metadata(path).ok().filter(|m| m.file_type().is_file()).and_then(|m| m.modified().ok()).filter(|m| *m >= since)
}

/// Transcript folders and credential files of every user changed since `since`.
pub fn files(cat: &Catalogue, users: &[User], since: SystemTime) -> Vec<FileMark> {
    let mut out = Vec::new();
    for user in users.iter().filter(|u| u.home.is_some()) {
        let env = scan::env_for(user);
        let owner = scan::owner_of(user);
        let mark = |kind, tool: Option<&str>, path: &Path, (files, first, last): (usize, SystemTime, SystemTime)| {
            Some(FileMark {
                kind,
                tool: tool.map(Into::into),
                user: user.name.clone(),
                path: path.display().to_string(),
                first: stamp(first)?,
                last: stamp(last)?,
                files,
            })
        };
        for s in cat.storage.iter().filter(|s| s.kind == StoreKind::Transcripts && applies(&s.os, env.os)) {
            for dir in s.paths.iter().filter(|p| scan::mine(p, user)).filter_map(|p| expand(p, &env)) {
                if userfile::dir_checked(&dir, &owner)
                    && let Some(m) = changed(&dir, since).and_then(|c| mark("transcripts", Some(&s.tool), &dir, c))
                {
                    out.push(m);
                }
            }
        }
        for p in cat.triage.credentials.iter().filter(|p| scan::mine(p, user)).filter_map(|p| expand(p, &env)) {
            if !p.parent().is_some_and(|d| userfile::dir_checked(d, &owner)) {
                continue;
            }
            // A plain name is only looked at, never opened (`exists` would follow a link to a share).
            let found = if p.file_name().is_some_and(|n| n.to_string_lossy().contains('*')) {
                existing(&p).into_iter().take(MAX_GLOB).collect()
            } else {
                vec![(p.clone(), None)]
            };
            for (path, _) in found {
                if let Some(m) = file_changed(&path, since).and_then(|t| mark("credentials", None, &path, (1, t, t))) {
                    out.push(m);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_recent_files_and_never_follows_links() {
        let dir = std::env::temp_dir().join(format!("khandaq-ai-triage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("proj")).unwrap();
        std::fs::write(dir.join("proj").join("a.jsonl"), "x").unwrap();
        std::fs::write(dir.join("b.jsonl"), "y").unwrap();
        let before = SystemTime::now() - Duration::from_secs(60);
        let (n, first, last) = changed(&dir, before).unwrap();
        assert_eq!(n, 2);
        assert!(first <= last && first >= before);
        assert!(changed(&dir, SystemTime::now() + Duration::from_secs(3600)).is_none());
        assert!(file_changed(&dir.join("b.jsonl"), before).is_some());
        assert!(file_changed(&dir.join("proj"), before).is_none(), "a folder is not a credential file");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.join("b.jsonl"), dir.join("link")).unwrap();
            assert!(file_changed(&dir.join("link"), before).is_none());
            std::os::unix::fs::symlink(dir.join("proj"), dir.join("dirlink")).unwrap();
        }
        // A junction to a folder full of files adds nothing.
        #[cfg(windows)]
        {
            std::fs::create_dir(dir.join("dirlink")).unwrap();
            khandaq_core::safe::windows::set_mount_point(&dir.join("dirlink"), &dir.join("proj")).unwrap();
        }
        assert_eq!(changed(&dir, before).unwrap().0, 2);
        #[cfg(windows)]
        let _ = std::fs::remove_dir(dir.join("dirlink"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_catalogue_lists_credential_files() {
        assert!(crate::catalogue::choose(None).triage.credentials.iter().any(|p| p == "~/.aws/credentials"));
    }
}
