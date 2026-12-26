//! `os.identity.docker_access`: who can control Docker on Windows and macOS
//! (Ubuntu's docker group is `os.identity.docker_group`). Whoever can talk
//! to the Docker engine can start a container that mounts the disk, so they
//! are an administrator in effect.
//!
//! Windows: members of the local `docker-users` group, which Docker Desktop
//! lets open its named pipe; administrators can anyway. macOS: the mode bits
//! of `/var/run/docker.sock` and each user's `~/.docker/run/docker.sock`
//! (metadata only; a socket is never opened).

use std::time::Duration;

use khandaq_core::{Check, CheckContext, CheckError, CheckMeta, Domain, Finding, Severity, Targets};

use crate::accounts::GroupMember;

/// Windows: `None` when there is no `docker-users` group. `admin_sids` are the
/// direct members of Administrators; nested domain groups are not expanded.
#[cfg_attr(not(windows), allow(dead_code))] // reached from the Windows probe and tests only
pub fn assess_group(meta: &CheckMeta, members: Option<&[GroupMember]>, admin_sids: &[String]) -> Finding {
    let Some(members) = members else {
        return meta
            .not_applicable("Docker Desktop's docker-users group does not exist")
            .key("sum.os.identity.docker_access.no_group", &[]);
    };
    // Windows itself (SYSTEM) and the Administrators group already have full control.
    let full_control = |m: &GroupMember| matches!(m.sid.as_str(), "S-1-5-18" | "S-1-5-32-544") || admin_sids.contains(&m.sid);
    let others: Vec<&GroupMember> = members.iter().filter(|m| !full_control(m)).collect();
    if others.is_empty() {
        return meta.pass("Only administrators are in the docker-users group").key("sum.os.identity.docker_access.admins_only", &[]);
    }
    let names = others.iter().map(|m| m.name.as_str()).collect::<Vec<_>>().join(", ");
    let mut f = meta
        .warn(format!("These accounts can control Docker but are not direct members of Administrators, so they are administrators in effect: {names}"))
        .key("sum.os.identity.docker_access.members", &[("names", &names)])
        .evidence("members", &names)
        // shortcut: administrators through a domain group are not resolved (that needs the domain controller); add a token check if it misleads.
        .evidence("note", "Only direct members of Administrators count as administrators here; one who is an administrator through a domain group is listed too.")
        .remediation("Remove accounts that do not use Docker from the docker-users group (Computer Management > Local Users and Groups).");
    f.severity = Severity::Medium;
    f
}

/// A Docker socket's metadata.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))] // macOS probe and tests only
#[derive(Debug, Clone, PartialEq)]
pub struct Socket {
    pub path: String,
    pub mode: u32,
    pub gid: u32,
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))] // macOS probe and tests only
/// macOS: every account may connect when the socket is world-writable; every
/// member of its group when group-writable (`staff` holds every user).
pub fn assess_sockets(meta: &CheckMeta, sockets: &[Socket]) -> Vec<Finding> {
    if sockets.is_empty() {
        return vec![meta.not_applicable("No Docker socket found").key("sum.os.identity.docker_access.no_socket", &[])];
    }
    let mut out = Vec::new();
    for s in sockets {
        let mode = format!("{:o}", s.mode & 0o777);
        let (f, sev) = if s.mode & 0o002 != 0 {
            (
                meta.fail(format!("Every account can control Docker through {}", s.path))
                    .key("sum.os.identity.docker_access.world", &[("path", &s.path)]),
                Severity::High,
            )
        } else if s.mode & 0o020 != 0 {
            let gid = s.gid.to_string();
            (
                meta.warn(format!("Members of group {gid} can control Docker through {}", s.path))
                    .key("sum.os.identity.docker_access.group", &[("path", &s.path), ("gid", &gid)]),
                Severity::Medium,
            )
        } else {
            continue;
        };
        let mut f = f.evidence("path", &s.path).evidence("mode", &mode).evidence("gid", s.gid).remediation(
            "Restart Docker Desktop so it recreates the socket for its owner only, and look for what changed its permissions.",
        );
        f.severity = sev;
        out.push(f);
    }
    if out.is_empty() {
        let paths = sockets.iter().map(|s| s.path.as_str()).collect::<Vec<_>>().join(", ");
        out.push(
            meta.pass(format!("Only the owner can use the Docker socket ({paths})"))
                .key("sum.os.identity.docker_access.owner_only", &[("path", &paths)]),
        );
    }
    out
}

#[cfg(windows)]
fn probe(meta: &CheckMeta) -> Result<Vec<Finding>, CheckError> {
    let group: Vec<u16> = "docker-users".encode_utf16().chain([0]).collect();
    let members = crate::accounts::group_members(&group)?;
    let admins = crate::accounts::administrator_sids()?;
    Ok(vec![assess_group(meta, members.as_deref(), &admins)])
}

#[cfg(target_os = "macos")]
fn probe(meta: &CheckMeta) -> Result<Vec<Finding>, CheckError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let mut paths = vec![std::path::PathBuf::from("/var/run/docker.sock")];
    paths.extend(khandaq_core::safe::userfile::homes().into_iter().map(|h| h.path.join(".docker/run/docker.sock")));
    let mut sockets: Vec<Socket> = Vec::new();
    let mut seen = Vec::new();
    for p in paths {
        // /var/run/docker.sock is root's link to the owner's socket, so its target counts; a user's
        // path-ok: own socket is never followed (`lstat`), and links above it are, by the Unix rule.
        let m = if p.starts_with("/var/run") { std::fs::metadata(&p) } else { std::fs::symlink_metadata(&p) };
        let Ok(m) = m else { continue };
        if !m.file_type().is_socket() || seen.contains(&(m.dev(), m.ino())) {
            continue;
        }
        seen.push((m.dev(), m.ino()));
        sockets.push(Socket { path: p.display().to_string(), mode: m.mode(), gid: m.gid() });
    }
    Ok(assess_sockets(meta, &sockets))
}

#[cfg(not(any(windows, target_os = "macos")))]
fn probe(meta: &CheckMeta) -> Result<Vec<Finding>, CheckError> {
    Ok(vec![meta.not_applicable("Windows and macOS only").key("sum.os.identity.docker_access.no_socket", &[])])
}

pub struct DockerAccess {
    meta: CheckMeta,
}

impl Check for DockerAccess {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        probe(&self.meta)
    }
}

pub fn checks() -> Vec<Box<dyn Check>> {
    vec![Box::new(DockerAccess {
        meta: CheckMeta {
            id: "os.identity.docker_access",
            title: "Who can control Docker",
            domain: Domain::Os,
            targets: Targets::WINDOWS.with(Targets::MACOS),
            severity: Severity::Medium,
            description: "Anyone who can talk to Docker can start a container that mounts the whole disk, so they are an administrator in effect.",
            requires_admin: false,
            interval: Duration::from_secs(12 * 60 * 60),
        },
    })]
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Status;

    fn meta() -> CheckMeta {
        checks()[0].meta().clone()
    }

    fn member(name: &str, sid: &str) -> GroupMember {
        GroupMember { name: name.into(), sid: sid.into(), kind: "user".into() }
    }

    #[test]
    fn docker_users_group() {
        let m = meta();
        let admins = vec!["S-1-5-21-1-2-3-500".to_string()];
        assert_eq!(assess_group(&m, None, &admins).status, Status::NotApplicable);
        assert_eq!(assess_group(&m, Some(&[member("PC\\admin", "S-1-5-21-1-2-3-500")]), &admins).status, Status::Pass);
        let f = assess_group(&m, Some(&[member("PC\\admin", "S-1-5-21-1-2-3-500"), member("PC\\alice", "S-1-5-21-1-2-3-1001")]), &admins);
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Medium));
        assert_eq!(f.evidence["members"], "PC\\alice");
        let windows = [member("NT AUTHORITY\\SYSTEM", "S-1-5-18"), member("BUILTIN\\Administrators", "S-1-5-32-544")];
        assert_eq!(assess_group(&m, Some(&windows), &admins).status, Status::Pass, "Windows itself is not someone who gained control");
        let everyone = [member("Everyone", "S-1-1-0")];
        assert_eq!(assess_group(&m, Some(&everyone), &admins).status, Status::Warn);
    }

    #[test]
    fn socket_modes() {
        let m = meta();
        let s = |mode| Socket { path: "/Users/alice/.docker/run/docker.sock".into(), mode, gid: 20 };
        assert_eq!(assess_sockets(&m, &[])[0].status, Status::NotApplicable);
        assert_eq!(assess_sockets(&m, &[s(0o140755)])[0].status, Status::Pass);
        let f = &assess_sockets(&m, &[s(0o140775)])[0];
        assert_eq!((f.status, f.severity), (Status::Warn, Severity::Medium));
        let f = &assess_sockets(&m, &[s(0o140777)])[0];
        assert_eq!((f.status, f.severity), (Status::Fail, Severity::High));
        assert_eq!(f.evidence["mode"], "777");
    }
}
