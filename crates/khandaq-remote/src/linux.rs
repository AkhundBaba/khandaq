//! Ubuntu/Linux collection: dpkg, snap and flatpak packages, systemd units,
//! XDG autostart entries and the `/proc/net/tcp*` tables.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::snapshot::{Autostart, ConnState, Connection, InstallSource, Installed, Service, ServiceKind, StartType};

const UNIT_DIRS: &[&str] =
    &["/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"];

fn children(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir).map(|rd| rd.flatten().map(|e| e.path()).collect()).unwrap_or_default()
}

fn file_name(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Home folders we may look into: everyone's when root, otherwise our own.
fn homes() -> Vec<PathBuf> {
    let mut homes: Vec<PathBuf> = std::env::var_os("HOME").map(PathBuf::from).into_iter().collect();
    homes.extend(children(Path::new("/home")));
    homes.push(PathBuf::from("/root"));
    homes.sort();
    homes.dedup();
    homes
}

/// Installed packages from all three package managers.
pub fn installed() -> Vec<Installed> {
    let mut out = std::fs::read_to_string("/var/lib/dpkg/status").map(|s| parse_dpkg_status(&s)).unwrap_or_default();
    for snap in children(Path::new("/snap")) {
        let name = file_name(&snap);
        if snap.is_dir() && !matches!(name.as_str(), "bin" | "snapd" | "README") && !name.starts_with("core") && !name.starts_with("gnome-")
        {
            let version = std::fs::read_link(snap.join("current")).ok().map(|v| file_name(&v));
            out.push(Installed {
                name: name.clone(),
                version,
                publisher: None,
                location: Some(snap.display().to_string()),
                uninstall: None,
                quiet_uninstall: None,
                source: InstallSource::Snap,
                key: name,
                product_code: None,
                per_user: None,
            });
        }
    }
    // Per-user installations live in folders their user controls (P0-5): the
    // id is just a folder name there, and removing it as root is refused.
    let flatpak_dirs = std::iter::once((PathBuf::from("/var/lib/flatpak/app"), None))
        .chain(homes().into_iter().map(|h| (h.join(".local/share/flatpak/app"), Some(h.display().to_string()))));
    for (dir, owner) in flatpak_dirs {
        for app in children(&dir) {
            let id = file_name(&app);
            out.push(Installed {
                name: id.clone(),
                version: None,
                publisher: None,
                location: Some(app.display().to_string()),
                uninstall: None,
                quiet_uninstall: None,
                source: InstallSource::Flatpak,
                key: id,
                product_code: None,
                per_user: owner.clone(),
            });
        }
    }
    out
}

/// Installed packages from `/var/lib/dpkg/status`.
pub fn parse_dpkg_status(text: &str) -> Vec<Installed> {
    text.split("\n\n")
        .filter_map(|para| {
            let field = |name: &str| {
                para.lines().find_map(|l| l.strip_prefix(name).and_then(|r| r.strip_prefix(':')).map(|v| v.trim().to_string()))
            };
            let status = field("Status")?;
            if !status.ends_with(" installed") {
                return None;
            }
            let name = field("Package")?;
            Some(Installed {
                name: name.clone(),
                version: field("Version"),
                publisher: field("Maintainer"),
                location: None,
                uninstall: None,
                quiet_uninstall: None,
                source: InstallSource::Dpkg,
                key: name,
                product_code: None,
                per_user: None,
            })
        })
        .collect()
}

/// Every system service unit, with enablement from the `.wants` links and
/// running state from `systemctl`.
/// `systemctl` by absolute path; as root it is never looked up through `$PATH`.
fn systemctl_command() -> Command {
    Command::new(khandaq_core::safe::unix::system_binary("systemctl").unwrap_or_else(|| PathBuf::from("/usr/bin/systemctl")))
}

pub fn services() -> Vec<Service> {
    let running: HashSet<String> = crate::procs::output(
        systemctl_command().args(["list-units", "--type=service", "--state=running", "--no-legend", "--plain", "--no-pager"]),
        Duration::from_secs(10),
    )
    .map(|out| out.lines().filter_map(|l| l.split_whitespace().next()).map(|u| u.trim_end_matches(".service").to_string()).collect())
    .unwrap_or_default();

    // Units linked from any *.wants / *.requires folder under /etc start at boot.
    let mut enabled: HashSet<String> = HashSet::new();
    for dir in children(Path::new("/etc/systemd/system")) {
        let name = file_name(&dir);
        if name.ends_with(".wants") || name.ends_with(".requires") {
            enabled.extend(children(&dir).iter().map(|p| file_name(p).trim_end_matches(".service").to_string()));
        }
    }

    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for dir in UNIT_DIRS {
        for path in children(Path::new(dir)) {
            let file = file_name(&path);
            let Some(unit) = file.strip_suffix(".service") else { continue };
            if !seen.insert(unit.to_string()) {
                continue;
            }
            let masked = std::fs::read_link(&path).is_ok_and(|t| t == Path::new("/dev/null"));
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            // Template units (foo@.service) run as foo@instance.
            let is_running = if unit.ends_with('@') { running.iter().any(|r| r.starts_with(unit)) } else { running.contains(unit) };
            let is_enabled = if unit.ends_with('@') { enabled.iter().any(|e| e.starts_with(unit)) } else { enabled.contains(unit) };
            out.push(Service {
                name: unit.to_string(),
                display_name: unit_field(&text, "Description").unwrap_or_default(),
                image_path: unit_field(&text, "ExecStart").map(|e| e.trim_start_matches(['-', '@', '+', '!', ':']).to_string()),
                start: if masked {
                    StartType::Disabled
                } else if is_enabled {
                    StartType::Auto
                } else {
                    StartType::Manual
                },
                running: is_running,
                kind: ServiceKind::Systemd,
            });
        }
    }
    out
}

fn unit_field(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|l| l.trim().strip_prefix(key)?.trim_start().strip_prefix('=').map(|v| v.trim().to_string()))
}

/// XDG autostart entries (system-wide and per user) that are not switched off.
pub fn autostart() -> Vec<Autostart> {
    let dirs = std::iter::once(PathBuf::from("/etc/xdg/autostart")).chain(homes().into_iter().map(|h| h.join(".config/autostart")));
    let mut out = Vec::new();
    for dir in dirs {
        for path in children(&dir).into_iter().filter(|p| p.extension().is_some_and(|e| e == "desktop")) {
            let Ok(text) = std::fs::read_to_string(&path) else { continue };
            if let Some(entry) = parse_desktop(&text, &path) {
                out.push(entry);
            }
        }
    }
    out
}

pub fn parse_desktop(text: &str, path: &Path) -> Option<Autostart> {
    let field = |k: &str| unit_field(text, k);
    let off = field("Hidden").is_some_and(|v| v == "true") || field("X-GNOME-Autostart-enabled").is_some_and(|v| v == "false");
    if off {
        return None;
    }
    Some(Autostart {
        name: field("Name").unwrap_or_else(|| path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()),
        command: field("Exec")?,
        location: path.display().to_string(),
    })
}

/// TCP sockets from `/proc/net/tcp{,6}`, with owners where `/proc/<pid>/fd` is readable.
pub fn connections() -> Vec<Connection> {
    let mut rows: Vec<(Connection, u64)> = Vec::new();
    for (file, v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        if let Ok(text) = std::fs::read_to_string(file) {
            rows.extend(parse_proc_net_tcp(&text, v6));
        }
    }
    let wanted: HashSet<u64> = rows.iter().filter(|(c, _)| c.state != ConnState::Other).map(|(_, i)| *i).collect();
    let owners = socket_owners(&wanted);
    rows.into_iter()
        .map(|(mut c, inode)| {
            c.pid = owners.get(&inode).copied();
            c
        })
        .collect()
}

/// Cheaper variant for the monitor: owners only for sockets of `pids`, plus a
/// full `/proc` walk only when a connection uses one of `ports`.
pub fn connections_for(pids: &HashSet<u32>, ports: &HashSet<u16>) -> Vec<Connection> {
    let mut rows: Vec<(Connection, u64)> = Vec::new();
    for (file, v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        if let Ok(text) = std::fs::read_to_string(file) {
            rows.extend(parse_proc_net_tcp(&text, v6).into_iter().filter(|(c, _)| c.state == ConnState::Established));
        }
    }
    let mut owners: HashMap<u64, u32> = HashMap::new();
    for pid in pids {
        for fd in children(&Path::new("/proc").join(pid.to_string()).join("fd")) {
            if let Some(inode) = std::fs::read_link(&fd).ok().and_then(|t| socket_inode(&t.to_string_lossy())) {
                owners.insert(inode, *pid);
            }
        }
    }
    let unknown: HashSet<u64> =
        rows.iter().filter(|(c, i)| ports.contains(&c.remote_port) && !owners.contains_key(i)).map(|(_, i)| *i).collect();
    owners.extend(socket_owners(&unknown));
    rows.into_iter()
        .filter_map(|(mut c, inode)| {
            c.pid = Some(*owners.get(&inode)?);
            Some(c)
        })
        .collect()
}

fn socket_inode(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
}

/// Rows of a `/proc/net/tcp` table with their socket inode.
pub fn parse_proc_net_tcp(text: &str, v6: bool) -> Vec<(Connection, u64)> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (local_addr, local_port) = parse_endpoint(f.get(1)?, v6)?;
            let (remote_addr, remote_port) = parse_endpoint(f.get(2)?, v6)?;
            let state = match *f.get(3)? {
                "0A" => ConnState::Listen,
                "01" => ConnState::Established,
                _ => ConnState::Other,
            };
            let inode = f.get(9)?.parse().ok()?;
            Some((Connection { local_addr, local_port, remote_addr: Some(remote_addr), remote_port, state, pid: None }, inode))
        })
        .collect()
}

/// `0100007F:1F90` (little-endian 32-bit words) to 127.0.0.1:8080.
fn parse_endpoint(text: &str, v6: bool) -> Option<(IpAddr, u16)> {
    let (addr, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let words: Vec<u32> = (0..addr.len() / 8).map(|i| u32::from_str_radix(&addr[i * 8..i * 8 + 8], 16)).collect::<Result<_, _>>().ok()?;
    let ip = if v6 {
        let mut bytes = [0u8; 16];
        for (i, w) in words.iter().enumerate().take(4) {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        IpAddr::V6(Ipv6Addr::from(bytes))
    } else {
        IpAddr::V4(Ipv4Addr::from(words.first()?.to_le_bytes()))
    };
    Some((ip, port))
}

/// Maps socket inodes to pids by reading `/proc/<pid>/fd` links (root sees all).
fn socket_owners(wanted: &HashSet<u64>) -> HashMap<u64, u32> {
    let mut owners = HashMap::new();
    if wanted.is_empty() {
        return owners;
    }
    for proc_dir in children(Path::new("/proc")) {
        let Ok(pid) = file_name(&proc_dir).parse::<u32>() else { continue };
        for fd in children(&proc_dir.join("fd")) {
            let Ok(target) = std::fs::read_link(&fd) else { continue };
            if let Some(inode) = socket_inode(&target.to_string_lossy())
                && wanted.contains(&inode)
            {
                owners.insert(inode, pid);
            }
        }
        if owners.len() == wanted.len() {
            break;
        }
    }
    owners
}

/// `systemctl is-enabled` / `is-active` for one unit.
pub fn unit_state(unit: &str) -> (String, bool) {
    let run = |verb: &str| {
        crate::procs::output(systemctl_command().args([verb, "--", &format!("{unit}.service")]), Duration::from_secs(10))
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    (run("is-enabled"), run("is-active") == "active")
}

/// Arguments for `systemctl <verb…> -- <unit>.service`.
fn systemctl_args<'a>(verb: &[&'a str], unit: &'a str) -> Vec<&'a str> {
    verb.iter().copied().chain(["--", unit]).collect()
}

/// Runs `systemctl <verb…> -- <name>.service`; error text on failure.
pub fn systemctl(verb: &[&str], name: &str) -> Result<(), String> {
    let unit = format!("{name}.service");
    let args = systemctl_args(verb, &unit);
    let status = crate::procs::run(systemctl_command().args(&args), Duration::from_secs(60), &|| false)?;
    if status.success() { Ok(()) } else { Err(format!("systemctl {} failed ({status})", args.join(" "))) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpkg_status() {
        let text = "Package: anydesk\nStatus: install ok installed\nVersion: 6.3.2\nMaintainer: AnyDesk <x@y>\n\n\
                    Package: old\nStatus: deinstall ok config-files\nVersion: 1\n\n\
                    Package: xrdp\nStatus: install ok installed\nVersion: 0.9.24-4\n";
        let pkgs = parse_dpkg_status(text);
        assert_eq!(pkgs.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["anydesk", "xrdp"]);
        assert_eq!(pkgs[0].version.as_deref(), Some("6.3.2"));
    }

    #[test]
    fn proc_net_tcp() {
        let v4 = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
                  0: 00000000:526E 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 31337 1 0\n\
                  1: 1E01A8C0:9C84 21141268:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 42 1 0\n";
        let rows = parse_proc_net_tcp(v4, false);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].0.local_port, 21102);
        assert_eq!(rows[0].0.state, ConnState::Listen);
        assert_eq!(rows[0].1, 31337);
        assert_eq!(rows[1].0.local_addr.to_string(), "192.168.1.30");
        assert_eq!(rows[1].0.remote_addr.unwrap().to_string(), "104.18.20.33");
        assert_eq!(rows[1].0.remote_port, 443);
        let v6 = "header\n 0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 0 0 0 0 0 7 1\n";
        let rows = parse_proc_net_tcp(v6, true);
        assert_eq!(rows[0].0.local_addr.to_string(), "::1");
        assert_eq!(rows[0].0.local_port, 8080);
    }

    #[test]
    fn systemctl_ends_options_before_the_unit() {
        assert_eq!(systemctl_args(&["disable", "--now"], "-x.service"), ["disable", "--now", "--", "-x.service"]);
        assert!(systemctl_command().get_program().to_string_lossy().starts_with('/'));
    }

    #[test]
    fn desktop_entries() {
        let p = Path::new("/etc/xdg/autostart/anydesk.desktop");
        let e = parse_desktop("[Desktop Entry]\nName=AnyDesk\nExec=/usr/bin/anydesk --tray\n", p).unwrap();
        assert_eq!(e.program(), "/usr/bin/anydesk");
        assert!(parse_desktop("[Desktop Entry]\nName=X\nExec=x\nX-GNOME-Autostart-enabled=false\n", p).is_none());
    }
}
