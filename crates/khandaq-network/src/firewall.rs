//! Windows Firewall: profile state (`net.firewall.profiles`) and enabled
//! inbound allow rules for remote-access and sharing features
//! (`net.firewall.remote_rules`).

use std::collections::BTreeMap;
use std::time::Duration;

use khandaq_core::{CheckMeta, Domain, Edition, Finding, Severity};

use crate::{NetCheck, WithSeverity, ctx_probe, probe};

pub(crate) fn profiles() -> NetCheck {
    NetCheck::new(
        CheckMeta {
            id: "net.firewall.profiles",
            title: "Windows Firewall profiles",
            domain: Domain::Network,
            targets: khandaq_core::Targets::WINDOWS,
            severity: Severity::High,
            description: "Each firewall profile (Domain, Private, Public) should be on and block unsolicited inbound traffic.",
            requires_admin: false,
            interval: Duration::from_secs(15 * 60),
        },
        probe!(sys::run_profiles),
    )
}

pub(crate) fn remote_rules() -> NetCheck {
    NetCheck::with_context(
        CheckMeta {
            id: "net.firewall.remote_rules",
            title: "Inbound firewall rules for remote access",
            domain: Domain::Network,
            targets: khandaq_core::Targets::WINDOWS,
            severity: Severity::Low,
            description: "Enabled inbound allow rules for Remote Desktop, WinRM, file sharing and similar features open the machine to the network.",
            requires_admin: false,
            interval: Duration::from_secs(60 * 60),
        },
        ctx_probe!(sys::run_rules),
    )
}

/// One firewall profile as read from `INetFwPolicy2`.
#[derive(Debug, Clone)]
pub(crate) struct ProfileState {
    pub name: &'static str,
    pub enabled: bool,
    pub inbound_blocked: bool,
    /// "Block all incoming connections": allow rules do not apply.
    pub block_all: bool,
    /// The machine is currently on a network of this type.
    pub active: bool,
}

pub(crate) fn assess_profile(meta: &CheckMeta, p: &ProfileState) -> Finding {
    let finding = if !p.enabled {
        meta.fail(format!("Firewall profile '{}' is off", p.name))
            .key("sum.net.firewall.profiles.off", &[("profile", p.name)])
            .remediation("Turn the firewall back on in Windows Security > Firewall & network protection.")
    } else if !p.inbound_blocked {
        meta.fail(format!("Firewall profile '{}' allows inbound connections by default", p.name))
            .key("sum.net.firewall.profiles.allow_inbound", &[("profile", p.name)])
            .remediation("Set the default inbound action to Block (wf.msc > Windows Defender Firewall Properties).")
    } else {
        meta.pass(format!("Firewall profile '{}' is on and blocks inbound by default", p.name))
            .key("sum.net.firewall.profiles.on", &[("profile", p.name)])
    };
    // An off profile that is not in use is still a gap, but less urgent.
    let finding = if finding.is_problem() && !p.active { finding.with_severity(Severity::Medium) } else { finding };
    finding
        .evidence("profile", p.name)
        .evidence("enabled", p.enabled)
        .evidence("default_inbound", if p.inbound_blocked { "block" } else { "allow" })
        .evidence("active", p.active)
}

/// Firewall rule groups that open remote-access or sharing features, by
/// English display name. Only a fallback for groups that are not Windows
/// resource strings (e.g. "OpenSSH Server"); built-in groups are matched by
/// [`BUILTIN_GROUPS`] so that Arabic, German or any other display language works.
const RISKY_GROUPS: &[&str] = &[
    "remote desktop",
    "remote assistance",
    "windows remote management",
    "remote service management",
    "remote event",
    "remote scheduled",
    "remote volume",
    "file and printer sharing",
    "telnet",
    "openssh",
    "windows management instrumentation",
];

/// Language-independent group resource ids (`@FirewallAPI.dll,-N`) of the
/// risky built-in groups, with the English name used in findings.
const BUILTIN_GROUPS: &[(u32, &str)] = &[
    (28502, "File and Printer Sharing"),
    (28602, "File and Printer Sharing over SMBDirect"),
    (28672, "File and Printer Sharing (Restrictive)"),
    (28752, "Remote Desktop"),
    (28782, "Remote Desktop (WebSocket)"),
    (29252, "Remote Event Log Management"),
    (29502, "Remote Service Management"),
    (30252, "Windows Remote Management (Compatibility)"),
    (30267, "Windows Remote Management"),
    (33002, "Remote Assistance"),
    (33252, "Remote Scheduled Tasks Management"),
    (34251, "Windows Management Instrumentation (WMI)"),
    (34501, "Remote Volume Management"),
    (36801, "Remote Event Monitor"),
];

/// Well-known remote-access ports, checked on rules no group identifies
/// (custom rules usually have no group): (protocol, port, feature).
const RISKY_PORTS: &[(Proto, u16, &str)] = &[
    (Proto::Tcp, 3389, "Remote Desktop"),
    (Proto::Udp, 3389, "Remote Desktop"),
    (Proto::Tcp, 445, "File and Printer Sharing"),
    (Proto::Tcp, 139, "File and Printer Sharing"),
    (Proto::Tcp, 5985, "Windows Remote Management"),
    (Proto::Tcp, 5986, "Windows Remote Management"),
    (Proto::Tcp, 5900, "VNC"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proto {
    Tcp,
    Udp,
}

/// `NET_FW_IP_PROTOCOL`: 6 = TCP, 17 = UDP, 256 = any.
pub(crate) const PROTO_TCP: i32 = 6;
pub(crate) const PROTO_UDP: i32 = 17;
pub(crate) const PROTO_ANY: i32 = 256;

pub(crate) const PROFILE_PUBLIC: i32 = 4;

/// Rule groups that server management (Server Manager, RDP, WinRM, file
/// serving) enables by design; on a server they are informational unless
/// they reach the Public profile.
const SERVER_MANAGEMENT_GROUPS: &[&str] = &[
    "remote desktop",
    "windows remote management",
    "remote service management",
    "remote event",
    "remote scheduled",
    "remote volume",
    "file and printer sharing",
    "windows management instrumentation",
];

fn server_management_group(group: &str) -> bool {
    let g = group.to_ascii_lowercase();
    SERVER_MANAGEMENT_GROUPS.iter().any(|r| g.contains(r))
}

/// Is an enabled inbound allow rule for Remote Desktop (by group or port 3389) reachable on the Public profile?
pub(crate) fn rdp_open_on_public(rules: &[Rule]) -> bool {
    rules.iter().any(|r| r.profiles & PROFILE_PUBLIC != 0 && classify(r).is_some_and(|(feature, _)| feature.starts_with("Remote Desktop")))
}

/// An enabled inbound allow rule.
#[derive(Debug, Clone, Default)]
pub(crate) struct Rule {
    pub name: String,
    /// Group display name, in the display language.
    pub group: String,
    /// Raw `Grouping` value, e.g. `@FirewallAPI.dll,-28752`; the same in every language.
    pub group_ref: String,
    /// NET_FW_PROFILE_TYPE2 bitmask.
    pub profiles: i32,
    /// `NET_FW_IP_PROTOCOL` number.
    pub protocol: i32,
    /// `LocalPorts`, e.g. "3389", "139,445", "5985-5986", "*" or "RPC".
    pub local_ports: String,
    /// The program, Store app, service or user the rule is limited to (see [`limited_to`]); empty for any.
    pub owner: String,
    /// `LocalAddresses` and `RemoteAddresses`, e.g. "*", "LocalSubnet" or "127.0.0.1/255.255.255.255"; empty when not read.
    pub local_addresses: String,
    pub remote_addresses: String,
}

/// Whether an address list of a rule holds only this machine's own loopback addresses.
fn only_loopback(list: &str) -> bool {
    !list.trim().is_empty()
        && list.split(',').all(|a| {
            // One address, `address/mask`, `address/bits` or `from-to`: each end must be loopback.
            let (from, to) = a.split_once('-').unwrap_or((a, a));
            [from, to].iter().all(|end| {
                let (ip, mask) = end.trim().split_once('/').unwrap_or((end.trim(), ""));
                let one_host =
                    matches!(mask, "" | "255.255.255.255" | "32" | "128") || (ip.starts_with("127.") && matches!(mask, "255.0.0.0" | "8"));
                one_host && ip.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
            })
        })
}

/// What a rule is limited to: its program, Store app, service or user; empty for any. Newer
/// Windows versions name no package on a Store app's rule, only the user it belongs to. A rule
/// of LocalSystem could still cover Windows' own SMB server, unless its name or group is a
/// Store app's (`@{package?resource}`).
#[cfg_attr(not(windows), allow(dead_code))] // reached from the Windows probe and tests only
fn limited_to(app: String, package: String, service: String, user: String, name: &str, group_ref: &str) -> String {
    let store_app = name.starts_with("@{") || group_ref.starts_with("@{");
    let user = if user == "S-1-5-18" && !store_app { String::new() } else { user };
    [app, package, service, user].into_iter().find(|s| !s.is_empty()).unwrap_or_default()
}

/// Built-in rule groups whose rules can read as "any port" here though Windows limits them in a
/// way this interface does not show: Wi-Fi Direct drivers, and Network Discovery over Teredo
/// (TCP 2869). Both are on by default on PCs whose SMB ports are closed to the network.
const HIDDEN_LIMIT_GROUPS: &[&str] = &["@wlansvc.dll,-36865", "@FirewallAPI.dll,-32752"];

/// What lets other devices reach SMB (ports 445 and 139) through Windows Firewall on some kind
/// of network; `None` when nothing does: every profile is on and blocks inbound, and no allow
/// rule reaches it. Windows itself serves SMB (`System`), so a rule for another program does
/// not open it, nor does one for this machine's own loopback address. Any other limit
/// (interface, subnet, port of the caller) still counts as open.
#[cfg_attr(not(windows), allow(dead_code))] // reached from the Windows probe and tests only
pub(crate) fn smb_opening(profiles: &[ProfileState], rules: &[Rule]) -> Option<String> {
    let opens_smb = |r: &Rule| {
        let ports = r.local_ports.trim();
        let any_port =
            (ports.is_empty() || ports == "*") && !HIDDEN_LIMIT_GROUPS.iter().any(|g| r.group_ref.trim().eq_ignore_ascii_case(g));
        matches!(r.protocol, PROTO_TCP | PROTO_ANY)
            && (r.owner.is_empty() || r.owner.eq_ignore_ascii_case("System"))
            && (any_port || names_port(ports, 445) || names_port(ports, 139))
            && !only_loopback(&r.local_addresses)
            && !only_loopback(&r.remote_addresses)
    };
    if profiles.is_empty() {
        return Some("the firewall state could not be read".into());
    }
    // "Block all incoming connections, including those in the list of allowed apps" beats every rule.
    let open: Vec<&ProfileState> = profiles.iter().filter(|p| !(p.enabled && (p.block_all || p.inbound_blocked))).collect();
    if let Some(p) = open.first() {
        return Some(format!("the firewall is off or open on {} networks", p.name));
    }
    if profiles.iter().all(|p| p.block_all) {
        return None;
    }
    let names: Vec<String> = rules.iter().filter(|r| opens_smb(r)).map(|r| format!("'{}'", r.name)).collect();
    let more = names.len().saturating_sub(3);
    let shown = names.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    match (names.is_empty(), more) {
        (true, _) => None,
        (_, 0) => Some(format!("inbound rules that allow it: {shown}")),
        (_, more) => Some(format!("inbound rules that allow it: {shown} +{more}")),
    }
}

pub(crate) fn risky_group(group: &str) -> bool {
    let g = group.to_ascii_lowercase();
    RISKY_GROUPS.iter().any(|r| g.contains(r))
}

/// The resource id in `@FirewallAPI.dll,-28752` (any path or case before the file name).
fn firewallapi_resource(group_ref: &str) -> Option<u32> {
    let r = group_ref.trim().strip_prefix('@')?;
    let (file, id) = r.rsplit_once(',')?;
    let file = file.rsplit(['\\', '/']).next()?;
    if !file.eq_ignore_ascii_case("firewallapi.dll") {
        return None;
    }
    id.trim().strip_prefix('-')?.parse().ok()
}

/// Whether a `LocalPorts` list names `port` explicitly ("*" and keywords such as "RPC" do not).
fn names_port(local_ports: &str, port: u16) -> bool {
    local_ports.split(',').map(str::trim).any(|p| match p.split_once('-') {
        Some((lo, hi)) => matches!((lo.trim().parse::<u16>(), hi.trim().parse::<u16>()), (Ok(lo), Ok(hi)) if (lo..=hi).contains(&port)),
        None => p.parse::<u16>() == Ok(port),
    })
}

/// The remote-access feature a rule opens, and how that was told: by the
/// group's resource id, by an English group name, or by port and protocol.
pub(crate) fn classify(rule: &Rule) -> Option<(String, &'static str)> {
    if let Some(id) = firewallapi_resource(&rule.group_ref)
        && let Some((_, name)) = BUILTIN_GROUPS.iter().find(|(gid, _)| *gid == id)
    {
        return Some(((*name).to_string(), "group"));
    }
    if risky_group(&rule.group) {
        return Some((rule.group.clone(), "group name"));
    }
    let proto_matches = |p: Proto| match rule.protocol {
        PROTO_ANY => true,
        PROTO_TCP => p == Proto::Tcp,
        PROTO_UDP => p == Proto::Udp,
        _ => false,
    };
    RISKY_PORTS
        .iter()
        .find(|(p, port, _)| proto_matches(*p) && names_port(&rule.local_ports, *port))
        .map(|(_, _, feature)| ((*feature).to_string(), "port"))
}

pub(crate) fn profile_names(mask: i32) -> String {
    if mask & 0x7 == 0x7 {
        return "All".into();
    }
    let names: Vec<&str> = [(1, "Domain"), (2, "Private"), (PROFILE_PUBLIC, "Public")]
        .into_iter()
        .filter(|(bit, _)| mask & bit != 0)
        .map(|(_, n)| n)
        .collect();
    names.join(",")
}

/// One finding per remote-access feature a rule opens (see [`classify`]);
/// rules reachable on Public networks weigh more. On servers, management
/// groups not open on Public are expected (Info).
pub(crate) fn assess_rules(meta: &CheckMeta, edition: Edition, rules: &[Rule]) -> Vec<Finding> {
    let mut groups: BTreeMap<String, Vec<(&Rule, &'static str)>> = BTreeMap::new();
    for r in rules {
        if let Some((feature, how)) = classify(r) {
            groups.entry(feature).or_default().push((r, how));
        }
    }
    if groups.is_empty() {
        return vec![
            meta.pass("No inbound allow rules are enabled for remote-access or sharing features")
                .key("sum.net.firewall.remote_rules.none", &[]),
        ];
    }
    groups
        .into_iter()
        .map(|(group, rules)| {
            let mask = rules.iter().fold(0, |m, (r, _)| m | r.profiles);
            let public = mask & PROFILE_PUBLIC != 0;
            let names: Vec<&str> = rules.iter().map(|(r, _)| r.name.as_str()).collect();
            let mut matched_by: Vec<&str> = rules.iter().map(|(_, how)| *how).collect();
            matched_by.dedup();
            // The group name as this machine displays it, when it is not the English one.
            let mut shown: Vec<&str> = rules.iter().map(|(r, _)| r.group.as_str()).filter(|g| !g.is_empty() && *g != group).collect();
            shown.sort_unstable();
            shown.dedup();
            let describe = |f: Finding| {
                let f = f
                    .evidence("group", &group)
                    .evidence("profiles", profile_names(mask))
                    .evidence("rules", names.join("; "))
                    .evidence("matched_by", matched_by.join(", "));
                if shown.is_empty() { f } else { f.evidence("display_group", shown.join("; ")) }
            };
            if edition.is_server() && !public && server_management_group(&group) {
                return describe(
                    meta.pass(format!(
                        "{} {} '{}' (expected on a server)",
                        khandaq_core::count(rules.len(), "inbound rule", "inbound rules"),
                        khandaq_core::plural(rules.len(), "allows", "allow"),
                        group
                    ))
                    .key("sum.net.firewall.remote_rules.server", &[("n", &rules.len().to_string()), ("group", &group)]),
                )
                .with_severity(Severity::Info);
            }
            let f = describe(
                meta.warn(format!(
                    "{} {} '{}'",
                    khandaq_core::count(rules.len(), "inbound rule", "inbound rules"),
                    khandaq_core::plural(rules.len(), "allows", "allow"),
                    group
                ))
                .key("sum.net.firewall.remote_rules.open", &[("n", &rules.len().to_string()), ("group", &group)]),
            )
            .remediation("If you do not use this feature, disable it or its firewall rules (wf.msc > Inbound Rules).");
            if public { f.with_severity(Severity::Medium) } else { f }
        })
        .collect()
}

#[cfg(windows)]
pub(crate) use sys::{inbound_allow_rules, profile_states};

#[cfg(windows)]
mod sys {
    use std::collections::HashMap;

    use khandaq_core::{CheckContext, CheckError, CheckMeta, Finding};
    use windows::Win32::NetworkManagement::WindowsFirewall::{
        INetFwPolicy2, INetFwRule, INetFwRule3, NET_FW_ACTION_ALLOW, NET_FW_ACTION_BLOCK, NET_FW_PROFILE_TYPE2, NET_FW_PROFILE2_DOMAIN,
        NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC, NET_FW_RULE_DIR_IN, NetFwPolicy2,
    };
    use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, IDispatch};
    use windows::Win32::System::Ole::IEnumVARIANT;
    use windows::Win32::System::Variant::{VARIANT, VT_DISPATCH, VariantClear};
    use windows::Win32::UI::Shell::SHLoadIndirectString;
    use windows::core::{Interface, PCWSTR};

    use super::{ProfileState, Rule, assess_profile, assess_rules, limited_to};
    use crate::win::{ComGuard, from_wide, wide};

    fn win32(what: &str) -> impl Fn(windows::core::Error) -> CheckError + '_ {
        move |e| CheckError::Win32(format!("{what}: {e}"))
    }

    fn policy() -> Result<INetFwPolicy2, CheckError> {
        unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }.map_err(win32("NetFwPolicy2"))
    }

    pub fn run_profiles(meta: &CheckMeta) -> Result<Vec<Finding>, CheckError> {
        Ok(profile_states()?.iter().map(|p| assess_profile(meta, p)).collect())
    }

    pub fn profile_states() -> Result<Vec<ProfileState>, CheckError> {
        let _com = ComGuard::init()?;
        let policy = policy()?;
        let active = unsafe { policy.CurrentProfileTypes() }.map_err(win32("CurrentProfileTypes"))?;
        let profiles: [(&str, NET_FW_PROFILE_TYPE2); 3] =
            [("Domain", NET_FW_PROFILE2_DOMAIN), ("Private", NET_FW_PROFILE2_PRIVATE), ("Public", NET_FW_PROFILE2_PUBLIC)];
        profiles
            .into_iter()
            .map(|(name, ty)| {
                let enabled = unsafe { policy.get_FirewallEnabled(ty) }.map_err(win32("FirewallEnabled"))?;
                let inbound = unsafe { policy.get_DefaultInboundAction(ty) }.map_err(win32("DefaultInboundAction"))?;
                // Unreadable counts as off, so allow rules keep counting.
                let block_all = unsafe { policy.get_BlockAllInboundTraffic(ty) }.is_ok_and(|b| b.as_bool());
                Ok(ProfileState {
                    name,
                    enabled: enabled.as_bool(),
                    inbound_blocked: inbound == NET_FW_ACTION_BLOCK,
                    block_all,
                    active: active & ty.0 != 0,
                })
            })
            .collect()
    }

    /// Resolves `@FirewallAPI.dll,-28752` style group names to display text.
    fn resolve(raw: &str, cache: &mut HashMap<String, String>) -> String {
        if !raw.starts_with('@') {
            return raw.to_string();
        }
        cache
            .entry(raw.to_string())
            .or_insert_with(|| {
                let src = wide(raw);
                let mut buf = [0u16; 512];
                match unsafe { SHLoadIndirectString(PCWSTR(src.as_ptr()), &mut buf, None) } {
                    Ok(()) => from_wide(&buf),
                    Err(_) => raw.to_string(),
                }
            })
            .clone()
    }

    pub fn run_rules(meta: &CheckMeta, ctx: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        Ok(assess_rules(meta, ctx.platform.edition, &inbound_allow_rules()?))
    }

    /// Every enabled inbound allow rule.
    pub fn inbound_allow_rules() -> Result<Vec<Rule>, CheckError> {
        let _com = ComGuard::init()?;
        let policy = policy()?;
        let rules = unsafe { policy.Rules() }.map_err(win32("Rules"))?;
        let iter: IEnumVARIANT = unsafe { rules._NewEnum() }.and_then(|u| u.cast()).map_err(win32("Rules enumerator"))?;

        let mut cache = HashMap::new();
        let mut out = Vec::new();
        loop {
            let mut items = [VARIANT::default()];
            let mut fetched = 0u32;
            let hr = unsafe { iter.Next(&mut items, &mut fetched) };
            if hr.is_err() || fetched == 0 {
                break;
            }
            let rule = unsafe {
                let inner = &items[0].Anonymous.Anonymous;
                let rule = if inner.vt == VT_DISPATCH {
                    let disp: &Option<IDispatch> = &inner.Anonymous.pdispVal;
                    disp.as_ref().and_then(|d| d.cast::<INetFwRule>().ok())
                } else {
                    None
                };
                // VARIANT has no Drop; release the enumerator's reference.
                let _ = VariantClear(&mut items[0]);
                rule
            };
            let Some(rule) = rule else { continue };
            let wanted = unsafe {
                rule.Enabled().is_ok_and(|e| e.as_bool())
                    && rule.Direction().is_ok_and(|d| d == NET_FW_RULE_DIR_IN)
                    && rule.Action().is_ok_and(|a| a == NET_FW_ACTION_ALLOW)
            };
            if !wanted {
                continue;
            }
            let text = |r: windows::core::Result<windows::core::BSTR>| r.map(|b| b.display().to_string()).unwrap_or_default();
            let rule3 = rule.cast::<INetFwRule3>();
            let (package, user) = match &rule3 {
                Ok(r) => unsafe { (text(r.LocalAppPackageId()), text(r.LocalUserOwner())) },
                Err(_) => Default::default(),
            };
            let name = text(unsafe { rule.Name() });
            let group_ref = text(unsafe { rule.Grouping() });
            let owner = unsafe { limited_to(text(rule.ApplicationName()), package, text(rule.ServiceName()), user, &name, &group_ref) };
            out.push(Rule {
                name,
                group: resolve(&group_ref, &mut cache),
                group_ref,
                profiles: unsafe { rule.Profiles() }.unwrap_or(0),
                protocol: unsafe { rule.Protocol() }.unwrap_or(0),
                local_ports: unsafe { rule.LocalPorts() }.map(|p| p.display().to_string()).unwrap_or_default(),
                owner,
                local_addresses: unsafe { rule.LocalAddresses() }.map(|a| a.display().to_string()).unwrap_or_default(),
                remote_addresses: unsafe { rule.RemoteAddresses() }.map(|a| a.display().to_string()).unwrap_or_default(),
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use khandaq_core::Status;

    use super::*;
    use crate::test_meta;

    fn profile(enabled: bool, inbound_blocked: bool, active: bool) -> ProfileState {
        ProfileState { name: "Public", enabled, inbound_blocked, block_all: false, active }
    }

    #[test]
    fn profile_states() {
        let m = test_meta(Severity::High);
        let ok = assess_profile(&m, &profile(true, true, true));
        assert_eq!(ok.status, Status::Pass);

        let off = assess_profile(&m, &profile(false, true, true));
        assert_eq!((off.status, off.severity), (Status::Fail, Severity::High));

        let allow = assess_profile(&m, &profile(true, false, true));
        assert_eq!(allow.status, Status::Fail);

        let off_inactive = assess_profile(&m, &profile(false, true, false));
        assert_eq!((off_inactive.status, off_inactive.severity), (Status::Fail, Severity::Medium));
    }

    #[test]
    fn smb_is_blocked_only_without_a_way_in() {
        let on = [profile(true, true, true), profile(true, true, false)];
        let rule =
            |protocol, ports: &str, owner: &str| Rule { protocol, local_ports: ports.into(), owner: owner.into(), ..Rule::default() };
        let open = |p: &[ProfileState], r: &[Rule]| smb_opening(p, r).is_some();
        assert!(!open(&on, &[]));
        assert!(!open(&on, &[rule(PROTO_ANY, "*", r"C:\Apps\server.exe"), rule(PROTO_TCP, "8080", ""), rule(PROTO_UDP, "*", "")]));
        assert!(open(&on, &[rule(PROTO_TCP, "445", "System")]));
        assert!(open(&on, &[rule(PROTO_TCP, "130-140", "")]));
        assert!(open(&on, &[rule(PROTO_ANY, "", "")]), "any port, any program");
        assert!(open(&[profile(true, true, true), profile(false, true, false)], &[]), "one profile is off");
        assert!(open(&[profile(true, false, true)], &[]));
        assert!(open(&[], &[]));
        assert_eq!(smb_opening(&on, &[custom("Share", PROTO_TCP, "445", 2)]).unwrap(), "inbound rules that allow it: 'Share'");
    }

    #[test]
    fn a_store_app_rule_known_only_by_its_user_does_not_open_smb() {
        let on = [profile(true, true, true)];
        let open = |user: &str, name: &str, group: &str| {
            let owner = limited_to(String::new(), String::new(), String::new(), user.into(), name, group);
            smb_opening(&on, &[Rule { name: name.into(), owner, protocol: PROTO_ANY, ..Rule::default() }]).is_some()
        };
        let store = "@{Microsoft.LockApp_10.0_neutral__cw5n1h2txyewy?ms-resource://Microsoft.LockApp/resources/AppDisplayName}";
        assert!(!open("S-1-5-21-1-2-3-1001", "Armoury Crate", ""));
        assert!(!open("S-1-5-18", store, "") && !open("S-1-5-18", "Lock screen", store));
        // Windows' SMB server runs as LocalSystem, and a name alone is no limit.
        assert!(open("S-1-5-18", "Share", "") && open("", store, ""));
        let owner = |app: &str, service: &str| limited_to(app.into(), String::new(), service.into(), "S-1-5-21-1".into(), "", "");
        assert_eq!((owner("System", "x").as_str(), owner("", "svc").as_str()), ("System", "svc"));
    }

    #[test]
    fn built_in_rules_with_a_hidden_limit_do_not_open_smb() {
        let on = [profile(true, true, true)];
        let open = |group: &str, ports: &str| {
            let rule = Rule { group_ref: group.into(), owner: "System".into(), ..custom("r", PROTO_TCP, ports, 4) };
            smb_opening(&on, &[rule]).is_some()
        };
        for group in HIDDEN_LIMIT_GROUPS {
            assert!(!open(group, "*") && !open(group, ""), "{group}");
            assert!(open(group, "445"), "{group} names the port");
        }
        assert!(open("@FirewallAPI.dll,-28502", "*") && open("", "*"));
    }

    #[test]
    fn a_rule_for_this_machine_alone_does_not_open_smb() {
        let on = [profile(true, true, true)];
        let rule = |local: &str, remote: &str| Rule {
            local_addresses: local.into(),
            remote_addresses: remote.into(),
            ..custom("r", PROTO_TCP, "*", 2)
        };
        let open = |local: &str, remote: &str| smb_opening(&on, &[rule(local, remote)]).is_some();
        for loopback in ["127.0.0.1", "127.0.0.1/255.255.255.255", "127.0.0.0/255.0.0.0", "127.0.0.1-127.0.0.9,::1"] {
            assert!(!open("*", loopback) && !open(loopback, "*"), "{loopback}");
        }
        // Everything else keeps the warning, also what cannot be read.
        for other in
            ["", "*", "LocalSubnet", "127.0.0.1,LocalSubnet", "127.0.0.1-192.168.1.9", "127.0.0.1/0.0.0.0", "10.0.0.1", "::1/64", "?"]
        {
            assert!(open("*", other) && open(other, "*"), "{other}");
        }
        // "Block all incoming connections" on every profile beats any rule; on one of two it does not.
        let shut = ProfileState { block_all: true, ..profile(true, true, true) };
        let any = [custom("any", PROTO_TCP, "445", 2)];
        assert!(smb_opening(std::slice::from_ref(&shut), &any).is_none());
        assert!(smb_opening(&[shut.clone(), profile(true, true, false)], &any).is_some());
        assert!(smb_opening(&[ProfileState { enabled: false, ..shut }], &[]).is_some());
    }

    #[test]
    fn rule_groups() {
        assert!(risky_group("Remote Desktop"));
        assert!(risky_group("File and Printer Sharing (Restrictive)"));
        assert!(risky_group("Windows Remote Management - Compatibility Mode"));
        assert!(!risky_group("Core Networking"));
        assert!(!risky_group(""));
    }

    #[test]
    fn rules_grouped_and_public_weighs_more() {
        let m = test_meta(Severity::Low);
        let rules = vec![
            Rule { name: "Core Networking - DHCP".into(), group: "Core Networking".into(), profiles: 0x7fff_ffff, ..Default::default() },
            Rule { name: "RDP TCP".into(), group: "Remote Desktop".into(), profiles: 2, ..Default::default() },
            Rule { name: "RDP UDP".into(), group: "Remote Desktop".into(), profiles: 2, ..Default::default() },
            Rule { name: "SMB-In".into(), group: "File and Printer Sharing".into(), profiles: 4, ..Default::default() },
        ];
        let f = assess_rules(&m, Edition::Workstation, &rules);
        assert_eq!(f.len(), 2);
        let smb = f.iter().find(|f| f.evidence["group"] == "File and Printer Sharing").unwrap();
        assert_eq!((smb.status, smb.severity), (Status::Warn, Severity::Medium));
        let rdp = f.iter().find(|f| f.evidence["group"] == "Remote Desktop").unwrap();
        assert_eq!(rdp.severity, Severity::Low);
        assert_eq!(rdp.evidence["profiles"], "Private");

        assert_eq!(assess_rules(&m, Edition::Workstation, &rules[..1])[0].status, Status::Pass);
    }

    #[test]
    fn server_management_rules_are_expected_unless_public() {
        use crate::test_platform;
        let m = test_meta(Severity::Low);
        let rules = vec![
            Rule { name: "RDP TCP".into(), group: "Remote Desktop".into(), profiles: 1 | 2, ..Default::default() },
            Rule { name: "WinRM".into(), group: "Windows Remote Management".into(), profiles: 1, ..Default::default() },
            Rule { name: "SMB-In".into(), group: "File and Printer Sharing".into(), profiles: 4, ..Default::default() },
            Rule { name: "Telnet".into(), group: "Telnet Server".into(), profiles: 1, ..Default::default() },
        ];
        let ws = assess_rules(&m, test_platform(Edition::Workstation).edition, &rules);
        assert!(ws.iter().all(|f| f.status == khandaq_core::Status::Warn));
        for edition in [Edition::Server, Edition::DomainController] {
            let f = assess_rules(&m, test_platform(edition).edition, &rules);
            let by = |g: &str| f.iter().find(|f| f.evidence["group"] == g).unwrap().clone();
            assert_eq!((by("Remote Desktop").status, by("Remote Desktop").severity), (Status::Pass, Severity::Info));
            assert_eq!(by("Windows Remote Management").status, Status::Pass);
            // Public exposure still counts on a server.
            assert_eq!((by("File and Printer Sharing").status, by("File and Printer Sharing").severity), (Status::Warn, Severity::Medium));
            assert_eq!(by("Telnet Server").status, Status::Warn);
        }
        assert!(!rdp_open_on_public(&rules));
        assert!(rdp_open_on_public(&[Rule {
            name: "RDP".into(),
            group: "Remote Desktop".into(),
            profiles: 0x7fff_ffff,
            ..Default::default()
        }]));
    }

    /// A built-in rule as Windows stores it: the group is a resource string, displayed in the UI language.
    fn builtin(name: &str, group_ref: &str, shown: &str, profiles: i32) -> Rule {
        Rule { name: name.into(), group: shown.into(), group_ref: group_ref.into(), profiles, protocol: PROTO_TCP, ..Default::default() }
    }

    fn custom(name: &str, protocol: i32, ports: &str, profiles: i32) -> Rule {
        Rule { name: name.into(), protocol, local_ports: ports.into(), profiles, ..Default::default() }
    }

    /// Review P0-7: groups were matched by English display name, so on Arabic
    /// or German Windows nothing matched and the check passed.
    #[test]
    fn localized_builtin_groups_match_by_resource_id() {
        let m = test_meta(Severity::Low);
        let arabic = vec![
            builtin("سطح المكتب البعيد - وضع المستخدم (TCP-In)", "@FirewallAPI.dll,-28752", "سطح المكتب البعيد", 0x7fff_ffff),
            builtin("مشاركة الملفات والطابعات (SMB-In)", "@FirewallAPI.dll,-28502", "مشاركة الملفات والطابعات", 4),
            builtin("الشبكات الأساسية - DHCP", "@FirewallAPI.dll,-25000", "الشبكات الأساسية", 0x7fff_ffff),
        ];
        let f = assess_rules(&m, Edition::Workstation, &arabic);
        assert_eq!(f.len(), 2, "{f:#?}");
        let rdp = f.iter().find(|f| f.evidence["group"] == "Remote Desktop").unwrap();
        assert_eq!((rdp.status, rdp.severity), (Status::Warn, Severity::Medium));
        assert_eq!(rdp.evidence["display_group"], "سطح المكتب البعيد");
        assert_eq!(rdp.evidence["matched_by"], "group");
        assert!(f.iter().any(|f| f.evidence["group"] == "File and Printer Sharing"));
        assert!(rdp_open_on_public(&arabic));

        let german = vec![
            builtin("Remotedesktop - Benutzermodus (TCP eingehend)", "@FirewallAPI.dll,-28752", "Remotedesktop", 2),
            builtin(
                "Windows-Remoteverwaltung (HTTP eingehend)",
                "@%SystemRoot%\\system32\\firewallapi.dll,-30267",
                "Windows-Remoteverwaltung",
                1,
            ),
            builtin("Datei- und Druckerfreigabe (SMB eingehend)", "@FirewallAPI.dll,-28502", "Datei- und Druckerfreigabe", 4),
        ];
        let f = assess_rules(&m, Edition::Workstation, &german);
        let groups: Vec<&str> = f.iter().map(|f| f.evidence["group"].as_str()).collect();
        assert_eq!(groups, ["File and Printer Sharing", "Remote Desktop", "Windows Remote Management"]);
        assert!(f.iter().all(|f| f.status == Status::Warn));
        assert!(!rdp_open_on_public(&german), "German RDP rule is Private only");
        // On a server the same localized management groups are expected unless on Public.
        let f = assess_rules(&m, Edition::Server, &german);
        let by = |g: &str| f.iter().find(|f| f.evidence["group"] == g).unwrap().status;
        assert_eq!((by("Remote Desktop"), by("File and Printer Sharing")), (Status::Pass, Status::Warn));
    }

    /// Review P0-7: ungrouped custom rules were never evaluated.
    #[test]
    fn ungrouped_rules_match_by_port_and_protocol() {
        let m = test_meta(Severity::Low);
        let rules = vec![
            custom("Open RDP", PROTO_TCP, "3389", 4),
            custom("smb", PROTO_TCP, "139,445", 2),
            custom("winrm range", PROTO_TCP, "5980-5990", 1),
            custom("vnc", PROTO_ANY, "5900", 2),
            // Not remote-access: other ports, wrong protocol, or no explicit port.
            custom("web", PROTO_TCP, "80,443", 4),
            custom("udp smb?", PROTO_UDP, "445", 4),
            custom("rpc", PROTO_TCP, "RPC", 4),
            custom("app", PROTO_ANY, "*", 4),
        ];
        let f = assess_rules(&m, Edition::Workstation, &rules);
        let groups: Vec<&str> = f.iter().map(|f| f.evidence["group"].as_str()).collect();
        assert_eq!(groups, ["File and Printer Sharing", "Remote Desktop", "VNC", "Windows Remote Management"]);
        assert!(f.iter().all(|f| f.evidence["matched_by"] == "port"));
        let rdp = f.iter().find(|f| f.evidence["group"] == "Remote Desktop").unwrap();
        assert_eq!(rdp.severity, Severity::Medium);
        assert!(rdp_open_on_public(&rules));
        assert!(!rdp_open_on_public(&rules[4..]));
    }

    #[test]
    fn resource_strings() {
        assert_eq!(firewallapi_resource("@FirewallAPI.dll,-28752"), Some(28752));
        assert_eq!(firewallapi_resource("@firewallapi.dll,-36751"), Some(36751));
        assert_eq!(firewallapi_resource(r"@%SystemRoot%\system32\firewallapi.dll,-30267"), Some(30267));
        assert_eq!(firewallapi_resource("@{Microsoft.Windows.Photos}/res"), None);
        assert_eq!(firewallapi_resource("Remote Desktop"), None);
        assert!(names_port("5985-5986", 5986));
        assert!(!names_port("*", 3389));
        assert!(!names_port("33890", 3389));
    }

    #[test]
    fn profile_mask_names() {
        assert_eq!(profile_names(0x7fff_ffff), "All");
        assert_eq!(profile_names(1 | 4), "Domain,Public");
    }
}
