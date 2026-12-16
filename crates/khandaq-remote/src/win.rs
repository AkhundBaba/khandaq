//! Windows collection (Uninstall keys, services, Run keys, TCP table, DNS
//! cache, Authenticode signer) and the service changes actions make.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::path::{Path, PathBuf};

use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_LISTEN, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService, ENUM_SERVICE_STATUS_PROCESSW, ENUM_SERVICE_TYPE,
    EnumServicesStatusExW, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_ENUMERATE_SERVICE, SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, SERVICE_CONTROL_STOP,
    SERVICE_DELAYED_AUTO_START_INFO, SERVICE_DEMAND_START, SERVICE_DISABLED, SERVICE_ERROR, SERVICE_NO_CHANGE, SERVICE_QUERY_STATUS,
    SERVICE_RUNNING, SERVICE_START, SERVICE_START_TYPE, SERVICE_STATE_ALL, SERVICE_STATUS, SERVICE_STOP, SERVICE_STOPPED, SERVICE_WIN32,
    StartServiceW,
};
use windows::core::{HSTRING, PCWSTR};
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY};

use crate::catalogue::Catalogue;
use crate::snapshot::{Autostart, ConnState, Connection, InstallSource, Installed, Resolved, Service, ServiceKind, StartType};

const UNINSTALL: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
const RUN_KEYS: &[&str] = &[r"Software\Microsoft\Windows\CurrentVersion\Run", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"];
const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";

/// Loaded user hives (`HKEY_USERS\<sid>`), skipping class hives and built-in accounts.
fn user_hives() -> Vec<String> {
    RegKey::predef(HKEY_USERS).enum_keys().flatten().filter(|sid| sid.starts_with("S-1-5-21-") && !sid.ends_with("_Classes")).collect()
}

/// Every Uninstall entry: machine-wide (64- and 32-bit views) and each loaded user's.
pub fn installed() -> Vec<Installed> {
    let mut out = Vec::new();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    for (view, label) in [(KEY_WOW64_64KEY, r"HKLM\"), (KEY_WOW64_32KEY, r"HKLM\WOW6432Node\")] {
        if let Ok(key) = hklm.open_subkey_with_flags(UNINSTALL, KEY_READ | view) {
            read_uninstall(&key, &format!("{label}{UNINSTALL}"), None, &mut out);
        }
    }
    let hku = RegKey::predef(HKEY_USERS);
    for sid in user_hives() {
        if let Ok(key) = hku.open_subkey_with_flags(format!(r"{sid}\{UNINSTALL}"), KEY_READ) {
            read_uninstall(&key, &format!(r"HKU\{sid}\{UNINSTALL}"), Some(&sid), &mut out);
        }
    }
    let mut seen = HashSet::new();
    out.retain(|i: &Installed| seen.insert(i.key.to_lowercase()));
    out
}

/// `per_user` is the SID whose hive the entry came from; that user controls it.
fn read_uninstall(key: &RegKey, label: &str, per_user: Option<&str>, out: &mut Vec<Installed>) {
    for sub in key.enum_keys().flatten() {
        let Ok(entry) = key.open_subkey_with_flags(&sub, KEY_READ) else { continue };
        let get = |name: &str| entry.get_value::<String, _>(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let Some(name) = get("DisplayName") else { continue };
        let msi = entry.get_value::<u32, _>("WindowsInstaller").is_ok_and(|v| v == 1);
        out.push(Installed {
            name,
            version: get("DisplayVersion"),
            publisher: get("Publisher"),
            location: get("InstallLocation"),
            uninstall: get("UninstallString"),
            quiet_uninstall: get("QuietUninstallString"),
            source: InstallSource::Registry,
            key: format!(r"{label}\{sub}"),
            product_code: (msi && khandaq_core::safe::ids::msi_product_code(&sub)).then(|| sub.to_ascii_uppercase()),
            per_user: per_user.map(String::from),
        });
    }
}

struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}

fn open_manager(access: u32) -> Result<ScHandle, String> {
    unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access) }
        .map(ScHandle)
        .map_err(|e| format!("cannot open the service manager: {e}"))
}

fn open_service(manager: &ScHandle, name: &str, access: u32) -> Result<ScHandle, String> {
    unsafe { OpenServiceW(manager.0, &HSTRING::from(name), access) }.map(ScHandle).map_err(|e| format!("cannot open service {name}: {e}"))
}

/// Start type and delayed-start flag straight from the service's registry key.
pub fn service_start(name: &str) -> Option<(StartType, u32, bool)> {
    let key = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(format!(r"{SERVICES}\{name}"), KEY_READ).ok()?;
    let raw: u32 = key.get_value("Start").ok()?;
    let delayed = key.get_value::<u32, _>("DelayedAutostart").unwrap_or(0) == 1;
    Some((start_type(raw), raw, delayed))
}

fn start_type(raw: u32) -> StartType {
    match raw {
        0..=2 => StartType::Auto,
        3 => StartType::Manual,
        4 => StartType::Disabled,
        _ => StartType::Unknown,
    }
}

/// Every Win32 service with its state, start type and binary.
pub fn services() -> Vec<Service> {
    let Ok(manager) = open_manager(SC_MANAGER_ENUMERATE_SERVICE | SC_MANAGER_CONNECT) else { return Vec::new() };
    let mut buf: Vec<u64> = vec![0; 32 * 1024];
    let mut resume = 0u32;
    let mut out = Vec::new();
    loop {
        let (mut needed, mut count) = (0u32, 0u32);
        let bytes = unsafe { std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), buf.len() * 8) };
        let res = unsafe {
            EnumServicesStatusExW(
                manager.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                Some(bytes),
                &mut needed,
                &mut count,
                Some(&mut resume),
                PCWSTR::null(),
            )
        };
        let rows = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(), count as usize) };
        for row in rows {
            let name = unsafe { row.lpServiceName.to_string() }.unwrap_or_default();
            let display_name = unsafe { row.lpDisplayName.to_string() }.unwrap_or_default();
            let key = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(format!(r"{SERVICES}\{name}"), KEY_READ).ok();
            let image_path = key.as_ref().and_then(|k| k.get_value::<String, _>("ImagePath").ok());
            let start = service_start(&name).map(|s| s.0).unwrap_or(StartType::Unknown);
            out.push(Service {
                name,
                display_name,
                image_path,
                start,
                running: row.ServiceStatusProcess.dwCurrentState == SERVICE_RUNNING,
                kind: ServiceKind::Windows,
            });
        }
        match res {
            Ok(()) => break,
            // ERROR_MORE_DATA: grow if needed and continue from `resume`.
            Err(e) if e.code().0 as u32 & 0xFFFF == 234 => {
                if needed as usize > buf.len() * 8 {
                    buf.resize((needed as usize).div_ceil(8), 0);
                }
            }
            Err(_) => break,
        }
    }
    out
}

/// Run/RunOnce values (machine and loaded users) and Startup-folder shortcuts.
pub fn autostart() -> Vec<Autostart> {
    let mut out = Vec::new();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    for path in RUN_KEYS {
        for (view, label) in [(KEY_WOW64_64KEY, r"HKLM\"), (KEY_WOW64_32KEY, r"HKLM\WOW6432Node\")] {
            if let Ok(key) = hklm.open_subkey_with_flags(path, KEY_READ | view) {
                read_run(&key, &format!("{label}{path}"), &mut out);
            }
        }
        let hku = RegKey::predef(HKEY_USERS);
        for sid in user_hives() {
            if let Ok(key) = hku.open_subkey_with_flags(format!(r"{sid}\{path}"), KEY_READ) {
                read_run(&key, &format!(r"HKU\{sid}\{path}"), &mut out);
            }
        }
    }
    let program_data = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| r"C:\ProgramData".into());
    let mut folders = vec![program_data.join(r"Microsoft\Windows\Start Menu\Programs\Startup")];
    let users = PathBuf::from(format!(r"{}\Users", std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into())));
    // path-ok: the profiles root is machine-wide; each Startup folder below is listed through `userfile::list`.
    for user in std::fs::read_dir(users).into_iter().flatten().flatten() {
        folders.push(user.path().join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"));
    }
    for folder in folders {
        // Through handles: a link at or above a user's Startup folder is not followed.
        for (name, _) in khandaq_core::safe::userfile::list(&folder).unwrap_or_default() {
            let path = folder.join(name);
            let Some(stem) = path.file_stem().map(|s| s.to_string_lossy().into_owned()) else { continue };
            if stem.eq_ignore_ascii_case("desktop") {
                continue;
            }
            out.push(Autostart { name: stem, command: path.display().to_string(), location: folder.display().to_string() });
        }
    }
    let mut seen = HashSet::new();
    out.retain(|a| seen.insert((a.location.to_lowercase(), a.name.to_lowercase())));
    out
}

fn read_run(key: &RegKey, label: &str, out: &mut Vec<Autostart>) {
    for (name, _) in key.enum_values().flatten() {
        if let Ok(command) = key.get_value::<String, _>(&name) {
            out.push(Autostart { name, command, location: label.to_string() });
        }
    }
}

const NO_ERROR: u32 = 0;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// Calls GetExtendedTcpTable with a growing, 8-byte aligned buffer.
fn table(fetch: impl Fn(*mut core::ffi::c_void, &mut u32) -> u32) -> Option<Vec<u64>> {
    let mut size = 0u32;
    let mut buf: Vec<u64> = Vec::new();
    for _ in 0..5 {
        buf.resize((size as usize).div_ceil(8).max(1), 0);
        size = (buf.len() * 8) as u32;
        match fetch(buf.as_mut_ptr().cast(), &mut size) {
            NO_ERROR => return Some(buf),
            ERROR_INSUFFICIENT_BUFFER => continue,
            _ => return None,
        }
    }
    None
}

/// Rows that follow the leading `dwNumEntries` (padded to the row's alignment).
unsafe fn rows<T: Copy>(buf: &[u64]) -> Vec<T> {
    unsafe {
        let base = buf.as_ptr().cast::<u8>();
        let count = *(base as *const u32) as usize;
        let first = base.add(std::mem::align_of::<T>().max(4)) as *const T;
        (0..count).map(|i| *first.add(i)).collect()
    }
}

fn port(raw: u32) -> u16 {
    u16::from_be(raw as u16)
}

fn state(raw: u32) -> ConnState {
    match raw {
        s if s == MIB_TCP_STATE_LISTEN.0 as u32 => ConnState::Listen,
        s if s == MIB_TCP_STATE_ESTAB.0 as u32 => ConnState::Established,
        _ => ConnState::Other,
    }
}

/// Every TCP socket (IPv4 and IPv6) with its owning process.
pub fn connections() -> Vec<Connection> {
    let mut out = Vec::new();
    let pid = |p: u32| (p != 0).then_some(p);
    if let Some(buf) = table(|p, s| unsafe { GetExtendedTcpTable(Some(p), s, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0) }) {
        for r in unsafe { rows::<MIB_TCPROW_OWNER_PID>(&buf) } {
            out.push(Connection {
                local_addr: Ipv4Addr::from(u32::from_be(r.dwLocalAddr)).into(),
                local_port: port(r.dwLocalPort),
                remote_addr: Some(Ipv4Addr::from(u32::from_be(r.dwRemoteAddr)).into()),
                remote_port: port(r.dwRemotePort),
                state: state(r.dwState),
                pid: pid(r.dwOwningPid),
            });
        }
    }
    if let Some(buf) = table(|p, s| unsafe { GetExtendedTcpTable(Some(p), s, false, AF_INET6.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0) }) {
        for r in unsafe { rows::<MIB_TCP6ROW_OWNER_PID>(&buf) } {
            out.push(Connection {
                local_addr: Ipv6Addr::from(r.ucLocalAddr).into(),
                local_port: port(r.dwLocalPort),
                remote_addr: Some(Ipv6Addr::from(r.ucRemoteAddr).into()),
                remote_port: port(r.dwRemotePort),
                state: state(r.dwState),
                pid: pid(r.dwOwningPid),
            });
        }
    }
    out
}

/// `DNS_CACHE_ENTRY` as returned by the undocumented `DnsGetCacheDataTable`.
#[repr(C)]
struct DnsCacheEntry {
    next: *mut DnsCacheEntry,
    name: *const u16,
    kind: u16,
    data_len: u16,
    flags: u32,
}

#[link(name = "dnsapi", kind = "raw-dylib")]
unsafe extern "system" {
    fn DnsGetCacheDataTable(table: *mut *mut DnsCacheEntry) -> i32;
    fn DnsFree(data: *const core::ffi::c_void, free_type: i32);
}

/// Names currently in the DNS client cache (what `ipconfig /displaydns` lists).
pub fn dns_cache_names() -> Vec<String> {
    const DNS_FREE_FLAT: i32 = 0;
    let mut names = Vec::new();
    let mut head: *mut DnsCacheEntry = std::ptr::null_mut();
    if unsafe { DnsGetCacheDataTable(&mut head) } == 0 {
        return names;
    }
    let mut entry = head;
    while !entry.is_null() {
        unsafe {
            let e = &*entry;
            if !e.name.is_null() {
                let len = (0..).take_while(|&i| *e.name.add(i) != 0).count();
                names.push(String::from_utf16_lossy(std::slice::from_raw_parts(e.name, len)).to_lowercase());
                DnsFree(e.name.cast(), DNS_FREE_FLAT);
            }
            let next = e.next;
            DnsFree(entry.cast(), DNS_FREE_FLAT);
            entry = next;
        }
    }
    names.sort();
    names.dedup();
    names
}

/// Cached names that belong to a catalogue app, with the addresses they resolve to.
/// Resolution is answered from the same cache, so this stays cheap.
pub fn resolved(catalogue: &Catalogue) -> Vec<Resolved> {
    dns_cache_names()
        .into_iter()
        .filter(|name| catalogue.apps.iter().any(|a| a.matches_domain(name)))
        .filter_map(|name| {
            let addrs: Vec<IpAddr> = (name.as_str(), 443).to_socket_addrs().ok()?.map(|s| s.ip()).collect();
            (!addrs.is_empty()).then_some(Resolved { name, addrs })
        })
        .collect()
}

/// Who signed a file's embedded Authenticode signature, and whether it verifies.
/// `None` when the file has no embedded signature (catalog-signed Windows
/// binaries included).
pub fn signer(path: &str) -> Option<String> {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Security::Cryptography::{
        CERT_CONTEXT, CERT_FIND_SUBJECT_CERT, CERT_INFO, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_ENCODING_TYPE, CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE, CMSG_SIGNER_INFO, CMSG_SIGNER_INFO_PARAM,
        CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext, CertGetNameStringW, CryptMsgClose, CryptMsgGetParam,
        CryptQueryObject, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };
    use windows::Win32::Security::WinTrust::{
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
        WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WinVerifyTrust,
    };

    let wide = HSTRING::from(path);
    let mut store = HCERTSTORE::default();
    let mut msg: *mut core::ffi::c_void = std::ptr::null_mut();
    let mut encoding = CERT_QUERY_ENCODING_TYPE::default();
    unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide.as_ptr().cast(),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            Some(&mut encoding),
            None,
            None,
            Some(&mut store),
            Some(&mut msg),
            None,
        )
    }
    .ok()?;

    let mut name = None;
    let mut size = 0u32;
    if unsafe { CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, None, &mut size) }.is_ok() {
        let mut info: Vec<u64> = vec![0; (size as usize).div_ceil(8)];
        if unsafe { CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, Some(info.as_mut_ptr().cast()), &mut size) }.is_ok() {
            let signer = unsafe { &*(info.as_ptr() as *const CMSG_SIGNER_INFO) };
            let cert_info = CERT_INFO { Issuer: signer.Issuer, SerialNumber: signer.SerialNumber, ..Default::default() };
            let cert: *mut CERT_CONTEXT = unsafe {
                CertFindCertificateInStore(
                    store,
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    0,
                    CERT_FIND_SUBJECT_CERT,
                    Some(&cert_info as *const CERT_INFO as *const _),
                    None,
                )
            };
            if !cert.is_null() {
                let mut buf = [0u16; 256];
                let n = unsafe { CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut buf)) };
                if n > 1 {
                    name = Some(String::from_utf16_lossy(&buf[..n as usize - 1]));
                }
                unsafe {
                    let _ = CertFreeCertificateContext(Some(cert));
                }
            }
        }
    }
    unsafe {
        let _ = CryptMsgClose(Some(msg));
        let _ = CertCloseStore(Some(store), 0);
    }

    let mut file = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide.as_ptr()),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        dwStateAction: WTD_STATEACTION_VERIFY,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe { WinVerifyTrust(HWND::default(), &mut action, (&mut data as *mut WINTRUST_DATA).cast()) };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(HWND::default(), &mut action, (&mut data as *mut WINTRUST_DATA).cast());
    }
    let who = name.unwrap_or_else(|| "unknown signer".into());
    Some(if status == 0 { who } else { format!("{who} (signature does not verify)") })
}

/// True when this process runs in session 0 (as a service), where windows an
/// uninstaller opens cannot be seen or answered.
pub fn in_service_session() -> bool {
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    let mut session = 0u32;
    unsafe { ProcessIdToSessionId(std::process::id(), &mut session) }.is_ok() && session == 0
}

/// Raw start value (0-4) and delayed flag, and whether it is running now.
pub fn service_config(name: &str) -> Result<(u32, bool, bool), String> {
    let (_, raw, delayed) = service_start(name).ok_or_else(|| format!("service {name} not found"))?;
    let manager = open_manager(SC_MANAGER_CONNECT)?;
    let service = open_service(&manager, name, SERVICE_QUERY_STATUS)?;
    let mut status = SERVICE_STATUS::default();
    unsafe { QueryServiceStatus(service.0, &mut status) }.map_err(|e| e.to_string())?;
    Ok((raw, delayed, status.dwCurrentState == SERVICE_RUNNING))
}

/// Stops the service (waiting up to 30 s) and sets its start type.
pub fn stop_and_set_start(name: &str, start: u32, delayed: bool, stop: bool) -> Result<(), String> {
    let manager = open_manager(SC_MANAGER_CONNECT)?;
    let service = open_service(&manager, name, SERVICE_STOP | SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG)?;
    unsafe {
        ChangeServiceConfigW(
            service.0,
            ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
            SERVICE_START_TYPE(start),
            SERVICE_ERROR(SERVICE_NO_CHANGE),
            PCWSTR::null(),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    }
    .map_err(|e| format!("cannot change start type of {name}: {e}"))?;
    if SERVICE_START_TYPE(start) == SERVICE_AUTO_START {
        let info = SERVICE_DELAYED_AUTO_START_INFO { fDelayedAutostart: delayed.into() };
        unsafe {
            ChangeServiceConfig2W(
                service.0,
                SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                Some((&info as *const SERVICE_DELAYED_AUTO_START_INFO).cast()),
            )
        }
        .map_err(|e| format!("cannot set delayed start of {name}: {e}"))?;
    }
    if !stop {
        return Ok(());
    }
    let mut status = SERVICE_STATUS::default();
    unsafe { QueryServiceStatus(service.0, &mut status) }.map_err(|e| e.to_string())?;
    if status.dwCurrentState == SERVICE_STOPPED {
        return Ok(());
    }
    unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) }.map_err(|e| format!("cannot stop {name}: {e}"))?;
    for _ in 0..60 {
        unsafe { QueryServiceStatus(service.0, &mut status) }.map_err(|e| e.to_string())?;
        if status.dwCurrentState == SERVICE_STOPPED {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    Err(format!("{name} did not stop within 30 s"))
}

pub fn start_service(name: &str) -> Result<(), String> {
    let manager = open_manager(SC_MANAGER_CONNECT)?;
    let service = open_service(&manager, name, SERVICE_START)?;
    unsafe { StartServiceW(service.0, None) }.map_err(|e| format!("cannot start {name}: {e}"))
}

pub const START_MANUAL: u32 = SERVICE_DEMAND_START.0;
pub const START_DISABLED: u32 = SERVICE_DISABLED.0;

fn argv_w(line: &str) -> Result<Vec<String>, String> {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::UI::Shell::CommandLineToArgvW;

    let mut n = 0i32;
    let list = unsafe { CommandLineToArgvW(&HSTRING::from(line), &mut n) };
    if list.is_null() {
        return Err(format!("cannot parse the command line: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: CommandLineToArgvW returned `n` valid strings in one LocalAlloc block.
    let args = unsafe { std::slice::from_raw_parts(list, n.max(0) as usize) }
        .iter()
        .map(|a| unsafe { a.to_string() }.unwrap_or_default())
        .collect();
    unsafe {
        let _ = LocalFree(Some(HLOCAL(list.cast())));
    }
    Ok(args)
}

/// Splits an Uninstall command line into its program and the rest of the
/// line, verbatim. The program ends where `CommandLineToArgvW` ends the first
/// argument: at the closing quote, or at the first space. Vendors sometimes
/// leave a program path with spaces unquoted; that path ends at the first `.exe`.
pub fn split_program(command: &str) -> Result<(String, String), String> {
    let command = command.trim();
    if command.is_empty() {
        return Err("the uninstall command is empty".into());
    }
    let (program, rest) = if let Some(quoted) = command.strip_prefix('"') {
        match quoted.find('"') {
            Some(end) => (&quoted[..end], &quoted[end + 1..]),
            None => (quoted, ""),
        }
    } else {
        let lower = command.to_ascii_lowercase();
        let unquoted_exe = lower
            .find(".exe")
            .map(|i| command.split_at(i + 4))
            .filter(|(program, rest)| program.contains(' ') && (rest.is_empty() || rest.starts_with(char::is_whitespace)));
        unquoted_exe.unwrap_or_else(|| command.split_once(char::is_whitespace).unwrap_or((command, "")))
    };
    Ok((program.to_string(), rest.trim().to_string()))
}

/// Splits an Uninstall command line with `CommandLineToArgvW`, the parser
/// Windows programs use, after [`split_program`].
pub fn command_argv(command: &str) -> Result<Vec<String>, String> {
    let (program, rest) = split_program(command)?;
    let mut argv = vec![program];
    argv.extend(argv_w(&format!("x {rest}"))?.into_iter().skip(1));
    Ok(argv)
}

/// `%SystemRoot%\System32`, from HKLM rather than the environment.
fn system32() -> PathBuf {
    let root = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", KEY_READ | KEY_WOW64_64KEY)
        .and_then(|k| k.get_value::<String, _>("SystemRoot"))
        .unwrap_or_else(|_| r"C:\Windows".into());
    PathBuf::from(root).join("System32")
}

fn is_msiexec(program: &str) -> bool {
    let name = program.rsplit(['\\', '/']).next().unwrap_or(program);
    name.eq_ignore_ascii_case("msiexec") || name.eq_ignore_ascii_case("msiexec.exe")
}

/// The product code an msiexec command line names with `/x`, `/i` (vendors
/// often register the repair switch) or their `-` forms, attached or separate.
pub fn msi_product_code_in(args: &[String]) -> Option<String> {
    args.iter().enumerate().find_map(|(n, arg)| {
        let switch = arg.strip_prefix(['/', '-'])?;
        let mut chars = switch.chars();
        if !matches!(chars.next(), Some('x' | 'X' | 'i' | 'I')) {
            return None;
        }
        let code = match chars.as_str() {
            "" => args.get(n + 1)?.as_str(),
            rest => rest,
        };
        khandaq_core::safe::ids::msi_product_code(code).then(|| code.to_ascii_uppercase())
    })
}

/// What runs to remove a machine-wide Uninstall entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub program: PathBuf,
    /// The arguments as Windows parses them (what was checked).
    pub args: Vec<String>,
    /// The vendor's argument text, passed on verbatim: re-quoting the parsed
    /// arguments breaks uninstallers that read their own command line, such
    /// as NSIS's `_?=<folder>`, which must stay unquoted. `None` for msiexec.
    pub raw: Option<String>,
    /// Runs without prompts.
    pub quiet: bool,
}

fn msiexec_remove(code: &str) -> Result<Command, String> {
    let msiexec = khandaq_core::safe::windows::admin_only_file(&system32().join("msiexec.exe"))?;
    Ok(Command { program: msiexec, args: ["/x", code, "/qn", "/norestart"].map(String::from).to_vec(), raw: None, quiet: true })
}

/// Command interpreters, script hosts and other programs that run whatever
/// their arguments say. An Uninstall entry naming one of them as SYSTEM would
/// run content the arguments point at, so they are never run, wherever they live.
const INTERPRETERS: &[&str] = &[
    "cmd",
    "command",
    "powershell",
    "powershell_ise",
    "pwsh",
    "rundll32",
    "mshta",
    "wscript",
    "cscript",
    "regsvr32",
    "msbuild",
    "installutil",
    "regasm",
    "regsvcs",
    "msxsl",
    "wmic",
    "bash",
    "wsl",
    "forfiles",
    "pcalua",
    "conhost",
    "explorer",
    "schtasks",
    "sc",
    "reg",
    "certutil",
    "bitsadmin",
    "hh",
    "cmstp",
    "odbcconf",
    "python",
    "pythonw",
    "py",
    "node",
    "java",
    "javaw",
    "ruby",
    "perl",
    "php",
    "msdt",
    "control",
    "dllhost",
    "runonce",
    "infdefaultinstall",
    "presentationhost",
    "ieexec",
];

fn is_interpreter(program: &Path) -> bool {
    program.file_stem().and_then(|s| s.to_str()).is_some_and(|stem| INTERPRETERS.iter().any(|n| n.eq_ignore_ascii_case(stem)))
}

fn is_inside(path: &Path, root: &Path) -> bool {
    let root = root.to_string_lossy().trim_end_matches('\\').to_lowercase();
    path.to_string_lossy().to_lowercase().starts_with(&format!("{root}\\"))
}

/// Start of a drive path (`C:\` or `C:/`) in `arg`, not inside a longer word.
fn drive_path_at(arg: &str) -> Option<usize> {
    let b = arg.as_bytes();
    (0..b.len().saturating_sub(2)).find(|&i| {
        b[i].is_ascii_alphabetic() && b[i + 1] == b':' && matches!(b[i + 2], b'\\' | b'/') && (i == 0 || !b[i - 1].is_ascii_alphanumeric())
    })
}

/// Files and folders the arguments name: NSIS's `_?=<folder>` (the rest of
/// the line, unquoted), and every drive path inside any argument (also after
/// `=` or `:`, as in `/D=C:\x` or `/log:C:\x`). Network paths are refused.
pub fn argument_paths(raw: &str, args: &[String]) -> Result<Vec<PathBuf>, String> {
    let mut paths = Vec::new();
    let mut args = args;
    if let Some(at) = raw.find("_?=") {
        paths.push(PathBuf::from(raw[at + 3..].trim().trim_matches('"')));
        // `_?=` ends the line; its unquoted spaces split it into several arguments.
        args = &args[..args.iter().position(|a| a.contains("_?=")).unwrap_or(args.len())];
    }
    for arg in args {
        if arg.contains(r"\\") {
            return Err(format!("the argument {arg} names a network path"));
        }
        if let Some(i) = drive_path_at(arg) {
            paths.push(PathBuf::from(arg[i..].trim_end_matches('"')));
        }
    }
    Ok(paths)
}

/// What to run, as SYSTEM, to remove a machine-wide Uninstall entry.
///
/// - With an MSI product code: `msiexec.exe /x {code} /qn /norestart` from System32.
/// - Otherwise the vendor's command, only if its program is an `.exe` inside
///   Program Files (from the Windows folder only msiexec runs, above) that
///   only administrators can change, is no command interpreter or script
///   host, and every file or folder its arguments name passes the same
///   check. `%ProgramFiles%` and the other machine-wide variables are
///   expanded only as SYSTEM.
///
/// Anything else is refused with the reason. Per-user entries are refused
/// before this is called.
pub fn uninstaller(i: &Installed) -> Result<Command, String> {
    use khandaq_core::safe::windows as w;
    if let Some(code) = &i.product_code {
        return msiexec_remove(code);
    }
    let (command, quiet) = match (&i.quiet_uninstall, &i.uninstall) {
        (Some(q), _) => (q, true),
        (None, Some(u)) => (u, false),
        (None, None) => return Err(format!("{} has no uninstall command; remove it from Settings > Apps.", i.name)),
    };
    let command = w::expand_machine_vars(command).map_err(|e| format!("{}'s uninstall command: {e}.", i.name))?;
    let argv = command_argv(&command)?;
    let program = &argv[0];
    if is_msiexec(program) {
        let code = msi_product_code_in(&argv[1..])
            .ok_or_else(|| format!("{}'s uninstall command runs msiexec without a product code; refusing it.", i.name))?;
        return msiexec_remove(&code);
    }
    let path = Path::new(program);
    if !path.is_absolute() {
        return Err(format!("{}'s uninstaller {program} is not a full path; Al-Khandaq will not search for it.", i.name));
    }
    if !path.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")) {
        return Err(format!("{}'s uninstaller {program} is not an .exe program; refusing it.", i.name));
    }
    if is_interpreter(path) {
        return Err(format!(
            "{}'s uninstall command runs {program}, a command interpreter or script host; Al-Khandaq will not run it as SYSTEM. \
             Remove the app from Settings > Apps.",
            i.name
        ));
    }
    if system32().parent().is_some_and(|windows| is_inside(path, windows)) {
        return Err(format!(
            "{}'s uninstall command runs {program} from the Windows folder; only msiexec may run from there. Remove the app from Settings > Apps.",
            i.name
        ));
    }
    let real = w::admin_only_file(path)
        .map_err(|e| format!("Al-Khandaq will not run {}'s uninstaller as SYSTEM: {e}. Remove it from Settings > Apps.", i.name))?;
    let (_, raw) = split_program(&command)?;
    for named in argument_paths(&raw, &argv[1..]).map_err(|e| format!("{}'s uninstall command: {e}; refusing it.", i.name))? {
        w::admin_only_path(&named).map_err(|e| {
            format!(
                "{}'s uninstall command names {}, which administrators alone do not control ({e}); refusing it.",
                i.name,
                named.display()
            )
        })?;
    }
    Ok(Command { program: real, args: argv[1..].to_vec(), raw: Some(raw), quiet })
}

/// `C:\Users\bob` for a SID with a profile, else the SID itself.
pub fn account_label(sid: &str) -> String {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"))
        .and_then(|k| k.get_value::<String, _>("ProfileImagePath"))
        .unwrap_or_else(|_| sid.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(uninstall: &str) -> Installed {
        Installed {
            name: "App".into(),
            version: None,
            publisher: None,
            location: None,
            uninstall: Some(uninstall.into()),
            quiet_uninstall: None,
            source: InstallSource::Registry,
            key: r"HKLM\x\App".into(),
            product_code: None,
            per_user: None,
        }
    }

    #[test]
    fn command_lines_parse_like_windows() {
        assert_eq!(
            command_argv(r#""C:\Program Files\TeamViewer\uninstall.exe" /S"#).unwrap(),
            [r"C:\Program Files\TeamViewer\uninstall.exe", "/S"]
        );
        assert_eq!(
            command_argv(r"C:\Program Files (x86)\AnyDesk\AnyDesk.exe --uninstall").unwrap(),
            [r"C:\Program Files (x86)\AnyDesk\AnyDesk.exe", "--uninstall"]
        );
        assert_eq!(command_argv(r#"C:\Prog\u.exe /D="C:\a b" x"#).unwrap(), [r"C:\Prog\u.exe", r"/D=C:\a b", "x"]);
        // An unterminated quote used to panic the old splitter.
        assert_eq!(command_argv(r#""C:\Program Files\x.exe /S"#).unwrap(), [r"C:\Program Files\x.exe /S"]);
        assert!(command_argv("   ").is_err());
    }

    #[test]
    fn msi_product_codes_are_found_as_tokens() {
        let args = |s: &[&str]| s.iter().map(|a| a.to_string()).collect::<Vec<_>>();
        let code = "{6E1B3C4A-1111-2222-3333-444455556666}";
        assert_eq!(msi_product_code_in(&args(&[&format!("/I{code}")])).as_deref(), Some(code));
        assert_eq!(msi_product_code_in(&args(&["/x", &code.to_lowercase(), "/qn"])).as_deref(), Some(code));
        assert_eq!(msi_product_code_in(&args(&["/qn", "/X{6E1B3C4A-1111}"])), None);
        // `/I` inside another token is not a switch (the old splitter rewrote it).
        assert_eq!(msi_product_code_in(&args(&["TARGETDIR=C:/Inst", "/qn"])), None);
    }

    /// Regression for P0-1: user-writable uninstallers never run as SYSTEM.
    #[test]
    fn uninstallers_outside_admin_folders_are_refused() {
        let temp = std::env::temp_dir().join(format!("kq-uninst-{}", std::process::id()));
        std::fs::create_dir_all(&temp).unwrap();
        let exe = temp.join("x.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        let err = uninstaller(&entry(&format!(r#""{}" /S"#, exe.display()))).unwrap_err();
        assert!(err.contains("will not run"), "{err}");
        assert!(uninstaller(&entry("uninstall.exe /S")).unwrap_err().contains("not a full path"));
        let bat = system32().join("x.bat");
        assert!(uninstaller(&entry(&format!(r#""{}""#, bat.display()))).unwrap_err().contains("not an .exe"));
        assert!(uninstaller(&entry("MsiExec.exe /qn")).unwrap_err().contains("without a product code"));
        std::fs::remove_dir_all(&temp).unwrap();
    }

    /// An admin-only `.exe` under Program Files on this machine.
    fn program_files_exe() -> PathBuf {
        let pf = PathBuf::from(std::env::var("ProgramFiles").unwrap());
        [r"Internet Explorer\iexplore.exe", r"Windows Defender\MpCmdRun.exe", r"Windows Media Player\wmplayer.exe", r"Windows Mail\wab.exe"]
            .iter()
            .map(|p| pf.join(p))
            .find(|p| khandaq_core::safe::windows::admin_only_file(p).is_ok())
            .expect("no admin-only .exe found under Program Files to test with")
    }

    #[test]
    fn admin_only_uninstallers_are_accepted_and_run_verbatim() {
        let exe = program_files_exe();
        let folder = exe.parent().unwrap();
        // NSIS: `_?=` takes the rest of the line, unquoted, spaces and all.
        let line = format!(r#""{}" /S _?={}"#, exe.display(), folder.display());
        let un = uninstaller(&entry(&line)).unwrap();
        assert!(un.program.to_string_lossy().eq_ignore_ascii_case(&exe.to_string_lossy()));
        assert_eq!(un.raw.as_deref(), Some(format!("/S _?={}", folder.display()).as_str()), "passed on exactly as written");
        assert!(!un.quiet);
    }

    /// Regression for the re-review's Medium: programs in the Windows folder
    /// (other than msiexec) and interpreters anywhere are refused, so an
    /// admin-installed `rundll32 C:\ProgramData\Vendor\x.dll,...` or
    /// `cmd /c ...` entry no longer runs user-controlled content as SYSTEM.
    #[test]
    fn interpreters_and_windows_folder_programs_are_refused() {
        let sys = system32();
        for (program, args) in [
            (sys.join("cmd.exe"), r"/c C:\ProgramData\Vendor\uninstall.bat"),
            (sys.join("rundll32.exe"), r"C:\ProgramData\Vendor\x.dll,Uninstall"),
            (sys.join(r"WindowsPowerShell\v1.0\powershell.exe"), r"-File C:\ProgramData\Vendor\u.ps1"),
            (sys.join("mshta.exe"), r"C:\ProgramData\Vendor\u.hta"),
            (sys.join("wscript.exe"), r"C:\ProgramData\Vendor\u.vbs"),
            (sys.join("regsvr32.exe"), r"/u /s C:\ProgramData\Vendor\x.dll"),
            (PathBuf::from(std::env::var("ProgramFiles").unwrap()).join(r"PowerShell\7\pwsh.exe"), "-c x"),
        ] {
            let err = uninstaller(&entry(&format!(r#""{}" {args}"#, program.display()))).unwrap_err();
            assert!(err.contains("interpreter or script host"), "{}: {err}", program.display());
        }
        let err = uninstaller(&entry(&format!(r#""{}" /all"#, sys.join("whoami.exe").display()))).unwrap_err();
        assert!(err.contains("only msiexec may run from there"), "{err}");
    }

    /// Regression for the same Medium: an admin-only uninstaller whose
    /// arguments name a file users can write is refused.
    #[test]
    fn paths_in_arguments_must_be_admin_only_too() {
        let exe = program_files_exe();
        let temp = std::env::temp_dir().join(format!("kq-uninst-arg-{}", std::process::id()));
        std::fs::create_dir_all(&temp).unwrap();
        std::fs::write(temp.join("payload.dll"), b"MZ").unwrap();
        for args in [
            format!(r#"/script "{}""#, temp.join("payload.dll").display()),
            format!(r"/D={}", temp.display()),
            format!(r"_?={}", temp.display()),
            r"/log:\\server\share\x".to_string(),
        ] {
            let err = uninstaller(&entry(&format!(r#""{}" {args}"#, exe.display()))).unwrap_err();
            assert!(err.contains("refusing it"), "{args}: {err}");
        }
        std::fs::remove_dir_all(&temp).unwrap();
    }

    #[test]
    fn argument_paths_are_found_inside_switches() {
        let parse = |raw: &str| argument_paths(raw, &command_argv(&format!("x.exe {raw}")).unwrap()[1..]).unwrap();
        assert_eq!(parse(r"/S /D=C:\Program Files\A"), [PathBuf::from(r"C:\Program")], "unquoted: only what Windows passes");
        assert_eq!(parse(r#"/log:"C:\a b\x.log" /q"#), [PathBuf::from(r"C:\a b\x.log")]);
        assert_eq!(parse(r"/S _?=C:\Program Files\A B"), [PathBuf::from(r"C:\Program Files\A B")]);
        assert!(parse("/S /NCRC --mode=silent").is_empty());
        assert!(argument_paths(r"\\srv\x", &[r"\\srv\x".into()]).is_err());
    }

    #[test]
    fn environment_variables_expand_only_as_system() {
        let err = uninstaller(&entry(r#""%ProgramFiles%\App\uninstall.exe" /S"#)).unwrap_err();
        assert!(err.contains("only the agent"), "{err}");
        assert!(uninstaller(&entry(r#""%TEMP%\uninstall.exe" /S"#)).unwrap_err().contains("%TEMP%"));
    }

    #[test]
    fn msi_entries_run_system32_msiexec_with_the_product_code() {
        let code = "{6E1B3C4A-1111-2222-3333-444455556666}";
        let un = uninstaller(&entry(&format!(r"C:\Users\bob\evil\MsiExec.exe /I{code}"))).unwrap();
        assert!(un.program.ends_with(r"System32\msiexec.exe"), "{}", un.program.display());
        assert_eq!(un.args, ["/x", code, "/qn", "/norestart"]);
        assert!(un.quiet && un.raw.is_none());
        let mut i = entry(r#""C:\Users\bob\x.exe""#);
        i.product_code = Some(code.into());
        assert_eq!(uninstaller(&i).unwrap().args[1], code, "the product code wins over the command");
    }

    /// Live: runs against this machine; prints what it sees.
    #[test]
    #[ignore]
    fn live_collectors() {
        let i = installed();
        let s = services();
        let a = autostart();
        let c = connections();
        let d = dns_cache_names();
        println!("installed {} services {} autostart {} connections {} dns {}", i.len(), s.len(), a.len(), c.len(), d.len());
        assert!(!s.is_empty());
        let explorer = format!(r"{}\explorer.exe", std::env::var("SystemRoot").unwrap());
        println!("explorer signer: {:?}", signer(&explorer));
    }
}
