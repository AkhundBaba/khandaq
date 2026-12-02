//! Starting a confined worker, and the worker confining itself.
//! See the module docs of `worker` for what each platform does.

use std::io::{self, Read, Write};
use std::path::Path;

pub use imp::{Child, spawn_inner};

/// A macOS worker must stop before accepting rules if Seatbelt cannot be enabled.
pub fn lock_down_self() -> io::Result<String> {
    #[cfg(target_os = "macos")]
    {
        imp::lock_down_self()
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(imp::lock_down_self())
    }
}

/// A started worker: the child, its stdin and its stdout.
pub type Spawned = (Child, Box<dyn Write + Send>, Box<dyn Read + Send>);

/// Starts `exe args` confined. Its stderr is drained into the agent's log (debug).
pub fn spawn(exe: &Path, args: &[&str]) -> io::Result<Spawned> {
    let (child, stdin, stdout, stderr) = spawn_inner(exe, args)?;
    let pid = child.pid();
    let _ = std::thread::Builder::new().name("scan-worker-stderr".into()).spawn(move || {
        use std::io::BufRead;
        for line in io::BufReader::new(stderr).lines().map_while(Result::ok).take(10_000) {
            tracing::debug!(pid, "scan worker: {}", line.chars().take(500).collect::<String>());
        }
    });
    Ok((child, stdin, stdout))
}

// ---------------------------------------------------------------- Windows

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::Path;

    use windows::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, HANDLE, HANDLE_FLAG_INHERIT, HANDLE_FLAGS, SetHandleInformation,
        WAIT_OBJECT_0,
    };
    use windows::Win32::Security::Isolation::{CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName};
    use windows::Win32::Security::{FreeSid, PSID, SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES};
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_UILIMIT_DESKTOP,
        JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES,
        JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
        JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicUIRestrictions,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
    };
    use windows::Win32::System::Pipes::CreatePipe;
    use windows::Win32::System::Threading::{
        CREATE_SUSPENDED, CreateProcessW, DETACHED_PROCESS, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
        GetExitCodeProcess, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION, ProcessChildProcessPolicy,
        ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, SetProcessMitigationPolicy, TerminateProcess, WaitForSingleObject,
    };
    use windows::core::{HSTRING, PWSTR, w};

    /// The AppContainer profile the workers run in.
    const CONTAINER: windows::core::PCWSTR = w!("AlKhandaq.ScanWorker");
    /// Memory one worker may commit.
    const MEMORY_LIMIT: usize = 2 * 1024 * 1024 * 1024;
    const PROCESS_CREATION_CHILD_PROCESS_RESTRICTED: u32 = 0x01;

    pub struct Child {
        process: OwnedHandle,
        /// Closing it kills the worker (`KILL_ON_JOB_CLOSE`).
        _job: OwnedHandle,
        pid: u32,
    }

    impl Child {
        pub fn pid(&self) -> u32 {
            self.pid
        }

        fn handle(&self) -> HANDLE {
            HANDLE(self.process.as_raw_handle())
        }

        pub fn running(&mut self) -> bool {
            let state = unsafe { WaitForSingleObject(self.handle(), 0) };
            state != WAIT_OBJECT_0
        }

        pub fn kill(&mut self) {
            let _ = unsafe { TerminateProcess(self.handle(), 1) };
            let _ = unsafe { WaitForSingleObject(self.handle(), 2000) };
        }

        pub fn exit_note(&mut self) -> String {
            let _ = unsafe { WaitForSingleObject(self.handle(), 200) };
            let mut code = 0u32;
            if unsafe { GetExitCodeProcess(self.handle(), &mut code) }.is_ok() && code != 259 {
                format!(" (exit code 0x{code:08x})")
            } else {
                String::new()
            }
        }
    }

    impl Drop for Child {
        fn drop(&mut self) {
            self.kill();
        }
    }

    struct Sid(PSID);
    impl Drop for Sid {
        fn drop(&mut self) {
            unsafe { FreeSid(self.0) };
        }
    }

    fn container_sid() -> io::Result<Sid> {
        match unsafe {
            CreateAppContainerProfile(
                CONTAINER,
                w!("Al-Khandaq scan worker"),
                w!("Parses files for the Al-Khandaq scanner, with no network and no file access."),
                None,
            )
        } {
            Ok(sid) => Ok(Sid(sid)),
            Err(e) if e.code() == ERROR_ALREADY_EXISTS.to_hresult() => {
                unsafe { DeriveAppContainerSidFromAppContainerName(CONTAINER) }.map(Sid).map_err(io::Error::other)
            }
            Err(e) => Err(io::Error::other(format!("cannot create the AppContainer profile: {e}"))),
        }
    }

    /// One anonymous pipe; `child_reads` picks which end the child inherits.
    fn pipe(child_reads: bool) -> io::Result<(OwnedHandle, OwnedHandle)> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: true.into(),
        };
        let (mut r, mut w) = (HANDLE::default(), HANDLE::default());
        unsafe { CreatePipe(&mut r, &mut w, Some(&sa), 1 << 20) }.map_err(io::Error::other)?;
        let (r, w) = unsafe { (OwnedHandle::from_raw_handle(r.0), OwnedHandle::from_raw_handle(w.0)) };
        // The agent's end must not leak into the child.
        let mine = if child_reads { &w } else { &r };
        unsafe { SetHandleInformation(HANDLE(mine.as_raw_handle()), HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0)) }.map_err(io::Error::other)?;
        Ok(if child_reads { (r, w) } else { (w, r) })
    }

    /// Grants the container read and execute on `exe` (dev builds outside Program Files).
    fn grant_execute(exe: &Path, sid: PSID) -> io::Result<()> {
        use windows::Win32::Security::Authorization::{
            EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, SetEntriesInAclW,
            SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
        };
        use windows::Win32::Security::{ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE, PSECURITY_DESCRIPTOR};
        let path = HSTRING::from(exe.as_os_str());
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let rc =
            unsafe { GetNamedSecurityInfoW(&path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, None, None, Some(&mut dacl), None, &mut sd) };
        if rc.is_err() {
            return Err(io::Error::other(format!("cannot read the worker's permissions: {rc:?}")));
        }
        let ea = EXPLICIT_ACCESS_W {
            grfAccessPermissions: 0x1200a9, // FILE_GENERIC_READ | FILE_EXECUTE
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
                ptstrName: PWSTR(sid.0.cast()),
            },
        };
        let mut new_dacl: *mut ACL = std::ptr::null_mut();
        let rc = unsafe { SetEntriesInAclW(Some(&[ea]), Some(dacl), &mut new_dacl) };
        let result = if rc.is_err() {
            Err(io::Error::other(format!("cannot build the worker's permissions: {rc:?}")))
        } else {
            let rc = unsafe { SetNamedSecurityInfoW(&path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, None, None, Some(new_dacl), None) };
            if rc.is_err() { Err(io::Error::other(format!("cannot set the worker's permissions: {rc:?}"))) } else { Ok(()) }
        };
        unsafe {
            let _ = windows::Win32::Foundation::LocalFree(Some(windows::Win32::Foundation::HLOCAL(new_dacl.cast())));
            let _ = windows::Win32::Foundation::LocalFree(Some(windows::Win32::Foundation::HLOCAL(sd.0)));
        }
        result
    }

    fn job() -> io::Result<OwnedHandle> {
        let job = unsafe { CreateJobObjectW(None, None) }.map_err(io::Error::other)?;
        let job = unsafe { OwnedHandle::from_raw_handle(job.0) };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        limits.BasicLimitInformation.ActiveProcessLimit = 1;
        limits.ProcessMemoryLimit = MEMORY_LIMIT;
        let h = HANDLE(job.as_raw_handle());
        unsafe { SetInformationJobObject(h, JobObjectExtendedLimitInformation, (&raw const limits).cast(), size_of_val(&limits) as u32) }
            .map_err(io::Error::other)?;
        let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: JOB_OBJECT_UILIMIT_DESKTOP
                | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                | JOB_OBJECT_UILIMIT_EXITWINDOWS
                | JOB_OBJECT_UILIMIT_GLOBALATOMS
                | JOB_OBJECT_UILIMIT_HANDLES
                | JOB_OBJECT_UILIMIT_READCLIPBOARD
                | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                | JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
        };
        unsafe { SetInformationJobObject(h, JobObjectBasicUIRestrictions, (&raw const ui).cast(), size_of_val(&ui) as u32) }
            .map_err(io::Error::other)?;
        Ok(job)
    }

    type Pipes = (Child, Box<dyn Write + Send>, Box<dyn Read + Send>, Box<dyn Read + Send>);

    pub fn spawn_inner(exe: &Path, args: &[&str]) -> io::Result<Pipes> {
        let sid = container_sid()?;
        match spawn_in(exe, args, &sid) {
            Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED.0 as i32) => {
                tracing::info!(exe = %exe.display(), "granting the scan worker's AppContainer access to its program");
                grant_execute(exe, sid.0)?;
                spawn_in(exe, args, &sid)
            }
            other => other,
        }
    }

    fn spawn_in(exe: &Path, args: &[&str], sid: &Sid) -> io::Result<Pipes> {
        let (child_in, my_in) = pipe(true)?;
        let (child_out, my_out) = pipe(false)?;
        let (child_err, my_err) = pipe(false)?;

        let mut caps =
            SECURITY_CAPABILITIES { AppContainerSid: sid.0, Capabilities: std::ptr::null_mut(), CapabilityCount: 0, Reserved: 0 };
        let inherit = [HANDLE(child_in.as_raw_handle()), HANDLE(child_out.as_raw_handle()), HANDLE(child_err.as_raw_handle())];
        let child_policy: u32 = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;

        let mut size = 0usize;
        let _ = unsafe { InitializeProcThreadAttributeList(None, 3, None, &mut size) };
        let mut buf = vec![0u64; size.div_ceil(8)];
        let list = LPPROC_THREAD_ATTRIBUTE_LIST(buf.as_mut_ptr().cast());
        unsafe { InitializeProcThreadAttributeList(Some(list), 3, None, &mut size) }.map_err(io::Error::other)?;
        struct List(LPPROC_THREAD_ATTRIBUTE_LIST);
        impl Drop for List {
            fn drop(&mut self) {
                unsafe { DeleteProcThreadAttributeList(self.0) };
            }
        }
        let list = List(list);
        unsafe {
            windows::Win32::System::Threading::UpdateProcThreadAttribute(
                list.0,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                Some((&raw mut caps).cast::<c_void>()),
                size_of::<SECURITY_CAPABILITIES>(),
                None,
                None,
            )
            .map_err(io::Error::other)?;
            windows::Win32::System::Threading::UpdateProcThreadAttribute(
                list.0,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                Some(inherit.as_ptr().cast::<c_void>()),
                size_of_val(&inherit),
                None,
                None,
            )
            .map_err(io::Error::other)?;
            windows::Win32::System::Threading::UpdateProcThreadAttribute(
                list.0,
                0,
                PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY as usize,
                Some((&raw const child_policy).cast::<c_void>()),
                size_of::<u32>(),
                None,
                None,
            )
            .map_err(io::Error::other)?;
        }

        let mut si = STARTUPINFOEXW::default();
        si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = inherit[0];
        si.StartupInfo.hStdOutput = inherit[1];
        si.StartupInfo.hStdError = inherit[2];
        si.lpAttributeList = list.0;

        let mut cmd: Vec<u16> = Vec::new();
        cmd.push(u16::from(b'"'));
        cmd.extend(exe.as_os_str().encode_wide());
        cmd.push(u16::from(b'"'));
        for a in args {
            cmd.push(u16::from(b' '));
            cmd.extend(std::ffi::OsStr::new(a).encode_wide());
        }
        cmd.push(0);
        let app = HSTRING::from(exe.as_os_str());
        // A folder every app package may read, so the loader never trips over the agent's own.
        let cwd =
            HSTRING::from(std::env::var("SystemRoot").map_or_else(|_| r"C:\Windows\System32".to_string(), |r| format!(r"{r}\System32")));
        let mut pi = PROCESS_INFORMATION::default();
        unsafe {
            CreateProcessW(
                &app,
                Some(PWSTR(cmd.as_mut_ptr())),
                None,
                None,
                true,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | DETACHED_PROCESS,
                None,
                &cwd,
                &si.StartupInfo,
                &mut pi,
            )
        }
        .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xffff))?;
        let process = unsafe { OwnedHandle::from_raw_handle(pi.hProcess.0) };
        let thread = unsafe { OwnedHandle::from_raw_handle(pi.hThread.0) };
        let job = match job()
            .and_then(|j| unsafe { AssignProcessToJobObject(HANDLE(j.as_raw_handle()), pi.hProcess) }.map(|_| j).map_err(io::Error::other))
        {
            Ok(j) => j,
            Err(e) => {
                let _ = unsafe { TerminateProcess(pi.hProcess, 1) };
                return Err(e);
            }
        };
        unsafe { ResumeThread(HANDLE(thread.as_raw_handle())) };
        drop(thread);
        // The child's ends close here; the pipes then end when the child does.
        drop((child_in, child_out, child_err));
        let child = Child { process, _job: job, pid: pi.dwProcessId };
        let to_file = |h: OwnedHandle| File::from(h);
        Ok((child, Box::new(to_file(my_in)), Box::new(to_file(my_out)), Box::new(to_file(my_err))))
    }

    // DETACHED_PROCESS, not CREATE_NO_WINDOW: a console app in an
    // AppContainer cannot attach to a new conhost, and kernelbase then fails
    // its DLL initialisation (STATUS_DLL_INIT_FAILED, 0xC0000142).

    /// In the worker: no child processes, and say what confines us.
    pub fn lock_down_self() -> String {
        let flags: u32 = 1; // NoChildProcessCreation
        let no_children =
            unsafe { SetProcessMitigationPolicy(ProcessChildProcessPolicy, (&raw const flags).cast(), size_of::<u32>()) }.is_ok();
        let container = in_app_container();
        let mut parts = Vec::new();
        parts.push(if container {
            "AppContainer (no capabilities: no network, no user files), low integrity"
        } else {
            "NOT in an AppContainer"
        });
        parts.push("job: one process, 2 GiB, killed with the agent");
        if no_children {
            parts.push("no child processes");
        }
        parts.join("; ")
    }

    fn in_app_container() -> bool {
        use windows::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TokenIsAppContainer};
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        let mut token = HANDLE::default();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
            return false;
        }
        let mut is = 0u32;
        let mut len = 0u32;
        let ok = unsafe { GetTokenInformation(token, TokenIsAppContainer, Some((&raw mut is).cast()), 4, &mut len) }.is_ok();
        let _ = unsafe { CloseHandle(token) };
        ok && is != 0
    }
}

// ---------------------------------------------------------------- Linux

#[cfg(target_os = "linux")]
mod imp {
    use std::io::{self, Read, Write};
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::{Command, Stdio};

    pub struct Child(std::process::Child);

    impl Child {
        pub fn pid(&self) -> u32 {
            self.0.id()
        }

        pub fn running(&mut self) -> bool {
            matches!(self.0.try_wait(), Ok(None))
        }

        pub fn kill(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }

        pub fn exit_note(&mut self) -> String {
            std::thread::sleep(std::time::Duration::from_millis(100));
            match self.0.try_wait() {
                Ok(Some(s)) => format!(" ({s})"),
                _ => String::new(),
            }
        }
    }

    impl Drop for Child {
        fn drop(&mut self) {
            self.kill();
        }
    }

    /// `nobody`.
    const NOBODY: libc::uid_t = 65534;
    const NOGROUP: libc::gid_t = 65534;

    type Pipes = (Child, Box<dyn Write + Send>, Box<dyn Read + Send>, Box<dyn Read + Send>);

    pub fn spawn_inner(exe: &Path, args: &[&str]) -> io::Result<Pipes> {
        let mut cmd = Command::new(exe);
        cmd.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).env_clear().current_dir("/");
        let root = unsafe { libc::geteuid() } == 0;
        // Runs in the child between fork and exec: only async-signal-safe calls.
        unsafe {
            cmd.pre_exec(move || {
                let check = |rc: libc::c_int| if rc == -1 { Err(io::Error::last_os_error()) } else { Ok(()) };
                check(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0))?;
                if root {
                    // No network at all, no SysV IPC with the host.
                    check(libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWIPC))?;
                } else {
                    // Unprivileged: a user namespace makes the same possible where allowed.
                    let _ = libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET);
                }
                let nothing = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
                check(libc::setrlimit(libc::RLIMIT_CORE, &nothing))?;
                check(libc::setrlimit(libc::RLIMIT_FSIZE, &nothing))?;
                let files = libc::rlimit { rlim_cur: 64, rlim_max: 64 };
                check(libc::setrlimit(libc::RLIMIT_NOFILE, &files))?;
                if root {
                    check(libc::setgroups(0, std::ptr::null()))?;
                    check(libc::setresgid(NOGROUP, NOGROUP, NOGROUP))?;
                    check(libc::setresuid(NOBODY, NOBODY, NOBODY))?;
                }
                check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
                check(libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0))?;
                Ok(())
            });
        }
        let mut child = cmd.spawn()?;
        let stdin = child.stdin.take().ok_or_else(|| io::Error::other("no stdin"))?;
        let stdout = child.stdout.take().ok_or_else(|| io::Error::other("no stdout"))?;
        let stderr = child.stderr.take().ok_or_else(|| io::Error::other("no stderr"))?;
        Ok((Child(child), Box::new(stdin), Box::new(stdout), Box::new(stderr)))
    }

    /// In the worker: the seccomp filter (see [`super::seccomp`]).
    pub fn lock_down_self() -> String {
        let uid = unsafe { libc::getuid() };
        let mut parts = vec![format!("uid {uid}")];
        if unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } == 1 {
            parts.push("no_new_privs".into());
        }
        match super::seccomp::install() {
            Ok(()) => parts.push("seccomp: no sockets, exec, fork, ptrace, mounts, namespaces or writable opens".into()),
            Err(e) => parts.push(format!("NO seccomp filter ({e})")),
        }
        // Our own network namespace has only a downed loopback.
        let net = std::fs::read_link("/proc/self/ns/net").ok();
        let init_net = std::fs::read_link("/proc/1/ns/net").ok();
        if net.is_some() && init_net.is_some() && net != init_net {
            parts.push("own network namespace".into());
        }
        parts.join("; ")
    }
}

/// The worker's seccomp filter (Linux, x86_64 and aarch64): a deny list of
/// what a file parser never needs. Every denied call fails with `EPERM`
/// (`ENOSYS` for `clone3`, so libc falls back to `clone`, checked below).
#[cfg(target_os = "linux")]
pub mod seccomp {
    use std::io;

    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH: u32 = 0xC000_003E;
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH: u32 = 0xC000_00B7;

    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JEQ_K: u16 = 0x15;
    const BPF_JSET_K: u16 = 0x45;
    const BPF_RET_K: u16 = 0x06;
    const RET_ALLOW: u32 = 0x7fff_0000;
    const RET_KILL: u32 = 0x8000_0000; // SECCOMP_RET_KILL_PROCESS
    const RET_ERRNO: u32 = 0x0005_0000;

    fn stmt(code: u16, k: u32) -> libc::sock_filter {
        libc::sock_filter { code, jt: 0, jf: 0, k }
    }
    fn jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
        libc::sock_filter { code, jt, jf, k }
    }

    /// Calls refused outright.
    fn denied() -> Vec<libc::c_long> {
        let mut v = vec![
            libc::SYS_socket,
            libc::SYS_socketpair,
            libc::SYS_connect,
            libc::SYS_bind,
            libc::SYS_listen,
            libc::SYS_accept,
            libc::SYS_accept4,
            libc::SYS_sendto,
            libc::SYS_sendmsg,
            libc::SYS_recvfrom,
            libc::SYS_recvmsg,
            libc::SYS_execve,
            libc::SYS_execveat,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_chroot,
            libc::SYS_pivot_root,
            libc::SYS_open_by_handle_at,
            libc::SYS_kexec_load,
            libc::SYS_init_module,
            libc::SYS_finit_module,
            libc::SYS_delete_module,
            libc::SYS_bpf,
            libc::SYS_perf_event_open,
            libc::SYS_userfaultfd,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_io_uring_setup,
            libc::SYS_setuid,
            libc::SYS_setgid,
            libc::SYS_setresuid,
            libc::SYS_setresgid,
            libc::SYS_setreuid,
            libc::SYS_setregid,
            libc::SYS_setgroups,
            libc::SYS_unlinkat,
            libc::SYS_renameat2,
            libc::SYS_linkat,
            libc::SYS_symlinkat,
            libc::SYS_mkdirat,
            libc::SYS_fchmodat,
            libc::SYS_fchownat,
            libc::SYS_kill,
            libc::SYS_tkill,
        ];
        #[cfg(target_arch = "x86_64")]
        v.extend([
            libc::SYS_fork,
            libc::SYS_vfork,
            libc::SYS_unlink,
            libc::SYS_rename,
            libc::SYS_link,
            libc::SYS_symlink,
            libc::SYS_mkdir,
            libc::SYS_chmod,
            libc::SYS_chown,
            libc::SYS_creat,
        ]);
        v
    }

    /// The BPF program.
    pub fn program() -> Vec<libc::sock_filter> {
        // seccomp_data: nr @0, arch @4, args[i] @16 + 8 i (low 32 bits first on both arches).
        let arg_lo = |i: u32| 16 + 8 * i;
        let errno = |e: i32| RET_ERRNO | (e as u32 & 0xffff);
        let mut p = vec![stmt(BPF_LD_W_ABS, 4), jump(BPF_JEQ_K, AUDIT_ARCH, 1, 0), stmt(BPF_RET_K, RET_KILL), stmt(BPF_LD_W_ABS, 0)];
        for nr in denied() {
            p.push(jump(BPF_JEQ_K, nr as u32, 0, 1));
            p.push(stmt(BPF_RET_K, errno(libc::EPERM)));
        }
        // clone3 hides its flags in memory: refuse it so libc uses clone.
        p.push(jump(BPF_JEQ_K, libc::SYS_clone3 as u32, 0, 1));
        p.push(stmt(BPF_RET_K, errno(libc::ENOSYS)));
        // clone: threads only.
        p.push(jump(BPF_JEQ_K, libc::SYS_clone as u32, 0, 4));
        p.push(stmt(BPF_LD_W_ABS, arg_lo(0)));
        p.push(jump(BPF_JSET_K, libc::CLONE_THREAD as u32, 0, 1));
        p.push(stmt(BPF_RET_K, RET_ALLOW));
        p.push(stmt(BPF_RET_K, errno(libc::EPERM)));
        // Opening for writing: refused. (Reading is harmless as `nobody`.)
        let write_flags = (libc::O_WRONLY | libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC | libc::O_APPEND) as u32;
        p.push(stmt(BPF_LD_W_ABS, 0));
        p.push(jump(BPF_JEQ_K, libc::SYS_openat as u32, 0, 4));
        p.push(stmt(BPF_LD_W_ABS, arg_lo(2)));
        p.push(jump(BPF_JSET_K, write_flags, 0, 1));
        p.push(stmt(BPF_RET_K, errno(libc::EACCES)));
        p.push(stmt(BPF_RET_K, RET_ALLOW));
        #[cfg(target_arch = "x86_64")]
        {
            p.push(jump(BPF_JEQ_K, libc::SYS_open as u32, 0, 4));
            p.push(stmt(BPF_LD_W_ABS, arg_lo(1)));
            p.push(jump(BPF_JSET_K, write_flags, 0, 1));
            p.push(stmt(BPF_RET_K, errno(libc::EACCES)));
            p.push(stmt(BPF_RET_K, RET_ALLOW));
        }
        p.push(stmt(BPF_RET_K, RET_ALLOW));
        p
    }

    pub fn install() -> io::Result<()> {
        let prog = program();
        let fprog = libc::sock_fprog { len: prog.len() as u16, filter: prog.as_ptr() as *mut libc::sock_filter };
        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &raw const fprog) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        /// In a child process: after the filter, sockets, exec and writable
        /// opens fail while reading and threads still work.
        #[test]
        fn the_filter_refuses_what_a_parser_never_needs() {
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0);
            if pid == 0 {
                let code = (|| {
                    super::install().ok()?;
                    let s = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
                    if s != -1 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
                        return Some(2);
                    }
                    if std::fs::File::create("/tmp/kq-seccomp-should-not-exist").is_ok() {
                        return Some(3);
                    }
                    if std::fs::read("/proc/self/status").is_err() {
                        return Some(4);
                    }
                    if std::thread::spawn(|| 7).join().ok()? != 7 {
                        return Some(5);
                    }
                    if std::process::Command::new("/bin/true").status().is_ok() {
                        return Some(6);
                    }
                    Some(0)
                })()
                .unwrap_or(1);
                unsafe { libc::_exit(code) };
            }
            let mut status = 0;
            unsafe { libc::waitpid(pid, &mut status, 0) };
            assert!(libc::WIFEXITED(status), "child died: {status}");
            assert_eq!(libc::WEXITSTATUS(status), 0, "1 install, 2 socket, 3 create, 4 read, 5 thread, 6 exec");
        }
    }
}

// ---------------------------------------------------------------- macOS

/// The Seatbelt profile the macOS worker applies to itself once it has
/// started (its own binary and libraries are already loaded): nothing is
/// allowed unless listed. It may read the system's own libraries (lazy
/// loads), allocate executable memory for the rule engine's compiled code,
/// and use the pipes it was started with; no network, no files written, no
/// new processes, no Mach services.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub const MACOS_PROFILE: &str = r#"(version 1)
(deny default)
(allow process-info* (target self))
(allow signal (target self))
(allow sysctl-read)
(allow file-read* (subpath "/usr/lib") (subpath "/System/Library") (literal "/dev/urandom") (literal "/dev/null"))
(allow file-read-metadata (literal "/") (literal "/usr") (literal "/System"))
(allow dynamic-code-generation)
"#;

#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::{CStr, CString, c_char, c_int};
    use std::io::{self, Read, Write};
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::{Command, Stdio};

    unsafe extern "C" {
        // libsystem_sandbox, part of libSystem. Deprecated in the headers but
        // still how a process confines itself with its own profile.
        fn sandbox_init(profile: *const c_char, flags: u64, errorbuf: *mut *mut c_char) -> c_int;
        fn sandbox_free_error(errorbuf: *mut c_char);
    }

    pub struct Child(std::process::Child);

    impl Child {
        pub fn pid(&self) -> u32 {
            self.0.id()
        }
        pub fn running(&mut self) -> bool {
            matches!(self.0.try_wait(), Ok(None))
        }
        pub fn kill(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
        pub fn exit_note(&mut self) -> String {
            std::thread::sleep(std::time::Duration::from_millis(100));
            match self.0.try_wait() {
                Ok(Some(s)) => format!(" ({s})"),
                _ => String::new(),
            }
        }
    }

    impl Drop for Child {
        fn drop(&mut self) {
            self.kill();
        }
    }

    /// `nobody` and `nobody`'s group on macOS (-2 as unsigned).
    const NOBODY: libc::uid_t = 0xFFFF_FFFE;
    const NOGROUP: libc::gid_t = 0xFFFF_FFFE;

    type Pipes = (Child, Box<dyn Write + Send>, Box<dyn Read + Send>, Box<dyn Read + Send>);

    pub fn spawn_inner(exe: &Path, args: &[&str]) -> io::Result<Pipes> {
        let mut cmd = Command::new(exe);
        cmd.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).env_clear().current_dir("/");
        let root = unsafe { libc::geteuid() } == 0;
        // Runs in the child between fork and exec: only async-signal-safe calls.
        unsafe {
            cmd.pre_exec(move || {
                let check = |rc: libc::c_int| if rc == -1 { Err(io::Error::last_os_error()) } else { Ok(()) };
                let nothing = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
                check(libc::setrlimit(libc::RLIMIT_CORE, &nothing))?;
                check(libc::setrlimit(libc::RLIMIT_FSIZE, &nothing))?;
                let files = libc::rlimit { rlim_cur: 64, rlim_max: 64 };
                check(libc::setrlimit(libc::RLIMIT_NOFILE, &files))?;
                if root {
                    check(libc::setgroups(0, std::ptr::null()))?;
                    check(libc::setgid(NOGROUP))?;
                    check(libc::setuid(NOBODY))?;
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn()?;
        let stdin = child.stdin.take().ok_or_else(|| io::Error::other("no stdin"))?;
        let stdout = child.stdout.take().ok_or_else(|| io::Error::other("no stdout"))?;
        let stderr = child.stderr.take().ok_or_else(|| io::Error::other("no stderr"))?;
        Ok((Child(child), Box::new(stdin), Box::new(stdout), Box::new(stderr)))
    }

    /// In the worker: the Seatbelt profile ([`super::MACOS_PROFILE`]).
    fn apply_profile(profile: &str) -> io::Result<()> {
        let profile = CString::new(profile).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let mut err: *mut c_char = std::ptr::null_mut();
        // SAFETY: a NUL-terminated profile; `err` is freed with the matching call.
        let rc = unsafe { sandbox_init(profile.as_ptr(), 0, &mut err) };
        let why = if err.is_null() { "unknown error".to_string() } else { unsafe { CStr::from_ptr(err) }.to_string_lossy().into_owned() };
        if !err.is_null() {
            unsafe { sandbox_free_error(err) };
        }
        if rc != 0 {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("cannot enable Seatbelt: {why}")));
        }
        Ok(())
    }

    pub fn lock_down_self() -> io::Result<String> {
        let uid = unsafe { libc::getuid() };
        apply_profile(super::MACOS_PROFILE)?;
        Ok(format!("uid {uid}; seatbelt: no network, file writes, new processes or Mach services"))
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn invalid_profile_returns_an_error() {
            let error = super::apply_profile("(version 1)\n(allow khandaq-invalid-operation)").unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            assert!(error.to_string().contains("cannot enable Seatbelt"));
        }

        // Confine a fresh test process; the main test runner remains unrestricted.
        #[test]
        fn seatbelt_probe_child() {
            let Some(path) = std::env::var_os("KHANDAQ_SEATBELT_PROBE") else { return };
            let address = std::env::var("KHANDAQ_SEATBELT_ADDRESS").unwrap().parse().unwrap();
            super::lock_down_self().expect("Seatbelt enabled");
            // Seatbelt permits socket creation; bind/connect enforce network access.
            assert!(std::net::TcpListener::bind("127.0.0.1:0").is_err(), "Seatbelt allowed a listener");
            assert!(
                std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_secs(2)).is_err(),
                "Seatbelt allowed a network connection"
            );
            assert!(std::fs::File::create(path).is_err(), "Seatbelt allowed a file write");
            assert!(std::process::Command::new("/usr/bin/true").status().is_err(), "Seatbelt allowed a new process");
            assert!(std::fs::read("/dev/null").is_ok(), "allowed system reads still work");
        }

        #[test]
        fn seatbelt_refuses_network_writes_and_exec() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("must-not-exist");
            // A reachable loopback endpoint distinguishes denial from a closed port.
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "worker::sandbox::imp::tests::seatbelt_probe_child", "--nocapture"])
                .env("KHANDAQ_SEATBELT_PROBE", &path)
                .env("KHANDAQ_SEATBELT_ADDRESS", listener.local_addr().unwrap().to_string())
                .status()
                .unwrap();
            assert!(status.success(), "sandbox probe failed: {status}");
            assert!(!path.exists(), "sandbox probe wrote a file");
        }
    }
}

// ---------------------------------------------------------------- elsewhere

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod imp {
    use std::io::{self, Read, Write};
    use std::path::Path;
    use std::process::{Command, Stdio};

    pub struct Child(std::process::Child);

    impl Child {
        pub fn pid(&self) -> u32 {
            self.0.id()
        }
        pub fn running(&mut self) -> bool {
            matches!(self.0.try_wait(), Ok(None))
        }
        pub fn kill(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
        pub fn exit_note(&mut self) -> String {
            String::new()
        }
    }

    type Pipes = (Child, Box<dyn Write + Send>, Box<dyn Read + Send>, Box<dyn Read + Send>);

    pub fn spawn_inner(exe: &Path, args: &[&str]) -> io::Result<Pipes> {
        let mut child = Command::new(exe).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        let stdin = child.stdin.take().ok_or_else(|| io::Error::other("no stdin"))?;
        let stdout = child.stdout.take().ok_or_else(|| io::Error::other("no stdout"))?;
        let stderr = child.stderr.take().ok_or_else(|| io::Error::other("no stderr"))?;
        Ok((Child(child), Box::new(stdin), Box::new(stdout), Box::new(stderr)))
    }

    pub fn lock_down_self() -> String {
        "separate process, no extra confinement on this platform".into()
    }
}

#[cfg(test)]
mod macos_profile_tests {
    #[test]
    fn profile_denies_by_default_and_allows_no_network_writes_or_exec() {
        let p = super::MACOS_PROFILE;
        assert!(p.starts_with("(version 1)\n(deny default)"));
        for allowed in p.lines().filter(|l| l.starts_with("(allow")) {
            for bad in ["network", "file-write", "process-exec", "process-fork", "mach-lookup", "iokit"] {
                assert!(!allowed.contains(bad), "{allowed}");
            }
        }
        assert_eq!(p.matches('(').count(), p.matches(')').count(), "balanced");
    }
}
