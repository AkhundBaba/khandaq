//! Windows service plumbing: install/uninstall/start/stop through the SCM and
//! the service entry point (`khandaq-agent service run`, launched by the SCM).

use std::ffi::OsString;
use std::sync::{Arc, OnceLock, mpsc};
use std::time::{Duration, Instant};

use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::agent::{self, Command};
use crate::paths::Paths;
use crate::{config, logging};

pub const SERVICE_NAME: &str = khandaq_core::agent_link::WINDOWS_SERVICE;
const DISPLAY_NAME: &str = "Al-Khandaq Security Posture Agent";
const DESCRIPTION: &str = "Continuously checks this computer's security posture and reports it to the Al-Khandaq tray icon.";

type BoxError = Box<dyn std::error::Error>;

pub fn install() -> Result<(), BoxError> {
    let exe = std::env::current_exe()?;
    if let Some(pf) = std::env::var_os("ProgramFiles")
        && !exe.starts_with(&pf)
    {
        eprintln!(
            "warning: {} is not under {}. A LocalSystem service must run from a folder only \
             administrators can write to; copy it to Program Files first.",
            exe.display(),
            pf.to_string_lossy()
        );
    }
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec!["service".into(), "run".into()],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let service = manager.create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)?;
    service.set_description(DESCRIPTION)?;
    let restart = ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(60) };
    service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart.clone(), restart.clone(), restart]),
    })?;
    println!("installed service {SERVICE_NAME}; start it with `khandaq-agent service start`");
    Ok(())
}

pub fn uninstall() -> Result<(), BoxError> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|error| format!("connect to service manager for uninstall: {error:?}"))?;
    let service = manager
        .open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE)
        .map_err(|error| format!("open {SERVICE_NAME} for uninstall: {error:?}"))?;
    let state = service.query_status().map_err(|error| format!("query {SERVICE_NAME} before uninstall: {error:?}"))?.current_state;
    if state != ServiceState::Stopped {
        // `service stop` is asynchronous. A caller may already have sent it,
        // and SCM rejects a second stop while the first one is pending.
        if state != ServiceState::StopPending
            && let Err(error) = service.stop()
        {
            // SCM can still report Running briefly after accepting another
            // caller's stop. 1061/1062 mean to wait, not to send more controls.
            let stopping = matches!(&error, windows_service::Error::Winapi(io)
                if matches!(io.raw_os_error(), Some(1061 | 1062)));
            if !stopping && !matches!(service.query_status()?.current_state, ServiceState::Stopped | ServiceState::StopPending) {
                return Err(format!("request {SERVICE_NAME} stop during uninstall: {error:?}").into());
            }
        }
        // The initial scan has bounded per-check probes and shutdown also
        // drains monitors/actions. Allow that work to finish without deleting
        // a running service or forcing its process to exit.
        let deadline = Instant::now() + Duration::from_secs(180);
        while service.query_status()?.current_state != ServiceState::Stopped {
            if Instant::now() >= deadline {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("service {SERVICE_NAME} did not stop within 180 seconds; not deleting it"),
                )
                .into());
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    service.delete().map_err(|error| format!("delete stopped service {SERVICE_NAME}: {error:?}"))?;
    println!("uninstalled service {SERVICE_NAME}");
    Ok(())
}

pub fn start() -> Result<(), BoxError> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    manager.open_service(SERVICE_NAME, ServiceAccess::START)?.start::<&str>(&[])?;
    println!("started service {SERVICE_NAME}");
    Ok(())
}

pub fn stop() -> Result<(), BoxError> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    manager.open_service(SERVICE_NAME, ServiceAccess::STOP)?.stop()?;
    println!("stop requested for service {SERVICE_NAME}");
    Ok(())
}

define_windows_service!(ffi_service_main, service_main);

/// Hands the process to the SCM dispatcher; returns when the service stops.
pub fn run_dispatcher() -> windows_service::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}

fn service_main(_args: Vec<OsString>) {
    let paths = Paths::system();
    let mut loaded = config::Loaded::load(&config::default_path());
    let policy = khandaq_core::managed::current();
    let policy_problems = loaded.config.apply_policy(&policy);
    // Lock the data folder down before the first write or log line (see
    // `paths`). If it cannot be made safe, stop: logging there could itself
    // be redirected.
    let notes = match paths.prepare(true) {
        Ok(notes) => notes,
        Err(e) => {
            let message = format!("could not secure the data directory {}: {e}", paths.root().display());
            crate::paths::report_refusal(&message);
            report_failure(&message);
            return;
        }
    };
    let _log_guard = logging::init(paths.log_dir(), false, &loaded.config.retention);
    crate::crash::install(&paths);
    for note in notes {
        tracing::warn!("data directory: {note}");
    }
    if let Some(problem) = &loaded.problem {
        tracing::error!(config = %loaded.path.display(), %problem, "agent.toml is not used; running on defaults (finding agent.config.invalid)");
    }
    loaded.config.apply_proxy();
    crate::start_siem(&loaded, &policy, &policy_problems);
    if let Err(e) = run_service(&paths, &loaded, &policy) {
        tracing::error!(error = %e, "service failed");
    }
}

/// Tells the SCM the service stopped with an error, so it shows in the
/// service's status and event log, when the log folder cannot be used.
fn report_failure(message: &str) {
    eprintln!("{message}");
    if let Ok(handle) = service_control_handler::register(SERVICE_NAME, |_| ServiceControlHandlerResult::NotImplemented) {
        let _ = handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::ServiceSpecific(1),
            checkpoint: 0,
            wait_hint: Duration::ZERO,
            process_id: None,
        });
    }
}

fn run_service(paths: &Paths, loaded: &config::Loaded, policy: &khandaq_core::managed::ManagedPolicy) -> Result<(), BoxError> {
    let (tx, rx) = mpsc::channel();
    let stop_tx = tx.clone();
    let control_status = Arc::new(OnceLock::<service_control_handler::ServiceStatusHandle>::new());
    let control_status_in_handler = control_status.clone();
    let status_handle = service_control_handler::register(SERVICE_NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            // Acknowledge the control before waiting for scans/cleanup. Leaving
            // SCM at Running makes subsequent stop/removal controls fail.
            if let Some(handle) = control_status_in_handler.get() {
                let _ = handle.set_service_status(ServiceStatus {
                    service_type: ServiceType::OWN_PROCESS,
                    current_state: ServiceState::StopPending,
                    controls_accepted: ServiceControlAccept::empty(),
                    exit_code: ServiceExitCode::Win32(0),
                    checkpoint: 1,
                    wait_hint: Duration::from_secs(180),
                    process_id: None,
                });
            }
            let _ = stop_tx.send(Command::Stop);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    let _ = control_status.set(status_handle);
    let set_state = |state: ServiceState, code: u32| {
        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: 0,
            wait_hint: Duration::from_secs(if state == ServiceState::StopPending { 60 } else { 0 }),
            process_id: None,
        })
    };

    let (shared, hosted) = crate::host(paths, loaded, tx);
    // Keeps retrying if someone else holds the pipe name, instead of exiting.
    crate::start_ipc(&shared);

    set_state(ServiceState::Running, 0)?;
    agent::run(paths, rx, &shared, hosted, &crate::options(paths, loaded, policy, false));
    crate::stop_siem();
    set_state(ServiceState::Stopped, 0)?;
    Ok(())
}
