//! Windows service host: `khandaq-fleet serve --service ...` registered with
//! `sc.exe create` (see docs/DEPLOY.md). Stops gracefully on Stop/Shutdown.

use std::ffi::OsString;
use std::sync::OnceLock;
use std::sync::mpsc;
use std::time::Duration;

use windows_service::service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

use crate::ServeArgs;

const NAME: &str = "khandaq-fleet";
static ARGS: OnceLock<ServeArgs> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

pub fn run(args: ServeArgs) -> Result<(), String> {
    let _ = ARGS.set(args);
    service_dispatcher::start(NAME, ffi_service_main).map_err(|e| format!("service dispatcher: {e}"))
}

fn status(state: ServiceState, accept: ServiceControlAccept, code: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(code),
        checkpoint: 0,
        wait_hint: Duration::from_secs(15),
        process_id: None,
    }
}

fn service_main(_: Vec<OsString>) {
    let (tx, rx) = mpsc::channel::<()>();
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = tx.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(handle) = service_control_handler::register(NAME, handler) else { return };
    let _ = handle.set_service_status(status(ServiceState::StartPending, ServiceControlAccept::empty(), 0));

    let code = match serve(rx, &handle) {
        Ok(()) => 0,
        Err(e) => {
            tracing::error!(error = %e, "khandaq-fleet service failed");
            1
        }
    };
    let _ = handle.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty(), code));
}

fn serve(stop: mpsc::Receiver<()>, handle: &service_control_handler::ServiceStatusHandle) -> Result<(), String> {
    let args = ARGS.get().ok_or("no arguments")?.clone();
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    rt.block_on(async {
        let running = khandaq_fleet::start(crate::options(&args)).await?;
        crate::announce(&running, &args);
        let _ = handle.set_service_status(status(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN, 0));
        let _ = tokio::task::spawn_blocking(move || stop.recv()).await;
        let _ = handle.set_service_status(status(ServiceState::StopPending, ServiceControlAccept::empty(), 0));
        running.shutdown();
        let _ = running.task.await;
        Ok(())
    })
}
