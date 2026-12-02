//! Fills a [`Snapshot`] from the current machine.

use crate::catalogue::Catalogue;
use crate::detect::Detection;
use crate::procs::ProcessTable;
use crate::snapshot::Snapshot;

#[cfg(windows)]
pub fn snapshot(catalogue: &Catalogue, table: &mut ProcessTable) -> Snapshot {
    use crate::win;
    Snapshot {
        installed: win::installed(),
        services: win::services(),
        processes: table.snapshot(),
        autostart: win::autostart(),
        connections: win::connections(),
        resolved: win::resolved(catalogue),
    }
}

#[cfg(target_os = "linux")]
pub fn snapshot(_catalogue: &Catalogue, table: &mut ProcessTable) -> Snapshot {
    use crate::linux;
    Snapshot {
        installed: linux::installed(),
        services: linux::services(),
        processes: table.snapshot(),
        autostart: linux::autostart(),
        connections: linux::connections(),
        // No system-wide DNS cache we can read cheaply; domain matching is Windows-only.
        resolved: Vec::new(),
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn snapshot(_catalogue: &Catalogue, _table: &mut ProcessTable) -> Snapshot {
    Snapshot::default()
}

/// Adds the Authenticode signer of each matched process image (Windows only;
/// done after matching so we verify a handful of files, not every process).
pub fn add_signers(detections: &mut [Detection<'_>]) {
    #[cfg(windows)]
    for det in detections.iter_mut() {
        for p in det.processes.iter_mut() {
            if let Some(exe) = p.exe.as_deref() {
                p.signer = Some(crate::win::signer(exe).unwrap_or_else(|| "no embedded signature".into()));
            }
        }
    }
    #[cfg(not(windows))]
    let _ = detections;
}
