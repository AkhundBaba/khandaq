//! The native "choose a file or folder" dialog, for "Scan a folder or file".
//! Returns the chosen path, or `None` when the person cancels. The path goes
//! to the agent as the `path` argument of a scan plan, which the agent
//! checks again; nothing here reads or changes the file.
//!
//! Windows: the shell's `IFileOpenDialog` on its own STA thread.
//! Linux: `zenity` when installed (GNOME's dialog helper); otherwise an
//! error, and the page keeps its text field.

#[cfg(windows)]
pub fn pick(folder: bool) -> Result<Option<String>, String> {
    std::thread::spawn(move || unsafe { win::pick(folder) }).join().map_err(|_| "the dialog crashed".to_string())?
}

#[cfg(windows)]
mod win {
    use windows::Win32::Foundation::ERROR_CANCELLED;
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize,
    };
    use windows::Win32::UI::Shell::{FOS_FORCEFILESYSTEM, FOS_PICKFOLDERS, FileOpenDialog, IFileOpenDialog, SIGDN_FILESYSPATH};

    pub unsafe fn pick(folder: bool) -> Result<Option<String>, String> {
        unsafe {
            let init = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let result = (|| {
                let dlg: IFileOpenDialog = CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).map_err(|e| e.to_string())?;
                let opts = dlg.GetOptions().map_err(|e| e.to_string())?;
                let opts = if folder { opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM } else { opts | FOS_FORCEFILESYSTEM };
                dlg.SetOptions(opts).map_err(|e| e.to_string())?;
                if let Err(e) = dlg.Show(None) {
                    return if e.code() == ERROR_CANCELLED.to_hresult() { Ok(None) } else { Err(e.to_string()) };
                }
                let item = dlg.GetResult().map_err(|e| e.to_string())?;
                let name = item.GetDisplayName(SIGDN_FILESYSPATH).map_err(|e| e.to_string())?;
                let path = name.to_string().map_err(|e| e.to_string());
                CoTaskMemFree(Some(name.0 as *const _));
                path.map(Some)
            })();
            if init.is_ok() {
                CoUninitialize();
            }
            result
        }
    }
}

#[cfg(not(windows))]
pub fn pick(folder: bool) -> Result<Option<String>, String> {
    let zenity = ["/usr/bin/zenity", "/bin/zenity"]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
        .ok_or("no file dialog (zenity) is installed")?;
    let mut cmd = std::process::Command::new(zenity);
    cmd.arg("--file-selection");
    if folder {
        cmd.arg("--directory");
    }
    let out = cmd.output().map_err(|e| e.to_string())?;
    // zenity exits 1 when cancelled.
    if !out.status.success() {
        return Ok(None);
    }
    let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok((!p.is_empty()).then_some(p))
}
