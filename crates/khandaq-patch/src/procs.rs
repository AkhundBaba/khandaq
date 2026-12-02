//! Names of running processes, lowercase and without `.exe`, for "close it
//! first" warnings. Best-effort: an empty list when they cannot be read.

use std::collections::BTreeSet;

#[cfg(windows)]
pub fn running() -> BTreeSet<String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
    };

    let mut names = BTreeSet::new();
    // SAFETY: the snapshot handle is closed below; the entry is sized as required.
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else { return names };
        let mut entry = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut ok = Process32FirstW(snap, &mut entry).is_ok();
        while ok {
            let len = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
            names.insert(normalise(&String::from_utf16_lossy(&entry.szExeFile[..len])));
            ok = Process32NextW(snap, &mut entry).is_ok();
        }
        let _ = CloseHandle(snap);
    }
    names
}

#[cfg(not(windows))]
pub fn running() -> BTreeSet<String> {
    let Ok(dir) = std::fs::read_dir("/proc") else { return BTreeSet::new() };
    dir.flatten()
        .filter(|e| e.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit()))
        .filter_map(|e| std::fs::read_to_string(e.path().join("comm")).ok())
        .map(|n| normalise(n.trim()))
        .collect()
}

pub fn normalise(name: &str) -> String {
    let lower = name.to_lowercase();
    lower.strip_suffix(".exe").map(str::to_string).unwrap_or(lower)
}

/// The first of `candidates` that is running, if any.
pub fn first_running<'a>(running: &BTreeSet<String>, candidates: &'a [String]) -> Option<&'a str> {
    candidates.iter().find(|c| running.contains(*c)).map(String::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_normalised_names() {
        let running: BTreeSet<String> = ["EXCEL.EXE", "explorer.exe", "firefox"].iter().map(|n| normalise(n)).collect();
        assert_eq!(first_running(&running, &["winword".into(), "excel".into()]), Some("excel"));
        assert_eq!(first_running(&running, &["firefox".into()]), Some("firefox"));
        assert_eq!(first_running(&running, &["chrome".into()]), None);
    }
}
