//! Tauri's build step, plus the build stamp the About screen shows:
//! `KHANDAQ_GIT_HASH` (short commit, `+dirty` with local changes) and
//! `KHANDAQ_BUILD_DATE` (the commit's date, so rebuilding the same commit
//! gives the same stamp). Both are "unknown" outside a git checkout.
//!
//! Also copies Akhund Baba's licensed Bahij TheSansArabic web fonts from
//! `KHANDAQ_LICENSED_FONTS_DIR` into `ui/fonts/licensed/` (git-ignored; the
//! files must never be committed) and sets `KHANDAQ_LICENSED_FONTS` to 1 when
//! they are there, so About credits them. Without them Pashto and Dari fall
//! back to Noto Naskh Arabic.

use std::path::Path;
use std::process::Command;

const BAHIJ_WEIGHTS: [&str; 5] = ["Light", "Plain", "SemiBold", "Bold", "Black"];

fn licensed_fonts(dest: &Path) -> bool {
    println!("cargo:rerun-if-env-changed=KHANDAQ_LICENSED_FONTS_DIR");
    let _ = std::fs::create_dir_all(dest);
    let files: Vec<String> = BAHIJ_WEIGHTS.iter().map(|w| format!("BahijTheSansArabic-{w}.woff2")).collect();
    if let Some(src) = std::env::var_os("KHANDAQ_LICENSED_FONTS_DIR") {
        for name in &files {
            let from = Path::new(&src).join(name);
            if from.is_file() {
                println!("cargo:rerun-if-changed={}", from.display());
                if let Err(e) = std::fs::copy(&from, dest.join(name)) {
                    println!("cargo:warning=could not copy {}: {e}", from.display());
                }
            }
        }
    }
    println!("cargo:rerun-if-changed={}", dest.display());
    files.iter().all(|name| dest.join(name).is_file())
}

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    let text = String::from_utf8(out.stdout).ok()?.trim().to_owned();
    (out.status.success() && !text.is_empty()).then_some(text)
}

fn main() {
    let hash = git(&["rev-parse", "--short=12", "HEAD"]).unwrap_or_else(|| "unknown".into());
    let dirty = git(&["status", "--porcelain", "--untracked-files=no"]).is_some();
    let date = git(&["log", "-1", "--format=%cs"]).unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=KHANDAQ_GIT_HASH={hash}{}", if dirty { "+dirty" } else { "" });
    println!("cargo:rustc-env=KHANDAQ_BUILD_DATE={date}");
    if let Some(dir) = git(&["rev-parse", "--absolute-git-dir"]) {
        println!("cargo:rerun-if-changed={dir}/HEAD");
        println!("cargo:rerun-if-changed={dir}/index");
    }
    let fonts = licensed_fonts(Path::new("ui/fonts/licensed"));
    println!("cargo:rustc-env=KHANDAQ_LICENSED_FONTS={}", u8::from(fonts));
    tauri_build::build();
}
