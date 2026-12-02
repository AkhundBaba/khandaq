//! Copies Akhund Baba's licensed Bahij TheSansArabic web fonts from
//! `KHANDAQ_LICENSED_FONTS_DIR` into `assets/fonts/licensed/` (git-ignored; the
//! files must never be committed) and generates the table that serves them as
//! `/static/fonts/licensed/*`. Without them Pashto and Dari fall back to Noto
//! Naskh Arabic (the browser simply gets a 404 for these faces).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

const BAHIJ_WEIGHTS: [&str; 5] = ["Light", "Plain", "SemiBold", "Bold", "Black"];

fn main() {
    println!("cargo:rerun-if-env-changed=KHANDAQ_LICENSED_FONTS_DIR");
    let dest = Path::new("assets/fonts/licensed");
    let _ = std::fs::create_dir_all(dest);
    let names: Vec<String> = BAHIJ_WEIGHTS.iter().map(|w| format!("BahijTheSansArabic-{w}.woff2")).collect();
    if let Some(src) = std::env::var_os("KHANDAQ_LICENSED_FONTS_DIR") {
        for name in &names {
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

    let mut table = String::from("pub const LICENSED_FONTS: &[(&str, &[u8])] = &[\n");
    for name in &names {
        let path: PathBuf = std::fs::canonicalize(dest.join(name)).unwrap_or_default();
        if path.is_file() {
            let _ = writeln!(table, "    ({:?}, include_bytes!({:?})),", format!("fonts/licensed/{name}"), path);
        }
    }
    table.push_str("];\n");
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR")).join("licensed_fonts.rs");
    std::fs::write(out, table).expect("write licensed_fonts.rs");
}
