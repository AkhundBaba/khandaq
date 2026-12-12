// Windows version resource (Properties > Details, Task Manager, Add/Remove
// Programs, SmartScreen and EDR inventories) and the Al-Khandaq logo (Explorer,
// Task Manager, Services) for each program Al-Khandaq ships. Included with `include!` by the build.rs of khandaq-agent,
// khandaq-cli, khandaq-tray and khandaq-av (scan worker); khandaq-app gets its
// resource from tauri-build (bundle.publisher in tauri.conf.json).
// Nothing happens when the target is not Windows.

/// Writes a VERSIONINFO and an ICON resource for `bin` and links them into that binary only.
fn embed_version_info(bin: &str, description: &str) {
    println!("cargo:rerun-if-changed=../../packaging/windows/versioninfo.rs");
    println!("cargo:rerun-if-changed=../khandaq-app/icons/icon.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let version = std::env::var("CARGO_PKG_VERSION").expect("cargo sets CARGO_PKG_VERSION");
    let mut parts = version.split(['.', '-', '+']).map(|p| p.parse::<u16>().unwrap_or(0));
    let (major, minor, patch) = (parts.next().unwrap_or(0), parts.next().unwrap_or(0), parts.next().unwrap_or(0));
    // RC string literals: a doubled quote is a quote; keep the text ASCII.
    let q = |s: &str| s.replace('"', "\"\"");
    let manifest = std::env::var("CARGO_MANIFEST_DIR").expect("cargo sets CARGO_MANIFEST_DIR");
    // Every program crate sits next to khandaq-app; the shell shows the lowest-numbered icon.
    let icon = std::path::Path::new(&manifest).join("../khandaq-app/icons/icon.ico");
    let icon = icon.to_str().expect("the icon's path is valid UTF-8").replace('\\', "\\\\");
    let rc = format!(
        r#"1 ICON "{icon}"
1 VERSIONINFO
FILEVERSION {major},{minor},{patch},0
PRODUCTVERSION {major},{minor},{patch},0
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904b0"
        BEGIN
            VALUE "CompanyName", "Akhund Baba"
            VALUE "FileDescription", "{desc}"
            VALUE "FileVersion", "{version}"
            VALUE "InternalName", "{bin}"
            VALUE "LegalCopyright", "Copyright (C) 2026 Akhund Baba"
            VALUE "OriginalFilename", "{bin}.exe"
            VALUE "ProductName", "Al-Khandaq"
            VALUE "ProductVersion", "{version}"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x409, 1200
    END
END
"#,
        desc = q(description),
        version = q(&version),
        bin = q(bin),
        icon = q(&icon),
    );
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("cargo sets OUT_DIR")).join(format!("{bin}-version.rc"));
    std::fs::write(&out, rc).expect("write the version resource script");
    embed_resource::compile_for(&out, [bin], embed_resource::NONE).manifest_optional().expect("compile the version and icon resource (rc.exe from the Windows SDK)");
}
