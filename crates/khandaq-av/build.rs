include!("../../packaging/windows/versioninfo.rs");

fn main() {
    embed_version_info("khandaq-scan-worker", "Al-Khandaq sandboxed scan worker");
}
