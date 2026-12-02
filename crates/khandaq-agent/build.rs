include!("../../packaging/windows/versioninfo.rs");

fn main() {
    embed_version_info("khandaq-agent", "Al-Khandaq Security Posture Agent");
}
