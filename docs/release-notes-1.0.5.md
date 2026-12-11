# Al-Khandaq 1.0.5 — build fix for developers

1.0.5 is a patch release for Windows, Linux and macOS. Its main fix is for
developers: in 1.0.4, ransomware protection could mistake a Rust (or C/C++)
build for encryption, freeze the build and quarantine `rustc.exe` out of the
toolchain. Compiler and linker output written in place (`.rlib`, `.rmeta`,
`.o`, `.obj`, `.pdb`, `.a`, `.lib`, `.ilk`) and Cargo's `target/` build
folders are no longer counted. Archives such as `.zip` and `.gz` still count,
so ransomware that packs your files in place is still caught.

A program you allowed, or excluded by path or SHA-256, is now left alone by
every ransomware response (freeze, stop and quarantine), including one that
was already detected.

Security fixes in libraries: Wasmtime 48.0.11, which the YARA-X scanner
uses, fixes 14 RustSec advisories (RUSTSEC-2026-0633 to -0643 and -0646 to
-0648), and serde_json 1.0.157 fixes RUSTSEC-2026-0649 and -0650.

Also in this release: storage health checks (low free space, the operating
system's own automatic cleanup, space taken by temporary files and caches;
Al-Khandaq never deletes files itself), a tray icon on Windows and Linux that
shows the state with a badge shape as well as colour, and library upgrades (windows 0.101,
notify 9, toml 1.1, yaml-rust2 0.13, axum-server 0.9 and others; serde and
ecdsa move off yanked versions). The full
list is in [CHANGELOG.md](../CHANGELOG.md).

**Who should update:** everyone on 1.0.4, and soonest anyone who builds
software on a protected machine. If 1.0.4 quarantined `rustc.exe` or another
toolchain file, update first, then restore it in Protection, "Quarantine and
detections", or reinstall the toolchain (`rustup toolchain uninstall
<version>`, then `rustup toolchain install <version>`). Restoring before the
update can get the file quarantined again at the next build.

**Known issues:** a build that writes its output outside a Cargo `target/`
folder and with other file types than the ones above can still be counted;
allow the build tool under Protection if that happens. The limits in
[macos-parity.md](macos-parity.md) and the Linux and Windows notes of 1.0.4
are unchanged.
