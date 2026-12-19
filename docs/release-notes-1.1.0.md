# Al-Khandaq 1.1.0 — AI agent security and a build fix for developers

1.1.0 is a feature release for Windows, Linux and macOS. It includes
everything prepared for 1.0.5, which was not released on its own.

**AI agent security.** New read-only checks find the AI coding agents, MCP
servers, skills, editor extensions and local model runners installed for each
user, settings that switch off approvals or the sandbox, hidden characters in
agent rules files, pickle model files that would run code, local AI servers
other devices can reach, and tunnels an agent started. Behaviour protection
names the AI agent behind a process and reports (never blocks) agents reading
SSH keys or cloud and browser credentials, adding startup entries or trying to
stop Al-Khandaq. Optional decoy credentials, off by default, report any
program that reads them. Findings in an agent's own settings come with a safe
fix you approve, which Undo reverts for 30 days. A new "My AI agent did
something" view (and `khandaq agent-triage`) shows what agents did this week
and which keys to rotate. Organisations can list approved AI tools and MCP
servers by policy. Checks map to MITRE ATLAS and the OWASP Top 10 for LLM and
Agentic Applications 2026.

**Self-protection against a normal user** (and so an AI agent running as
one): muted alerts and a stopped tray are recorded in the signed audit trail,
a full-screen report postpones a scheduled scan for at most a day, and on
Windows a junction or symbolic link partway along a user's path is never
followed.

**Also new:** developer and browser checks (Git plain-text credentials, pip
extra indexes, Docker over TCP, browser notification spam, unsigned Firefox
add-ons), cryptography checks (SSH server algorithms and user keys; on Windows
TLS 1.3, .NET strong cryptography, Kerberos DES/RC4, the BitLocker cipher and
start-up PIN), read-only storage reports (AI agent data, developer caches,
crash dumps), and the Al-Khandaq logo on the background programs.

**Build fix for developers:** in 1.0.4, ransomware protection could mistake a
Rust (or C/C++) build for encryption, freeze the build and quarantine
`rustc.exe` out of the toolchain. Compiler and linker output written in place
(`.rlib`, `.rmeta`, `.o`, `.obj`, `.pdb`, `.a`, `.lib`, `.ilk`) and Cargo's
`target/` build folders are no longer counted. Archives such as `.zip` and
`.gz` still count, so ransomware that packs your files in place is still
caught.

A program you allowed, or excluded by path or SHA-256, is now left alone by
every ransomware response (freeze, stop and quarantine), including one that
was already detected.

Security fixes in libraries: Wasmtime 48.0.11, which the YARA-X scanner
uses, fixes 14 RustSec advisories (RUSTSEC-2026-0633 to -0643 and -0646 to
-0648), and serde_json 1.0.157 fixes RUSTSEC-2026-0649 and -0650.

Also from 1.0.5: storage health checks (low free space, the operating
system's own automatic cleanup, space taken by temporary files and caches;
Al-Khandaq never deletes files itself), a tray icon on Windows and Linux
that shows the state with a badge shape as well as colour, and library
upgrades (windows 0.101, notify 9, toml 1.1, yaml-rust2 0.13, axum-server
0.9 and others; serde and ecdsa move off yanked versions). The full list is
in [CHANGELOG.md](../CHANGELOG.md).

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
