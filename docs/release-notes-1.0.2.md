# Al-Khandaq 1.0.2 — Mac release

The Mac app and installer no longer show the experimental pilot notices. The
compiled update address is `https://downloads.al-khandaq.com/al-khandaq`, matching
the deployed signed release and detection-content channels. The initial content
bundle activates 2,160 rules and supplies CISA KEV, FIRST EPSS and LOLDrivers data.

Validation on an Apple Silicon Mac running macOS 27.2.1 covers the root service,
required scanner sandbox, signed binary integrity, audit verification, retained
configuration and identities, removal/reinstallation, the agent-only package, a
release-signed HTTPS upgrade and recovery after an intentionally failed upgrade
health check. The tested transition was 1.0.0 to the 1.0.1 validation build.

The package contains Apple Silicon and Intel binaries. Intel scanner and CLI
coverage uses Rosetta; physical Intel hardware and fresh-OS installation have not
been verified. Feature availability and platform limitations remain documented
in [macos-parity.md](macos-parity.md).

Timestamp freshness refresh runs daily on Cloudflare. Publishing new detection
data remains a separate signed-content operation; renewing freshness does not
create new rules. Windows and Linux installer preparation follows separately.
