# First open-source binary release: 1.0.3

Status: preparation only. Version 1.0.2 downloads and their original terms stay
available until the new release has passed validation and an authorised maintainer
approves it. Ownership and licensing decisions still require both founders' votes.
Do not replace 1.0.2 artifacts or silently change its licence terms.

## Source and build

1. Review the release branch, licence notices and dependency security checks.
   All required CI checks must pass, including Windows service/install/uninstall,
   Linux install/remove/purge, macOS tests and production licence-key isolation.
2. Record an authorised maintainer's approval of the final release commit and
   candidate; the maintainer may approve their own work.
   Merge through the protected pull-request process. Create `v1.0.3` only when
   the approved source and packages are ready; do not tag a moving candidate.
3. Use the pinned Rust toolchain, locked dependencies and documented platform
   builders in packaging/README.md. Leave KHANDAQ_LICENSED_FONTS_DIR unset for
   this release: use the bundled redistributable fallback fonts.
4. Build from the exact approved commit. Retain SOURCE_DATE_EPOCH, target
   architecture, build commands, SBOMs and test evidence. Packages carry GPLv3,
   third-party notices and SOURCE.txt; the fleet server is separately AGPLv3.
5. Prepare matching source from the same commit, including dependency sources:

   ```sh
   python3 packaging/source-release.py --ref <approved-commit> --out /path/to/release
   ```

   This creates Al-Khandaq-1.0.3-source.tar.gz and its SHA-256 file. It archives
   committed files only, vendors root and fuzz-workspace Cargo dependencies,
   and checks that their metadata resolves with --locked --offline. Extract
   the archive and run the documented build and tests on each release platform
   with Cargo offline, including any platform tools listed in packaging/README.md.
   The archive records the exact source commit in SOURCE-REVISION.json.

## Installer signing and validation

- Windows: use packaging/build-windows.ps1 and the offline release-kit process.
  Set KHANDAQ_SIGN_REQUIRED=1 for official Windows builds so absent signing
  credentials fail instead of silently producing an unsigned installer.
  Verify the MSI signature's identity and trust on a clean Windows machine;
  a self-signed certificate is not publicly trusted Authenticode. Keep website
  codeSigned=false unless the downloaded installer actually meets that claim.
- macOS: build the desktop and agent-only packages, sign with Developer ID,
  notarize and staple them, and verify Gatekeeper, clean install, upgrade and
  removal. State the actual architecture. An automatic macos-universal channel
  requires universal binaries and signed upgrade/rollback validation.
- Linux: build on the supported Ubuntu baseline; validate desktop and server
  installs, upgrade, removal and purge. Sign checksums and repository indexes
  with the existing release/archive keys. Publish RPMs only after testing them.

Use the existing signing custody in release-runbook.md. Do not copy private
keys into Git or enable public source workflows to write production channels.
Sign the source archive's checksum too, and publish source, notices and SBOMs
beside the installers. Download the staged artifacts afresh and verify all
checksums, signatures and source-to-package version/commit correspondence.

## Website and rollout

The website's open-source transition page links public source while retaining
the existing 1.0.2 download URLs, documentation, checksums and EULA. It must not
describe those old binaries as the new GPL release.

Once approved 1.0.3 files are uploaded and verified:

1. Sync website product content from v1.0.3, update its release version and URLs,
   replace checksum files, and set release.openSource=true. Preserve a link to
   the historical 1.0.2 terms for people retaining that release.
2. Adjust per-platform availability, architecture and signing claims from the
   actual published files. Add the source archive and signed checksum links.
3. Run the website build/link/localization checks and inspect English, Pashto
   and Dari home/download/legal pages before deployment.
4. Deploy the website, then separately roll out signed update manifests through
   the production process. Keep the previous signed installer for recovery.

Preparing this checklist or a source archive does not publish an installer,
change the website, or update installed users.

## Windows signing eligibility checked 2026-12-02

Open-source publication does not automatically grant a trusted certificate.
SignPath Foundation offers free signing, but its current terms exclude security
diagnosis tools that identify exploitable weaknesses on their execution host.
Khandaq’s local security-posture checks appear to fall within that exclusion;
do not claim acceptance or integrate Foundation signing without confirmation.
Its Foundation certificate also identifies the Foundation as publisher.

Microsoft Artifact Signing public-trust organisation eligibility currently does
not include Afghanistan. Obtain confirmation from a publicly trusted certificate
authority that it can validate Akhund Baba Software Development Services in
Afghanistan before purchasing a token/HSM or certificate. Do not substitute
a different legal identity or self-signed certificate for that validation.

Signing must cover the executable payloads before packaging, then the finished
installer, with SHA-256 and a trusted timestamp. The Windows builder already
uses packaging/windows/sign.ps1 at those stages and verifies with signtool.
Offline Ed25519 update/checksum signatures remain separately required.

Trusted Authenticode identifies the publisher; it does not guarantee immediate
SmartScreen reputation. Administrator approval (UAC) remains expected for the
service installation. Keep the website honest about both.

Primary references:
- https://signpath.org/terms
- https://learn.microsoft.com/en-us/azure/artifact-signing/quickstart
- https://learn.microsoft.com/windows/apps/package-and-deploy/smartscreen-reputation

## Free signing route requested by the founders

Preference: pursue free signing first. No certificate purchase or signing-service
application has been submitted during this preparation.

Microsoft’s documented free signing is for MSIX packages distributed through
the Microsoft Store. It is not a blanket signing benefit for open-source MSI/EXE
installers. Store MSI/EXE submissions must already have publicly trusted
Authenticode signatures.

The current product installs a LocalSystem service. A Store MSIX would need
packagedServices and localSystemServices restricted capabilities; Microsoft says
these capabilities are rarely approved for Store submissions. Confirm eligibility
with Microsoft before changing the service, update model, or installer format.
Do not remove the service’s privileges merely to fit a packaging assumption.

A SignPath Foundation eligibility enquiry must openly describe the product’s
local security-posture and vulnerability checks, including listening-port and
configuration findings. Its current security-diagnosis exclusion appears relevant;
no acceptance has been obtained.

Additional primary references:
- https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/code-signing-options
- https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/app-capability-declarations
